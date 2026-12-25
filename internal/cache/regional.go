//go:build darwin || linux

package cache

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"math"
	"sync"
	"time"

	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/model"
	"canopy.local/canopy/internal/objectrpc"
	"google.golang.org/protobuf/proto"
)

const (
	// DefaultRegionalUpstreamTimeout bounds one coalesced upstream object fetch.
	DefaultRegionalUpstreamTimeout = 15 * time.Second
)

// RegionalAuthorizer optionally enforces caller authorization BEFORE any cache
// lookup or upstream miss probe occurs. When configured on RegionalConfig,
// failed authorizations must not probe Store or Upstream.
type RegionalAuthorizer interface {
	AuthorizeObject(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID) error
}

// RegionalConfig configures verified cache envelope streaming, coalesced
// upstream misses, and strict authority request/byte budgets.
type RegionalConfig struct {
	MaxObjectBytes           uint64
	MaxChunkBytes            uint32
	MaxConcurrentMisses      int
	MaxWaitersPerMiss        int
	MaxTotalPendingWaiters   int
	MaxUpstreamRequests      uint64
	MaxUpstreamBytes         uint64
	MaxInFlightUpstreamBytes uint64
	BudgetWindow             time.Duration
	UpstreamTimeout          time.Duration
	Clock                    func() time.Time
	Authorizer               RegionalAuthorizer
}

// RegionalStats summarizes cache delivery, coalescing, and authority budget
// enforcement metrics.
type RegionalStats struct {
	Hits             uint64
	MemoryHits       uint64
	DiskHits         uint64
	Misses           uint64
	CoalescedHits    uint64
	UpstreamRequests uint64
	UpstreamBytes    uint64
	BudgetRejections uint64
	CacheFailures    uint64
	CorruptUpstream  uint64
}

type missKey struct {
	kind objectsv1.ObjectKind
	id   model.TypedID
}

type inflightMiss struct {
	key        missKey
	done       chan struct{}
	cancel     context.CancelFunc
	waiters    int
	leaderDone bool
	abandoned  bool
	frame      []byte
	err        error
}

// RegionalCache serves verified cached object envelopes and coalesces bounded
// upstream authority misses within strict request and byte budgets.
type RegionalCache struct {
	store    *Store
	upstream objectrpc.ObjectStore
	cfg      RegionalConfig

	lifeMu  sync.Mutex
	active  int
	closing bool
	closed  bool

	mu             sync.Mutex
	inflight       map[missKey]*inflightMiss
	totalWaiters   int
	inFlightMisses int
	inFlightBytes  uint64
	windowStart    time.Time
	windowRequests uint64
	windowBytes    uint64

	stats RegionalStats
}

// NewRegionalCache constructs a bounded regional object cache fronting store and
// upstream. Both store and upstream must be non-nil and all storm/budget bounds
// must be strictly positive.
func NewRegionalCache(store *Store, upstream objectrpc.ObjectStore, cfg RegionalConfig) (*RegionalCache, error) {
	if store == nil || upstream == nil {
		return nil, ErrInvalidArgument
	}
	if cfg.MaxObjectBytes == 0 || cfg.MaxObjectBytes > store.opts.MaxObjectBytes || cfg.MaxObjectBytes > objectrpc.MaxWholeFrameBytes {
		return nil, ErrInvalidArgument
	}
	if cfg.MaxChunkBytes == 0 {
		cfg.MaxChunkBytes = objectrpc.MaxChunkBytes
	}
	if cfg.MaxChunkBytes > objectrpc.MaxChunkBytes {
		return nil, ErrInvalidArgument
	}
	if cfg.MaxConcurrentMisses <= 0 || cfg.MaxWaitersPerMiss <= 0 || cfg.MaxTotalPendingWaiters < cfg.MaxWaitersPerMiss {
		return nil, ErrInvalidArgument
	}
	if cfg.MaxUpstreamRequests == 0 || cfg.MaxUpstreamBytes == 0 || cfg.MaxInFlightUpstreamBytes == 0 {
		return nil, ErrInvalidArgument
	}
	if cfg.BudgetWindow < 0 || cfg.UpstreamTimeout < 0 {
		return nil, ErrInvalidArgument
	}
	if cfg.UpstreamTimeout == 0 {
		cfg.UpstreamTimeout = DefaultRegionalUpstreamTimeout
	}
	if cfg.Clock == nil {
		cfg.Clock = time.Now
	}

	return &RegionalCache{
		store:    store,
		upstream: upstream,
		cfg:      cfg,
		inflight: make(map[missKey]*inflightMiss),
	}, nil
}

// Close cancels all active upstream fetches and prevents new operations from
// starting once active calls drain.
func (r *RegionalCache) Close() error {
	if r == nil {
		return ErrInvalidArgument
	}
	r.lifeMu.Lock()
	if r.closed {
		r.lifeMu.Unlock()
		return nil
	}
	r.closing = true
	r.mu.Lock()
	for _, call := range r.inflight {
		if call.cancel != nil {
			call.cancel()
		}
	}
	r.mu.Unlock()
	if r.active != 0 {
		r.lifeMu.Unlock()
		return ErrBusy
	}
	r.closed = true
	r.lifeMu.Unlock()
	return nil
}

// Stats returns a point-in-time snapshot of regional cache and budget counters.
func (r *RegionalCache) Stats() RegionalStats {
	if r == nil {
		return RegionalStats{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.stats
}

func (r *RegionalCache) enterOp(ctx context.Context) error {
	if r == nil || ctx == nil {
		return ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	r.lifeMu.Lock()
	defer r.lifeMu.Unlock()
	if r.closed || r.closing {
		return ErrClosed
	}
	r.active++
	return nil
}

func (r *RegionalCache) leaveOp() {
	r.lifeMu.Lock()
	r.active--
	r.lifeMu.Unlock()
}

// OpenObject implements objectrpc.ObjectStore by serving verified cached
// envelopes or coalescing a bounded upstream miss into store.
func (r *RegionalCache) OpenObject(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) (objectrpc.StoredObject, error) {
	if err := r.enterOp(ctx); err != nil {
		return objectrpc.StoredObject{}, err
	}
	defer r.leaveOp()

	frame, codecs, err := r.resolveVerifiedFrame(ctx, kind, id, preferred)
	if err != nil {
		return objectrpc.StoredObject{}, err
	}
	env, encoded, err := r.buildVerifiedDelivery(ctx, id, kind, frame, codecs)
	if err != nil {
		return objectrpc.StoredObject{}, err
	}
	return objectrpc.StoredObject{
		Envelope: env,
		Reader:   io.NopCloser(bytes.NewReader(encoded)),
	}, nil
}

// StreamEnvelope verifies and streams a canonical object's envelope followed by
// bounded verified chunks (<= MaxChunkBytes). onStart is invoked before any chunk.
func (r *RegionalCache) StreamEnvelope(
	ctx context.Context,
	kind objectsv1.ObjectKind,
	id model.TypedID,
	preferred []objectsv1.StorageCodec,
	onStart func(*objectsv1.ObjectEnvelope) error,
	onChunk func(offset uint64, chunk []byte) error,
) error {
	if onStart == nil || onChunk == nil {
		return ErrInvalidArgument
	}
	if err := r.enterOp(ctx); err != nil {
		return err
	}
	defer r.leaveOp()

	frame, codecs, err := r.resolveVerifiedFrame(ctx, kind, id, preferred)
	if err != nil {
		return err
	}
	env, encoded, err := r.buildVerifiedDelivery(ctx, id, kind, frame, codecs)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := onStart(proto.Clone(env).(*objectsv1.ObjectEnvelope)); err != nil {
		return err
	}
	chunkCap := int(r.cfg.MaxChunkBytes)
	for off := 0; off < len(encoded); {
		if err := ctx.Err(); err != nil {
			return err
		}
		end := off + chunkCap
		if end > len(encoded) {
			end = len(encoded)
		}
		if err := onChunk(uint64(off), bytes.Clone(encoded[off:end])); err != nil {
			return err
		}
		off = end
	}
	return nil
}

func (r *RegionalCache) resolveVerifiedFrame(ctx context.Context, kind objectsv1.ObjectKind, id model.TypedID, preferred []objectsv1.StorageCodec) ([]byte, []objectsv1.StorageCodec, error) {
	if err := validateRegionalRequest(kind, id); err != nil {
		return nil, nil, err
	}
	codecs := normalizePreferredCodecs(preferred)
	if len(codecs) == 0 {
		return nil, nil, ErrInvalidArgument
	}
	// Enforce caller authorization strictly BEFORE touching local cache or upstream.
	if r.cfg.Authorizer != nil {
		if err := r.cfg.Authorizer.AuthorizeObject(ctx, kind, id); err != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return nil, nil, errors.Join(ErrNotFound, objectrpc.ErrObjectNotFound)
		}
	}

	frame, hit, err := r.store.GetFrame(ctx, id)
	if err == nil {
		if uint64(len(frame)) > r.cfg.MaxObjectBytes || uint64(len(frame)) > objectrpc.MaxWholeFrameBytes {
			return nil, nil, errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		}
		if verr := verifyCanonicalFrame(ctx, id, frame, r.cfg.MaxObjectBytes); verr != nil {
			if ctx.Err() != nil {
				return nil, nil, ctx.Err()
			}
			return nil, nil, errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		}
		r.mu.Lock()
		r.stats.Hits++
		if hit == HitMemory {
			r.stats.MemoryHits++
		} else if hit == HitDisk {
			r.stats.DiskHits++
		}
		r.mu.Unlock()
		return frame, codecs, nil
	}
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	// Never bypass a failed or closed cache tier to overload authority.
	if !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrCorruptData) {
		r.mu.Lock()
		r.stats.CacheFailures++
		r.mu.Unlock()
		return nil, nil, errors.Join(ErrUnavailable, err)
	}

	frame, err = r.fetchCoalesced(ctx, missKey{kind: kind, id: id}, codecs)
	if err != nil {
		return nil, nil, err
	}
	return frame, codecs, nil
}

func (r *RegionalCache) fetchCoalesced(ctx context.Context, key missKey, codecs []objectsv1.StorageCodec) ([]byte, error) {
	now := r.cfg.Clock()

	r.lifeMu.Lock()
	if r.closed || r.closing {
		r.lifeMu.Unlock()
		return nil, ErrClosed
	}
	r.mu.Lock()
	r.stats.Misses++
	if call, ok := r.inflight[key]; ok && !call.abandoned {
		if call.waiters >= r.cfg.MaxWaitersPerMiss || r.totalWaiters >= r.cfg.MaxTotalPendingWaiters {
			r.stats.BudgetRejections++
			r.mu.Unlock()
			r.lifeMu.Unlock()
			return nil, ErrResourceExhausted
		}
		call.waiters++
		r.totalWaiters++
		r.stats.CoalescedHits++
		r.mu.Unlock()
		r.lifeMu.Unlock()
		return r.awaitMiss(ctx, call)
	}

	if r.totalWaiters >= r.cfg.MaxTotalPendingWaiters || r.inFlightMisses >= r.cfg.MaxConcurrentMisses {
		r.stats.BudgetRejections++
		r.mu.Unlock()
		r.lifeMu.Unlock()
		return nil, ErrResourceExhausted
	}
	r.refreshWindowLocked(now)
	if r.windowRequests >= r.cfg.MaxUpstreamRequests ||
		r.windowBytes >= r.cfg.MaxUpstreamBytes ||
		r.inFlightBytes >= r.cfg.MaxInFlightUpstreamBytes {
		r.stats.BudgetRejections++
		r.mu.Unlock()
		r.lifeMu.Unlock()
		return nil, ErrResourceExhausted
	}

	fetchCtx, cancel := context.WithTimeout(context.Background(), r.cfg.UpstreamTimeout)
	call := &inflightMiss{
		key:     key,
		done:    make(chan struct{}),
		cancel:  cancel,
		waiters: 1,
	}
	r.inflight[key] = call
	r.totalWaiters++
	r.inFlightMisses++
	r.active++
	r.mu.Unlock()
	r.lifeMu.Unlock()

	go r.runUpstreamFetch(fetchCtx, call, codecs)
	return r.awaitMiss(ctx, call)
}

func (r *RegionalCache) awaitMiss(ctx context.Context, call *inflightMiss) ([]byte, error) {
	var frame []byte
	var err error
	select {
	case <-call.done:
		frame = call.frame
		err = call.err
	case <-ctx.Done():
		err = ctx.Err()
	}

	r.mu.Lock()
	call.waiters--
	r.totalWaiters--
	if call.waiters == 0 && !call.leaderDone && call.cancel != nil {
		// Cancel and detach upstream fetch only once all coalesced waiters have departed.
		call.abandoned = true
		if r.inflight[call.key] == call {
			delete(r.inflight, call.key)
		}
		call.cancel()
	}
	r.mu.Unlock()

	if err != nil {
		return nil, err
	}
	return frame, nil
}

func (r *RegionalCache) runUpstreamFetch(fetchCtx context.Context, call *inflightMiss, requestedCodecs []objectsv1.StorageCodec) {
	var inFlightCharged uint64
	defer func() {
		call.cancel()
		r.mu.Lock()
		call.leaderDone = true
		r.inFlightMisses--
		r.inFlightBytes -= inFlightCharged
		if r.inflight[call.key] == call {
			delete(r.inflight, call.key)
		}
		r.mu.Unlock()
		close(call.done)
		r.leaveOp()
	}()

	// Recheck local cache in case a sibling fetch completed right before dispatch.
	if cached, _, err := r.store.GetFrame(fetchCtx, call.key.id); err == nil {
		if uint64(len(cached)) <= r.cfg.MaxObjectBytes && verifyCanonicalFrame(fetchCtx, call.key.id, cached, r.cfg.MaxObjectBytes) == nil {
			call.frame = cached
			return
		}
	}

	// Reserve request slot in current window immediately before calling upstream.
	r.mu.Lock()
	now := r.cfg.Clock()
	r.refreshWindowLocked(now)
	if r.windowRequests >= r.cfg.MaxUpstreamRequests ||
		r.windowBytes >= r.cfg.MaxUpstreamBytes ||
		r.inFlightBytes >= r.cfg.MaxInFlightUpstreamBytes {
		r.stats.BudgetRejections++
		r.mu.Unlock()
		call.err = ErrResourceExhausted
		return
	}
	r.windowRequests++
	r.stats.UpstreamRequests++
	r.mu.Unlock()

	fetchCodecs := mergeSupportedCodecs(requestedCodecs)
	stored, err := r.upstream.OpenObject(fetchCtx, call.key.kind, call.key.id, fetchCodecs)
	if err != nil {
		call.err = mapUpstreamError(fetchCtx, err)
		return
	}
	if stored.Reader == nil {
		r.mu.Lock()
		r.stats.CorruptUpstream++
		r.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}
	defer stored.Reader.Close()

	if err := r.validateUpstreamEnvelope(stored.Envelope, call.key.kind, call.key.id); err != nil {
		r.mu.Lock()
		r.stats.CorruptUpstream++
		r.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}

	// Enforce exact byte budgets BEFORE reading upstream payload bytes.
	encBytes := stored.Envelope.EncodedBytes
	logicalBytes := stored.Envelope.LogicalFrameBytes
	r.mu.Lock()
	now = r.cfg.Clock()
	r.refreshWindowLocked(now)
	if encBytes > r.cfg.MaxUpstreamBytes-r.windowBytes ||
		logicalBytes > r.cfg.MaxInFlightUpstreamBytes-r.inFlightBytes {
		r.stats.BudgetRejections++
		r.mu.Unlock()
		call.err = ErrResourceExhausted
		return
	}
	r.windowBytes += encBytes
	r.stats.UpstreamBytes += encBytes
	r.inFlightBytes += logicalBytes
	inFlightCharged = logicalBytes
	r.mu.Unlock()

	encoded, err := readExactBounded(fetchCtx, stored.Reader, encBytes)
	if err != nil {
		if fetchCtx.Err() != nil {
			call.err = fetchCtx.Err()
			return
		}
		if errors.Is(err, ErrCorruptData) {
			r.mu.Lock()
			r.stats.CorruptUpstream++
			r.mu.Unlock()
			call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
			return
		}
		call.err = err
		return
	}

	var rawFrame []byte
	switch stored.Envelope.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		rawFrame = encoded
	case objectsv1.StorageCodec_CODEC_GZIP:
		rawFrame, err = decodeSingleMemberGZIP(fetchCtx, encoded, logicalBytes)
		if err != nil {
			if fetchCtx.Err() != nil {
				call.err = fetchCtx.Err()
				return
			}
			r.mu.Lock()
			r.stats.CorruptUpstream++
			r.mu.Unlock()
			call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
			return
		}
	default:
		r.mu.Lock()
		r.stats.CorruptUpstream++
		r.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}

	if err := verifyCanonicalFrame(fetchCtx, call.key.id, rawFrame, r.cfg.MaxObjectBytes); err != nil {
		if fetchCtx.Err() != nil {
			call.err = fetchCtx.Err()
			return
		}
		r.mu.Lock()
		r.stats.CorruptUpstream++
		r.mu.Unlock()
		call.err = errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
		return
	}

	putRes, putErr := r.store.PutFrame(fetchCtx, call.key.id, rawFrame)
	if putErr != nil {
		if errors.Is(putErr, ErrClosed) || errors.Is(putErr, ErrUnavailable) {
			r.mu.Lock()
			r.stats.CacheFailures++
			r.mu.Unlock()
			call.err = errors.Join(ErrUnavailable, putErr)
			return
		}
		if fetchCtx.Err() != nil {
			call.err = fetchCtx.Err()
			return
		}
		if !putRes.StoredMemory {
			call.err = putErr
			return
		}
	}

	call.frame = rawFrame
}

func (r *RegionalCache) refreshWindowLocked(now time.Time) {
	if r.cfg.BudgetWindow <= 0 {
		return
	}
	if r.windowStart.IsZero() || !now.Before(r.windowStart.Add(r.cfg.BudgetWindow)) {
		r.windowStart = now
		r.windowRequests = 0
		r.windowBytes = 0
	}
}

func (r *RegionalCache) validateUpstreamEnvelope(env *objectsv1.ObjectEnvelope, kind objectsv1.ObjectKind, id model.TypedID) error {
	if env == nil ||
		env.EnvelopeVersion != objectrpc.EnvelopeVersion ||
		env.ObjectKind != kind ||
		env.ObjectId == nil ||
		len(env.ObjectId.CanonicalTid) != model.TypedIDSize ||
		len(env.LogicalSha256) != 32 {
		return ErrCorruptData
	}
	rawID, err := id.MarshalBinary()
	if err != nil || !bytes.Equal(env.ObjectId.CanonicalTid, rawID) {
		return ErrCorruptData
	}
	digest := id.Digest()
	if !bytes.Equal(env.LogicalSha256, digest[:]) {
		return ErrCorruptData
	}
	if proto.Size(env) > objectrpc.MaxObjectEnvelopeBytes {
		return ErrCorruptData
	}
	if env.LogicalFrameBytes < 22 ||
		env.LogicalFrameBytes > r.cfg.MaxObjectBytes ||
		env.LogicalFrameBytes > objectrpc.MaxWholeFrameBytes {
		return ErrCorruptData
	}
	if err := model.ValidatePayloadLength(id.Kind(), env.LogicalFrameBytes-22); err != nil {
		return ErrCorruptData
	}
	if env.EncodedBytes == 0 || env.EncodedBytes > objectrpc.MaxWholeEncodedBytes {
		return ErrCorruptData
	}
	switch env.Codec {
	case objectsv1.StorageCodec_CODEC_RAW:
		if env.EncodedBytes != env.LogicalFrameBytes {
			return ErrCorruptData
		}
	case objectsv1.StorageCodec_CODEC_GZIP:
		minEncoded := env.LogicalFrameBytes / objectrpc.MaxExpansionRatio
		if env.LogicalFrameBytes%objectrpc.MaxExpansionRatio != 0 {
			minEncoded++
		}
		if env.EncodedBytes < minEncoded {
			return ErrCorruptData
		}
	default:
		return ErrCorruptData
	}
	return nil
}

func (r *RegionalCache) buildVerifiedDelivery(
	ctx context.Context,
	id model.TypedID,
	kind objectsv1.ObjectKind,
	rawFrame []byte,
	codecs []objectsv1.StorageCodec,
) (*objectsv1.ObjectEnvelope, []byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	var chosen objectsv1.StorageCodec
	var encoded []byte
	for _, c := range codecs {
		switch c {
		case objectsv1.StorageCodec_CODEC_RAW:
			if uint64(len(rawFrame)) <= objectrpc.MaxWholeEncodedBytes {
				chosen = objectsv1.StorageCodec_CODEC_RAW
				encoded = bytes.Clone(rawFrame)
			}
		case objectsv1.StorageCodec_CODEC_GZIP:
			gz, ok := encodeGZIPBounded(rawFrame)
			if ok {
				chosen = objectsv1.StorageCodec_CODEC_GZIP
				encoded = gz
			}
		}
		if encoded != nil {
			break
		}
	}
	if encoded == nil {
		return nil, nil, ErrResourceExhausted
	}
	rawID, err := id.MarshalBinary()
	if err != nil {
		return nil, nil, ErrInvalidArgument
	}
	digest := id.Digest()
	env := &objectsv1.ObjectEnvelope{
		EnvelopeVersion:   objectrpc.EnvelopeVersion,
		ObjectId:          &objectsv1.TypedObjectId{CanonicalTid: rawID},
		ObjectKind:        kind,
		Codec:             chosen,
		LogicalFrameBytes: uint64(len(rawFrame)),
		EncodedBytes:      uint64(len(encoded)),
		LogicalSha256:     append([]byte(nil), digest[:]...),
	}
	if proto.Size(env) > objectrpc.MaxObjectEnvelopeBytes {
		return nil, nil, errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
	}
	return env, encoded, nil
}

func validateRegionalRequest(kind objectsv1.ObjectKind, id model.TypedID) error {
	if err := id.Validate(); err != nil {
		return ErrInvalidArgument
	}
	switch kind {
	case objectsv1.ObjectKind_RAW_BLOB:
		if id.Kind() != model.BlobKind {
			return ErrInvalidArgument
		}
	case objectsv1.ObjectKind_RAW_CHANGESET:
		if id.Kind() != model.ChangesetKind {
			return ErrInvalidArgument
		}
	default:
		return ErrInvalidArgument
	}
	return nil
}

func normalizePreferredCodecs(preferred []objectsv1.StorageCodec) []objectsv1.StorageCodec {
	if len(preferred) == 0 {
		return []objectsv1.StorageCodec{objectsv1.StorageCodec_CODEC_RAW}
	}
	seen := make(map[objectsv1.StorageCodec]bool, 2)
	out := make([]objectsv1.StorageCodec, 0, 2)
	for _, c := range preferred {
		if (c == objectsv1.StorageCodec_CODEC_RAW || c == objectsv1.StorageCodec_CODEC_GZIP) && !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	return out
}

func mergeSupportedCodecs(preferred []objectsv1.StorageCodec) []objectsv1.StorageCodec {
	out := normalizePreferredCodecs(preferred)
	hasRaw, hasGzip := false, false
	for _, c := range out {
		if c == objectsv1.StorageCodec_CODEC_RAW {
			hasRaw = true
		} else if c == objectsv1.StorageCodec_CODEC_GZIP {
			hasGzip = true
		}
	}
	if !hasRaw {
		out = append(out, objectsv1.StorageCodec_CODEC_RAW)
	}
	if !hasGzip {
		out = append(out, objectsv1.StorageCodec_CODEC_GZIP)
	}
	return out
}

func readExactBounded(ctx context.Context, src io.Reader, exact uint64) ([]byte, error) {
	if exact > math.MaxInt-1 {
		return nil, ErrResourceExhausted
	}
	buf := make([]byte, int(exact)+1)
	total := 0
	for total < len(buf) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		n, err := src.Read(buf[total:])
		total += n
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, ErrUnavailable
		}
		if n == 0 {
			return nil, ErrCorruptData
		}
	}
	if uint64(total) != exact {
		return nil, ErrCorruptData
	}
	return buf[:total], nil
}

func decodeSingleMemberGZIP(ctx context.Context, encoded []byte, expectedLogical uint64) ([]byte, error) {
	br := bytes.NewReader(encoded)
	gz, err := gzip.NewReader(br)
	if err != nil {
		return nil, ErrCorruptData
	}
	gz.Multistream(false)
	raw, err := readExactBounded(ctx, gz, expectedLogical)
	if closeErr := gz.Close(); closeErr != nil && err == nil {
		err = ErrCorruptData
	}
	if err != nil {
		return nil, err
	}
	// Reject trailing unauthenticated bytes after the single gzip member trailer.
	if br.Len() != 0 {
		return nil, ErrCorruptData
	}
	return raw, nil
}

func encodeGZIPBounded(raw []byte) ([]byte, bool) {
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(raw); err != nil {
		return nil, false
	}
	if err := gw.Close(); err != nil {
		return nil, false
	}
	enc := uint64(buf.Len())
	if enc == 0 || enc > objectrpc.MaxWholeEncodedBytes {
		return nil, false
	}
	minEnc := uint64(len(raw)) / objectrpc.MaxExpansionRatio
	if uint64(len(raw))%objectrpc.MaxExpansionRatio != 0 {
		minEnc++
	}
	if enc < minEnc {
		return nil, false
	}
	return buf.Bytes(), true
}

func mapUpstreamError(fetchCtx context.Context, err error) error {
	if fetchCtx.Err() != nil {
		return fetchCtx.Err()
	}
	if errors.Is(err, ErrNotFound) || errors.Is(err, objectrpc.ErrObjectNotFound) {
		return errors.Join(ErrNotFound, objectrpc.ErrObjectNotFound)
	}
	if errors.Is(err, ErrCorruptData) || errors.Is(err, objectrpc.ErrCorruptObject) {
		return errors.Join(ErrCorruptData, objectrpc.ErrCorruptObject)
	}
	if errors.Is(err, ErrResourceExhausted) {
		return ErrResourceExhausted
	}
	return ErrUnavailable
}
