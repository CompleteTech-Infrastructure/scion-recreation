//go:build darwin || linux

package blob

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"io"
	"math"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"canopy.local/canopy/internal/model"
)

const (
	defaultGCSEndpoint       = "https://storage.googleapis.com"
	defaultGCSMaxAttempts    = 4
	maxGCSAttempts           = 10
	defaultGCSInitialBackoff = 50 * time.Millisecond
	defaultGCSMaxBackoff     = 2 * time.Second
	defaultGCSRequestTimeout = 30 * time.Second
	maxGCSErrorBodyBytes     = 8 << 10
	maxGCSMetadataBodyBytes  = 1 << 20
	metaKeyBlobID            = "canopy-blob-id"
	metaKeyEncodedSHA256     = "canopy-encoded-sha256"
	metaKeyPayloadBytes      = "canopy-payload-bytes"
)

var (
	ErrPermissionDenied   = errors.New("blob access denied")
	ErrPreconditionFailed = errors.New("blob precondition failed")
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

// TokenProvider supplies OAuth2 bearer tokens for Cloud Storage requests.
// Tokens are attached to Authorization headers and must never be logged.
type TokenProvider interface {
	Token(ctx context.Context) (string, error)
}

// TokenProviderFunc adapts a function to TokenProvider.
type TokenProviderFunc func(ctx context.Context) (string, error)

// Token invokes the underlying function.
func (f TokenProviderFunc) Token(ctx context.Context) (string, error) {
	return f(ctx)
}

// StaticTokenProvider returns a TokenProvider that yields a fixed bearer token.
func StaticTokenProvider(token string) TokenProvider {
	return TokenProviderFunc(func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return token, nil
	})
}

// GCSOptions configures a Cloud Storage JSON API v1 blob store adapter.
type GCSOptions struct {
	Bucket         string
	Prefix         string
	Endpoint       string
	TokenProvider  TokenProvider
	HTTPClient     *http.Client
	Blob           Options
	MaxAttempts    int
	InitialBackoff time.Duration
	MaxBackoff     time.Duration
}

// ObjectMetadata describes validated Cloud Storage object metadata.
type ObjectMetadata struct {
	Bucket           string
	Name             string
	Generation       string
	Metageneration   string
	Size             uint64
	CRC32C           uint32
	HasCRC32C        bool
	EncodedSHA256    [32]byte
	HasEncodedSHA256 bool
	PayloadBytes     uint64
	HasPayloadBytes  bool
	MD5Hash          string
	ETag             string
	ContentType      string
	Metadata         map[string]string
	TimeCreated      string
	Updated          string
}

// RangeMetadata describes validated metadata for an HTTP range read.
type RangeMetadata struct {
	Object ObjectMetadata
	Offset uint64
	Length uint64
}

// GCSStore is a Google Cloud Storage JSON API v1 content-addressed blob adapter.
type GCSStore struct {
	mu             sync.Mutex
	bucket         string
	escapedBucket  string
	prefix         string
	endpoint       string
	tokenProvider  TokenProvider
	client         *http.Client
	blobOpts       Options
	maxAttempts    int
	initialBackoff time.Duration
	maxBackoff     time.Duration
	active         int
	closing        bool
	closed         bool
	changed        chan struct{}
}

func nilTokenProvider(tp TokenProvider) bool {
	if tp == nil {
		return true
	}
	v := reflect.ValueOf(tp)
	switch v.Kind() {
	case reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice, reflect.Chan:
		return v.IsNil()
	}
	return false
}

func validBucketName(bucket string) bool {
	if bucket == "" || len(bucket) > 222 || bucket == "." || bucket == ".." {
		return false
	}
	for i := 0; i < len(bucket); i++ {
		c := bucket[i]
		if c <= 0x20 || c == 0x7f {
			return false
		}
		switch c {
		case '/', '\\', '?', '#', '%':
			return false
		}
	}
	return true
}

func normalizePrefix(prefix string) (string, error) {
	if prefix == "" {
		return "", nil
	}
	for i := 0; i < len(prefix); i++ {
		c := prefix[i]
		if c < 0x20 || c == 0x7f || c == '\\' || c == '?' || c == '#' {
			return "", ErrInvalidArgument
		}
	}
	trimmed := strings.Trim(prefix, "/")
	if trimmed == "" {
		return "", nil
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidArgument
		}
	}
	return trimmed, nil
}

func resolveGCSEndpoint(explicit string) (endpoint string, isEmulator bool, err error) {
	raw := strings.TrimSpace(explicit)
	if raw != "" {
		isEmulator = raw != defaultGCSEndpoint
	} else if env := strings.TrimSpace(os.Getenv("STORAGE_EMULATOR_HOST")); env != "" {
		raw = env
		isEmulator = true
	} else {
		return defaultGCSEndpoint, false, nil
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", false, ErrInvalidArgument
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", false, ErrInvalidArgument
	}
	u.Path = ""
	return u.String(), isEmulator, nil
}

// OpenGCS validates options and returns a Cloud Storage JSON API v1 blob store.
func OpenGCS(opts GCSOptions) (*GCSStore, error) {
	if !validBucketName(opts.Bucket) {
		return nil, ErrInvalidArgument
	}
	prefix, err := normalizePrefix(opts.Prefix)
	if err != nil {
		return nil, err
	}
	if opts.Blob.MaxPayload > model.MaxBlobPayload || opts.Blob.MaxEncodedBytes < 50 || opts.Blob.MaxEncodedBytes > math.MaxInt64 ||
		opts.Blob.MaxConcurrentOps <= 0 || opts.Blob.MaxConcurrentOps > 1024 {
		return nil, ErrInvalidArgument
	}
	endpoint, isEmulator, err := resolveGCSEndpoint(opts.Endpoint)
	if err != nil {
		return nil, err
	}
	if !isEmulator && nilTokenProvider(opts.TokenProvider) {
		return nil, ErrInvalidArgument
	}
	attempts := opts.MaxAttempts
	if attempts == 0 {
		attempts = defaultGCSMaxAttempts
	} else if attempts < 0 || attempts > maxGCSAttempts {
		return nil, ErrInvalidArgument
	}
	initBackoff := opts.InitialBackoff
	if initBackoff < 0 {
		return nil, ErrInvalidArgument
	}
	if initBackoff == 0 {
		initBackoff = defaultGCSInitialBackoff
	}
	maxBackoff := opts.MaxBackoff
	if maxBackoff < 0 {
		return nil, ErrInvalidArgument
	}
	if maxBackoff == 0 {
		maxBackoff = defaultGCSMaxBackoff
	}
	if initBackoff > maxBackoff {
		return nil, ErrInvalidArgument
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: defaultGCSRequestTimeout}
	}
	var tp TokenProvider
	if !nilTokenProvider(opts.TokenProvider) {
		tp = opts.TokenProvider
	}
	return &GCSStore{
		bucket:         opts.Bucket,
		escapedBucket:  url.PathEscape(opts.Bucket),
		prefix:         prefix,
		endpoint:       endpoint,
		tokenProvider:  tp,
		client:         client,
		blobOpts:       opts.Blob,
		maxAttempts:    attempts,
		initialBackoff: initBackoff,
		maxBackoff:     maxBackoff,
		changed:        make(chan struct{}),
	}, nil
}

func (s *GCSStore) acquire(ctx context.Context) error {
	if s == nil || ctx == nil {
		return ErrInvalidArgument
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		s.mu.Lock()
		if s.changed == nil {
			s.mu.Unlock()
			return ErrInvalidArgument
		}
		if s.closing {
			s.mu.Unlock()
			return ErrClosed
		}
		if s.active < s.blobOpts.MaxConcurrentOps {
			s.active++
			s.mu.Unlock()
			return nil
		}
		ch := s.changed
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
		}
	}
}

func (s *GCSStore) release() {
	s.mu.Lock()
	s.active--
	close(s.changed)
	s.changed = make(chan struct{})
	s.mu.Unlock()
}

// Close prevents new operations from starting and fails with ErrBusy while any
// operations or open readers remain active.
func (s *GCSStore) Close() error {
	if s == nil {
		return ErrInvalidArgument
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.changed == nil {
		return ErrInvalidArgument
	}
	if s.closed {
		return nil
	}
	s.closing = true
	close(s.changed)
	s.changed = make(chan struct{})
	if s.active != 0 {
		return ErrBusy
	}
	s.closed = true
	return nil
}

func (s *GCSStore) objectName(id model.BlobID) string {
	name := blobName(id)
	if s.prefix == "" {
		return name
	}
	return s.prefix + "/" + name
}

func (s *GCSStore) objectURL(id model.BlobID, query url.Values) string {
	base := s.endpoint + "/storage/v1/b/" + s.escapedBucket + "/o/" + url.PathEscape(s.objectName(id))
	if len(query) == 0 {
		return base
	}
	return base + "?" + query.Encode()
}

func (s *GCSStore) uploadURL(query url.Values) string {
	base := s.endpoint + "/upload/storage/v1/b/" + s.escapedBucket + "/o"
	if len(query) == 0 {
		return base
	}
	return base + "?" + query.Encode()
}

type gcsObjectJSON struct {
	Kind           string            `json:"kind,omitempty"`
	ID             string            `json:"id,omitempty"`
	Name           string            `json:"name"`
	Bucket         string            `json:"bucket,omitempty"`
	Generation     string            `json:"generation"`
	Metageneration string            `json:"metageneration,omitempty"`
	ContentType    string            `json:"contentType,omitempty"`
	Size           string            `json:"size"`
	CRC32C         string            `json:"crc32c,omitempty"`
	MD5Hash        string            `json:"md5Hash,omitempty"`
	ETag           string            `json:"etag,omitempty"`
	Metadata       map[string]string `json:"metadata,omitempty"`
	TimeCreated    string            `json:"timeCreated,omitempty"`
	Updated        string            `json:"updated,omitempty"`
}

func encodeCRC32C(sum uint32) string {
	var raw [4]byte
	binary.BigEndian.PutUint32(raw[:], sum)
	return base64.StdEncoding.EncodeToString(raw[:])
}

func decodeCRC32C(encoded string) (uint32, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) != 4 {
		return 0, ErrCorruptData
	}
	return binary.BigEndian.Uint32(raw), nil
}

func parseXGoogCRC32C(headers http.Header) (uint32, bool, error) {
	vals := headers.Values("X-Goog-Hash")
	if len(vals) == 0 {
		return 0, false, nil
	}
	for _, h := range vals {
		for _, part := range strings.Split(h, ",") {
			part = strings.TrimSpace(part)
			if strings.HasPrefix(part, "crc32c=") {
				v, err := decodeCRC32C(strings.TrimPrefix(part, "crc32c="))
				if err != nil {
					return 0, false, ErrCorruptData
				}
				return v, true, nil
			}
		}
	}
	return 0, false, nil
}

func (s *GCSStore) parseObjectMetadata(raw []byte, id model.BlobID) (ObjectMetadata, error) {
	var obj gcsObjectJSON
	if err := json.Unmarshal(raw, &obj); err != nil {
		return ObjectMetadata{}, errors.Join(ErrCorruptData, err)
	}
	wantName := s.objectName(id)
	if obj.Name != wantName {
		return ObjectMetadata{}, ErrCorruptData
	}
	if obj.Bucket != "" && obj.Bucket != s.bucket {
		return ObjectMetadata{}, ErrCorruptData
	}
	if obj.Generation == "" {
		return ObjectMetadata{}, ErrCorruptData
	}
	if gen, err := strconv.ParseUint(obj.Generation, 10, 64); err != nil || gen == 0 {
		return ObjectMetadata{}, ErrCorruptData
	}
	size, err := strconv.ParseUint(obj.Size, 10, 64)
	if err != nil || size == 0 {
		return ObjectMetadata{}, ErrCorruptData
	}
	meta := ObjectMetadata{
		Bucket:         obj.Bucket,
		Name:           obj.Name,
		Generation:     obj.Generation,
		Metageneration: obj.Metageneration,
		Size:           size,
		MD5Hash:        obj.MD5Hash,
		ETag:           obj.ETag,
		ContentType:    obj.ContentType,
		TimeCreated:    obj.TimeCreated,
		Updated:        obj.Updated,
	}
	if obj.CRC32C != "" {
		crc, err := decodeCRC32C(obj.CRC32C)
		if err != nil {
			return ObjectMetadata{}, ErrCorruptData
		}
		meta.CRC32C = crc
		meta.HasCRC32C = true
	}
	if len(obj.Metadata) > 0 {
		meta.Metadata = make(map[string]string, len(obj.Metadata))
		for k, v := range obj.Metadata {
			meta.Metadata[k] = v
		}
		if v, ok := meta.Metadata[metaKeyBlobID]; ok && v != blobName(id) {
			return ObjectMetadata{}, ErrCorruptData
		}
		if v, ok := meta.Metadata[metaKeyEncodedSHA256]; ok {
			b, err := hex.DecodeString(v)
			if err != nil || len(b) != 32 || hex.EncodeToString(b) != v {
				return ObjectMetadata{}, ErrCorruptData
			}
			copy(meta.EncodedSHA256[:], b)
			meta.HasEncodedSHA256 = true
		}
		if v, ok := meta.Metadata[metaKeyPayloadBytes]; ok {
			n, err := strconv.ParseUint(v, 10, 64)
			if err != nil || n > s.blobOpts.MaxPayload {
				return ObjectMetadata{}, ErrCorruptData
			}
			meta.PayloadBytes = n
			meta.HasPayloadBytes = true
		}
	}
	return meta, nil
}

func (s *GCSStore) authHeader(ctx context.Context) (string, error) {
	if s.tokenProvider == nil {
		return "", nil
	}
	tok, err := s.tokenProvider.Token(ctx)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	if err != nil {
		return "", errors.Join(ErrPermissionDenied, err)
	}
	if tok == "" || strings.TrimSpace(tok) != tok || strings.ContainsAny(tok, "\r\n\x00") {
		return "", ErrPermissionDenied
	}
	return "Bearer " + tok, nil
}

func retryDelay(attempt int, resp *http.Response, initial, maximum time.Duration) time.Duration {
	if resp != nil {
		if ra := strings.TrimSpace(resp.Header.Get("Retry-After")); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
				d := time.Duration(secs) * time.Second
				if d > maximum {
					return maximum
				}
				return d
			}
		}
	}
	delay := initial
	for i := 0; i < attempt; i++ {
		if delay >= maximum/2 {
			return maximum
		}
		delay *= 2
	}
	if delay > maximum {
		return maximum
	}
	return delay
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func drainAndClose(body io.ReadCloser) {
	if body == nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(body, 64<<10))
	_ = body.Close()
}

func mapHTTPStatusError(code int) (mapped error, retriable bool) {
	switch {
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return ErrPermissionDenied, false
	case code == http.StatusNotFound:
		return ErrNotFound, false
	case code == http.StatusPreconditionFailed:
		return ErrPreconditionFailed, false
	case code == http.StatusBadRequest || code == http.StatusRequestedRangeNotSatisfiable:
		return ErrInvalidArgument, false
	case code == http.StatusRequestEntityTooLarge:
		return ErrResourceExhausted, false
	case code == http.StatusTooManyRequests:
		return errors.Join(ErrResourceExhausted, ErrUnavailable), true
	case code == http.StatusRequestTimeout || (code >= 500 && code < 600):
		return ErrUnavailable, true
	default:
		return ErrUnavailable, false
	}
}

// doWithRetry executes an HTTP request with bounded retries for 429/5xx/408 and
// transient transport errors. On 200/206 the caller owns resp.Body.
func (s *GCSStore) doWithRetry(ctx context.Context, buildReq func(context.Context) (*http.Request, error), acceptStatus func(int) bool, writeOp bool) (*http.Response, error) {
	var lastErr error
	for attempt := 0; attempt < s.maxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		auth, err := s.authHeader(ctx)
		if err != nil {
			return nil, err
		}
		req, err := buildReq(ctx)
		if err != nil {
			return nil, err
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := s.client.Do(req)
		if ctxErr := ctx.Err(); ctxErr != nil {
			if resp != nil {
				drainAndClose(resp.Body)
			}
			return nil, ctxErr
		}
		if err != nil {
			lastErr = errors.Join(ErrUnavailable, err)
			if attempt+1 >= s.maxAttempts {
				break
			}
			if sleepErr := sleepContext(ctx, retryDelay(attempt, nil, s.initialBackoff, s.maxBackoff)); sleepErr != nil {
				return nil, sleepErr
			}
			continue
		}
		if acceptStatus(resp.StatusCode) {
			return resp, nil
		}
		// Drain small error body so connections remain reusable; never expose raw secrets.
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxGCSErrorBodyBytes))
		_ = resp.Body.Close()

		mapped, retriable := mapHTTPStatusError(resp.StatusCode)
		lastErr = mapped
		if !retriable || attempt+1 >= s.maxAttempts {
			if writeOp && mapped == ErrUnavailable {
				return nil, errors.Join(mapped, ErrOutcomeUnknown)
			}
			return nil, mapped
		}
		if sleepErr := sleepContext(ctx, retryDelay(attempt, resp, s.initialBackoff, s.maxBackoff)); sleepErr != nil {
			return nil, sleepErr
		}
	}
	if writeOp && errors.Is(lastErr, ErrUnavailable) {
		return nil, errors.Join(lastErr, ErrOutcomeUnknown)
	}
	if lastErr == nil {
		lastErr = ErrUnavailable
	}
	return nil, lastErr
}

// Stat retrieves and validates Cloud Storage metadata for an object without
// downloading its payload.
func (s *GCSStore) Stat(ctx context.Context, id model.BlobID) (ObjectMetadata, error) {
	if s == nil || ctx == nil || id.Validate() != nil {
		return ObjectMetadata{}, ErrInvalidArgument
	}
	if err := s.acquire(ctx); err != nil {
		return ObjectMetadata{}, err
	}
	defer s.release()
	return s.statLocked(ctx, id)
}

func (s *GCSStore) statLocked(ctx context.Context, id model.BlobID) (ObjectMetadata, error) {
	q := url.Values{"alt": []string{"json"}}
	target := s.objectURL(id, q)
	resp, err := s.doWithRetry(ctx, func(ctx context.Context) (*http.Request, error) {
		return http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	}, func(code int) bool {
		return code == http.StatusOK
	}, false)
	if err != nil {
		return ObjectMetadata{}, err
	}
	defer drainAndClose(resp.Body)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxGCSMetadataBodyBytes+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ObjectMetadata{}, ctxErr
		}
		return ObjectMetadata{}, errors.Join(ErrUnavailable, err)
	}
	if len(raw) > maxGCSMetadataBodyBytes {
		return ObjectMetadata{}, ErrCorruptData
	}
	return s.parseObjectMetadata(raw, id)
}

type cappedBuffer struct {
	max  uint64
	data []byte
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	if uint64(len(p)) > b.max-uint64(len(b.data)) {
		return 0, ErrResourceExhausted
	}
	b.data = append(b.data, p...)
	return len(p), nil
}

func verifyEncodedBytes(ctx context.Context, encoded []byte, id model.BlobID, declaredPayload, maxPayload, maxEncoded uint64) error {
	meta := ObjectMetadata{
		Size: uint64(len(encoded)),
	}
	r, payload, err := openCBLOBStream(ctx, io.NopCloser(bytes.NewReader(encoded)), id, meta, maxPayload, maxEncoded, nil)
	if err != nil {
		return err
	}
	defer r.Close()
	if payload != declaredPayload {
		return ErrCorruptData
	}
	n, err := model.DecodeBlob(ctx, r, id, io.Discard, maxPayload)
	if err != nil {
		return err
	}
	if n != declaredPayload {
		return ErrCorruptData
	}
	return nil
}

func buildMultipartUploadBody(meta gcsObjectJSON, payload []byte) (contentType string, body []byte, err error) {
	metaJSON, err := json.Marshal(meta)
	if err != nil {
		return "", nil, err
	}
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	metaHeader := make(textproto.MIMEHeader)
	metaHeader.Set("Content-Type", "application/json; charset=UTF-8")
	part1, err := mw.CreatePart(metaHeader)
	if err != nil {
		return "", nil, err
	}
	if _, err := part1.Write(metaJSON); err != nil {
		return "", nil, err
	}
	dataHeader := make(textproto.MIMEHeader)
	dataHeader.Set("Content-Type", "application/octet-stream")
	part2, err := mw.CreatePart(dataHeader)
	if err != nil {
		return "", nil, err
	}
	if _, err := part2.Write(payload); err != nil {
		return "", nil, err
	}
	if err := mw.Close(); err != nil {
		return "", nil, err
	}
	return "multipart/related; boundary=" + mw.Boundary(), buf.Bytes(), nil
}

// Put validates canonicalFrame against id and declaredPayload, compresses it
// into a CBLOB v1 envelope, and performs a conditional Cloud Storage upload
// (ifGenerationMatch=0). On 412 Precondition Failed, Put fetches and verifies
// the existing immutable object before acknowledging reuse.
func (s *GCSStore) Put(ctx context.Context, id model.BlobID, declaredPayload uint64, canonicalFrame io.Reader) (PutResult, error) {
	if s == nil || ctx == nil || canonicalFrame == nil || id.Validate() != nil {
		return PutResult{}, ErrInvalidArgument
	}
	if declaredPayload > model.MaxBlobPayload || declaredPayload > s.blobOpts.MaxPayload {
		return PutResult{}, ErrInvalidArgument
	}
	if err := s.acquire(ctx); err != nil {
		return PutResult{}, err
	}
	defer s.release()

	buf := &cappedBuffer{max: s.blobOpts.MaxEncodedBytes, data: make([]byte, 28)}
	if s.blobOpts.MaxEncodedBytes < 28 {
		return PutResult{}, ErrResourceExhausted
	}
	z, _ := gzip.NewWriterLevel(buf, gzip.HuffmanOnly)
	n, decodeErr := model.DecodeBlob(ctx, &stagingTee{ctx: ctx, src: canonicalFrame, dst: z}, id, io.Discard, declaredPayload)
	zipErr := z.Close()
	if decodeErr != nil {
		if errors.Is(decodeErr, ErrResourceExhausted) || errors.Is(zipErr, ErrResourceExhausted) {
			return PutResult{}, ErrResourceExhausted
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return PutResult{}, ctxErr
		}
		return PutResult{}, errors.Join(ErrInvalidArgument, decodeErr, zipErr)
	}
	if zipErr != nil {
		return PutResult{}, zipErr
	}
	if n != declaredPayload {
		return PutResult{}, ErrInvalidArgument
	}
	copy(buf.data[:28], envelope(1, n, uint64(len(buf.data)-28)))
	if err := verifyEncodedBytes(ctx, buf.data, id, declaredPayload, s.blobOpts.MaxPayload, s.blobOpts.MaxEncodedBytes); err != nil {
		return PutResult{}, err
	}

	crc := crc32.Checksum(buf.data, crc32cTable)
	shaSum := sha256.Sum256(buf.data)
	uploadMeta := gcsObjectJSON{
		Name:        s.objectName(id),
		ContentType: "application/octet-stream",
		CRC32C:      encodeCRC32C(crc),
		Metadata: map[string]string{
			metaKeyBlobID:        blobName(id),
			metaKeyEncodedSHA256: hex.EncodeToString(shaSum[:]),
			metaKeyPayloadBytes:  strconv.FormatUint(n, 10),
		},
	}
	contentType, multipartBody, err := buildMultipartUploadBody(uploadMeta, buf.data)
	if err != nil {
		return PutResult{}, errors.Join(ErrUnavailable, err)
	}

	q := url.Values{
		"uploadType":        []string{"multipart"},
		"ifGenerationMatch": []string{"0"},
	}
	target := s.uploadURL(q)
	resp, err := s.doWithRetry(ctx, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(multipartBody))
		if err != nil {
			return nil, err
		}
		req.ContentLength = int64(len(multipartBody))
		req.GetBody = func() (io.ReadCloser, error) {
			return io.NopCloser(bytes.NewReader(multipartBody)), nil
		}
		req.Header.Set("Content-Type", contentType)
		return req, nil
	}, func(code int) bool {
		return code == http.StatusOK || code == http.StatusPreconditionFailed
	}, true)
	if err != nil {
		return PutResult{}, err
	}

	if resp.StatusCode == http.StatusPreconditionFailed {
		drainAndClose(resp.Body)
		if err := s.verifyExistingImmutable(ctx, id, declaredPayload); err != nil {
			return PutResult{}, err
		}
		return PutResult{ID: id, PayloadBytes: n, Reused: true}, nil
	}

	defer drainAndClose(resp.Body)
	rawResp, err := io.ReadAll(io.LimitReader(resp.Body, maxGCSMetadataBodyBytes+1))
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return PutResult{}, errors.Join(ErrOutcomeUnknown, ctxErr)
		}
		return PutResult{}, errors.Join(ErrOutcomeUnknown, ErrUnavailable, err)
	}
	if len(rawResp) > maxGCSMetadataBodyBytes {
		return PutResult{}, errors.Join(ErrOutcomeUnknown, ErrCorruptData)
	}
	parsed, err := s.parseObjectMetadata(rawResp, id)
	if err != nil {
		return PutResult{}, errors.Join(ErrOutcomeUnknown, err)
	}
	if parsed.Size != uint64(len(buf.data)) || !parsed.HasCRC32C || parsed.CRC32C != crc {
		return PutResult{}, errors.Join(ErrOutcomeUnknown, ErrCorruptData)
	}
	if parsed.HasEncodedSHA256 && parsed.EncodedSHA256 != shaSum {
		return PutResult{}, errors.Join(ErrOutcomeUnknown, ErrCorruptData)
	}
	if parsed.HasPayloadBytes && parsed.PayloadBytes != n {
		return PutResult{}, errors.Join(ErrOutcomeUnknown, ErrCorruptData)
	}
	return PutResult{ID: id, PayloadBytes: n, Reused: false}, nil
}

func (s *GCSStore) verifyExistingImmutable(ctx context.Context, id model.BlobID, declaredPayload uint64) error {
	meta, err := s.statLocked(ctx, id)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrCorruptData) {
			return errors.Join(ErrPreconditionFailed, err)
		}
		return err
	}
	if meta.HasPayloadBytes && meta.PayloadBytes != declaredPayload {
		return errors.Join(ErrPreconditionFailed, ErrCorruptData)
	}
	r, payload, err := s.openVerifiedMedia(ctx, id, meta, nil)
	if err != nil {
		if errors.Is(err, ErrNotFound) || errors.Is(err, ErrCorruptData) {
			return errors.Join(ErrPreconditionFailed, err)
		}
		return err
	}
	defer r.Close()
	if payload != declaredPayload {
		return errors.Join(ErrPreconditionFailed, ErrCorruptData)
	}
	n, err := model.DecodeBlob(ctx, r, id, io.Discard, s.blobOpts.MaxPayload)
	if err != nil {
		if errors.Is(err, ErrCorruptData) {
			return errors.Join(ErrPreconditionFailed, err)
		}
		return err
	}
	if n != declaredPayload {
		return errors.Join(ErrPreconditionFailed, ErrCorruptData)
	}
	return nil
}

func (s *GCSStore) openMediaResponse(ctx context.Context, id model.BlobID, meta *ObjectMetadata, rangeHeader string) (*http.Response, error) {
	q := url.Values{
		"alt":               []string{"media"},
		"ifGenerationMatch": []string{meta.Generation},
	}
	target := s.objectURL(id, q)
	accept := func(code int) bool {
		if rangeHeader != "" {
			return code == http.StatusPartialContent || code == http.StatusOK
		}
		return code == http.StatusOK
	}
	resp, err := s.doWithRetry(ctx, func(ctx context.Context) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		if rangeHeader != "" {
			req.Header.Set("Range", rangeHeader)
		}
		return req, nil
	}, accept, false)
	if err != nil {
		return nil, err
	}
	if gen := resp.Header.Get("X-Goog-Generation"); gen != "" && gen != meta.Generation {
		drainAndClose(resp.Body)
		return nil, errors.Join(ErrPreconditionFailed, ErrCorruptData)
	}
	if headerCRC, hasHeaderCRC, err := parseXGoogCRC32C(resp.Header); err != nil {
		drainAndClose(resp.Body)
		return nil, err
	} else if hasHeaderCRC {
		if meta.HasCRC32C && headerCRC != meta.CRC32C {
			drainAndClose(resp.Body)
			return nil, ErrCorruptData
		}
		if !meta.HasCRC32C {
			meta.CRC32C = headerCRC
			meta.HasCRC32C = true
		}
	}
	return resp, nil
}

func (s *GCSStore) openVerifiedMedia(ctx context.Context, id model.BlobID, meta ObjectMetadata, release func()) (*cblobStreamReader, uint64, error) {
	if meta.Size > s.blobOpts.MaxEncodedBytes {
		return nil, 0, ErrResourceExhausted
	}
	resp, err := s.openMediaResponse(ctx, id, &meta, "")
	if err != nil {
		return nil, 0, err
	}
	if resp.ContentLength >= 0 && uint64(resp.ContentLength) != meta.Size {
		drainAndClose(resp.Body)
		return nil, 0, ErrCorruptData
	}
	r, payload, err := openCBLOBStream(ctx, resp.Body, id, meta, s.blobOpts.MaxPayload, s.blobOpts.MaxEncodedBytes, release)
	if err != nil {
		drainAndClose(resp.Body)
		return nil, 0, err
	}
	return r, payload, nil
}

// OpenCanonical verifies the Cloud Storage object's CRC32C, encoded SHA-256
// metadata, CBLOB envelope, and canonical SHA-256 digest before returning a
// generation-pinned canonical frame reader.
func (s *GCSStore) OpenCanonical(ctx context.Context, id model.BlobID) (io.ReadCloser, error) {
	if s == nil || ctx == nil || id.Validate() != nil {
		return nil, ErrInvalidArgument
	}
	if err := s.acquire(ctx); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			s.release()
		}
	}()

	meta, err := s.statLocked(ctx, id)
	if err != nil {
		return nil, err
	}
	verifyReader, payload, err := s.openVerifiedMedia(ctx, id, meta, nil)
	if err != nil {
		return nil, err
	}
	decodedPayload, decErr := model.DecodeBlob(ctx, verifyReader, id, io.Discard, s.blobOpts.MaxPayload)
	closeErr := verifyReader.Close()
	if decErr != nil {
		return nil, decErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if decodedPayload != payload || (meta.HasPayloadBytes && meta.PayloadBytes != payload) {
		return nil, ErrCorruptData
	}

	streamReader, streamPayload, err := s.openVerifiedMedia(ctx, id, meta, nil)
	if err != nil {
		return nil, err
	}
	if streamPayload != payload {
		_ = streamReader.Close()
		return nil, ErrCorruptData
	}
	streamReader.release = s.release
	ok = true
	return streamReader, nil
}

func parseContentRange(header string) (start, end, total uint64, ok bool) {
	if !strings.HasPrefix(header, "bytes ") {
		return 0, 0, 0, false
	}
	rest := strings.TrimPrefix(header, "bytes ")
	slash := strings.IndexByte(rest, '/')
	if slash <= 0 {
		return 0, 0, 0, false
	}
	rangePart, totalPart := rest[:slash], rest[slash+1:]
	dash := strings.IndexByte(rangePart, '-')
	if dash <= 0 {
		return 0, 0, 0, false
	}
	s, err1 := strconv.ParseUint(rangePart[:dash], 10, 64)
	e, err2 := strconv.ParseUint(rangePart[dash+1:], 10, 64)
	t, err3 := strconv.ParseUint(totalPart, 10, 64)
	if err1 != nil || err2 != nil || err3 != nil || s > e || e >= t {
		return 0, 0, 0, false
	}
	return s, e, t, true
}

// OpenRange performs a generation-pinned Cloud Storage byte-range read over
// [offset, offset+length) of the stored object, validating Content-Range and
// exact response byte count.
func (s *GCSStore) OpenRange(ctx context.Context, id model.BlobID, offset, length uint64) (io.ReadCloser, RangeMetadata, error) {
	if s == nil || ctx == nil || id.Validate() != nil || length == 0 {
		return nil, RangeMetadata{}, ErrInvalidArgument
	}
	if length > s.blobOpts.MaxEncodedBytes || offset > math.MaxUint64-length {
		return nil, RangeMetadata{}, ErrInvalidArgument
	}
	if err := s.acquire(ctx); err != nil {
		return nil, RangeMetadata{}, err
	}
	ok := false
	defer func() {
		if !ok {
			s.release()
		}
	}()

	meta, err := s.statLocked(ctx, id)
	if err != nil {
		return nil, RangeMetadata{}, err
	}
	if meta.Size > s.blobOpts.MaxEncodedBytes {
		return nil, RangeMetadata{}, ErrResourceExhausted
	}
	if offset >= meta.Size || length > meta.Size-offset {
		return nil, RangeMetadata{}, ErrInvalidArgument
	}
	end := offset + length - 1
	rangeHeader := fmt.Sprintf("bytes=%d-%d", offset, end)
	resp, err := s.openMediaResponse(ctx, id, &meta, rangeHeader)
	if err != nil {
		return nil, RangeMetadata{}, err
	}
	switch resp.StatusCode {
	case http.StatusPartialContent:
		gotStart, gotEnd, gotTotal, valid := parseContentRange(resp.Header.Get("Content-Range"))
		if !valid || gotStart != offset || gotEnd != end || gotTotal != meta.Size {
			drainAndClose(resp.Body)
			return nil, RangeMetadata{}, ErrCorruptData
		}
	case http.StatusOK:
		if offset != 0 || length != meta.Size {
			drainAndClose(resp.Body)
			return nil, RangeMetadata{}, ErrCorruptData
		}
	default:
		drainAndClose(resp.Body)
		return nil, RangeMetadata{}, ErrUnavailable
	}
	if resp.ContentLength >= 0 && uint64(resp.ContentLength) != length {
		drainAndClose(resp.Body)
		return nil, RangeMetadata{}, ErrCorruptData
	}

	ok = true
	return &gcsRangeReader{
		ctx:      ctx,
		body:     resp.Body,
		expected: length,
		release:  s.release,
	}, RangeMetadata{Object: meta, Offset: offset, Length: length}, nil
}

type gcsRangeReader struct {
	ctx      context.Context
	body     io.ReadCloser
	expected uint64
	read     uint64
	terminal error
	release  func()
	closed   bool
}

func (r *gcsRangeReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, ErrClosed
	}
	if r.terminal != nil {
		return 0, r.terminal
	}
	if err := r.ctx.Err(); err != nil {
		r.terminal = err
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	rem := r.expected - r.read
	want := uint64(len(p))
	if want > rem+1 {
		want = rem + 1
	}
	n, err := r.body.Read(p[:int(want)])
	if n < 0 || n > int(want) {
		r.terminal = ErrCorruptData
		return 0, ErrCorruptData
	}
	if n > 0 {
		r.read += uint64(n)
		if r.read > r.expected {
			r.terminal = ErrCorruptData
			return 0, ErrCorruptData
		}
	}
	if err == io.EOF {
		if r.read != r.expected {
			r.terminal = ErrCorruptData
			return 0, ErrCorruptData
		}
		r.terminal = io.EOF
		return n, io.EOF
	}
	if err != nil {
		if cancel := r.ctx.Err(); cancel != nil {
			r.terminal = cancel
			return n, cancel
		}
		r.terminal = errors.Join(ErrUnavailable, err)
		return n, r.terminal
	}
	if cancel := r.ctx.Err(); cancel != nil {
		r.terminal = cancel
		return n, cancel
	}
	return n, nil
}

func (r *gcsRangeReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	err := r.body.Close()
	if r.terminal != nil && r.terminal != io.EOF {
		err = errors.Join(err, r.terminal)
	}
	if r.release != nil {
		r.release()
	}
	return err
}

type rawVerifiedReader struct {
	body           io.ReadCloser
	expectedSize   uint64
	hasCRC32C      bool
	expectedCRC32C uint32
	hasSHA256      bool
	expectedSHA256 [32]byte
	crc            hash.Hash32
	sha            hash.Hash
	read           uint64
	done           bool
	terminalErr    error
}

func (r *rawVerifiedReader) verifyAtEOF() error {
	if r.read != r.expectedSize {
		return ErrCorruptData
	}
	if r.hasCRC32C && r.crc.Sum32() != r.expectedCRC32C {
		return ErrCorruptData
	}
	if r.hasSHA256 {
		var actual [32]byte
		copy(actual[:], r.sha.Sum(nil))
		if actual != r.expectedSHA256 {
			return ErrCorruptData
		}
	}
	return nil
}

func (r *rawVerifiedReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, r.terminalErr
	}
	if len(p) == 0 {
		return 0, nil
	}
	rem := r.expectedSize - r.read
	want := uint64(len(p))
	if want > rem+1 {
		want = rem + 1
	}
	n, err := r.body.Read(p[:int(want)])
	if n < 0 || n > int(want) {
		r.done = true
		r.terminalErr = ErrCorruptData
		return 0, ErrCorruptData
	}
	if n > 0 {
		r.read += uint64(n)
		if r.read > r.expectedSize {
			r.done = true
			r.terminalErr = ErrCorruptData
			return 0, ErrCorruptData
		}
		_, _ = r.crc.Write(p[:n])
		_, _ = r.sha.Write(p[:n])
	}
	if err == io.EOF {
		r.done = true
		if r.verifyAtEOF() != nil {
			r.terminalErr = ErrCorruptData
			return 0, ErrCorruptData
		}
		r.terminalErr = io.EOF
		return n, io.EOF
	}
	if err != nil {
		r.done = true
		r.terminalErr = errors.Join(ErrUnavailable, err)
		return n, r.terminalErr
	}
	return n, nil
}

type cblobStreamReader struct {
	ctx       context.Context
	body      io.ReadCloser
	raw       *rawVerifiedReader
	limited   *io.LimitedReader
	buffered  *bufio.Reader
	zip       *gzip.Reader
	src       io.Reader
	digest    hash.Hash
	expected  [32]byte
	total     uint64
	canonical uint64
	terminal  error
	release   func()
	closed    bool
}

func openCBLOBStream(ctx context.Context, body io.ReadCloser, id model.BlobID, meta ObjectMetadata, maxPayload, maxEncoded uint64, release func()) (*cblobStreamReader, uint64, error) {
	if meta.Size > maxEncoded {
		return nil, 0, ErrResourceExhausted
	}
	if meta.Size < 29 || meta.Size > math.MaxInt64 {
		return nil, 0, ErrCorruptData
	}
	raw := &rawVerifiedReader{
		body:           body,
		expectedSize:   meta.Size,
		hasCRC32C:      meta.HasCRC32C,
		expectedCRC32C: meta.CRC32C,
		hasSHA256:      meta.HasEncodedSHA256,
		expectedSHA256: meta.EncodedSHA256,
		crc:            crc32.New(crc32cTable),
		sha:            sha256.New(),
	}
	var h [28]byte
	if _, err := io.ReadFull(raw, h[:]); err != nil {
		if errors.Is(err, ErrUnavailable) {
			return nil, 0, err
		}
		return nil, 0, errors.Join(ErrCorruptData, err)
	}
	payload := binary.BigEndian.Uint64(h[12:20])
	bodyLen := binary.BigEndian.Uint64(h[20:28])
	if string(h[:8]) != "CBLOB\x00\x00\x00" || binary.BigEndian.Uint16(h[8:10]) != 1 || h[11] != 0 || h[10] > 1 {
		return nil, 0, ErrCorruptData
	}
	if payload > maxPayload || bodyLen > maxEncoded-28 {
		return nil, 0, ErrResourceExhausted
	}
	if bodyLen == 0 || bodyLen > math.MaxInt64-28 || meta.Size != bodyLen+28 {
		return nil, 0, ErrCorruptData
	}
	if (payload+22-1)/64+1 > bodyLen {
		return nil, 0, ErrResourceExhausted
	}
	r := &cblobStreamReader{
		ctx:       ctx,
		body:      body,
		raw:       raw,
		limited:   &io.LimitedReader{R: raw, N: int64(bodyLen)},
		digest:    sha256.New(),
		expected:  id.TypedID().Digest(),
		canonical: payload + 22,
		release:   release,
	}
	r.buffered = bufio.NewReaderSize(r.limited, 32<<10)
	r.src = r.buffered
	if h[10] == 1 {
		var err error
		r.zip, err = gzip.NewReader(r.buffered)
		if err != nil {
			if errors.Is(err, ErrUnavailable) {
				return nil, 0, err
			}
			return nil, 0, errors.Join(ErrCorruptData, err)
		}
		r.zip.Multistream(false)
		r.src = r.zip
	}
	return r, payload, nil
}

func (r *cblobStreamReader) Read(p []byte) (int, error) {
	if r.closed {
		return 0, ErrClosed
	}
	if r.terminal != nil {
		return 0, r.terminal
	}
	if err := r.ctx.Err(); err != nil {
		r.terminal = err
		return 0, err
	}
	if len(p) == 0 {
		return 0, nil
	}
	want := min(uint64(len(p)), uint64(32<<10), r.canonical-r.total+1)
	n, err := r.src.Read(p[:int(want)])
	if n < 0 || n > int(want) {
		n = 0
		err = ErrCorruptData
	}
	r.total += uint64(n)
	r.digest.Write(p[:n])
	if r.total > r.canonical {
		err = ErrCorruptData
	}
	if err == io.EOF {
		var digest [32]byte
		copy(digest[:], r.digest.Sum(nil))
		_, extra := r.buffered.ReadByte()
		var trailing [1]byte
		k, e := r.raw.Read(trailing[:])
		if r.total != r.canonical || digest != r.expected || extra != io.EOF || r.limited.N != 0 || k != 0 || e != io.EOF {
			if errors.Is(extra, ErrUnavailable) || errors.Is(e, ErrUnavailable) {
				err = errors.Join(ErrUnavailable, extra, e)
			} else {
				err = ErrCorruptData
			}
		}
	} else if err != nil {
		if !errors.Is(err, ErrUnavailable) && !errors.Is(err, ErrCorruptData) {
			err = errors.Join(ErrCorruptData, err)
		}
	}
	if cancel := r.ctx.Err(); cancel != nil {
		err = cancel
	}
	if err != nil {
		r.terminal = err
	}
	return n, err
}

func (r *cblobStreamReader) Close() error {
	if r.closed {
		return nil
	}
	r.closed = true
	var err error
	if r.zip != nil {
		err = r.zip.Close()
	}
	err = errors.Join(err, r.body.Close())
	if r.terminal != nil && r.terminal != io.EOF {
		err = errors.Join(err, r.terminal)
	}
	if r.release != nil {
		r.release()
	}
	return err
}
