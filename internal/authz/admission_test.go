package authz

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
)

func admissionTestNew(t *testing.T, change func(*AdmissionLimits)) *Admission {
	t.Helper()
	limits := DefaultAdmissionLimits()
	if change != nil {
		change(&limits)
	}
	a, err := NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func admissionTestAcquire(t *testing.T, a *Admission, principal PrincipalID) *AdmissionPermit {
	t.Helper()
	p, err := a.Acquire(context.Background(), principal)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func admissionTestPrincipal(issuer, subject string, class PrincipalClass) PrincipalID {
	return PrincipalID{Issuer: issuer, Subject: subject, Class: class}
}

type admissionCountReader struct {
	reader  io.Reader
	calls   int
	bytes   int
	largest int
}

func (r *admissionCountReader) Read(p []byte) (int, error) {
	r.calls++
	if len(p) > r.largest {
		r.largest = len(p)
	}
	n, err := r.reader.Read(p)
	r.bytes += n
	return n, err
}

type admissionFailReader struct{ err error }

func (r admissionFailReader) Read([]byte) (int, error) { return 0, r.err }

type admissionCancelReader struct {
	cancel context.CancelFunc
	data   []byte
	done   bool
}

func (r *admissionCancelReader) Read(p []byte) (int, error) {
	if r.done {
		return 0, io.EOF
	}
	r.done = true
	n := copy(p, r.data)
	r.cancel()
	return n, nil
}

type admissionFailWriter struct{ err error }

func (w admissionFailWriter) Write([]byte) (int, error) { return 0, w.err }

type admissionBlockingWriter struct {
	entered chan struct{}
	resume  <-chan struct{}
	once    sync.Once
	err     error
}

func (w *admissionBlockingWriter) Write(p []byte) (int, error) {
	w.once.Do(func() { close(w.entered) })
	<-w.resume
	if w.err != nil {
		return 0, w.err
	}
	return len(p), nil
}

func admissionTestFrame(payload []byte) []byte {
	frame := make([]byte, 22+len(payload))
	for i := 0; i < 22; i++ {
		frame[i] = byte(i + 1)
	}
	copy(frame[22:], payload)
	return frame
}

func admissionTestGZIP(t *testing.T, frame []byte) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write(frame); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), b.Bytes()...)
}

func admissionWaitQueued(t *testing.T, a *Admission, count uint64) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for a.Stats().Queued != count {
		if time.Now().After(deadline) {
			t.Fatalf("queue did not reach %d: %+v", count, a.Stats())
		}
		runtime.Gosched()
	}
}

type admissionAcquireResult struct {
	permit *AdmissionPermit
	err    error
}

func admissionStartWaiter(a *Admission, ctx context.Context, principal PrincipalID) <-chan admissionAcquireResult {
	result := make(chan admissionAcquireResult, 1)
	go func() {
		p, err := a.Acquire(ctx, principal)
		result <- admissionAcquireResult{p, err}
	}()
	return result
}

func TestAdmissionRequestBounds(t *testing.T) {
	a := admissionTestNew(t, nil)
	limits := DefaultAdmissionLimits()
	contract := []struct {
		resource AdmissionResource
		value    uint64
	}{
		{AdmissionReadRequestBytes, 2 << 20}, {AdmissionUploadRequestBytes, 8 << 20},
		{AdmissionResponseBytes, 16 << 20}, {AdmissionDepth, 16},
		{AdmissionWholeFrameBytes, 64<<20 + 22}, {AdmissionWholeEncodedBytes, 68 << 20},
		{AdmissionStreamBytes, 128 << 20}, {AdmissionChunkBytes, 4 << 20},
		{AdmissionWantedObjects, 128}, {AdmissionStreamFrames, 8192},
		{AdmissionMetadataBytes, 16384}, {AdmissionGrantBytes, 8192},
		{AdmissionGrantTokenBytes, 4096}, {AdmissionResumeTokenBytes, 4096},
		{AdmissionAudienceBytes, 256}, {AdmissionKeyIDBytes, 64},
		{AdmissionRangeChunks, 64}, {AdmissionProofBytes, 65536},
		{AdmissionProofSiblings, 64}, {AdmissionRetries, 3},
		{AdmissionDeadlineMillis, 30000}, {AdmissionExpansionRatio, 64},
		{AdmissionDecoderWindowBytes, 8 << 20}, {AdmissionSessionMillis, 3600000},
		{AdmissionResolvedProofBytes, 1 << 20}, {AdmissionIntervals, 64},
		{AdmissionStateBytes, 2 << 20}, {AdmissionCompletionRecords, 128},
		{AdmissionRetainedSessions, 8}, {AdmissionLogicalBytes, 1 << 40},
		{AdmissionWork, 16777216}, {AdmissionPolicyRules, 65536},
		{AdmissionVisits, 1048576}, {AdmissionTraversalDepth, 4096},
		{AdmissionStagingBytes, (1 << 40) + 22}, {AdmissionChunkAttempts, 1048580},
		{AdmissionDistinctChunks, 262145},
		{AdmissionInputBytes, (1 << 40) + 22}, {AdmissionDecodedBytes, (1 << 40) + 22},
		{AdmissionEnvelopeBytes, 1024}, {AdmissionUploadIngressBytes, 4 * ((1 << 40) + 22)},
		{AdmissionParents, 1024}, {AdmissionOperations, 1000000},
		{AdmissionPathBytes, 65535}, {AdmissionPathComponents, 1024},
		{AdmissionIdentityBytes, 65536}, {AdmissionMessageBytes, 16 << 20},
		{AdmissionEncodingBytes, 256},
	}
	for _, tc := range contract {
		if got := limits.Bounds[tc.resource]; got != tc.value {
			t.Errorf("resource %d bound = %d, want %d", tc.resource, got, tc.value)
		}
		if err := a.Check(tc.resource, tc.value); err != nil {
			t.Errorf("resource %d rejected exact cap: %v", tc.resource, err)
		}
		if err := a.Check(tc.resource, tc.value+1); !errors.Is(err, ErrAdmissionLimit) {
			t.Errorf("resource %d accepted cap+1: %v", tc.resource, err)
		}
	}
	for _, tc := range []struct {
		kind  AdmissionRequestKind
		bytes uint64
	}{
		{AdmissionReadRequest, 2 << 20}, {AdmissionBeginRequest, 2 << 20},
		{AdmissionUploadRequest, 8 << 20}, {AdmissionResponse, 16 << 20},
	} {
		if err := a.CheckRequest(tc.kind, tc.bytes, 16, false); err != nil {
			t.Errorf("request kind %d rejected exact cap: %v", tc.kind, err)
		}
		if err := a.CheckRequest(tc.kind, tc.bytes+1, 16, false); !errors.Is(err, ErrAdmissionLimit) {
			t.Errorf("request kind %d accepted cap+1: %v", tc.kind, err)
		}
	}
	if err := a.CheckRequest(AdmissionReadRequest, 1, 17, false); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("accepted excessive nesting depth: %v", err)
	}
	if err := a.CheckRequest(AdmissionReadRequest, 1, 1, true); !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("accepted compressed authorization request: %v", err)
	}
	if err := a.CheckRequest(99, 1, 1, false); !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("accepted unknown request kind: %v", err)
	}
	if err := a.Check(AdmissionResourceCount, 0); !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("accepted unknown resource: %v", err)
	}
	if err := a.Check(AdmissionInputBytes, ^uint64(0)); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("accepted overflowing input length: %v", err)
	}

	short := admissionTestNew(t, func(l *AdmissionLimits) {
		l.Bounds[AdmissionReadRequestBytes] = 8
		l.Bounds[AdmissionDepth] = 2
	})
	tooLarge := &admissionCountReader{reader: bytes.NewReader([]byte("x"))}
	var untouched bytes.Buffer
	p := admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "request", Human))
	if n, err := p.CopyRequest(context.Background(), &untouched, tooLarge, AdmissionReadRequest, 9, 1, false); n != 0 || !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("oversized declared request copied: n=%d err=%v", n, err)
	}
	p.Release()
	if tooLarge.calls != 0 || untouched.Len() != 0 || short.Stats().Active != 0 {
		t.Fatal("declared request rejection performed I/O or retained its permit")
	}
	actual := &admissionCountReader{reader: bytes.NewReader([]byte("12345"))}
	var copied bytes.Buffer
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "request", Human))
	if n, err := p.CopyRequest(context.Background(), &copied, actual, AdmissionReadRequest, 4, 2, false); n != 4 || !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("actual request overflow: n=%d err=%v", n, err)
	}
	p.Release()
	if actual.bytes != 5 || copied.String() != "1234" || short.Stats().Active != 0 {
		t.Fatal("request overflow was not bounded to declared bytes plus one")
	}
	underflow := &admissionCountReader{reader: bytes.NewReader([]byte("123"))}
	copied.Reset()
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "request", Human))
	if n, err := p.CopyRequest(context.Background(), &copied, underflow, AdmissionReadRequest, 4, 2, false); n != 3 || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short request: n=%d err=%v", n, err)
	}
	p.Release()
	if short.Stats().Active != 0 {
		t.Fatal("short request retained its permit")
	}
}

func TestAdmissionObjectDeclaredAndActualBounds(t *testing.T) {
	short := admissionTestNew(t, func(l *AdmissionLimits) {
		l.Bounds[AdmissionDecodedBytes] = 64
		l.Bounds[AdmissionInputBytes] = 64
		l.Bounds[AdmissionLogicalBytes] = 32
		l.Bounds[AdmissionWholeFrameBytes] = 64
		l.Bounds[AdmissionWholeEncodedBytes] = 64
	})
	frame := admissionTestFrame([]byte("four"))
	reader := &admissionCountReader{reader: bytes.NewReader(frame)}
	var out bytes.Buffer
	p := admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "object", Human))
	n, err := p.CopyObject(context.Background(), &out, reader, AdmissionObject{model.BlobKind, 4, uint64(len(frame)), AdmissionRaw, true})
	if err != nil || n != uint64(len(frame)) || !bytes.Equal(out.Bytes(), frame) {
		t.Fatalf("bounded object copy: n=%d err=%v", n, err)
	}
	p.Release()
	if reader.largest > 32768 || short.Stats().Active != 0 {
		t.Fatal("copy allocated an object-sized read or retained its permit")
	}
	oversized := &admissionCountReader{reader: bytes.NewReader(frame)}
	out.Reset()
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "object", Human))
	if n, err := p.CopyObject(context.Background(), &out, oversized, AdmissionObject{model.BlobKind, 43, 65, AdmissionRaw, true}); n != 0 || !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("oversized declaration: n=%d err=%v", n, err)
	}
	p.Release()
	if oversized.calls != 0 || out.Len() != 0 || short.Stats().Active != 0 {
		t.Fatal("oversized object was read, written, or left reserved")
	}
	extra := append(append([]byte(nil), frame...), 0xee)
	actual := &admissionCountReader{reader: bytes.NewReader(extra)}
	out.Reset()
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "object", Human))
	if n, err := p.CopyObject(context.Background(), &out, actual, AdmissionObject{model.BlobKind, 4, uint64(len(frame)), AdmissionRaw, true}); n != uint64(len(frame)) || !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("actual object overflow: n=%d err=%v", n, err)
	}
	p.Release()
	if actual.bytes != len(frame)+1 || out.Len() != len(frame) || short.Stats().Active != 0 {
		t.Fatal("actual object overflow read beyond one sentinel or retained its permit")
	}
	actual = &admissionCountReader{reader: bytes.NewReader(frame[:len(frame)-1])}
	out.Reset()
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "object", Human))
	if n, err := p.CopyObject(context.Background(), &out, actual, AdmissionObject{model.BlobKind, 4, uint64(len(frame)), AdmissionRaw, true}); n != uint64(len(frame)-1) || !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatalf("short object: n=%d err=%v", n, err)
	}
	p.Release()
	if short.Stats().Active != 0 {
		t.Fatal("short object retained its permit")
	}
	wrongInput := &admissionCountReader{reader: bytes.NewReader(frame)}
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "object", Human))
	if n, err := p.CopyObject(context.Background(), io.Discard, wrongInput, AdmissionObject{model.BlobKind, 4, uint64(len(frame) - 1), AdmissionRaw, true}); n != 0 || !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("inconsistent raw input declaration: n=%d err=%v", n, err)
	}
	p.Release()
	if wrongInput.calls != 0 || short.Stats().Active != 0 {
		t.Fatal("inconsistent declaration consumed input or retained its permit")
	}
	tooLargeChangeset := &admissionCountReader{reader: admissionFailReader{io.ErrClosedPipe}}
	p = admissionTestAcquire(t, short, admissionTestPrincipal("issuer", "changeset", Human))
	if _, err := p.CopyObject(context.Background(), io.Discard, tooLargeChangeset, AdmissionObject{model.ChangesetKind, 64<<20 + 1, 64<<20 + 23, AdmissionRaw, false}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("oversized changeset declaration: %v", err)
	}
	p.Release()
	if tooLargeChangeset.calls != 0 || short.Stats().Active != 0 {
		t.Fatal("oversized changeset declaration reached input")
	}

	// The accepted maximum declarations are checked using immediate-error
	// readers, so the 64 MiB and 1 TiB boundaries never allocate those objects.
	whole := admissionTestNew(t, nil)
	stop := errors.New("stop after bounded first read")
	largeWhole := &admissionCountReader{reader: admissionFailReader{stop}}
	p = admissionTestAcquire(t, whole, admissionTestPrincipal("issuer", "large", Human))
	if _, err := p.CopyObject(context.Background(), io.Discard, largeWhole, AdmissionObject{model.ChangesetKind, 64 << 20, 64<<20 + 22, AdmissionRaw, true}); !errors.Is(err, stop) {
		t.Fatalf("maximum whole-object declaration was rejected before I/O: %v", err)
	}
	p.Release()
	if largeWhole.largest > 32768 || whole.Stats().Active != 0 {
		t.Fatal("whole-object boundary allocated a large buffer or retained its permit")
	}
	largeUpload := &admissionCountReader{reader: admissionFailReader{stop}}
	p = admissionTestAcquire(t, whole, admissionTestPrincipal("issuer", "upload", Human))
	if _, err := p.CopyObject(context.Background(), io.Discard, largeUpload, AdmissionObject{model.BlobKind, 1 << 40, (1 << 40) + 22, AdmissionRaw, false}); !errors.Is(err, stop) {
		t.Fatalf("maximum blob upload declaration was rejected before I/O: %v", err)
	}
	p.Release()
	if largeUpload.largest > 32768 || whole.Stats().Active != 0 {
		t.Fatal("large upload boundary allocated a large buffer or retained its permit")
	}
}

func TestAdmissionGZIPExpansionAndFraming(t *testing.T) {
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.Bounds[AdmissionDecodedBytes] = 32768
		l.Bounds[AdmissionInputBytes] = 1024
		l.Bounds[AdmissionLogicalBytes] = 16384
		l.Bounds[AdmissionWholeFrameBytes] = 32768
		l.Bounds[AdmissionWholeEncodedBytes] = 1024
		l.Bounds[AdmissionDecoderWindowBytes] = 32768
	})
	frame := admissionTestFrame([]byte("a modest compressed payload"))
	compressed := admissionTestGZIP(t, frame)
	reader := &admissionCountReader{reader: bytes.NewReader(compressed)}
	var out bytes.Buffer
	p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "gzip", Human))
	n, err := p.CopyObject(context.Background(), &out, reader, AdmissionObject{model.BlobKind, uint64(len(frame) - 22), uint64(len(compressed)), AdmissionGZIP, true})
	if err != nil || n != uint64(len(frame)) || !bytes.Equal(out.Bytes(), frame) {
		t.Fatalf("valid single-member GZIP: n=%d err=%v", n, err)
	}
	p.Release()

	bombFrame := admissionTestFrame(bytes.Repeat([]byte{'z'}, 16384))
	bomb := admissionTestGZIP(t, bombFrame)
	if uint64(len(bomb))*64 >= uint64(len(bombFrame)) {
		t.Fatal("fixture does not exceed the independent 64:1 ratio")
	}
	untouched := &admissionCountReader{reader: bytes.NewReader(bomb)}
	out.Reset()
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "bomb", Human))
	if n, err := p.CopyObject(context.Background(), &out, untouched, AdmissionObject{model.BlobKind, 16384, uint64(len(bomb)), AdmissionGZIP, true}); n != 0 || !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("decompression bomb preflight: n=%d err=%v", n, err)
	}
	p.Release()
	if untouched.calls != 0 || out.Len() != 0 || a.Stats().Active != 0 {
		t.Fatal("decompression ratio rejection performed I/O or retained its permit")
	}
	badCodec := &admissionCountReader{reader: bytes.NewReader(frame)}
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "codec", Human))
	if _, err := p.CopyObject(context.Background(), io.Discard, badCodec, AdmissionObject{model.BlobKind, uint64(len(frame) - 22), uint64(len(frame)), 99, true}); !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("unknown codec: %v", err)
	}
	p.Release()
	if badCodec.calls != 0 {
		t.Fatal("unknown codec consumed input")
	}
	actualLong := admissionTestGZIP(t, admissionTestFrame([]byte("actual payload is longer")))
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "gzip-long", Human))
	if n, err := p.CopyObject(context.Background(), io.Discard, bytes.NewReader(actualLong), AdmissionObject{model.BlobKind, 1, uint64(len(actualLong)), AdmissionGZIP, true}); n != 0 || !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("actual decompressed size exceeded declared payload: n=%d err=%v", n, err)
	}
	p.Release()
	corrupt := append([]byte(nil), compressed...)
	corrupt[len(corrupt)-1] ^= 1
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "gzip-checksum", Human))
	if _, err := p.CopyObject(context.Background(), io.Discard, bytes.NewReader(corrupt), AdmissionObject{model.BlobKind, uint64(len(frame) - 22), uint64(len(corrupt)), AdmissionGZIP, true}); !errors.Is(err, gzip.ErrChecksum) {
		t.Fatalf("invalid compressed checksum was accepted: %v", err)
	}
	p.Release()
	truncated := compressed[:len(compressed)-1]
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "gzip-truncated", Human))
	if _, err := p.CopyObject(context.Background(), io.Discard, bytes.NewReader(truncated), AdmissionObject{model.BlobKind, uint64(len(frame) - 22), uint64(len(truncated)), AdmissionGZIP, true}); err == nil {
		t.Fatal("truncated compressed frame was accepted")
	}
	p.Release()

	for _, tc := range []struct {
		name  string
		input []byte
	}{
		{"trailing", append(append([]byte(nil), compressed...), 0x01)},
		{"second_member", append(append([]byte(nil), compressed...), admissionTestGZIP(t, frame)...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := &admissionCountReader{reader: bytes.NewReader(tc.input)}
			var dst bytes.Buffer
			p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", tc.name, Human))
			if _, err := p.CopyObject(context.Background(), &dst, r, AdmissionObject{model.BlobKind, uint64(len(frame) - 22), uint64(len(tc.input)), AdmissionGZIP, true}); !errors.Is(err, ErrAdmissionInvalid) {
				t.Fatalf("accepted trailing compressed data: %v", err)
			}
			p.Release()
			if a.Stats().Active != 0 {
				t.Fatal("invalid compressed framing retained its permit")
			}
		})
	}
}

func TestAdmissionStreamingCancellationAndFailureRelease(t *testing.T) {
	a := admissionTestNew(t, nil)
	frame := admissionTestFrame([]byte("streaming"))
	principal := admissionTestPrincipal("issuer", "stream", Human)
	preCtx, preCancel := context.WithCancel(context.Background())
	preCancel()
	preReader := &admissionCountReader{reader: bytes.NewReader(frame)}
	var preOut bytes.Buffer
	p := admissionTestAcquire(t, a, principal)
	if _, err := p.CopyObject(preCtx, &preOut, preReader, AdmissionObject{model.BlobKind, 9, uint64(len(frame)), AdmissionRaw, true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled copy: %v", err)
	}
	p.Release()
	if preReader.calls != 0 || preOut.Len() != 0 || a.Stats().Active != 0 {
		t.Fatal("pre-canceled operation performed I/O or retained its permit")
	}
	ctx, cancel := context.WithCancel(context.Background())
	r := &admissionCancelReader{cancel: cancel, data: frame[:8]}
	var out bytes.Buffer
	p = admissionTestAcquire(t, a, principal)
	if _, err := p.CopyObject(ctx, &out, r, AdmissionObject{model.BlobKind, 9, uint64(len(frame)), AdmissionRaw, true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("mid-stream cancellation: %v", err)
	}
	p.Release()
	if out.Len() != 0 || a.Stats().Active != 0 {
		t.Fatal("canceled stream wrote more data or retained its permit")
	}

	readErr := errors.New("reader failure")
	p = admissionTestAcquire(t, a, principal)
	if _, err := p.CopyObject(context.Background(), io.Discard, admissionFailReader{readErr}, AdmissionObject{model.BlobKind, 9, uint64(len(frame)), AdmissionRaw, true}); !errors.Is(err, readErr) {
		t.Fatalf("source error lost: %v", err)
	}
	p.Release()
	writeErr := errors.New("writer failure")
	p = admissionTestAcquire(t, a, principal)
	if _, err := p.CopyObject(context.Background(), admissionFailWriter{writeErr}, bytes.NewReader(frame), AdmissionObject{model.BlobKind, 9, uint64(len(frame)), AdmissionRaw, true}); !errors.Is(err, writeErr) {
		t.Fatalf("destination error lost: %v", err)
	}
	p.Release()
	p = admissionTestAcquire(t, a, principal)
	if _, err := p.CopyObject(context.Background(), io.Discard, admissionFailReader{nil}, AdmissionObject{model.BlobKind, 9, uint64(len(frame)), AdmissionRaw, true}); !errors.Is(err, io.ErrNoProgress) {
		t.Fatalf("no-progress reader did not stop: %v", err)
	}
	p.Release()
	if got := a.Stats(); got.Active != 0 || got.Principals != 0 {
		t.Fatalf("stream errors leaked admission state: %+v", got)
	}

	blocked := admissionTestNew(t, func(l *AdmissionLimits) { l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 0, 0 })
	permit := admissionTestAcquire(t, blocked, principal)
	resume := make(chan struct{})
	writer := &admissionBlockingWriter{entered: make(chan struct{}), resume: resume}
	finished := make(chan error, 1)
	go func() {
		_, err := permit.CopyObject(context.Background(), writer, bytes.NewReader(frame), AdmissionObject{model.BlobKind, 9, uint64(len(frame)), AdmissionRaw, true})
		finished <- err
	}()
	select {
	case <-writer.entered:
	case <-time.After(2 * time.Second):
		t.Fatal("stream did not reach blocked destination")
	}
	permit.Release()
	if blocked.Stats().Active != 1 {
		t.Fatal("release removed a running stream slot before I/O returned")
	}
	if _, err := blocked.Acquire(context.Background(), principal); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("running stream slot admitted another request: %v", err)
	}
	close(resume)
	select {
	case err := <-finished:
		if err != nil {
			t.Fatalf("blocked stream failed after resume: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocked stream did not finish")
	}
	if got := blocked.Stats(); got.Active != 0 || got.Principals != 0 {
		t.Fatalf("running release leaked slot: %+v", got)
	}
}

func TestAdmissionReservationFailureIsAtomic(t *testing.T) {
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.Bounds[AdmissionStreamBytes] = 8
		l.Bounds[AdmissionMetadataBytes] = 4
	})
	p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "reserve", Human))
	if err := p.Reserve(AdmissionCost{AdmissionStreamBytes: 8, AdmissionMetadataBytes: 5}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("oversized vector reservation: %v", err)
	}
	if err := p.Reserve(AdmissionCost{AdmissionStreamBytes: 8}); err != nil {
		t.Fatalf("failed vector reservation charged an earlier dimension: %v", err)
	}
	if err := p.Reserve(AdmissionCost{AdmissionMetadataBytes: 5}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("reservation exceeded bounded metadata: %v", err)
	}
	clone := *p
	var releases sync.WaitGroup
	for i := 0; i < 16; i++ {
		releases.Add(1)
		go func(i int) {
			defer releases.Done()
			if i%2 == 0 {
				p.Release()
			} else {
				clone.Release()
			}
		}(i)
	}
	releases.Wait()
	if got := a.Stats(); got.Active != 0 || got.Principals != 0 {
		t.Fatalf("copied/repeated release was not exactly once: %+v", got)
	}
	if err := p.Reserve(AdmissionCost{}); !errors.Is(err, ErrAdmissionReleased) {
		t.Fatalf("released permit accepted reservation: %v", err)
	}
}

func TestAdmissionObjectAndRangeReservations(t *testing.T) {
	a := admissionTestNew(t, nil)
	p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "read", Human))
	if err := p.ReserveReadObject(68<<20, 4<<20); err != nil {
		t.Fatalf("maximum whole-object stream reservation: %v", err)
	}
	if err := p.ReserveReadStream(); err != nil {
		t.Fatalf("idempotent terminal reserve: %v", err)
	}
	if err := p.ReserveReadObject(68<<20, 4<<20); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("stream budget admitted a second maximum object: %v", err)
	}
	if err := p.ReserveReadObject(1, 4<<20); err != nil {
		t.Fatalf("failed object reservation was not atomic: %v", err)
	}
	p.Release()

	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "range", Human))
	if err := p.ReserveRange(3, 4<<20); err != nil {
		t.Fatalf("conservative three-chunk range fits response cap: %v", err)
	}
	p.Release()
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "range4", Human))
	if err := p.ReserveRange(4, 4<<20); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("four 4 MiB chunks exceeded unary response budget without rejection: %v", err)
	}
	p.Release()

	upload := admissionTestNew(t, func(l *AdmissionLimits) { l.Bounds[AdmissionChunkAttempts] = 2 })
	p = admissionTestAcquire(t, upload, admissionTestPrincipal("issuer", "upload", Human))
	if err := p.ReserveUploadChunk(22, 1); err != nil {
		t.Fatal(err)
	}
	if err := p.ReserveUploadChunk(22, 88); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("upload ingress beyond four declared frames: %v", err)
	}
	if err := p.ReserveUploadChunk(22, 1); err != nil {
		t.Fatalf("failed ingress attempt consumed attempt budget: %v", err)
	}
	if err := p.ReserveUploadChunk(22, 1); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("upload attempt budget exceeded: %v", err)
	}
	if err := p.ReserveUploadChunk(23, 1); !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("changed immutable upload frame: %v", err)
	}
	p.Release()
	p = admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "large-upload", Human))
	maxFrame := uint64(1<<40) + 22
	if err := p.ReserveUploadChunk(maxFrame, 1); err != nil {
		t.Fatalf("maximum declared upload frame: %v", err)
	}
	if err := p.ReserveUploadChunk(maxFrame+1, 1); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("upload frame above canonical maximum: %v", err)
	}
	p.Release()
}

func TestAdmissionWaiterQueueBoundsAndCleanup(t *testing.T) {
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 2, 1
	})
	p1 := admissionTestPrincipal("issuer", "one", Human)
	p2 := admissionTestPrincipal("issuer", "two", BuildJob)
	owner := admissionTestAcquire(t, a, p1)
	cancel1, stop1 := context.WithCancel(context.Background())
	defer stop1()
	waiter1 := admissionStartWaiter(a, cancel1, p1)
	admissionWaitQueued(t, a, 1)
	if _, err := a.Acquire(context.Background(), p1); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("per-principal waiter bound not enforced: %v", err)
	}
	cancel2, stop2 := context.WithCancel(context.Background())
	defer stop2()
	waiter2 := admissionStartWaiter(a, cancel2, p2)
	admissionWaitQueued(t, a, 2)
	if _, err := a.Acquire(context.Background(), admissionTestPrincipal("issuer", "third", Human)); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("global waiter bound not enforced: %v", err)
	}
	for i := 0; i < 32; i++ {
		attacker := admissionTestPrincipal("untrusted", string(rune('a'+i)), Human)
		if _, err := a.Acquire(context.Background(), attacker); !errors.Is(err, ErrAdmissionLimit) {
			t.Fatalf("attacker %d bypassed full queue: %v", i, err)
		}
	}
	if got := a.Stats(); got.Active != 1 || got.Queued != 2 || got.Principals != 1 {
		t.Fatalf("rejected callers grew retained state: %+v", got)
	}
	stop1()
	select {
	case result := <-waiter1:
		if !errors.Is(result.err, context.Canceled) || result.permit != nil {
			t.Fatalf("canceled waiter result: %+v", result)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("canceled waiter did not leave queue")
	}
	admissionWaitQueued(t, a, 1)
	owner.Release()
	select {
	case result := <-waiter2:
		if result.err != nil || result.permit == nil {
			t.Fatalf("remaining waiter not admitted after release: %+v", result)
		}
		result.permit.Release()
	case <-time.After(2 * time.Second):
		t.Fatal("queued principal was not admitted")
	}
	if got := a.Stats(); got.Active != 0 || got.Queued != 0 || got.Principals != 0 {
		t.Fatalf("waiter cancellation/release leaked state: %+v", got)
	}

	for i := 0; i < 24; i++ {
		race := admissionTestNew(t, func(l *AdmissionLimits) {
			l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 1, 1
		})
		principal := admissionTestPrincipal("issuer", "race", Human)
		owner := admissionTestAcquire(t, race, principal)
		ctx, cancel := context.WithCancel(context.Background())
		waiter := admissionStartWaiter(race, ctx, principal)
		admissionWaitQueued(t, race, 1)
		start := make(chan struct{})
		var pair sync.WaitGroup
		pair.Add(2)
		go func() { defer pair.Done(); <-start; cancel() }()
		go func() { defer pair.Done(); <-start; owner.Release() }()
		close(start)
		pair.Wait()
		select {
		case result := <-waiter:
			if result.err != nil && (!errors.Is(result.err, context.Canceled) || result.permit != nil) {
				t.Fatalf("cancel/grant race returned invalid failure: %+v", result)
			}
			if result.err == nil {
				if result.permit == nil {
					t.Fatal("cancel/grant race returned neither permit nor error")
				}
				result.permit.Release()
			}
		case <-time.After(2 * time.Second):
			t.Fatal("cancel/grant race left waiter blocked")
		}
		if got := race.Stats(); got.Active != 0 || got.Queued != 0 || got.Principals != 0 {
			t.Fatalf("cancel/grant race leaked state: %+v", got)
		}
	}
}

func TestAdmissionPrincipalTupleIsolation(t *testing.T) {
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 3, 1, 0, 0
	})
	principals := []PrincipalID{
		admissionTestPrincipal("a", "bc", Human),
		admissionTestPrincipal("ab", "c", Human),
		admissionTestPrincipal("a", "bc", BuildJob),
	}
	type tupleAcquireResult struct {
		index  int
		permit *AdmissionPermit
		err    error
	}
	start := make(chan struct{})
	ready := make(chan struct{}, len(principals))
	results := make(chan tupleAcquireResult, len(principals))
	for i, principal := range principals {
		go func(i int, principal PrincipalID) {
			ready <- struct{}{}
			<-start
			p, err := a.Acquire(context.Background(), principal)
			results <- tupleAcquireResult{i, p, err}
		}(i, principal)
	}
	for range principals {
		<-ready
	}
	close(start)
	permits := make([]*AdmissionPermit, len(principals))
	for range principals {
		result := <-results
		if result.err != nil || result.permit == nil {
			t.Fatalf("distinct tuple blocked by another principal: %+v", result)
		}
		permits[result.index] = result.permit
	}
	if got := a.Stats(); got.Active != 3 || got.Principals != 3 {
		t.Fatalf("principal tuple keys collapsed: %+v", got)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := a.Acquire(canceled, principals[0]); !errors.Is(err, context.Canceled) {
		t.Fatalf("pre-canceled acquire: %v", err)
	}
	invalid := []PrincipalID{
		{}, admissionTestPrincipal(string(bytes.Repeat([]byte{'i'}, 4097)), "subject", Human),
		admissionTestPrincipal("issuer", "subject", "unknown"),
	}
	for _, principal := range invalid {
		if _, err := a.Acquire(context.Background(), principal); !errors.Is(err, ErrAdmissionInvalid) {
			t.Fatalf("invalid identity entered admission: %v", err)
		}
	}
	if got := a.Stats(); got.Active != 3 || got.Principals != 3 || got.Queued != 0 {
		t.Fatalf("invalid identities or canceled acquire retained state: %+v", got)
	}
	if _, err := a.Acquire(context.Background(), principals[0]); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("per-principal cap not enforced for identical tuple: %v", err)
	}
	permits[1].Release()
	reacquired := admissionTestAcquire(t, a, principals[1])
	if got := a.Stats(); got.Active != 3 || got.Principals != 3 {
		t.Fatalf("released tuple could not reacquire independently: %+v", got)
	}
	for _, p := range permits {
		p.Release()
	}
	reacquired.Release()
	if got := a.Stats(); got.Active != 0 || got.Principals != 0 {
		t.Fatalf("principal entries remained after release: %+v", got)
	}
}

func TestAdmissionPrincipalAggregateCaps(t *testing.T) {
	defaultAdmission := admissionTestNew(t, nil)
	principal := admissionTestPrincipal("issuer", "bounded", Human)
	held := make([]*AdmissionPermit, 0, 8)
	for i := 0; i < 8; i++ {
		held = append(held, admissionTestAcquire(t, defaultAdmission, principal))
	}
	if _, err := defaultAdmission.Acquire(context.Background(), principal); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("ninth active-or-queued call admitted for one principal: %v", err)
	}
	if got := defaultAdmission.Stats(); got.Active != 8 || got.Queued != 0 || got.Principals != 1 {
		t.Fatalf("same-principal call cap grew queue or principal state: %+v", got)
	}
	for _, p := range held {
		p.Release()
	}

	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.Bounds[AdmissionStagingBytes] = 8
		l.Bounds[AdmissionRetainedSessions] = 8
	})
	p1 := admissionTestAcquire(t, a, principal)
	p2 := admissionTestAcquire(t, a, principal)
	if err := p1.Reserve(AdmissionCost{AdmissionStagingBytes: 8, AdmissionRetainedSessions: 8}); err != nil {
		t.Fatal(err)
	}
	if err := p2.Reserve(AdmissionCost{AdmissionStagingBytes: 1}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("per-principal staging aggregate exceeded: %v", err)
	}
	if err := p2.Reserve(AdmissionCost{AdmissionRetainedSessions: 1}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("per-principal session aggregate exceeded: %v", err)
	}
	p1.Release()
	if err := p2.Reserve(AdmissionCost{AdmissionStagingBytes: 8, AdmissionRetainedSessions: 8}); err != nil {
		t.Fatalf("released reservation did not return principal capacity: %v", err)
	}
	other := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "other", Human))
	if err := other.Reserve(AdmissionCost{AdmissionStagingBytes: 8, AdmissionRetainedSessions: 8}); err != nil {
		t.Fatalf("one principal consumed another principal's quota: %v", err)
	}
	if len(a.reserved) != 2 {
		t.Fatalf("aggregate reservation map does not match active principals: %d", len(a.reserved))
	}
	p2.Release()
	other.Release()
	if len(a.reserved) != 0 || a.Stats().Active != 0 {
		t.Fatalf("aggregate reservations survived final release: %+v", a.Stats())
	}
}

func TestAdmissionCopyRequestKeepsRequestLease(t *testing.T) {
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 0, 0
	})
	principal := admissionTestPrincipal("issuer", "request-lifetime", Human)
	p := admissionTestAcquire(t, a, principal)
	defer p.Release()
	var out bytes.Buffer
	if n, err := p.CopyRequest(context.Background(), &out, bytes.NewReader([]byte("wire")), AdmissionReadRequest, 4, 1, false); err != nil || n != 4 || out.String() != "wire" {
		t.Fatalf("request copy: n=%d err=%v output=%q", n, err, out.String())
	}
	if got := a.Stats(); got.Active != 1 {
		t.Fatalf("copy dropped caller-owned request slot: %+v", got)
	}
	if err := p.Reserve(AdmissionCost{AdmissionWork: 1}); err != nil {
		t.Fatalf("decoder work could not reserve on original request: %v", err)
	}
	repeated := &admissionCountReader{reader: bytes.NewReader([]byte("wire"))}
	if n, err := p.CopyRequest(context.Background(), io.Discard, repeated, AdmissionReadRequest, 4, 1, false); n != 0 || !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("same request accepted a second message: n=%d err=%v", n, err)
	}
	if repeated.calls != 0 {
		t.Fatal("second message copy reached source")
	}
	if other, err := a.Acquire(context.Background(), principal); !errors.Is(err, ErrAdmissionLimit) {
		if other != nil {
			other.Release()
		}
		t.Fatalf("unfinished request admitted another call: %v", err)
	}
	clone := *p
	clone.Release()
	p.Release()
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("explicit copied-handle release leaked: %+v", got)
	}
	if err := p.Reserve(AdmissionCost{AdmissionWork: 1}); !errors.Is(err, ErrAdmissionReleased) {
		t.Fatalf("released request accepted work: %v", err)
	}
	retry := admissionTestAcquire(t, a, principal)
	retry.Release()
}

func TestAdmissionIdleSessionQuotaAndGlobalBound(t *testing.T) {
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 2, 2, 0, 0
		l.Bounds[AdmissionStagingBytes], l.Bounds[AdmissionRetainedSessions] = 8, 1
	})
	principal := admissionTestPrincipal("issuer", "session-owner", Human)
	p := admissionTestAcquire(t, a, principal)
	defer p.Release()
	if s, err := p.RetainSession(AdmissionCost{AdmissionRetainedSessions: 1}); !errors.Is(err, ErrAdmissionInvalid) || s != nil {
		t.Fatalf("caller supplied controller-owned session count: session=%v err=%v", s, err)
	}
	session, err := p.RetainSession(AdmissionCost{AdmissionStagingBytes: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Release()
	if s, err := p.RetainSession(AdmissionCost{}); !errors.Is(err, ErrAdmissionInvalid) || s != nil {
		t.Fatalf("request retained a second ledger: session=%v err=%v", s, err)
	}
	if attached, err := session.Acquire(context.Background()); !errors.Is(err, ErrAdmissionLimit) {
		if attached != nil {
			attached.Release()
		}
		t.Fatalf("session admitted concurrent active request: %v", err)
	}
	p.Release()
	if got := a.Stats(); got.Active != 0 || got.Queued != 0 || got.Sessions != 1 {
		t.Fatalf("idle session held request slot or lost ledger: %+v", got)
	}
	blocked := admissionTestAcquire(t, a, principal)
	defer blocked.Release()
	if s, err := blocked.RetainSession(AdmissionCost{}); !errors.Is(err, ErrAdmissionLimit) || s != nil {
		t.Fatalf("idle same-principal session count was lost: session=%v err=%v", s, err)
	}
	if err := blocked.Reserve(AdmissionCost{AdmissionStagingBytes: 1}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("idle session staging quota was lost: %v", err)
	}
	blocked.Release()
	other := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "unrelated", BuildJob))
	defer other.Release()
	second, err := other.RetainSession(AdmissionCost{AdmissionStagingBytes: 8})
	if err != nil {
		t.Fatalf("retained principal blocked unrelated principal: %v", err)
	}
	defer second.Release()
	other.Release()
	third := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "third", ModelWorker))
	defer third.Release()
	if s, err := third.RetainSession(AdmissionCost{AdmissionStagingBytes: 8}); !errors.Is(err, ErrAdmissionLimit) || s != nil {
		t.Fatalf("global retained ledger bound exceeded: session=%v err=%v", s, err)
	}
	if got := a.Stats(); got.Sessions != 2 || got.Active != 1 || got.Queued != 0 {
		t.Fatalf("rejected session creation grew state: %+v", got)
	}
	clone := *session
	clone.Release()
	session.Release()
	thirdSession, err := third.RetainSession(AdmissionCost{AdmissionStagingBytes: 8})
	if err != nil {
		t.Fatalf("failed creation charged quota or released ledger remained counted: %v", err)
	}
	defer thirdSession.Release()
	third.Release()
	thirdSession.Release()
	second.Release()
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("session handle cleanup leaked: %+v", got)
	}
}

func TestAdmissionSessionRetryReservations(t *testing.T) {
	for _, tc := range []struct {
		name     string
		bytes    uint64
		attempts uint64
	}{
		{"ingress", 44, 3},
		{"attempts", 1, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := admissionTestNew(t, func(l *AdmissionLimits) {
				l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 0, 0
				l.Bounds[AdmissionStagingBytes], l.Bounds[AdmissionRetainedSessions] = 8, 1
				l.Bounds[AdmissionWork], l.Bounds[AdmissionMetadataBytes] = 3, 4
				l.Bounds[AdmissionChunkAttempts] = tc.attempts
			})
			p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", tc.name, Human))
			defer p.Release()
			session, err := p.RetainSession(AdmissionCost{AdmissionStagingBytes: 8})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Release()
			if err := p.ReserveSession(AdmissionCost{AdmissionWork: 2, AdmissionMetadataBytes: 5}); !errors.Is(err, ErrAdmissionLimit) {
				t.Fatalf("oversized retained vector accepted: %v", err)
			}
			if err := p.ReserveSession(AdmissionCost{AdmissionWork: 2}); err != nil {
				t.Fatalf("failed retained vector consumed work: %v", err)
			}
			if err := p.ReserveUploadChunk(22, tc.bytes); err != nil {
				t.Fatal(err)
			}
			readErr := errors.New("upload request reader failed")
			if _, err := p.CopyRequest(context.Background(), io.Discard, admissionFailReader{readErr}, AdmissionUploadRequest, 1, 1, false); !errors.Is(err, readErr) {
				t.Fatalf("copy error lost: %v", err)
			}
			if a.Stats().Active != 1 {
				t.Fatal("copy error silently released attached request")
			}
			p.Release()
			q, err := session.Acquire(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer q.Release()
			if err := q.ReserveSession(AdmissionCost{AdmissionWork: 2, AdmissionMetadataBytes: 1}); !errors.Is(err, ErrAdmissionLimit) {
				t.Fatalf("retry forgot previous work: %v", err)
			}
			if err := q.ReserveSession(AdmissionCost{AdmissionWork: 1, AdmissionMetadataBytes: 4}); err != nil {
				t.Fatalf("failed retry reservation was not atomic: %v", err)
			}
			if err := q.ReserveUploadChunk(23, 1); !errors.Is(err, ErrAdmissionInvalid) {
				t.Fatalf("retry changed retained frame binding: %v", err)
			}
			if err := q.ReserveUploadChunk(22, tc.bytes); err != nil {
				t.Fatalf("failed changed-frame reservation consumed credit: %v", err)
			}
			q.Release()
			r, err := session.Acquire(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer r.Release()
			if err := r.ReserveUploadChunk(22, 1); !errors.Is(err, ErrAdmissionLimit) {
				t.Fatalf("third request reset retained %s limit: %v", tc.name, err)
			}
			if err := r.ReserveSession(AdmissionCost{AdmissionWork: 1}); !errors.Is(err, ErrAdmissionLimit) {
				t.Fatalf("third request reset retained work: %v", err)
			}
			r.Release()
			session.Release()
			if got := a.Stats(); got != (AdmissionStats{}) {
				t.Fatalf("retry cleanup leaked: %+v", got)
			}
		})
	}
}

func TestAdmissionSessionCancellationCloseAndRunningCopy(t *testing.T) {
	for iteration := 0; iteration < 12; iteration++ {
		a := admissionTestNew(t, func(l *AdmissionLimits) {
			l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 2, 2
			l.Bounds[AdmissionStagingBytes], l.Bounds[AdmissionRetainedSessions] = 8, 1
		})
		p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", "session-race", Human))
		defer p.Release()
		session, err := p.RetainSession(AdmissionCost{AdmissionStagingBytes: 8})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Release()
		resume := make(chan struct{})
		writer := &admissionBlockingWriter{entered: make(chan struct{}), resume: resume}
		if iteration%2 == 0 {
			writer.err = errors.New("bounded destination failure")
		}
		var resumeOnce sync.Once
		resumeCopy := func() { resumeOnce.Do(func() { close(resume) }) }
		defer resumeCopy()
		finished := make(chan error, 1)
		go func() {
			_, err := p.CopyRequest(context.Background(), writer, bytes.NewReader([]byte{'x'}), AdmissionUploadRequest, 1, 1, false)
			finished <- err
		}()
		select {
		case <-writer.entered:
		case <-time.After(2 * time.Second):
			t.Fatal("attached copy did not enter destination")
		}
		ctx, cancel := context.WithCancel(context.Background())
		canceled := make(chan admissionAcquireResult, 1)
		go func() { q, err := session.Acquire(ctx); canceled <- admissionAcquireResult{q, err} }()
		admissionWaitQueued(t, a, 1)
		cancel()
		select {
		case result := <-canceled:
			if result.permit != nil || !errors.Is(result.err, context.Canceled) {
				t.Fatalf("session queue cancellation: %+v", result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("session queue cancellation remained blocked")
		}
		closed := make(chan admissionAcquireResult, 1)
		go func() { q, err := session.Acquire(context.Background()); closed <- admissionAcquireResult{q, err} }()
		admissionWaitQueued(t, a, 1)
		requestClone, sessionClone := *p, *session
		start := make(chan struct{})
		var cleanup sync.WaitGroup
		cleanup.Add(3)
		go func() { defer cleanup.Done(); <-start; p.Release() }()
		go func() { defer cleanup.Done(); <-start; requestClone.Release(); sessionClone.Release() }()
		go func() { defer cleanup.Done(); <-start; session.Release() }()
		close(start)
		cleanup.Wait()
		select {
		case result := <-closed:
			if result.permit != nil || !errors.Is(result.err, ErrAdmissionReleased) {
				t.Fatalf("closed session queued call: %+v", result)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("session close failed to wake queued call while copy held slot")
		}
		if got := a.Stats(); got.Active != 1 || got.Queued != 0 || got.Sessions != 1 {
			t.Fatalf("close released running request/session costs early: %+v", got)
		}
		if q, err := session.Acquire(context.Background()); q != nil || !errors.Is(err, ErrAdmissionReleased) {
			t.Fatalf("closed session admitted new request: permit=%v err=%v", q, err)
		}
		resumeCopy()
		select {
		case err := <-finished:
			if !errors.Is(err, writer.err) {
				t.Fatalf("release changed copy result: got=%v want=%v", err, writer.err)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("released copy did not finish")
		}
		p.Release()
		session.Release()
		if got := a.Stats(); got != (AdmissionStats{}) {
			t.Fatalf("iteration %d copied-handle cleanup leaked: %+v", iteration, got)
		}
	}
}

// Deliberately split every header/body/footer read into at most three bytes.
// The fixture is tiny even when declared lengths are dishonest.
type admissionTinyReader struct{ data []byte }

func (r *admissionTinyReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}
	if len(p) > 3 {
		p = p[:3]
	}
	n := copy(p, r.data)
	r.data = r.data[n:]
	return n, nil
}

func TestAdmissionTinyEncodedAndDecoderBounds(t *testing.T) {
	frame := admissionTestFrame(bytes.Repeat([]byte{'a'}, 106))
	plain := admissionTestGZIP(t, frame)
	if len(plain) >= len(frame)-1 {
		t.Fatal("compressed fixture leaves no room for bounded header padding")
	}
	var padded bytes.Buffer
	w := gzip.NewWriter(&padded)
	w.Comment = string(bytes.Repeat([]byte{'h'}, len(frame)-len(plain)-1))
	if _, err := w.Write(frame); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if padded.Len() != len(frame) {
		t.Fatalf("exact ratio fixture: encoded=%d frame=%d", padded.Len(), len(frame))
	}
	for _, tc := range []struct {
		name    string
		input   []byte
		payload uint64
		encoded uint64
		ratio   uint64
		window  uint64
		codec   AdmissionCompression
		want    error
		noRead  bool
	}{
		{"exact_ratio_with_header", padded.Bytes(), 106, 128, 1, 32768, AdmissionGZIP, nil, false},
		{"ratio_one_over", padded.Bytes(), 107, 128, 1, 32768, AdmissionGZIP, ErrAdmissionLimit, true},
		{"declared_encoded_long", plain, 106, 128, 64, 32768, AdmissionGZIP, ErrAdmissionInvalid, false},
		{"declared_encoded_short", plain, 106, uint64(len(plain) - 1), 64, 32768, AdmissionGZIP, ErrAdmissionLimit, false},
		{"invalid_header", []byte("invalid gzip header"), 1, 19, 64, 32768, AdmissionGZIP, gzip.ErrHeader, false},
		{"undersized_window", plain, 106, uint64(len(plain)), 64, 32767, AdmissionGZIP, ErrAdmissionInvalid, true},
		{"dishonest_decoded", plain, 0, uint64(len(plain)), 64, 32768, AdmissionGZIP, ErrAdmissionLimit, false},
		{"raw_inconsistent_encoded", frame, 106, 127, 64, 32768, AdmissionRaw, ErrAdmissionInvalid, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := admissionTestNew(t, func(l *AdmissionLimits) {
				l.Bounds[AdmissionExpansionRatio], l.Bounds[AdmissionDecoderWindowBytes] = tc.ratio, tc.window
				l.Bounds[AdmissionInputBytes], l.Bounds[AdmissionDecodedBytes] = 256, 256
				l.Bounds[AdmissionWholeEncodedBytes], l.Bounds[AdmissionWholeFrameBytes] = 256, 256
			})
			p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", tc.name, Human))
			defer p.Release()
			r := &admissionCountReader{reader: &admissionTinyReader{data: tc.input}}
			var out bytes.Buffer
			n, err := p.CopyObject(context.Background(), &out, r, AdmissionObject{model.BlobKind, tc.payload, tc.encoded, tc.codec, true})
			if (tc.want == nil && err != nil) || (tc.want != nil && !errors.Is(err, tc.want)) {
				t.Fatalf("copy returned n=%d err=%v, want %v", n, err, tc.want)
			}
			if tc.noRead && r.calls != 0 {
				t.Fatalf("preflight performed %d input reads", r.calls)
			}
			if uint64(out.Len()) > tc.payload+22 || uint64(r.bytes) > tc.encoded+1 || r.largest > 32768 {
				t.Fatalf("copy exceeded bounded I/O: output=%d bytes=%d largest=%d", out.Len(), r.bytes, r.largest)
			}
			if tc.want == nil && (n != uint64(len(frame)) || !bytes.Equal(out.Bytes(), frame)) {
				t.Fatalf("exact expansion boundary corrupted output: n=%d len=%d", n, out.Len())
			}
			if a.Stats().Active != 1 {
				t.Fatal("object copy consumed caller-owned request lifetime")
			}
			p.Release()
			if got := a.Stats(); got != (AdmissionStats{}) {
				t.Fatalf("tiny decoder cleanup leaked: %+v", got)
			}
		})
	}
}

func TestAdmissionSessionRawStagingReuse(t *testing.T) {
	frame := admissionTestFrame([]byte("tiny"))
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 0, 0
		l.Bounds[AdmissionStagingBytes], l.Bounds[AdmissionRetainedSessions] = uint64(len(frame)), 1
	})
	principal := admissionTestPrincipal("issuer", "staging-retry", Human)
	p := admissionTestAcquire(t, a, principal)
	defer p.Release()
	session, err := p.RetainSession(AdmissionCost{AdmissionStagingBytes: uint64(len(frame))})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Release()
	if err := p.ReserveUploadChunk(uint64(len(frame)), uint64(len(frame))); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if n, err := p.CopyObject(context.Background(), &out, &admissionTinyReader{data: frame}, AdmissionObject{model.BlobKind, 4, uint64(len(frame)), AdmissionRaw, false}); err != nil || n != uint64(len(frame)) || !bytes.Equal(out.Bytes(), frame) {
		t.Fatalf("pre-reserved session staging double charged: n=%d err=%v", n, err)
	}
	if a.Stats().Active != 1 {
		t.Fatal("raw copy released active upload call")
	}
	p.Release()
	if got := a.Stats(); got.Active != 0 || got.Sessions != 1 {
		t.Fatalf("idle staging session state: %+v", got)
	}
	unattached := admissionTestAcquire(t, a, principal)
	defer unattached.Release()
	if err := unattached.Reserve(AdmissionCost{AdmissionStagingBytes: 1}); !errors.Is(err, ErrAdmissionLimit) {
		t.Fatalf("idle staging quota became reusable: %v", err)
	}
	unattached.Release()
	q, err := session.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer q.Release()
	changed := &admissionCountReader{reader: bytes.NewReader(append(append([]byte(nil), frame...), 'x'))}
	if n, err := q.CopyObject(context.Background(), io.Discard, changed, AdmissionObject{model.BlobKind, 5, uint64(len(frame) + 1), AdmissionRaw, false}); n != 0 || !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("raw retry rebound retained frame: n=%d err=%v", n, err)
	}
	if changed.calls != 0 {
		t.Fatal("changed frame reached input before immutable binding check")
	}
	if err := q.ReserveUploadChunk(uint64(len(frame)), uint64(len(frame))); err != nil {
		t.Fatalf("changed frame consumed retained upload credit: %v", err)
	}
	out.Reset()
	if n, err := q.CopyObject(context.Background(), &out, &admissionTinyReader{data: frame}, AdmissionObject{model.BlobKind, 4, uint64(len(frame)), AdmissionRaw, false}); err != nil || n != uint64(len(frame)) || !bytes.Equal(out.Bytes(), frame) {
		t.Fatalf("retry could not reuse exact staging reservation: n=%d err=%v", n, err)
	}
	q.Release()
	session.Release()
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("raw staging retry leaked: %+v", got)
	}
}

// Closing only the session must invalidate an issued request without releasing
// its physical costs. In particular, an already-started read stream is not an
// exception to closure just because its reservation would be idempotent.
func TestAdmissionSessionCloseRejectsIssuedIdleRequest(t *testing.T) {
	for _, tc := range []struct {
		name string
		run  func(*testing.T, *AdmissionPermit) error
	}{
		{"reserve", func(_ *testing.T, p *AdmissionPermit) error { return p.Reserve(AdmissionCost{AdmissionWork: 1}) }},
		{"retain_session", func(t *testing.T, p *AdmissionPermit) error {
			s, err := p.RetainSession(AdmissionCost{})
			if s != nil {
				s.Release()
				t.Error("closed session returned a new ledger")
			}
			return err
		}},
		{"reserve_session", func(_ *testing.T, p *AdmissionPermit) error { return p.ReserveSession(AdmissionCost{AdmissionWork: 1}) }},
		{"read_stream", func(_ *testing.T, p *AdmissionPermit) error { return p.ReserveReadStream() }},
		{"read_stream_started", func(_ *testing.T, p *AdmissionPermit) error { return p.ReserveReadStream() }},
		{"read_object", func(_ *testing.T, p *AdmissionPermit) error { return p.ReserveReadObject(22, 22) }},
		{"range", func(_ *testing.T, p *AdmissionPermit) error { return p.ReserveRange(1, 22) }},
		{"upload_chunk", func(_ *testing.T, p *AdmissionPermit) error { return p.ReserveUploadChunk(22, 1) }},
		{"copy_request", func(t *testing.T, p *AdmissionPermit) error {
			src := &admissionCountReader{reader: bytes.NewReader([]byte{'x'})}
			var dst bytes.Buffer
			n, err := p.CopyRequest(context.Background(), &dst, src, AdmissionUploadRequest, 1, 1, false)
			if n != 0 || src.calls != 0 || dst.Len() != 0 {
				t.Errorf("closed session began request I/O: n=%d reads=%d output=%q", n, src.calls, dst.String())
			}
			return err
		}},
		{"copy_object", func(t *testing.T, p *AdmissionPermit) error {
			src := &admissionCountReader{reader: bytes.NewReader(admissionTestFrame(nil))}
			var dst bytes.Buffer
			n, err := p.CopyObject(context.Background(), &dst, src, AdmissionObject{Kind: model.BlobKind, InputBytes: 22})
			if n != 0 || src.calls != 0 || dst.Len() != 0 {
				t.Errorf("closed session began object I/O: n=%d reads=%d output=%q", n, src.calls, dst.String())
			}
			return err
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := admissionTestNew(t, func(l *AdmissionLimits) {
				l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 0, 0
				l.Bounds[AdmissionStagingBytes], l.Bounds[AdmissionWork] = 24, 3
			})
			principal := admissionTestPrincipal("issuer", "session-close-idle", Human)
			initial := admissionTestAcquire(t, a, principal)
			defer initial.Release()
			session, err := initial.RetainSession(AdmissionCost{AdmissionStagingBytes: 22})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Release()
			initial.Release()
			p, err := session.Acquire(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer p.Release()
			if err := p.Reserve(AdmissionCost{AdmissionStagingBytes: 2, AdmissionWork: 1}); err != nil {
				t.Fatal(err)
			}
			if tc.name == "read_stream_started" {
				if err := p.ReserveReadStream(); err != nil {
					t.Fatal(err)
				}
			}
			requestUsed, sessionUsed := p.state.used, session.state.ledger.used
			readStarted := p.state.readStarted
			clone, sessionClone := *p, *session
			session.Release() // Deliberately keep both issued request handles open.
			sessionClone.Release()
			if got := a.Stats(); got != (AdmissionStats{Active: 1, Principals: 1, Sessions: 1}) {
				t.Fatalf("session-only close dropped issued request costs: %+v", got)
			}
			if err := tc.run(t, &clone); !errors.Is(err, ErrAdmissionReleased) {
				t.Errorf("new operation after session close: got %v; want ErrAdmissionReleased", err)
			}
			if p.state.closed || !p.state.held || p.state.running || p.state.requestCopied || p.state.readStarted != readStarted || p.state.used != requestUsed || session.state.ledger.used != sessionUsed || a.reserved[principal][AdmissionStagingBytes] != 24 {
				t.Error("session close or rejected operation changed physical ownership/reservations")
			}
			clone.Release()
			p.Release()
			session.Release()
			if got := a.Stats(); got != (AdmissionStats{}) || len(a.reserved) != 0 || len(a.principals) != 0 || len(a.queue) != 0 {
				t.Fatalf("copied-handle cleanup leaked: %+v", got)
			}
		})
	}
}

func TestAdmissionSessionCloseDuringCopyRejectsLaterWork(t *testing.T) {
	for _, name := range []string{"success", "writer_error"} {
		t.Run(name, func(t *testing.T) {
			a := admissionTestNew(t, func(l *AdmissionLimits) {
				l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 0, 0
				l.Bounds[AdmissionStagingBytes] = 24
			})
			principal := admissionTestPrincipal("issuer", "session-close-running", Human)
			p := admissionTestAcquire(t, a, principal)
			defer p.Release()
			session, err := p.RetainSession(AdmissionCost{AdmissionStagingBytes: 22})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Release()
			if err := p.Reserve(AdmissionCost{AdmissionStagingBytes: 2}); err != nil {
				t.Fatal(err)
			}
			resume := make(chan struct{})
			var once sync.Once
			resumeCopy := func() { once.Do(func() { close(resume) }) }
			defer resumeCopy()
			writer := &admissionBlockingWriter{entered: make(chan struct{}), resume: resume}
			if name == "writer_error" {
				writer.err = errors.New("bounded destination failure")
			}
			finished := make(chan error, 1)
			go func() {
				_, err := p.CopyRequest(context.Background(), writer, bytes.NewReader([]byte{'x'}), AdmissionUploadRequest, 1, 1, false)
				finished <- err
			}()
			select {
			case <-writer.entered:
			case <-time.After(2 * time.Second):
				t.Fatal("copy did not enter destination")
			}
			requestUsed, sessionUsed := p.state.used, session.state.ledger.used
			requestClone, sessionClone := *p, *session
			sessionClone.Release() // No request Release: session closure must suffice.
			session.Release()
			if got := a.Stats(); got != (AdmissionStats{Active: 1, Principals: 1, Sessions: 1}) || a.reserved[principal][AdmissionStagingBytes] != 24 {
				t.Fatalf("session close dropped running physical costs: %+v", got)
			}
			if err := requestClone.Reserve(AdmissionCost{AdmissionWork: 1}); !errors.Is(err, ErrAdmissionReleased) {
				t.Errorf("closed session accepted work while copying: %v", err)
			}
			resumeCopy()
			select {
			case err := <-finished:
				if !errors.Is(err, writer.err) {
					t.Fatalf("session close changed running copy result: got=%v want=%v", err, writer.err)
				}
			case <-time.After(2 * time.Second):
				t.Fatal("copy did not finish")
			}
			if got := a.Stats(); got != (AdmissionStats{Active: 1, Principals: 1, Sessions: 1}) || p.state.closed || !p.state.held || p.state.running || p.state.used != requestUsed || session.state.ledger.used != sessionUsed || a.reserved[principal][AdmissionStagingBytes] != 24 {
				t.Fatalf("copy finish changed unreleased physical costs: %+v", got)
			}
			if err := p.Reserve(AdmissionCost{AdmissionWork: 1}); !errors.Is(err, ErrAdmissionReleased) {
				t.Errorf("closed session accepted work after copy: %v", err)
			}
			for _, object := range []bool{false, true} {
				src := &admissionCountReader{reader: bytes.NewReader([]byte{'x'})}
				var dst bytes.Buffer
				var n uint64
				var err error
				if object {
					n, err = p.CopyObject(context.Background(), &dst, src, AdmissionObject{Kind: model.BlobKind, InputBytes: 22})
				} else {
					n, err = p.CopyRequest(context.Background(), &dst, src, AdmissionUploadRequest, 1, 1, false)
				}
				if n != 0 || !errors.Is(err, ErrAdmissionReleased) || src.calls != 0 || dst.Len() != 0 {
					t.Errorf("closed session accepted copy after completion: object=%v n=%d err=%v reads=%d output=%q", object, n, err, src.calls, dst.String())
				}
			}
			requestClone.Release()
			p.Release()
			sessionClone.Release()
			if got := a.Stats(); got != (AdmissionStats{}) || len(a.reserved) != 0 || len(a.principals) != 0 || len(a.queue) != 0 {
				t.Fatalf("final copied-handle cleanup leaked: %+v", got)
			}
		})
	}
}

// Return a one-shot error alongside the byte at failAt. Reads after that point
// deliberately resume normally, so a discarded error cannot be found by retry.
type admissionDataErrorReader struct {
	data   []byte
	failAt int
	err    error
	offset int
	calls  int
}

func (r *admissionDataErrorReader) Read(p []byte) (int, error) {
	r.calls++
	if len(p) == 0 {
		return 0, nil
	}
	if r.offset == len(r.data) {
		return 0, io.EOF
	}
	n := min(len(p), len(r.data)-r.offset)
	if r.offset <= r.failAt && r.offset+n > r.failAt {
		n = r.failAt - r.offset + 1
	}
	copy(p, r.data[r.offset:r.offset+n])
	r.offset += n
	if r.offset == r.failAt+1 {
		return n, r.err
	}
	return n, nil
}

func TestAdmissionInputPreservesDataErrors(t *testing.T) {
	failure := errors.New("source failed with data")
	for _, terminal := range []error{failure, io.EOF} {
		src := &admissionDataErrorReader{data: []byte{'x'}, failAt: 0, err: terminal}
		in := &admissionInput{ctx: context.Background(), src: src, remaining: 1}
		b, err := in.ReadByte()
		if terminal == io.EOF {
			if b != 'x' || err != nil {
				t.Fatalf("final EOF byte lost: %q %v", b, err)
			}
		} else {
			if !errors.Is(err, failure) {
				t.Fatalf("byte read lost source error: %v", err)
			}
			var next [1]byte
			if n, err := in.Read(next[:]); n != 0 || !errors.Is(err, failure) || src.calls != 1 {
				t.Fatalf("source failure not retained: n=%d err=%v calls=%d", n, err, src.calls)
			}
		}
	}
}

func TestAdmissionGZIPPreservesDataErrors(t *testing.T) {
	payload := []byte("bounded object")
	frame := admissionTestFrame(payload)
	var encoded bytes.Buffer
	writer := gzip.NewWriter(&encoded)
	writer.Name = "x" // offset 10 is read through io.ByteReader by gzip.NewReader
	if _, err := writer.Write(frame); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		failAt int
	}{
		{"fixed_header", 9},
		{"name_byte", 10},
		{"trailer", encoded.Len() - 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := admissionTestNew(t, nil)
			p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", tc.name, Human))
			defer p.Release()
			failure := errors.New("source failed with compressed data")
			src := &admissionDataErrorReader{data: encoded.Bytes(), failAt: tc.failAt, err: failure}
			var out bytes.Buffer
			_, err := p.CopyObject(context.Background(), &out, src, AdmissionObject{
				model.BlobKind, uint64(len(payload)), uint64(encoded.Len()), AdmissionGZIP, true,
			})
			if !errors.Is(err, failure) {
				t.Fatalf("gzip hid source error at byte %d: %v", tc.failAt, err)
			}
			if out.Len() > len(frame) || src.offset > encoded.Len() {
				t.Fatal("failed copy exceeded input/output bounds")
			}
		})
	}
}

type admissionReaderFunc func([]byte) (int, error)

func (f admissionReaderFunc) Read(p []byte) (int, error) { return f(p) }

type admissionWriterFunc func([]byte) (int, error)

func (f admissionWriterFunc) Write(p []byte) (int, error) { return f(p) }

func TestAdmissionCopyFinalIOCancellation(t *testing.T) {
	for _, phase := range []string{"data_read", "data_read_no_eof", "final_write", "empty_eof", "object_probe", "read_error", "write_error"} {
		t.Run(phase, func(t *testing.T) {
			a := admissionTestNew(t, nil)
			p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", phase, Human))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			failure := errors.New("I/O failure alongside cancellation")
			data := []byte{'x'}
			if phase == "object_probe" {
				data = admissionTestFrame([]byte{'x'})
			}
			wantWritten, wantErr := uint64(len(data)), error(context.Canceled)
			reads, writes := 0, 0
			src := admissionReaderFunc(func(b []byte) (int, error) {
				reads++
				if phase == "object_probe" && reads == 1 {
					return copy(b, data), io.EOF
				}
				if phase == "data_read" || phase == "data_read_no_eof" || phase == "empty_eof" || phase == "read_error" || phase == "object_probe" {
					cancel()
				}
				if phase == "empty_eof" || phase == "object_probe" {
					return 0, io.EOF
				}
				if phase == "read_error" {
					return 0, failure
				}
				if phase == "data_read_no_eof" {
					return copy(b, data), nil
				}
				return copy(b, data), io.EOF
			})
			dst := admissionWriterFunc(func(b []byte) (int, error) {
				writes++
				if phase == "object_probe" {
					return len(b), nil
				}
				cancel()
				if phase == "write_error" {
					return len(b), failure
				}
				return len(b), nil
			})
			if phase == "data_read" || phase == "data_read_no_eof" || phase == "empty_eof" || phase == "read_error" {
				wantWritten = 0
			}
			if phase == "read_error" || phase == "write_error" {
				wantErr = failure
			}
			var n uint64
			var err error
			if phase == "object_probe" {
				n, err = p.CopyObject(ctx, dst, src, AdmissionObject{model.BlobKind, 1, uint64(len(data)), AdmissionRaw, true})
			} else {
				n, err = p.CopyRequest(ctx, dst, src, AdmissionReadRequest, uint64(len(data)), 1, false)
			}
			p.Release()
			if n != wantWritten || !errors.Is(err, wantErr) {
				t.Fatalf("n=%d err=%v; want n=%d err=%v", n, err, wantWritten, wantErr)
			}
			if (wantWritten == 0 && writes != 0) || reads > 2 || a.Stats() != (AdmissionStats{}) {
				t.Fatalf("unexpected I/O or admission leak: reads=%d writes=%d stats=%+v", reads, writes, a.Stats())
			}
		})
	}
}

// A source failure alongside final data must survive cancellation and writer
// failures, including when gzip consumes that failure with its trailer bytes.
func TestAdmissionCopyFinalDataFailure(t *testing.T) {
	for _, mode := range []string{"request", "raw", "gzip"} {
		for _, phase := range []string{"source_error", "read_cancel", "write_error", "write_cancel"} {
			t.Run(mode+"/"+phase, func(t *testing.T) {
				a := admissionTestNew(t, nil)
				p := admissionTestAcquire(t, a, admissionTestPrincipal("issuer", mode+phase, Human))
				defer p.Release()
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				data := []byte{'x'}
				if mode != "request" {
					data = admissionTestFrame(data)
				}
				encoded := data
				if mode == "gzip" {
					var b bytes.Buffer
					g := gzip.NewWriter(&b)
					if _, err := g.Write(data); err != nil {
						t.Fatal(err)
					}
					if err := g.Close(); err != nil {
						t.Fatal(err)
					}
					encoded = b.Bytes()
				}
				sourceFailure, writeFailure := errors.New("final source failure"), errors.New("write failure")
				input := &admissionDataErrorReader{data: encoded, failAt: len(encoded) - 1, err: sourceFailure}
				src := admissionReaderFunc(func(b []byte) (int, error) {
					n, err := input.Read(b)
					if err == sourceFailure && phase == "read_cancel" {
						cancel()
					}
					return n, err
				})
				var out bytes.Buffer
				writes := 0
				dst := admissionWriterFunc(func(b []byte) (int, error) {
					writes++
					if phase == "write_cancel" {
						cancel()
					}
					if phase == "write_error" || phase == "write_cancel" {
						return 0, writeFailure
					}
					return out.Write(b)
				})
				var n uint64
				var err error
				if mode == "request" {
					n, err = p.CopyRequest(ctx, dst, src, AdmissionReadRequest, 1, 1, false)
				} else {
					compression := AdmissionRaw
					if mode == "gzip" {
						compression = AdmissionGZIP
					}
					n, err = p.CopyObject(ctx, dst, src, AdmissionObject{model.BlobKind, 1, uint64(len(encoded)), compression, true})
				}
				want := uint64(0)
				if phase == "source_error" {
					want = uint64(len(data))
				}
				if !errors.Is(err, sourceFailure) || n != want || uint64(out.Len()) != n || input.offset > len(encoded) {
					t.Fatalf("lost failure or invalid bounds: n=%d out=%d input=%d err=%v", n, out.Len(), input.offset, err)
				}
				if phase == "read_cancel" && writes != 0 {
					t.Fatalf("forwarded canceled data: writes=%d", writes)
				}
				if (phase == "write_error" || phase == "write_cancel") && !errors.Is(err, writeFailure) {
					t.Fatalf("lost writer failure: %v", err)
				}
				if (phase == "read_cancel" || phase == "write_cancel") && !errors.Is(err, context.Canceled) {
					t.Fatalf("lost cancellation: %v", err)
				}
			})
		}
	}
}

// Regression from the independent overflow-probe finding.
func TestAdmissionOverflowProbePreservesSourceFailure(t *testing.T) {
	for _, mode := range []string{"request", "raw", "gzip"} {
		for _, cancelProbe := range []bool{false, true} {
			t.Run(mode+map[bool]string{false: "/live", true: "/canceled"}[cancelProbe], func(t *testing.T) {
				data := []byte("x")
				if mode != "request" {
					data = admissionTestFrame(data)
				}
				encoded := data
				if mode == "gzip" {
					encoded = admissionTestGZIP(t, data)
				}
				declared := len(encoded)
				encoded = append(append([]byte(nil), encoded...), byte('!'))
				failure := errors.New("independent probe source failure")
				reader := &admissionDataErrorReader{data: encoded, failAt: declared, err: failure}
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				src := admissionReaderFunc(func(b []byte) (int, error) {
					n, e := reader.Read(b)
					if e == failure && cancelProbe {
						cancel()
					}
					return n, e
				})
				a := admissionTestNew(t, nil)
				p := admissionTestAcquire(t, a, admissionTestPrincipal("review", "overflow", Human))
				var dst bytes.Buffer
				var n uint64
				var err error
				if mode == "request" {
					n, err = p.CopyRequest(ctx, &dst, src, AdmissionReadRequest, uint64(declared), 1, false)
				} else {
					codec := AdmissionRaw
					if mode == "gzip" {
						codec = AdmissionGZIP
					}
					n, err = p.CopyObject(ctx, &dst, src, AdmissionObject{model.BlobKind, 1, uint64(declared), codec, true})
				}
				p.Release()
				t.Logf("n=%d out=%d source=%d/%d sourceCause=%v limit=%v error=%v", n, dst.Len(), reader.offset, declared+1, errors.Is(err, failure), errors.Is(err, ErrAdmissionLimit), err)
				if !errors.Is(err, ErrAdmissionLimit) || n != uint64(len(data)) || n != uint64(dst.Len()) || reader.offset != declared+1 || a.Stats() != (AdmissionStats{}) {
					t.Fatal("invalid overflow budgets or resource lifecycle")
				}
				if !errors.Is(err, failure) {
					t.Error("real nonEOF data-bearing probe failure lost")
				}
			})
		}
	}
}

func TestAdmissionOverflowRejectionIsSticky(t *testing.T) {
	failure := errors.New("overflow source failure")
	for i, cause := range []error{nil, io.EOF, failure} {
		t.Run([]string{"no_error", "eof", "source_error"}[i], func(t *testing.T) {
			reads := 0
			input := &admissionInput{ctx: context.Background(), src: admissionReaderFunc(func(b []byte) (int, error) {
				reads++
				b[0] = '!'
				return 1, cause
			})}
			for range 3 {
				var b [1]byte
				n, err := input.Read(b[:])
				if n != 0 || !errors.Is(err, ErrAdmissionLimit) || errors.Is(err, io.EOF) || (cause == failure && !errors.Is(err, failure)) {
					t.Fatalf("n=%d err=%v cause=%v", n, err, cause)
				}
			}
			if reads != 1 {
				t.Fatalf("repeated sentinel reads: %d", reads)
			}
		})
	}
}

func TestAdmissionVerifiedSessionBindingAndLimits(t *testing.T) {
	v, cred, proof, sessKey := sessionFixture(t)
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 2, 2, 1, 1
	})
	if bound, err := a.RequestBound(AdmissionReadRequest); err != nil || bound != 2<<20 {
		t.Fatalf("read bound: %d %v", bound, err)
	}
	if bound, err := a.RequestBound(AdmissionUploadRequest); err != nil || bound != 8<<20 {
		t.Fatalf("upload bound: %d %v", bound, err)
	}
	if _, err := a.RequestBound(99); !errors.Is(err, ErrAdmissionInvalid) {
		t.Fatalf("invalid kind bound: %v", err)
	}
	if depth, err := a.DepthBound(); err != nil || depth != 16 {
		t.Fatalf("depth bound: %d %v", depth, err)
	}

	// Reject tampered signature, wrong verifier, nil ctx, or revoked identity with zero retained state.
	badProof := *proof
	badProof.Signature = append([]byte(nil), proof.Signature...)
	badProof.Signature[0] ^= 0xff
	if p, _, err := a.AcquireSession(context.Background(), v, cred, &badProof); !errors.Is(err, ErrUnauthenticated) || p != nil {
		t.Fatalf("tampered session accepted: p=%v err=%v", p, err)
	}
	if p, _, err := a.AcquireSession(context.Background(), nil, cred, proof); !errors.Is(err, ErrUnauthenticated) || p != nil {
		t.Fatalf("nil verifier accepted: p=%v err=%v", p, err)
	}
	otherVerifier, _, _, _ := sessionFixture(t)
	vsOwned, err := otherVerifier.VerifySession(context.Background(), cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := a.AcquireWithVerifiedSession(context.Background(), v, vsOwned); !errors.Is(err, ErrUnauthenticated) || p != nil {
		t.Fatalf("foreign VerifiedSession accepted: p=%v err=%v", p, err)
	}
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("rejected sessions leaked state: %+v", got)
	}

	// Two distinct sessions for the same principal share PerPrincipal quota.
	p1, _, err := a.AcquireSession(context.Background(), v, cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	defer p1.Release()
	if got, ok := p1.VerifiedSession(); !ok || got.Claims() != proof.Claims {
		t.Fatalf("permit missing verified session: ok=%v claims=%+v", ok, got.Claims())
	}

	claims2 := proof.Claims
	claims2.Session[1] = 0x77
	proof2 := &SessionProof{Version: 1, Claims: claims2, Signature: ed25519.Sign(sessKey, sessionVector(claims2))}
	p2, _, err := a.AcquireSession(context.Background(), v, cred, proof2)
	if err != nil {
		t.Fatal(err)
	}
	defer p2.Release()

	// Third concurrent session hits PerPrincipalWaiters=1 -> queues then releases, or overflows when full.
	waitCtx, waitCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer waitCancel()
	queued := make(chan admissionAcquireResult, 1)
	go func() {
		p, _, err := a.AcquireSession(waitCtx, v, cred, proof2)
		queued <- admissionAcquireResult{p, err}
	}()
	admissionWaitQueued(t, a, 1)
	if p, _, err := a.AcquireSession(context.Background(), v, cred, proof2); !errors.Is(err, ErrAdmissionLimit) || p != nil {
		t.Fatalf("per-principal waiter limit bypassed across sessions: p=%v err=%v", p, err)
	}
	p1.Release()
	res := <-queued
	if res.err != nil || res.permit == nil {
		t.Fatalf("queued session not admitted: %+v", res)
	}
	res.permit.Release()
	p2.Release()
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("session cleanup leaked: %+v", got)
	}
}

func TestAdmissionVerifiedSessionExpiryRejectsQueuedAndOperations(t *testing.T) {
	nowUnix := int64(150)
	var mu sync.Mutex
	clock := func() (time.Time, error) {
		mu.Lock()
		defer mu.Unlock()
		return time.Unix(nowUnix, 0), nil
	}
	idKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	sessKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{99}, 32))
	idClaims := vectorClaims()
	cred := &IdentityCredential{
		Claims:    idClaims,
		Signature: ed25519.Sign(idKey, vectorTranscript(idClaims)),
	}
	resolver, err := NewIdentityResolver(
		"authority",
		map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": idKey.Public().(ed25519.PublicKey)}},
		clock,
		func(context.Context, IdentityClaims) (RevocationState, error) { return RevocationActive, nil },
	)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	h.Write(vectorTranscript(idClaims))
	h.Write(cred.Signature)
	sClaims := SessionClaims{
		AuthorityIssuer: "session-issuer",
		KeyID:           "session-key",
		Principal:       PrincipalID{"issuer-A", "opaque-secret-subject", Human},
		Audience:        "authority",
		Tenant:          "tenant",
		NotBeforeUnix:   110,
		ExpiresAtUnix:   190,
	}
	copy(sClaims.CredentialHash[:], h.Sum(nil))
	sClaims.Repository[0] = 1
	sClaims.Session[0] = 2
	proof := &SessionProof{Version: 1, Claims: sClaims, Signature: ed25519.Sign(sessKey, sessionVector(sClaims))}
	verifier, err := NewSessionVerifier(
		resolver,
		"authority",
		map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": sessKey.Public().(ed25519.PublicKey)}},
		clock,
	)
	if err != nil {
		t.Fatal(err)
	}

	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 1, 1
	})
	p, vs, err := a.AcquireSession(context.Background(), verifier, cred, proof)
	if err != nil {
		t.Fatal(err)
	}

	// Expire the session while a second call is waiting in the queue.
	waiter := make(chan admissionAcquireResult, 1)
	go func() {
		q, err := a.AcquireWithVerifiedSession(context.Background(), verifier, vs)
		waiter <- admissionAcquireResult{q, err}
	}()
	admissionWaitQueued(t, a, 1)
	mu.Lock()
	nowUnix = 190
	mu.Unlock()
	p.Release()
	res := <-waiter
	if res.permit != nil || !errors.Is(res.err, ErrUnauthenticated) {
		t.Fatalf("expired queued session admitted: %+v", res)
	}
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("expired queued session leaked slot: %+v", got)
	}

	// Reset clock, acquire permit & retained session, then expire before CopyRequest / Reserve / session.Acquire.
	mu.Lock()
	nowUnix = 150
	mu.Unlock()
	p, _, err = a.AcquireSession(context.Background(), verifier, cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	retained, err := p.RetainSession(AdmissionCost{})
	if err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	nowUnix = 190
	mu.Unlock()
	if err := p.Reserve(AdmissionCost{AdmissionWork: 1}); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired session allowed Reserve: %v", err)
	}
	src := &admissionCountReader{reader: bytes.NewReader([]byte("wire"))}
	if n, err := p.CopyRequest(context.Background(), io.Discard, src, AdmissionReadRequest, 4, 1, false); n != 0 || !errors.Is(err, ErrUnauthenticated) || src.calls != 0 {
		t.Fatalf("expired session performed CopyRequest: n=%d calls=%d err=%v", n, src.calls, err)
	}
	p.Release()
	if q, err := retained.Acquire(context.Background()); q != nil || !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("expired retained session acquired: q=%v err=%v", q, err)
	}
	retained.Release()
	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("expired session cleanup leaked: %+v", got)
	}
}

func TestAdmissionQueuedWaiterDoesNotDoubleCountVerifying(t *testing.T) {
	clock := func() (time.Time, error) { return time.Unix(150, 0), nil }
	idKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
	sessKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{99}, 32))
	mint := func(subject string, sessionByte byte) (*IdentityCredential, *SessionProof) {
		ic := IdentityClaims{
			Issuer:        "issuer-A",
			KeyID:         "key-1",
			Subject:       subject,
			Class:         Human,
			Audience:      "authority",
			NotBeforeUnix: 100,
			ExpiresAtUnix: 200,
		}
		cred := &IdentityCredential{Claims: ic, Signature: ed25519.Sign(idKey, vectorTranscript(ic))}
		h := sha256.New()
		h.Write(vectorTranscript(ic))
		h.Write(cred.Signature)
		sc := SessionClaims{
			AuthorityIssuer: "session-issuer",
			KeyID:           "session-key",
			Principal:       PrincipalID{"issuer-A", subject, Human},
			Audience:        "authority",
			Tenant:          "tenant",
			NotBeforeUnix:   110,
			ExpiresAtUnix:   190,
		}
		copy(sc.CredentialHash[:], h.Sum(nil))
		sc.Repository[0] = 1
		sc.Session[0] = sessionByte
		proof := &SessionProof{Version: 1, Claims: sc, Signature: ed25519.Sign(sessKey, sessionVector(sc))}
		return cred, proof
	}

	var verifyCalls atomic.Int64
	resolver, err := NewIdentityResolver(
		"authority",
		map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": idKey.Public().(ed25519.PublicKey)}},
		clock,
		func(context.Context, IdentityClaims) (RevocationState, error) {
			verifyCalls.Add(1)
			return RevocationActive, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewSessionVerifier(
		resolver,
		"authority",
		map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": sessKey.Public().(ed25519.PublicKey)}},
		clock,
	)
	if err != nil {
		t.Fatal(err)
	}

	// Capacity = InFlight(1) + Waiters(2) = 3.
	a := admissionTestNew(t, func(l *AdmissionLimits) {
		l.InFlight, l.PerPrincipal, l.Waiters, l.PerPrincipalWaiters = 1, 1, 2, 1
	})
	credA, proofA := mint("subj-A", 1)
	credB, proofB := mint("subj-B", 2)
	credC, proofC := mint("subj-C", 3)
	credD, proofD := mint("subj-D", 4)

	pA, _, err := a.AcquireSession(context.Background(), verifier, credA, proofA)
	if err != nil {
		t.Fatal(err)
	}

	// Queued waiter B finishes VerifySession and enters a.queue (active=1, queued=1, verifying=0).
	resB := make(chan admissionAcquireResult, 1)
	go func() {
		q, _, e := a.AcquireSession(context.Background(), verifier, credB, proofB)
		resB <- admissionAcquireResult{q, e}
	}()
	admissionWaitQueued(t, a, 1)

	// Unrelated principal C must NOT be blocked by double-counting B in both queue and verifying.
	resC := make(chan admissionAcquireResult, 1)
	go func() {
		q, _, e := a.AcquireSession(context.Background(), verifier, credC, proofC)
		resC <- admissionAcquireResult{q, e}
	}()
	admissionWaitQueued(t, a, 2)

	// Now active(1) + queued(2) = 3 == InFlight+Waiters: caller D fails ErrAdmissionLimit before VerifySession.
	beforeD := verifyCalls.Load()
	if _, _, err := a.AcquireSession(context.Background(), verifier, credD, proofD); !errors.Is(err, ErrAdmissionLimit) {
		pA.Release()
		t.Fatalf("expected ErrAdmissionLimit at full InFlight+Waiters, got %v", err)
	}
	if verifyCalls.Load() != beforeD {
		pA.Release()
		t.Fatalf("caller D bypassed concurrency bound into VerifySession: calls=%d/%d", verifyCalls.Load(), beforeD)
	}

	pA.Release()
	bOut := <-resB
	if bOut.err != nil || bOut.permit == nil {
		t.Fatalf("waiter B failed: %+v", bOut)
	}
	bOut.permit.Release()
	cOut := <-resC
	if cOut.err != nil || cOut.permit == nil {
		t.Fatalf("waiter C failed: %+v", cOut)
	}
	cOut.permit.Release()

	if got := a.Stats(); got != (AdmissionStats{}) {
		t.Fatalf("stats leaked: %+v", got)
	}
}
