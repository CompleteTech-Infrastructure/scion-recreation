//go:build darwin || linux

package blob

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"canopy.local/canopy/internal/authz"
	"canopy.local/canopy/internal/model"
)

// Deterministic fixture seed: OBJ04-stream-v1. These tests are local primitive
// checks, not storage durability, production memory, or service qualification.
func streamPermit(t *testing.T, limits authz.AdmissionLimits) *authz.AdmissionPermit {
	t.Helper()
	a, err := authz.NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	p, err := a.Acquire(context.Background(), authz.PrincipalID{Issuer: "test", Subject: "stream", Class: authz.ServiceAccount})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(p.Release)
	return p
}
func streamFrame(t *testing.T, payload []byte) (model.BlobID, []byte) {
	t.Helper()
	id, err := model.HashBlob(context.Background(), uint64(len(payload)), bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	var frame bytes.Buffer
	if err := model.EncodeBlob(context.Background(), &frame, uint64(len(payload)), bytes.NewReader(payload)); err != nil {
		t.Fatal(err)
	}
	return id, frame.Bytes()
}
func streamZip(t *testing.T, frame []byte, level int) []byte {
	t.Helper()
	var out bytes.Buffer
	z, err := gzip.NewWriterLevel(&out, level)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = z.Write(frame); err != nil {
		t.Fatal(err)
	}
	if err = z.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
func streamSpec(payload, encoded int, codec authz.AdmissionCompression) authz.AdmissionObject {
	return authz.AdmissionObject{Kind: model.BlobKind, PayloadBytes: uint64(payload), InputBytes: uint64(encoded), Compression: codec, Whole: true}
}

type streamCountReader struct {
	src            io.Reader
	calls, largest int
}

func (r *streamCountReader) Read(p []byte) (int, error) {
	r.calls++
	if len(p) > r.largest {
		r.largest = len(p)
	}
	return r.src.Read(p)
}

type streamCountWriter struct{ bytes, largest int }

func (w *streamCountWriter) Write(p []byte) (int, error) {
	w.bytes += len(p)
	if len(p) > w.largest {
		w.largest = len(p)
	}
	return len(p), nil
}

func TestBlobEnvelopeRoundTrip(t *testing.T) {
	for _, payload := range [][]byte{nil, {0, 255, 1}, bytes.Repeat([]byte("OBJ04-stream-v1"), 10000)} {
		id, frame := streamFrame(t, payload)
		for _, codec := range []authz.AdmissionCompression{authz.AdmissionRaw, authz.AdmissionGZIP} {
			encoded := frame
			if codec == authz.AdmissionGZIP {
				encoded = streamZip(t, frame, gzip.HuffmanOnly)
			}
			in := &streamCountReader{src: bytes.NewReader(encoded)}
			var got bytes.Buffer
			n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), &got, in, id, streamSpec(len(payload), len(encoded), codec))
			if err != nil || n != uint64(len(payload)) || !bytes.Equal(got.Bytes(), frame) {
				t.Fatalf("round trip: %d %v", n, err)
			}
			if in.largest > 32768 {
				t.Fatal("unbounded input read", in.largest)
			}
		}
	}
}

func TestBlobEnvelopeRejectsMalformed(t *testing.T) {
	payload := bytes.Repeat([]byte("validation-fixture"), 200)
	id, frame := streamFrame(t, payload)
	for _, name := range []string{"digest", "magic", "version", "kind", "length", "truncated", "trailing", "gzipCRC", "gzipTruncated", "gzipMembers", "gzipTrailing", "unknown", "oversizedExpansion"} {
		t.Run(name, func(t *testing.T) {
			encoded := append([]byte(nil), frame...)
			spec := streamSpec(len(payload), len(encoded), authz.AdmissionRaw)
			switch name {
			case "digest":
				encoded[len(encoded)-1] ^= 1
			case "magic":
				encoded[0] ^= 1
			case "version":
				encoded[12] = 2
			case "kind":
				encoded[13] = byte(model.ChangesetKind)
			case "length":
				binary.BigEndian.PutUint64(encoded[14:22], uint64(len(payload)-1))
			case "truncated":
				encoded = encoded[:len(encoded)-1]
			case "trailing":
				encoded = append(encoded, 0)
			case "unknown":
				spec.Compression = 99
			default:
				encoded = streamZip(t, frame, gzip.HuffmanOnly)
				spec.Compression = authz.AdmissionGZIP
				switch name {
				case "gzipCRC":
					encoded[len(encoded)-8] ^= 1
				case "gzipTruncated":
					encoded = encoded[:len(encoded)-3]
				case "gzipMembers":
					encoded = append(encoded, encoded...)
				case "gzipTrailing":
					encoded = append(encoded, 1)
				case "oversizedExpansion":
					spec.PayloadBytes = 16
				}
				spec.InputBytes = uint64(len(encoded))
			}
			var staging bytes.Buffer
			n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), &staging, bytes.NewReader(encoded), id, spec)
			if err == nil || n != 0 {
				t.Fatalf("accepted malformed %s: %d %v", name, n, err)
			}
			if name == "unknown" && !errors.Is(err, authz.ErrAdmissionInvalid) {
				t.Fatal("wrong unknown-codec error", err)
			}
			if name == "oversizedExpansion" && !errors.Is(err, authz.ErrAdmissionLimit) {
				t.Fatal("wrong expansion-limit error", err)
			}
			// staging may contain bytes; they are never accepted on an error.
		})
	}
}

func TestBlobEnvelopeAdmissionBeforeInput(t *testing.T) {
	id, frame := streamFrame(t, bytes.Repeat([]byte{0}, 1<<20))
	bomb := streamZip(t, frame, gzip.BestCompression)
	for _, name := range []string{"bomb", "frameCap", "encodedCap", "unknown", "stagingCap", "released"} {
		t.Run(name, func(t *testing.T) {
			limits := authz.DefaultAdmissionLimits()
			encoded := frame
			spec := streamSpec(len(frame)-22, len(frame), authz.AdmissionRaw)
			switch name {
			case "bomb":
				encoded = bomb
				spec.InputBytes = uint64(len(bomb))
				spec.Compression = authz.AdmissionGZIP
			case "frameCap":
				limits.Bounds[authz.AdmissionWholeFrameBytes] = 32
			case "encodedCap":
				limits.Bounds[authz.AdmissionWholeEncodedBytes] = 32
			case "unknown":
				spec.Compression = 99
			case "stagingCap":
				limits.Bounds[authz.AdmissionStagingBytes] = 32
			}
			p := streamPermit(t, limits)
			if name == "released" {
				p.Release()
			}
			in := &streamCountReader{src: bytes.NewReader(encoded)}
			n, err := DecodeBlobEnvelope(context.Background(), p, io.Discard, in, id, spec)
			if err == nil || n != 0 || in.calls != 0 {
				t.Fatalf("admission consumed input: %d %v calls=%d", n, err, in.calls)
			}
			want := authz.ErrAdmissionLimit
			if name == "unknown" {
				want = authz.ErrAdmissionInvalid
			}
			if name == "released" {
				want = authz.ErrAdmissionReleased
			}
			if !errors.Is(err, want) {
				t.Fatalf("wrong admission error: got %v want %v", err, want)
			}
		})
	}
}

type streamFailWriter struct{ err error }

func (w streamFailWriter) Write([]byte) (int, error) { return 0, w.err }
func TestBlobEnvelopeCancellationAndWriterFailure(t *testing.T) {
	id, frame := streamFrame(t, []byte("failure"))
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	n, err := DecodeBlobEnvelope(ctx, streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(frame), id, streamSpec(7, len(frame), authz.AdmissionRaw))
	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal(n, err)
	}
	cause := errors.New("staging failed")
	n, err = DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), streamFailWriter{cause}, bytes.NewReader(frame), id, streamSpec(7, len(frame), authz.AdmissionRaw))
	if n != 0 || !errors.Is(err, cause) {
		t.Fatal(n, err)
	}
}

func TestBlobEnvelopeBoundedTransferBuffers(t *testing.T) {
	// This checks transfer sizes, not a measured process-memory bound. Source
	// fixture allocation is test-only; production state holds no frame buffer.
	id, frame := streamFrame(t, bytes.Repeat([]byte("bounded"), 1<<18))
	in := &streamCountReader{src: bytes.NewReader(frame)}
	out := &streamCountWriter{}
	n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), out, in, id, streamSpec(len(frame)-22, len(frame), authz.AdmissionRaw))
	if err != nil || n != uint64(len(frame)-22) || out.bytes != len(frame) {
		t.Fatal(n, err)
	}
	if in.largest > 32768 || out.largest > 32768 {
		t.Fatal("unbounded transfer", in.largest, out.largest)
	}
}

// Chunk sizes are deterministic and force the canonical header to span writes.
// Every reader still obeys the caller's requested buffer length.
type streamFragmentReader struct {
	src    io.Reader
	sizes  []int
	calls  int
	cancel context.CancelFunc
}

func (r *streamFragmentReader) Read(p []byte) (int, error) {
	size := r.sizes[r.calls%len(r.sizes)]
	r.calls++
	if len(p) > size {
		p = p[:size]
	}
	n, err := r.src.Read(p)
	if r.cancel != nil && r.calls == 2 {
		r.cancel()
	}
	return n, err
}
func TestBlobEnvelopeFragmentedHeader(t *testing.T) {
	payload := []byte("fragmented header and payload")
	id, frame := streamFrame(t, payload)
	for _, sizes := range [][]int{{1}, {3, 1, 7, 2, 4}} {
		t.Run(fmt.Sprint(sizes), func(t *testing.T) {
			for _, corrupt := range []bool{false, true} {
				input := append([]byte(nil), frame...)
				if corrupt {
					input[12] = 2
				}
				in := &streamFragmentReader{src: bytes.NewReader(input), sizes: sizes}
				var staging bytes.Buffer
				n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), &staging, in, id, streamSpec(len(payload), len(input), authz.AdmissionRaw))
				if corrupt {
					if n != 0 || !errors.Is(err, ErrCorruptData) {
						t.Fatalf("fragmented invalid header: %d %v", n, err)
					}
				} else if err != nil || n != uint64(len(payload)) || !bytes.Equal(staging.Bytes(), frame) {
					t.Fatalf("fragmented valid frame: %d %v", n, err)
				}
				if in.calls < 4 {
					t.Fatal("header was not fragmented", in.calls)
				}
			}
		})
	}
}

type streamBoundaryWriter struct {
	mode    string
	cause   error
	staging bytes.Buffer
}

func (w *streamBoundaryWriter) Write(p []byte) (int, error) {
	switch w.mode {
	case "negative":
		return -1, nil
	case "oversized":
		return len(p) + 1, nil
	case "short":
		return w.staging.Write(p[:len(p)/2])
	case "partialError":
		n, _ := w.staging.Write(p[:len(p)/2])
		return n, w.cause
	case "fullError":
		n, _ := w.staging.Write(p)
		return n, w.cause
	default:
		return 0, errors.New("invalid writer fixture")
	}
}
func TestBlobEnvelopeWriterBoundaries(t *testing.T) {
	id, frame := streamFrame(t, []byte("writer boundary payload"))
	cause := errors.New("partial staging failure")
	for _, mode := range []string{"negative", "oversized", "short", "partialError", "fullError"} {
		t.Run(mode, func(t *testing.T) {
			out := &streamBoundaryWriter{mode: mode, cause: cause}
			n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), out, bytes.NewReader(frame), id, streamSpec(len(frame)-22, len(frame), authz.AdmissionRaw))
			want := error(authz.ErrAdmissionInvalid)
			if mode == "short" {
				want = io.ErrShortWrite
			}
			if mode == "partialError" || mode == "fullError" {
				want = cause
			}
			if n != 0 || !errors.Is(err, want) {
				t.Fatalf("writer boundary %s: %d %v want %v", mode, n, err, want)
			}
			if (mode == "short" || mode == "partialError" || mode == "fullError") && out.staging.Len() == 0 {
				t.Fatal("fixture did not write staging bytes")
			}
		})
	}
}
func TestBlobEnvelopeMidstreamCancellation(t *testing.T) {
	id, frame := streamFrame(t, []byte("midstream cancellation payload"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	in := &streamFragmentReader{src: bytes.NewReader(frame), sizes: []int{7}, cancel: cancel}
	var staging bytes.Buffer
	n, err := DecodeBlobEnvelope(ctx, streamPermit(t, authz.DefaultAdmissionLimits()), &staging, in, id, streamSpec(len(frame)-22, len(frame), authz.AdmissionRaw))
	if n != 0 || !errors.Is(err, context.Canceled) {
		t.Fatal(n, err)
	}
	if in.calls != 2 || staging.Len() != 7 {
		t.Fatalf("wrong cancellation boundary: reads=%d staged=%d", in.calls, staging.Len())
	}
}

func TestBlobEnvelopeCompressionDoesNotChangeIdentity(t *testing.T) {
	payload := make([]byte, 512)
	for i := range payload {
		payload[i] = byte(i)
	}
	id, frame := streamFrame(t, payload)
	first := streamZip(t, frame, gzip.HuffmanOnly)
	second := streamZip(t, frame, gzip.BestCompression)
	if bytes.Equal(first, second) {
		t.Fatal("fixture must use distinct gzip encodings")
	}
	for _, encoded := range [][]byte{first, second} {
		var staging bytes.Buffer
		n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), &staging, bytes.NewReader(encoded), id, streamSpec(len(payload), len(encoded), authz.AdmissionGZIP))
		if err != nil || n != uint64(len(payload)) || !bytes.Equal(staging.Bytes(), frame) {
			t.Fatalf("encoding changed identity: %d %v", n, err)
		}
	}
}

// Return one byte AND an error at the first deflate byte (after the default
// ten-byte gzip header). Even if the remaining bytes could decode successfully,
// the upstream error must prevent acceptance. This exercises IAM-10's inherited
// ReadByte adapter as used by the wrapper, rather than changing that adapter.
type streamDataErrorReader struct {
	data     []byte
	offset   int
	injected bool
	cause    error
}

func (r *streamDataErrorReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.offset == len(r.data) {
		return 0, io.EOF
	}
	if r.offset < 10 && len(p) > 10-r.offset {
		p = p[:10-r.offset]
	}
	if r.offset == 10 && !r.injected {
		p[0] = r.data[r.offset]
		r.offset++
		r.injected = true
		return 1, r.cause
	}
	n := copy(p, r.data[r.offset:])
	r.offset += n
	return n, nil
}
func TestBlobEnvelopeGZIPDataPlusError(t *testing.T) {
	payload := []byte("gzip data plus error must invalidate the complete frame")
	id, frame := streamFrame(t, payload)
	encoded := streamZip(t, frame, gzip.HuffmanOnly)
	cause := errors.New("compressed source failed with data")
	in := &streamDataErrorReader{data: encoded, cause: cause}
	n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, in, id, streamSpec(len(payload), len(encoded), authz.AdmissionGZIP))
	if !in.injected {
		t.Fatal("data-plus-error boundary not reached")
	}
	if n != 0 || !errors.Is(err, cause) {
		t.Fatalf("accepted source error: %d %v", n, err)
	}
}

func TestBlobEnvelopeInvalidArgumentsAndOversizedPayload(t *testing.T) {
	id, frame := streamFrame(t, []byte("valid"))
	p := streamPermit(t, authz.DefaultAdmissionLimits())
	spec := streamSpec(5, len(frame), authz.AdmissionRaw)

	if n, err := DecodeBlobEnvelope(nil, p, io.Discard, bytes.NewReader(frame), id, spec); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil ctx: %d %v", n, err)
	}
	if n, err := DecodeBlobEnvelope(context.Background(), nil, io.Discard, bytes.NewReader(frame), id, spec); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil permit: %d %v", n, err)
	}
	if n, err := DecodeBlobEnvelope(context.Background(), p, nil, bytes.NewReader(frame), id, spec); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil dst: %d %v", n, err)
	}
	if n, err := DecodeBlobEnvelope(context.Background(), p, io.Discard, nil, id, spec); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil src: %d %v", n, err)
	}
	if n, err := DecodeBlobEnvelope(context.Background(), p, io.Discard, bytes.NewReader(frame), model.BlobID{}, spec); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("zero id: %d %v", n, err)
	}
	badKind := spec
	badKind.Kind = model.ChangesetKind
	if n, err := DecodeBlobEnvelope(context.Background(), p, io.Discard, bytes.NewReader(frame), id, badKind); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("non-blob kind: %d %v", n, err)
	}
	nonWhole := spec
	nonWhole.Whole = false
	if n, err := DecodeBlobEnvelope(context.Background(), p, io.Discard, bytes.NewReader(frame), id, nonWhole); n != 0 || !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("non-whole spec: %d %v", n, err)
	}

	in := &streamCountReader{src: bytes.NewReader(frame)}
	over := streamSpec(int(model.MaxBlobPayload)+1, len(frame), authz.AdmissionRaw)
	over.PayloadBytes = model.MaxBlobPayload + 1
	if n, err := DecodeBlobEnvelope(context.Background(), p, io.Discard, in, id, over); n != 0 || !errors.Is(err, ErrResourceExhausted) || in.calls != 0 {
		t.Fatalf("over MaxBlobPayload: %d %v calls=%d", n, err, in.calls)
	}
}

func TestBlobEnvelopeRejectsSpecWithoutLeakingStaging(t *testing.T) {
	payload := bytes.Repeat([]byte("staging-isolation-"), 32)
	id, frame := streamFrame(t, payload)
	encoded := streamZip(t, frame, gzip.HuffmanOnly)

	limits := authz.DefaultAdmissionLimits()
	// Tight staging ceiling: exactly one valid frame fits; any leaked pre-check
	// staging reservation would break the final valid transfer.
	limits.Bounds[authz.AdmissionStagingBytes] = uint64(len(frame))
	adm, err := authz.NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	p, err := adm.Acquire(context.Background(), authz.PrincipalID{Issuer: "test", Subject: "staging-check", Class: authz.ServiceAccount})
	if err != nil {
		t.Fatal(err)
	}
	sess, err := p.RetainSession(authz.AdmissionCost{})
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Release()
	p.Release()

	// Reuse ONE unreleased permit across all rejected spec calls AND the final valid transfer
	// so any leaked per-request or per-principal AdmissionStagingBytes reservation fails the test.
	req, err := sess.Acquire(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer req.Release()

	for _, tc := range []struct {
		name string
		spec authz.AdmissionObject
		want error
	}{
		{"unknownCodecOverStaging", streamSpec(len(payload)+1000, len(encoded), 99), authz.ErrAdmissionInvalid},
		{"rawInputMismatch", streamSpec(len(payload), len(frame)-1, authz.AdmissionRaw), authz.ErrAdmissionInvalid},
		{"gzipZeroInput", streamSpec(len(payload), 0, authz.AdmissionGZIP), authz.ErrAdmissionLimit},
		{"gzipRatioBomb", streamSpec(1<<20, 1024, authz.AdmissionGZIP), authz.ErrAdmissionLimit},
		{"overWholeFrameCap", streamSpec(64<<20+1, 1<<20, authz.AdmissionGZIP), authz.ErrAdmissionLimit},
		{"overWholeEncodedCap", streamSpec(len(payload), 68<<20+1, authz.AdmissionGZIP), authz.ErrAdmissionLimit},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := &streamCountReader{src: bytes.NewReader(encoded)}
			n, err := DecodeBlobEnvelope(context.Background(), req, io.Discard, in, id, tc.spec)
			if n != 0 || !errors.Is(err, tc.want) || in.calls != 0 {
				t.Fatalf("got n=%d err=%v want=%v calls=%d", n, err, tc.want, in.calls)
			}
		})
	}

	// Same unreleased permit still retains its full staging allowance for a valid GZIP envelope.
	var got bytes.Buffer
	n, err := DecodeBlobEnvelope(context.Background(), req, &got, bytes.NewReader(encoded), id, streamSpec(len(payload), len(encoded), authz.AdmissionGZIP))
	if err != nil || n != uint64(len(payload)) || !bytes.Equal(got.Bytes(), frame) {
		t.Fatalf("valid transfer after rejected specs failed: n=%d err=%v", n, err)
	}
}

func gzipExactRatioFixture(t *testing.T, ratio int, level int) (model.BlobID, []byte, []byte, []byte) {
	t.Helper()
	// Start tailLen large enough for gzip header/footer overhead (~45 bytes) to
	// match ceil(frame/ratio), then step tailLen by ratio bytes (increasing minIn by 1
	// per step while compressed size grows ~1 byte per ~1032 'A's).
	for prefixLen := 20; prefixLen <= 28; prefixLen++ {
		prefix := make([]byte, prefixLen)
		var x uint64 = 0x517cc1b727220a95 ^ uint64(prefixLen*ratio)
		for i := range prefix {
			x ^= x >> 12
			x ^= x << 25
			x ^= x >> 27
			prefix[i] = byte(x * 0x2545f4914f6cdd1d)
		}
		probe := append(append([]byte(nil), prefix...), bytes.Repeat([]byte{'A'}, 40*ratio)...)
		_, probeFrame := streamFrame(t, probe)
		estZip := len(streamZip(t, probeFrame, level))
		targetFrame := estZip * ratio
		startTail := targetFrame - 22 - prefixLen - 8*ratio
		if startTail < 0 {
			startTail = 0
		}
		for step := 0; step < 32; step++ {
			payload := make([]byte, prefixLen+startTail+step*ratio)
			copy(payload, prefix)
			for i := prefixLen; i < len(payload); i++ {
				payload[i] = 'A'
			}
			id, frame := streamFrame(t, payload)
			gz := streamZip(t, frame, level)
			minIn := (len(frame) + ratio - 1) / ratio
			if len(gz) == minIn {
				return id, payload, frame, gz
			}
		}
	}
	t.Fatalf("failed to construct exact %d:1 gzip boundary fixture", ratio)
	return model.BlobID{}, nil, nil, nil
}

func TestBlobEnvelopeCompressionRatioAndActualMismatchBounds(t *testing.T) {
	// Real >64:1 decompression bomb fails preflight before any input read.
	repPayload := bytes.Repeat([]byte("A"), 8192)
	id, repFrame := streamFrame(t, repPayload)
	repGzip := streamZip(t, repFrame, gzip.BestCompression)
	minInput := (len(repFrame) + 63) / 64 // 8214 -> ceil(8214/64) = 129
	if len(repGzip) >= minInput {
		t.Fatalf("fixture did not compress past 64:1: frame=%d gzip=%d minInput=%d", len(repFrame), len(repGzip), minInput)
	}
	bombIn := &streamCountReader{src: bytes.NewReader(repGzip)}
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bombIn, id, streamSpec(len(repPayload), len(repGzip), authz.AdmissionGZIP)); n != 0 || !errors.Is(err, authz.ErrAdmissionLimit) || bombIn.calls != 0 {
		t.Fatalf("real 64:1 bomb not rejected cleanly: n=%d err=%v calls=%d", n, err, bombIn.calls)
	}

	// Exact 64:1 boundary accept (InputBytes == ceil(frame/64)) vs reject (minInput - 1).
	exactID, exactPayload, exactFrame, exactGzip := gzipExactRatioFixture(t, 64, gzip.BestCompression)
	var exactOut bytes.Buffer
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), &exactOut, bytes.NewReader(exactGzip), exactID, streamSpec(len(exactPayload), len(exactGzip), authz.AdmissionGZIP)); err != nil || n != uint64(len(exactPayload)) || !bytes.Equal(exactOut.Bytes(), exactFrame) {
		t.Fatalf("exact 64:1 boundary accept failed: n=%d err=%v", n, err)
	}
	under64In := &streamCountReader{src: bytes.NewReader(exactGzip)}
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, under64In, exactID, streamSpec(len(exactPayload)+64, len(exactGzip), authz.AdmissionGZIP)); n != 0 || !errors.Is(err, authz.ErrAdmissionLimit) || under64In.calls != 0 {
		t.Fatalf("exact 64:1-1 boundary not rejected pre-read: n=%d err=%v calls=%d", n, err, under64In.calls)
	}

	// Custom tighter AdmissionExpansionRatio (8:1) exact boundary accept vs reject (7:1).
	tightID, tightPayload, tightFrame, tightGzip := gzipExactRatioFixture(t, 8, gzip.BestCompression)
	tightLimits := authz.DefaultAdmissionLimits()
	tightLimits.Bounds[authz.AdmissionExpansionRatio] = 8
	var tightOut bytes.Buffer
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, tightLimits), &tightOut, bytes.NewReader(tightGzip), tightID, streamSpec(len(tightPayload), len(tightGzip), authz.AdmissionGZIP)); err != nil || n != uint64(len(tightPayload)) || !bytes.Equal(tightOut.Bytes(), tightFrame) {
		t.Fatalf("exact custom 8:1 boundary accept failed: n=%d err=%v", n, err)
	}
	tighterLimits := authz.DefaultAdmissionLimits()
	tighterLimits.Bounds[authz.AdmissionExpansionRatio] = 7
	tighterIn := &streamCountReader{src: bytes.NewReader(tightGzip)}
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, tighterLimits), io.Discard, tighterIn, tightID, streamSpec(len(tightPayload), len(tightGzip), authz.AdmissionGZIP)); n != 0 || !errors.Is(err, authz.ErrAdmissionLimit) || tighterIn.calls != 0 {
		t.Fatalf("custom 7:1 ratio exceeded was not rejected pre-read: n=%d err=%v calls=%d", n, err, tighterIn.calls)
	}

	// Forged-valid-header GZIP bomb: passes preflight ratio AND has a valid 22-byte
	// canonical header matching spec.PayloadBytes, then decompresses past frame limit.
	forgedDeclared := make([]byte, 128)
	forgedID, forgedValidFrame := streamFrame(t, forgedDeclared)
	forgedStreamBytes := append(append([]byte(nil), forgedValidFrame...), bytes.Repeat([]byte("Z"), 512)...)
	forgedZip := streamZip(t, forgedStreamBytes, gzip.BestCompression)
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(forgedZip), forgedID, streamSpec(len(forgedDeclared), len(forgedZip), authz.AdmissionGZIP)); n != 0 || !errors.Is(err, authz.ErrAdmissionLimit) {
		t.Fatalf("forged valid-header expansion past frame accepted: n=%d err=%v", n, err)
	}

	// Dishonest compressed length (shorter/longer than actual gzip stream),
	// dishonest declared payload length, and corrupt RFC 1952 header ID2 / CM bytes.
	shortSpec := streamSpec(len(exactPayload), len(exactGzip)+1, authz.AdmissionGZIP)
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(exactGzip), exactID, shortSpec); n != 0 || !errors.Is(err, authz.ErrAdmissionInvalid) {
		t.Fatalf("short compressed stream vs InputBytes: n=%d err=%v", n, err)
	}
	longSpec := streamSpec(len(exactPayload), len(exactGzip)-1, authz.AdmissionGZIP)
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(exactGzip), exactID, longSpec); n != 0 || !errors.Is(err, authz.ErrAdmissionLimit) {
		t.Fatalf("long compressed stream vs InputBytes: n=%d err=%v", n, err)
	}
	overDeclared := streamSpec(len(exactPayload)+10, len(exactGzip), authz.AdmissionGZIP)
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(exactGzip), exactID, overDeclared); n != 0 || err == nil {
		t.Fatalf("under-expanded gzip stream accepted: n=%d err=%v", n, err)
	}
	badID2 := append([]byte(nil), exactGzip...)
	badID2[1] = 0x00 // invalid RFC 1952 ID2 magic byte (expected 0x8b)
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(badID2), exactID, streamSpec(len(exactPayload), len(badID2), authz.AdmissionGZIP)); n != 0 || err == nil {
		t.Fatalf("corrupt gzip ID2 magic accepted: n=%d err=%v", n, err)
	}
	badCM := append([]byte(nil), exactGzip...)
	badCM[2] = 0x00 // invalid RFC 1952 CM compression method byte (expected 0x08)
	if n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(badCM), exactID, streamSpec(len(exactPayload), len(badCM), authz.AdmissionGZIP)); n != 0 || err == nil {
		t.Fatalf("corrupt gzip CM byte accepted: n=%d err=%v", n, err)
	}
}

func TestBlobEnvelopeBoundedCompressedMemory(t *testing.T) {
	// Stream a multi-MiB pseudo-random GZIP envelope and verify both bounded chunk
	// transfer sizes (<=32 KiB) and O(1) heap growth independent of payload size.
	const payloadSize = 4 << 20
	payload := make([]byte, payloadSize)
	var x uint64 = 0x9e3779b97f4a7c15
	for i := 0; i+8 <= len(payload); i += 8 {
		x ^= x >> 12
		x ^= x << 25
		x ^= x >> 27
		binary.LittleEndian.PutUint64(payload[i:i+8], x*0x2545f4914f6cdd1d)
	}
	id, frame := streamFrame(t, payload)
	encoded := streamZip(t, frame, gzip.HuffmanOnly)

	// Warm up one small decode so one-time runtime/package init does not skew delta.
	wID, wFrame := streamFrame(t, []byte("warmup"))
	wZip := streamZip(t, wFrame, gzip.HuffmanOnly)
	if _, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), io.Discard, bytes.NewReader(wZip), wID, streamSpec(6, len(wZip), authz.AdmissionGZIP)); err != nil {
		t.Fatal(err)
	}

	in := &streamCountReader{src: bytes.NewReader(encoded)}
	out := &streamCountWriter{}
	p := streamPermit(t, authz.DefaultAdmissionLimits())
	spec := streamSpec(len(payload), len(encoded), authz.AdmissionGZIP)

	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	n, err := DecodeBlobEnvelope(context.Background(), p, out, in, id, spec)
	runtime.ReadMemStats(&after)

	if err != nil || n != uint64(len(payload)) || out.bytes != len(frame) {
		t.Fatalf("large compressed stream failed: n=%d err=%v out=%d", n, err, out.bytes)
	}
	if in.largest > 32768 || out.largest > 32768 {
		t.Fatalf("unbounded compressed transfer buffers: in=%d out=%d", in.largest, out.largest)
	}
	allocDelta := after.TotalAlloc - before.TotalAlloc
	if allocDelta >= 512<<10 {
		t.Fatalf("excessive heap allocation for 4 MiB compressed stream: %d bytes", allocDelta)
	}
}

func TestBlobEnvelopeVerifiedSessionExpiryAndRelease(t *testing.T) {
	idKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32))
	sessKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, 32))
	var nowMu sync.Mutex
	nowUnix := int64(150)
	clock := func() (time.Time, error) {
		nowMu.Lock()
		defer nowMu.Unlock()
		return time.Unix(nowUnix, 0), nil
	}
	resolver, err := authz.NewIdentityResolver(
		"authority",
		map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": idKey.Public().(ed25519.PublicKey)}},
		clock,
		func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
			return authz.RevocationActive, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(
		resolver,
		"authority",
		map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": sessKey.Public().(ed25519.PublicKey)}},
		clock,
	)
	if err != nil {
		t.Fatal(err)
	}

	ic := authz.IdentityClaims{
		Issuer:        "issuer-A",
		KeyID:         "key-1",
		Subject:       "obj04-user",
		Class:         authz.Human,
		Audience:      "authority",
		NotBeforeUnix: 100,
		ExpiresAtUnix: 200,
	}
	idTranscript := []byte("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{ic.Issuer, ic.KeyID, ic.Subject, string(ic.Class), ic.Audience} {
		idTranscript = binary.BigEndian.AppendUint32(idTranscript, uint32(len(s)))
		idTranscript = append(idTranscript, s...)
	}
	idTranscript = binary.BigEndian.AppendUint64(idTranscript, uint64(ic.NotBeforeUnix))
	idTranscript = binary.BigEndian.AppendUint64(idTranscript, uint64(ic.ExpiresAtUnix))
	cred := &authz.IdentityCredential{Claims: ic, Signature: ed25519.Sign(idKey, idTranscript)}
	credHash, err := authz.IdentityCredentialHash(cred)
	if err != nil {
		t.Fatal(err)
	}
	sc := authz.SessionClaims{
		AuthorityIssuer: "session-issuer",
		KeyID:           "session-key",
		Principal:       authz.PrincipalID{Issuer: "issuer-A", Subject: "obj04-user", Class: authz.Human},
		Audience:        "authority",
		Tenant:          "tenant",
		CredentialHash:  credHash,
		NotBeforeUnix:   110,
		ExpiresAtUnix:   190,
	}
	sc.Repository[0] = 1
	sc.Session[0] = 2
	st, err := authz.SessionTranscript(sc)
	if err != nil {
		t.Fatal(err)
	}
	proof := &authz.SessionProof{Version: 1, Claims: sc, Signature: ed25519.Sign(sessKey, st)}

	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("session-bound-blob-"), 4)
	id, frame := streamFrame(t, payload)
	encoded := streamZip(t, frame, gzip.HuffmanOnly)
	spec := streamSpec(len(payload), len(encoded), authz.AdmissionGZIP)

	// Valid session decodes and verifies.
	p, _, err := adm.AcquireSession(context.Background(), verifier, cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	var dst bytes.Buffer
	n, err := DecodeBlobEnvelope(context.Background(), p, &dst, bytes.NewReader(encoded), id, spec)
	p.Release()
	if err != nil || n != uint64(len(payload)) || !bytes.Equal(dst.Bytes(), frame) {
		t.Fatalf("valid session decode failed: n=%d err=%v", n, err)
	}

	// Session expiring mid-stream must fail before acceptance.
	pExp, _, err := adm.AcquireSession(context.Background(), verifier, cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	defer pExp.Release()
	expReader := &streamHookReader{
		src: bytes.NewReader(encoded),
		onRead: func(call int) {
			if call == 1 {
				nowMu.Lock()
				nowUnix = 191
				nowMu.Unlock()
			}
		},
	}
	if n, err := DecodeBlobEnvelope(context.Background(), pExp, io.Discard, expReader, id, spec); n != 0 || !errors.Is(err, authz.ErrUnauthenticated) {
		t.Fatalf("mid-stream expired session accepted: n=%d err=%v", n, err)
	}

	// Expired before start does not read input — including when paired with invalid/bomb/oversized specs.
	for _, tc := range []struct {
		name string
		spec authz.AdmissionObject
	}{
		{"validSpec", spec},
		{"unknownCodec", streamSpec(len(payload), len(encoded), 99)},
		{"bombSpec", streamSpec(1<<20, 1024, authz.AdmissionGZIP)},
		{"oversizedPayload", authz.AdmissionObject{Kind: model.BlobKind, PayloadBytes: model.MaxBlobPayload + 1, InputBytes: 1, Compression: authz.AdmissionRaw, Whole: true}},
	} {
		preIn := &streamCountReader{src: bytes.NewReader(encoded)}
		if n, err := DecodeBlobEnvelope(context.Background(), pExp, io.Discard, preIn, id, tc.spec); n != 0 || !errors.Is(err, authz.ErrUnauthenticated) || preIn.calls != 0 {
			t.Fatalf("pre-expired session %s wrong precedence: n=%d err=%v calls=%d", tc.name, n, err, preIn.calls)
		}
	}

	// Released permit and zero-value permit fail closed with ErrAdmissionReleased even with invalid/bomb specs.
	zeroPermit := &authz.AdmissionPermit{}
	releasedPermit := streamPermit(t, authz.DefaultAdmissionLimits())
	releasedPermit.Release()
	for _, permitCase := range []struct {
		name   string
		permit *authz.AdmissionPermit
	}{
		{"zeroPermit", zeroPermit},
		{"releasedPermit", releasedPermit},
	} {
		for _, badSpec := range []authz.AdmissionObject{
			streamSpec(len(payload), len(encoded), 99),
			streamSpec(1<<20, 1024, authz.AdmissionGZIP),
			{Kind: model.BlobKind, PayloadBytes: model.MaxBlobPayload + 1, InputBytes: 1, Compression: authz.AdmissionRaw, Whole: true},
		} {
			in := &streamCountReader{src: bytes.NewReader(encoded)}
			if n, err := DecodeBlobEnvelope(context.Background(), permitCase.permit, io.Discard, in, id, badSpec); n != 0 || !errors.Is(err, authz.ErrAdmissionReleased) || in.calls != 0 {
				t.Fatalf("%s wrong precedence: n=%d err=%v calls=%d", permitCase.name, n, err, in.calls)
			}
		}
	}

	// Permit released mid-stream (at active time) must fail closed before acceptance.
	nowMu.Lock()
	nowUnix = 150
	nowMu.Unlock()
	pRel, _, err := adm.AcquireSession(context.Background(), verifier, cred, proof)
	if err != nil {
		t.Fatal(err)
	}
	relReader := &streamHookReader{
		src: bytes.NewReader(encoded),
		onRead: func(call int) {
			if call == 1 {
				pRel.Release()
			}
		},
	}
	if n, err := DecodeBlobEnvelope(context.Background(), pRel, io.Discard, relReader, id, spec); n != 0 || !errors.Is(err, authz.ErrAdmissionReleased) {
		t.Fatalf("mid-stream released permit accepted: n=%d err=%v", n, err)
	}
}

type streamHookReader struct {
	src    io.Reader
	calls  int
	onRead func(int)
}

func (r *streamHookReader) Read(p []byte) (int, error) {
	r.calls++
	n, err := r.src.Read(p)
	if r.onRead != nil {
		r.onRead(r.calls)
	}
	return n, err
}

func TestBlobEnvelopeStagedFilesystemRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte("durable-staged-roundtrip-"), 128)
	id, frame := streamFrame(t, payload)
	encoded := streamZip(t, frame, gzip.HuffmanOnly)

	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	fs, err := OpenFilesystem(dir, Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 2, RecoveryBatch: 16})
	if err != nil {
		t.Fatal(err)
	}
	defer fs.Close()
	if done, err := fs.RecoverTemps(context.Background()); err != nil || !done {
		t.Fatalf("RecoverTemps: done=%v err=%v", done, err)
	}

	stagePath := filepath.Join(t.TempDir(), "staged-frame.tmp")
	f, err := os.OpenFile(stagePath, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	n, err := DecodeBlobEnvelope(context.Background(), streamPermit(t, authz.DefaultAdmissionLimits()), f, bytes.NewReader(encoded), id, streamSpec(len(payload), len(encoded), authz.AdmissionGZIP))
	if err != nil || n != uint64(len(payload)) {
		t.Fatalf("DecodeBlobEnvelope to staged file: n=%d err=%v", n, err)
	}
	if _, err := f.Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	res, err := fs.Put(context.Background(), id, n, f)
	if err != nil || res.ID != id || res.PayloadBytes != n {
		t.Fatalf("Filesystem.Put: res=%+v err=%v", res, err)
	}
	rc, err := fs.OpenCanonical(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(got, frame) {
		t.Fatalf("OpenCanonical mismatch: len=%d err=%v", len(got), err)
	}
}
