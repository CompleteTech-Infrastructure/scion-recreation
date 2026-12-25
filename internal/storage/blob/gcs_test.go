//go:build darwin || linux

package blob

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"canopy.local/canopy/internal/model"
)

type storedGCSObject struct {
	bucket      string
	name        string
	generation  uint64
	contentType string
	data        []byte
	crc32c      string
	md5Hash     string
	metadata    map[string]string
}

type fakeGCSServer struct {
	t           *testing.T
	mu          sync.Mutex
	buckets     map[string]bool
	objects     map[string]*storedGCSObject // key: bucket + "/" + name
	nextGen     uint64
	wantToken   string
	requests    []string
	onRequest   func(req *http.Request, attempt int) (handled bool, status int, headers map[string]string, body []byte)
	commitOn503 atomic.Bool
}

func newFakeGCSServer(t *testing.T, bucket, token string) (*fakeGCSServer, *httptest.Server) {
	t.Helper()
	f := &fakeGCSServer{
		t:         t,
		buckets:   map[string]bool{bucket: true},
		objects:   make(map[string]*storedGCSObject),
		wantToken: token,
	}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeGCSServer) key(bucket, name string) string {
	return bucket + "\x00" + name
}

func (f *fakeGCSServer) seedObject(bucket, name string, data []byte, metadata map[string]string) uint64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextGen++
	gen := f.nextGen
	crc := crc32.Checksum(data, crc32cTable)
	md5Sum := md5.Sum(data)
	metaCopy := make(map[string]string, len(metadata))
	for k, v := range metadata {
		metaCopy[k] = v
	}
	f.objects[f.key(bucket, name)] = &storedGCSObject{
		bucket:      bucket,
		name:        name,
		generation:  gen,
		contentType: "application/octet-stream",
		data:        append([]byte(nil), data...),
		crc32c:      encodeCRC32C(crc),
		md5Hash:     base64.StdEncoding.EncodeToString(md5Sum[:]),
		metadata:    metaCopy,
	}
	return gen
}

func (f *fakeGCSServer) getObject(bucket, name string) (*storedGCSObject, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	o, ok := f.objects[f.key(bucket, name)]
	if !ok {
		return nil, false
	}
	cp := *o
	cp.data = append([]byte(nil), o.data...)
	cp.metadata = make(map[string]string, len(o.metadata))
	for k, v := range o.metadata {
		cp.metadata[k] = v
	}
	return &cp, true
}

func (f *fakeGCSServer) requestCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.requests)
}

func writeGCSError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"code":    status,
			"message": msg,
		},
	})
}

func (f *fakeGCSServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	f.requests = append(f.requests, r.Method+" "+r.URL.RequestURI())
	attempt := len(f.requests)
	wantTok := f.wantToken
	hook := f.onRequest
	f.mu.Unlock()

	if wantTok != "" {
		if r.Header.Get("Authorization") != "Bearer "+wantTok {
			writeGCSError(w, http.StatusUnauthorized, "invalid bearer token")
			return
		}
	}

	if hook != nil {
		if handled, status, headers, body := hook(r, attempt); handled {
			for k, v := range headers {
				w.Header().Set(k, v)
			}
			w.WriteHeader(status)
			_, _ = w.Write(body)
			return
		}
	}

	if r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/upload/storage/v1/b/") {
		f.handleUpload(w, r)
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/storage/v1/b/") {
		f.handleGet(w, r)
		return
	}
	writeGCSError(w, http.StatusBadRequest, "unsupported request")
}

func (f *fakeGCSServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	rest := strings.TrimPrefix(r.URL.Path, "/upload/storage/v1/b/")
	parts := strings.Split(rest, "/")
	if len(parts) != 2 || parts[1] != "o" {
		writeGCSError(w, http.StatusBadRequest, "bad upload path")
		return
	}
	bucket, err := url.PathUnescape(parts[0])
	if err != nil {
		writeGCSError(w, http.StatusBadRequest, "bad bucket escape")
		return
	}
	f.mu.Lock()
	bucketExists := f.buckets[bucket]
	f.mu.Unlock()
	if !bucketExists {
		writeGCSError(w, http.StatusNotFound, "bucket not found")
		return
	}
	q := r.URL.Query()
	if q.Get("uploadType") != "multipart" {
		writeGCSError(w, http.StatusBadRequest, "expected uploadType=multipart")
		return
	}
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/related" || params["boundary"] == "" {
		writeGCSError(w, http.StatusBadRequest, "expected multipart/related")
		return
	}
	mr := multipart.NewReader(r.Body, params["boundary"])
	p1, err := mr.NextPart()
	if err != nil {
		writeGCSError(w, http.StatusBadRequest, "missing metadata part")
		return
	}
	var meta gcsObjectJSON
	if err := json.NewDecoder(p1).Decode(&meta); err != nil || meta.Name == "" {
		writeGCSError(w, http.StatusBadRequest, "invalid metadata JSON")
		return
	}
	p2, err := mr.NextPart()
	if err != nil {
		writeGCSError(w, http.StatusBadRequest, "missing media part")
		return
	}
	payload, err := io.ReadAll(p2)
	if err != nil {
		writeGCSError(w, http.StatusBadRequest, "read media failed")
		return
	}
	if _, err := mr.NextPart(); err != io.EOF {
		writeGCSError(w, http.StatusBadRequest, "unexpected extra part")
		return
	}
	actualCRC := encodeCRC32C(crc32.Checksum(payload, crc32cTable))
	if meta.CRC32C != "" && meta.CRC32C != actualCRC {
		writeGCSError(w, http.StatusBadRequest, "crc32c mismatch")
		return
	}
	md5Sum := md5.Sum(payload)
	actualMD5 := base64.StdEncoding.EncodeToString(md5Sum[:])

	f.mu.Lock()
	defer f.mu.Unlock()
	if ifGen := q.Get("ifGenerationMatch"); ifGen != "" {
		wantGen, err := strconv.ParseUint(ifGen, 10, 64)
		if err != nil {
			writeGCSError(w, http.StatusBadRequest, "invalid ifGenerationMatch")
			return
		}
		existing, exists := f.objects[f.key(bucket, meta.Name)]
		if (wantGen == 0 && exists) || (wantGen != 0 && (!exists || existing.generation != wantGen)) {
			writeGCSError(w, http.StatusPreconditionFailed, "precondition failed")
			return
		}
	}
	f.nextGen++
	gen := f.nextGen
	metaCopy := make(map[string]string, len(meta.Metadata))
	for k, v := range meta.Metadata {
		metaCopy[k] = v
	}
	obj := &storedGCSObject{
		bucket:      bucket,
		name:        meta.Name,
		generation:  gen,
		contentType: meta.ContentType,
		data:        payload,
		crc32c:      actualCRC,
		md5Hash:     actualMD5,
		metadata:    metaCopy,
	}
	f.objects[f.key(bucket, meta.Name)] = obj

	if f.commitOn503.Swap(false) {
		writeGCSError(w, http.StatusServiceUnavailable, "committed then failed response")
		return
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(objToJSON(obj))
}

func (f *fakeGCSServer) handleGet(w http.ResponseWriter, r *http.Request) {
	// Path uses escaped raw object name after /storage/v1/b/{bucket}/o/
	rawPath := r.URL.EscapedPath()
	const prefix = "/storage/v1/b/"
	if !strings.HasPrefix(rawPath, prefix) {
		writeGCSError(w, http.StatusBadRequest, "bad path")
		return
	}
	rest := strings.TrimPrefix(rawPath, prefix)
	slash1 := strings.IndexByte(rest, '/')
	if slash1 <= 0 {
		writeGCSError(w, http.StatusBadRequest, "missing /o/")
		return
	}
	bucket, err := url.PathUnescape(rest[:slash1])
	if err != nil {
		writeGCSError(w, http.StatusBadRequest, "bad bucket")
		return
	}
	afterBucket := rest[slash1+1:]
	if !strings.HasPrefix(afterBucket, "o/") {
		writeGCSError(w, http.StatusBadRequest, "missing o/")
		return
	}
	objectName, err := url.PathUnescape(strings.TrimPrefix(afterBucket, "o/"))
	if err != nil || objectName == "" {
		writeGCSError(w, http.StatusBadRequest, "bad object")
		return
	}

	f.mu.Lock()
	bucketExists := f.buckets[bucket]
	obj, exists := f.objects[f.key(bucket, objectName)]
	var objCopy storedGCSObject
	if exists {
		objCopy = *obj
		objCopy.data = append([]byte(nil), obj.data...)
		objCopy.metadata = make(map[string]string, len(obj.metadata))
		for k, v := range obj.metadata {
			objCopy.metadata[k] = v
		}
	}
	f.mu.Unlock()

	if !bucketExists || !exists {
		writeGCSError(w, http.StatusNotFound, "not found")
		return
	}
	q := r.URL.Query()
	if ifGen := q.Get("ifGenerationMatch"); ifGen != "" {
		wantGen, err := strconv.ParseUint(ifGen, 10, 64)
		if err != nil || wantGen != objCopy.generation {
			writeGCSError(w, http.StatusPreconditionFailed, "generation mismatch")
			return
		}
	}

	if q.Get("alt") != "media" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_ = json.NewEncoder(w).Encode(objToJSON(&objCopy))
		return
	}

	w.Header().Set("X-Goog-Generation", strconv.FormatUint(objCopy.generation, 10))
	w.Header().Set("X-Goog-Metageneration", "1")
	w.Header().Set("X-Goog-Hash", "crc32c="+objCopy.crc32c+",md5="+objCopy.md5Hash)

	if rangeHdr := r.Header.Get("Range"); rangeHdr != "" {
		if !strings.HasPrefix(rangeHdr, "bytes=") {
			writeGCSError(w, http.StatusRequestedRangeNotSatisfiable, "bad range unit")
			return
		}
		parts := strings.Split(strings.TrimPrefix(rangeHdr, "bytes="), "-")
		if len(parts) != 2 {
			writeGCSError(w, http.StatusRequestedRangeNotSatisfiable, "bad range syntax")
			return
		}
		start, err1 := strconv.ParseUint(parts[0], 10, 64)
		end, err2 := strconv.ParseUint(parts[1], 10, 64)
		total := uint64(len(objCopy.data))
		if err1 != nil || err2 != nil || start > end || end >= total {
			writeGCSError(w, http.StatusRequestedRangeNotSatisfiable, "range out of bounds")
			return
		}
		slice := objCopy.data[start : end+1]
		w.Header().Set("Content-Type", objCopy.contentType)
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, total))
		w.Header().Set("Content-Length", strconv.Itoa(len(slice)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(slice)
		return
	}

	w.Header().Set("Content-Type", objCopy.contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(objCopy.data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(objCopy.data)
}

func objToJSON(o *storedGCSObject) gcsObjectJSON {
	return gcsObjectJSON{
		Kind:           "storage#object",
		ID:             fmt.Sprintf("%s/%s/%d", o.bucket, o.name, o.generation),
		Name:           o.name,
		Bucket:         o.bucket,
		Generation:     strconv.FormatUint(o.generation, 10),
		Metageneration: "1",
		ContentType:    o.contentType,
		Size:           strconv.Itoa(len(o.data)),
		CRC32C:         o.crc32c,
		MD5Hash:        o.md5Hash,
		ETag:           fmt.Sprintf("etag-%d", o.generation),
		Metadata:       o.metadata,
		TimeCreated:    "2026-12-25T00:00:00Z",
		Updated:        "2026-12-25T00:00:00Z",
	}
}

func gcsTestOptions(endpoint, bucket, prefix string, token string) GCSOptions {
	var tp TokenProvider
	if token != "" {
		tp = StaticTokenProvider(token)
	}
	return GCSOptions{
		Bucket:         bucket,
		Prefix:         prefix,
		Endpoint:       endpoint,
		TokenProvider:  tp,
		Blob:           Options{MaxPayload: 1 << 20, MaxEncodedBytes: 2 << 20, MaxConcurrentOps: 2, RecoveryBatch: 2},
		MaxAttempts:    4,
		InitialBackoff: time.Millisecond,
		MaxBackoff:     5 * time.Millisecond,
	}
}

func openTestGCS(t *testing.T, opts GCSOptions) *GCSStore {
	t.Helper()
	s, err := OpenGCS(opts)
	if err != nil {
		t.Fatalf("OpenGCS: %v", err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("GCSStore.Close: %v", err)
		}
	})
	return s
}

func makeCBLOBBytes(t *testing.T, id model.BlobID, frame []byte, codec byte, level int) []byte {
	t.Helper()
	body := frame
	if codec == 1 {
		var b bytes.Buffer
		z, err := gzip.NewWriterLevel(&b, level)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := z.Write(frame); err != nil {
			t.Fatal(err)
		}
		if err := z.Close(); err != nil {
			t.Fatal(err)
		}
		body = b.Bytes()
	}
	return append(envelope(codec, uint64(len(frame)-22), uint64(len(body))), body...)
}

func TestGCSOptionsAndEndpointValidation(t *testing.T) {
	base := GCSOptions{
		Bucket:        "valid-bucket",
		TokenProvider: StaticTokenProvider("tok"),
		Blob:          options(),
	}
	cases := []struct {
		name   string
		mutate func(*GCSOptions)
	}{
		{"emptyBucket", func(o *GCSOptions) { o.Bucket = "" }},
		{"slashBucket", func(o *GCSOptions) { o.Bucket = "a/b" }},
		{"dotdotBucket", func(o *GCSOptions) { o.Bucket = ".." }},
		{"queryBucket", func(o *GCSOptions) { o.Bucket = "a?b" }},
		{"dotdotPrefix", func(o *GCSOptions) { o.Prefix = "a/../b" }},
		{"queryPrefix", func(o *GCSOptions) { o.Prefix = "a?b" }},
		{"missingTokenOnDefaultEndpoint", func(o *GCSOptions) { o.TokenProvider = nil; o.Endpoint = "" }},
		{"badEndpointScheme", func(o *GCSOptions) { o.Endpoint = "ftp://localhost:9000" }},
		{"endpointWithPath", func(o *GCSOptions) { o.Endpoint = "http://localhost:9000/sub" }},
		{"endpointWithUser", func(o *GCSOptions) { o.Endpoint = "http://u:p@localhost:9000" }},
		{"negativeAttempts", func(o *GCSOptions) { o.MaxAttempts = -1 }},
		{"excessAttempts", func(o *GCSOptions) { o.MaxAttempts = 11 }},
		{"badBackoffRange", func(o *GCSOptions) { o.InitialBackoff = 10 * time.Millisecond; o.MaxBackoff = 5 * time.Millisecond }},
		{"zeroConcurrent", func(o *GCSOptions) { o.Blob.MaxConcurrentOps = 0 }},
		{"smallMaxEncoded", func(o *GCSOptions) { o.Blob.MaxEncodedBytes = 49 }},
	}
	t.Setenv("STORAGE_EMULATOR_HOST", "")
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := base
			tc.mutate(&opts)
			if _, err := OpenGCS(opts); !errors.Is(err, ErrInvalidArgument) {
				t.Fatalf("got %v, want ErrInvalidArgument", err)
			}
		})
	}

	// STORAGE_EMULATOR_HOST without scheme (standard host:port form) allows nil TokenProvider.
	_, srv := newFakeGCSServer(t, "emu-bucket", "")
	hostPort := strings.TrimPrefix(srv.URL, "http://")
	t.Setenv("STORAGE_EMULATOR_HOST", hostPort)
	s, err := OpenGCS(GCSOptions{
		Bucket: "emu-bucket",
		Prefix: "/team/blobs/",
		Blob:   options(),
	})
	if err != nil {
		t.Fatalf("OpenGCS emulator failed: %v", err)
	}
	if s.endpoint != "http://"+hostPort || s.prefix != "team/blobs" {
		t.Fatalf("unexpected resolved endpoint=%q prefix=%q", s.endpoint, s.prefix)
	}
	requireError(t, s.Close(), nil)

	// Nil / zero-value store safety.
	var nilStore *GCSStore
	var zeroStore GCSStore
	id, frame := fixture(t, []byte("x"))
	requireError(t, nilStore.Close(), ErrInvalidArgument)
	requireError(t, zeroStore.Close(), ErrInvalidArgument)
	_, err = nilStore.Put(context.Background(), id, 1, bytes.NewReader(frame))
	requireError(t, err, ErrInvalidArgument)
	_, err = zeroStore.Stat(context.Background(), id)
	requireError(t, err, ErrInvalidArgument)
	_, err = zeroStore.OpenCanonical(context.Background(), id)
	requireError(t, err, ErrInvalidArgument)
	_, _, err = zeroStore.OpenRange(context.Background(), id, 0, 1)
	requireError(t, err, ErrInvalidArgument)
}

func TestGCSPutStatOpenCanonicalAndRangeRoundTrip(t *testing.T) {
	fake, srv := newFakeGCSServer(t, "canopy-blobs", "secret-token-1")
	s := openTestGCS(t, gcsTestOptions(srv.URL, "canopy-blobs", "repo/blobs", "secret-token-1"))

	for _, tc := range []struct {
		name string
		data []byte
	}{
		{"empty", nil},
		{"binary", []byte{0, 255, 128, 1}},
		{"small", []byte("OBJ03-GCS-STORE-v1")},
		{"multibuffer", bytes.Repeat([]byte{0, 1, 255, 42}, 24576)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id, frame := fixture(t, tc.data)
			res, err := s.Put(context.Background(), id, uint64(len(tc.data)), bytes.NewReader(frame))
			if err != nil {
				t.Fatalf("Put: %v", err)
			}
			if res.ID != id || res.PayloadBytes != uint64(len(tc.data)) || res.Reused {
				t.Fatalf("unexpected PutResult: %+v", res)
			}

			meta, err := s.Stat(context.Background(), id)
			if err != nil {
				t.Fatalf("Stat: %v", err)
			}
			wantObjName := "repo/blobs/" + blobName(id)
			if meta.Name != wantObjName || meta.Bucket != "canopy-blobs" || meta.Generation == "" || !meta.HasCRC32C || !meta.HasEncodedSHA256 {
				t.Fatalf("unexpected Stat metadata: %+v", meta)
			}
			fake.mu.Lock()
			lastReq := fake.requests[len(fake.requests)-1]
			fake.mu.Unlock()
			if !strings.Contains(lastReq, "repo%2Fblobs%2F"+blobName(id)) {
				t.Fatalf("expected URL-escaped prefix in object path, got %q", lastReq)
			}

			// Verify stored object bytes match CBLOB envelope and SHA-256.
			stored, ok := fake.getObject("canopy-blobs", wantObjName)
			if !ok {
				t.Fatalf("object %q missing from fake GCS", wantObjName)
			}
			if uint64(len(stored.data)) != meta.Size {
				t.Fatalf("size mismatch: stored=%d meta=%d", len(stored.data), meta.Size)
			}
			if sha256.Sum256(stored.data) != meta.EncodedSHA256 {
				t.Fatal("stored sha256 mismatch")
			}

			// Full canonical read via OpenCanonical.
			rd, err := s.OpenCanonical(context.Background(), id)
			if err != nil {
				t.Fatalf("OpenCanonical: %v", err)
			}
			var gotPayload bytes.Buffer
			n, decErr := model.DecodeBlob(context.Background(), rd, id, &gotPayload, options().MaxPayload)
			closeErr := rd.Close()
			if decErr != nil || closeErr != nil || n != uint64(len(tc.data)) || !bytes.Equal(gotPayload.Bytes(), tc.data) {
				t.Fatalf("OpenCanonical decode=%v close=%v n=%d", decErr, closeErr, n)
			}

			// Range reads: prefix, middle, tail, full.
			ranges := []struct{ off, length uint64 }{
				{0, 8},
				{10, 12},
				{meta.Size - 5, 5},
				{0, meta.Size},
			}
			for _, rg := range ranges {
				rr, rmeta, err := s.OpenRange(context.Background(), id, rg.off, rg.length)
				if err != nil {
					t.Fatalf("OpenRange(%d, %d): %v", rg.off, rg.length, err)
				}
				gotSlice, readErr := io.ReadAll(rr)
				rCloseErr := rr.Close()
				if readErr != nil || rCloseErr != nil {
					t.Fatalf("range read=%v close=%v", readErr, rCloseErr)
				}
				if rmeta.Offset != rg.off || rmeta.Length != rg.length || !bytes.Equal(gotSlice, stored.data[rg.off:rg.off+rg.length]) {
					t.Fatalf("range bytes mismatch for [%d, %d)", rg.off, rg.off+rg.length)
				}
			}

			// Invalid range bounds fail closed.
			for _, bad := range []struct{ off, length uint64 }{
				{0, 0},
				{meta.Size, 1},
				{meta.Size - 2, 3},
				{^uint64(0), 2},
			} {
				if _, _, err := s.OpenRange(context.Background(), id, bad.off, bad.length); !errors.Is(err, ErrInvalidArgument) {
					t.Fatalf("OpenRange(%d, %d) = %v, want ErrInvalidArgument", bad.off, bad.length, err)
				}
			}
		})
	}
}

func TestGCSConditionalPut412ImmutableDedupAndTamper(t *testing.T) {
	payload := []byte("immutable-gcs-content-v1")
	id, frame := fixture(t, payload)

	for _, mode := range []string{"identical", "raw", "alternateGzip"} {
		t.Run("valid/"+mode, func(t *testing.T) {
			fake, srv := newFakeGCSServer(t, "bucket-dedup", "tok")
			s := openTestGCS(t, gcsTestOptions(srv.URL, "bucket-dedup", "", "tok"))
			var seedData []byte
			switch mode {
			case "identical":
				seedData = makeCBLOBBytes(t, id, frame, 1, gzip.HuffmanOnly)
			case "raw":
				seedData = makeCBLOBBytes(t, id, frame, 0, 0)
			case "alternateGzip":
				seedData = makeCBLOBBytes(t, id, frame, 1, gzip.BestCompression)
			}
			gen := fake.seedObject("bucket-dedup", blobName(id), seedData, map[string]string{
				metaKeyBlobID:        blobName(id),
				metaKeyEncodedSHA256: fmt.Sprintf("%x", sha256.Sum256(seedData)),
				metaKeyPayloadBytes:  strconv.Itoa(len(payload)),
			})

			res, err := s.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
			if err != nil {
				t.Fatalf("Put dedup (%s): %v", mode, err)
			}
			if !res.Reused || res.ID != id || res.PayloadBytes != uint64(len(payload)) {
				t.Fatalf("unexpected dedup result: %+v", res)
			}
			after, ok := fake.getObject("bucket-dedup", blobName(id))
			if !ok || after.generation != gen || !bytes.Equal(after.data, seedData) {
				t.Fatal("existing immutable object was replaced")
			}
		})
	}

	otherID, otherFrame := fixture(t, []byte("different-blob-content"))
	tamperCases := []string{
		"corruptByte",
		"wrongBlobContent",
		"wrongCRC32CMeta",
		"wrongSHA256Meta",
		"wrongPayloadMeta",
		"wrongBlobIDMeta",
		"vanishedAfter412",
	}
	for _, tc := range tamperCases {
		t.Run("tamper/"+tc, func(t *testing.T) {
			fake, srv := newFakeGCSServer(t, "bucket-tamper", "tok")
			s := openTestGCS(t, gcsTestOptions(srv.URL, "bucket-tamper", "", "tok"))
			data := makeCBLOBBytes(t, id, frame, 1, gzip.HuffmanOnly)
			meta := map[string]string{
				metaKeyBlobID:        blobName(id),
				metaKeyEncodedSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
				metaKeyPayloadBytes:  strconv.Itoa(len(payload)),
			}

			switch tc {
			case "corruptByte":
				data[len(data)-1] ^= 0xff
			case "wrongBlobContent":
				data = makeCBLOBBytes(t, otherID, otherFrame, 1, gzip.HuffmanOnly)
			case "wrongSHA256Meta":
				meta[metaKeyEncodedSHA256] = strings.Repeat("00", 32)
			case "wrongPayloadMeta":
				meta[metaKeyPayloadBytes] = strconv.Itoa(len(payload) + 1)
			case "wrongBlobIDMeta":
				meta[metaKeyBlobID] = blobName(otherID)
			}
			gen := fake.seedObject("bucket-tamper", blobName(id), data, meta)

			if tc == "wrongCRC32CMeta" {
				fake.mu.Lock()
				fake.objects[fake.key("bucket-tamper", blobName(id))].crc32c = encodeCRC32C(0xdeadbeef)
				fake.mu.Unlock()
			}
			if tc == "vanishedAfter412" {
				fake.onRequest = func(r *http.Request, attempt int) (bool, int, map[string]string, []byte) {
					if r.Method == http.MethodPost {
						return true, http.StatusPreconditionFailed, nil, nil
					}
					if r.Method == http.MethodGet {
						return true, http.StatusNotFound, nil, nil
					}
					return false, 0, nil, nil
				}
			}

			res, err := s.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
			if res != (PutResult{}) {
				t.Fatalf("tampered 412 acknowledged success: %+v", res)
			}
			requireError(t, err, ErrPreconditionFailed)
			if tc == "vanishedAfter412" {
				requireError(t, err, ErrNotFound)
			} else {
				requireError(t, err, ErrCorruptData)
			}
			after, ok := fake.getObject("bucket-tamper", blobName(id))
			if !ok || after.generation != gen || !bytes.Equal(after.data, data) {
				t.Fatal("tampered existing object was overwritten")
			}
		})
	}
}

func TestGCSNotFoundAndAccessDenial(t *testing.T) {
	id, frame := fixture(t, []byte("auth-and-404"))

	// 404 on missing object and missing bucket — never retried.
	fake, srv := newFakeGCSServer(t, "existing-bucket", "tok")
	s := openTestGCS(t, gcsTestOptions(srv.URL, "existing-bucket", "", "tok"))
	for _, op := range []string{"Stat", "OpenCanonical", "OpenRange"} {
		before := fake.requestCount()
		var err error
		switch op {
		case "Stat":
			_, err = s.Stat(context.Background(), id)
		case "OpenCanonical":
			_, err = s.OpenCanonical(context.Background(), id)
		case "OpenRange":
			_, _, err = s.OpenRange(context.Background(), id, 0, 4)
		}
		requireError(t, err, ErrNotFound)
		if fake.requestCount()-before != 1 {
			t.Fatalf("%s on 404 retried: requests=%d", op, fake.requestCount()-before)
		}
	}
	missingBucketStore := openTestGCS(t, gcsTestOptions(srv.URL, "missing-bucket", "", "tok"))
	before := fake.requestCount()
	_, err := missingBucketStore.Put(context.Background(), id, 12, bytes.NewReader(frame))
	requireError(t, err, ErrNotFound)
	if fake.requestCount()-before != 1 {
		t.Fatalf("Put on missing bucket retried: requests=%d", fake.requestCount()-before)
	}

	// 401 and 403 across all ops — never retried.
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprintf("status_%d", code), func(t *testing.T) {
			f2, s2rv := newFakeGCSServer(t, "b", "tok")
			f2.onRequest = func(_ *http.Request, _ int) (bool, int, map[string]string, []byte) {
				return true, code, nil, []byte(`{"error":{"code":403,"message":"denied"}}`)
			}
			st := openTestGCS(t, gcsTestOptions(s2rv.URL, "b", "", "tok"))
			for _, fn := range []func() error{
				func() error { _, e := st.Put(context.Background(), id, 12, bytes.NewReader(frame)); return e },
				func() error { _, e := st.Stat(context.Background(), id); return e },
				func() error { _, e := st.OpenCanonical(context.Background(), id); return e },
				func() error { _, _, e := st.OpenRange(context.Background(), id, 0, 4); return e },
			} {
				b := f2.requestCount()
				requireError(t, fn(), ErrPermissionDenied)
				if f2.requestCount()-b != 1 {
					t.Fatalf("access denial retried: %d", f2.requestCount()-b)
				}
			}
		})
	}

	// TokenProvider failures / header injection fail closed before HTTP.
	for _, badTok := range []struct {
		name string
		tp   TokenProvider
	}{
		{"providerError", TokenProviderFunc(func(context.Context) (string, error) { return "", errors.New("metadata down") })},
		{"emptyToken", StaticTokenProvider("")},
		{"newlineInjection", StaticTokenProvider("abc\r\nX-Inject: 1")},
	} {
		t.Run(badTok.name, func(t *testing.T) {
			f3, s3rv := newFakeGCSServer(t, "b", "tok")
			opts := gcsTestOptions(s3rv.URL, "b", "", "tok")
			opts.TokenProvider = badTok.tp
			st := openTestGCS(t, opts)
			_, err := st.Stat(context.Background(), id)
			requireError(t, err, ErrPermissionDenied)
			if f3.requestCount() != 0 {
				t.Fatalf("sent HTTP request despite invalid token: %d", f3.requestCount())
			}
		})
	}
}

func TestGCSRetriesAndImmutableSemantics(t *testing.T) {
	payload := []byte("retry-immutable-blob")
	id, frame := fixture(t, payload)

	// 1. Transient 429 (with Retry-After) + 503 on Put, Stat, OpenCanonical, OpenRange all recover.
	t.Run("transientRecovery", func(t *testing.T) {
		fake, srv := newFakeGCSServer(t, "retry-b", "")
		var postAttempts, statAttempts, mediaAttempts atomic.Int32
		fake.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
			if r.Method == http.MethodPost {
				n := postAttempts.Add(1)
				if n == 1 {
					return true, http.StatusTooManyRequests, map[string]string{"Retry-After": "0"}, nil
				}
				if n == 2 {
					return true, http.StatusServiceUnavailable, nil, nil
				}
				return false, 0, nil, nil
			}
			if r.URL.Query().Get("alt") == "media" {
				if mediaAttempts.Add(1) == 1 {
					return true, http.StatusBadGateway, nil, nil
				}
				return false, 0, nil, nil
			}
			if statAttempts.Add(1) == 1 {
				return true, http.StatusTooManyRequests, nil, nil
			}
			return false, 0, nil, nil
		}

		var tokCalls atomic.Int32
		opts := gcsTestOptions(srv.URL, "retry-b", "", "")
		opts.TokenProvider = TokenProviderFunc(func(context.Context) (string, error) {
			tokCalls.Add(1)
			return "dynamic-tok", nil
		})
		fake.mu.Lock()
		fake.wantToken = "dynamic-tok"
		fake.mu.Unlock()

		st := openTestGCS(t, opts)
		res, err := st.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
		if err != nil || res.Reused {
			t.Fatalf("Put after transient errors: %+v %v", res, err)
		}
		rd, err := st.OpenCanonical(context.Background(), id)
		if err != nil {
			t.Fatalf("OpenCanonical after transient errors: %v", err)
		}
		var out bytes.Buffer
		n, decErr := model.DecodeBlob(context.Background(), rd, id, &out, options().MaxPayload)
		_ = rd.Close()
		if decErr != nil || n != uint64(len(payload)) || !bytes.Equal(out.Bytes(), payload) {
			t.Fatalf("decoded mismatch: %v %d", decErr, n)
		}
		rr, _, err := st.OpenRange(context.Background(), id, 0, 10)
		if err != nil {
			t.Fatalf("OpenRange: %v", err)
		}
		b, err := io.ReadAll(rr)
		_ = rr.Close()
		if err != nil || len(b) != 10 {
			t.Fatalf("OpenRange read: %v len=%d", err, len(b))
		}
		if tokCalls.Load() < 5 {
			t.Fatalf("expected fresh token per retry attempt, got %d", tokCalls.Load())
		}
	})

	// 2. Ambiguous Put commit: attempt 1 commits on server then returns 503; retry gets 412 -> verifies -> Reused: true.
	t.Run("ambiguousCommit412Verify", func(t *testing.T) {
		fake, srv := newFakeGCSServer(t, "ambig-b", "tok")
		fake.commitOn503.Store(true)
		st := openTestGCS(t, gcsTestOptions(srv.URL, "ambig-b", "", "tok"))
		res, err := st.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
		if err != nil || !res.Reused || res.ID != id {
			t.Fatalf("expected Reused=true after committed-503 + 412 verification, got %+v err=%v", res, err)
		}
	})

	// 3. Exhausted 429 and 503 stay bounded to MaxAttempts and map strictly.
	t.Run("exhaustedBounded", func(t *testing.T) {
		for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
			fake, srv := newFakeGCSServer(t, "exh-b", "tok")
			fake.onRequest = func(_ *http.Request, _ int) (bool, int, map[string]string, []byte) {
				return true, status, nil, nil
			}
			opts := gcsTestOptions(srv.URL, "exh-b", "", "tok")
			opts.MaxAttempts = 3
			st := openTestGCS(t, opts)

			before := fake.requestCount()
			res, err := st.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
			if res != (PutResult{}) || fake.requestCount()-before != 3 {
				t.Fatalf("Put attempts=%d res=%+v", fake.requestCount()-before, res)
			}
			if status == http.StatusTooManyRequests {
				requireError(t, err, ErrResourceExhausted)
				requireError(t, err, ErrUnavailable)
			} else {
				requireError(t, err, ErrUnavailable)
				requireError(t, err, ErrOutcomeUnknown)
			}

			before = fake.requestCount()
			_, err = st.Stat(context.Background(), id)
			if fake.requestCount()-before != 3 {
				t.Fatalf("Stat attempts=%d", fake.requestCount()-before)
			}
			requireError(t, err, ErrUnavailable)
			if errors.Is(err, ErrOutcomeUnknown) {
				t.Fatal("read-only Stat must not return ErrOutcomeUnknown")
			}
		}
	})

	// 4. Generation mutation between Stat and GET fails closed with ErrPreconditionFailed.
	t.Run("generationMutationMidRead", func(t *testing.T) {
		fake, srv := newFakeGCSServer(t, "gen-b", "tok")
		data := makeCBLOBBytes(t, id, frame, 1, gzip.HuffmanOnly)
		fake.seedObject("gen-b", blobName(id), data, map[string]string{
			metaKeyBlobID:        blobName(id),
			metaKeyEncodedSHA256: fmt.Sprintf("%x", sha256.Sum256(data)),
		})
		fake.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
			if r.URL.Query().Get("alt") == "media" {
				// Mutate object to a new generation on the server before handling GET.
				fake.seedObject("gen-b", blobName(id), data, nil)
			}
			return false, 0, nil, nil
		}
		st := openTestGCS(t, gcsTestOptions(srv.URL, "gen-b", "", "tok"))
		_, err := st.OpenCanonical(context.Background(), id)
		requireError(t, err, ErrPreconditionFailed)
		_, _, err = st.OpenRange(context.Background(), id, 0, 10)
		requireError(t, err, ErrPreconditionFailed)
	})
}

func TestGCSRejectsCorruptResponsesAndInput(t *testing.T) {
	payload := []byte("corrupt-checks-v1")
	id, frame := fixture(t, payload)

	// Invalid Put inputs never touch the network.
	fake, srv := newFakeGCSServer(t, "in-b", "tok")
	st := openTestGCS(t, gcsTestOptions(srv.URL, "in-b", "", "tok"))
	otherID, _ := fixture(t, []byte("other"))
	for _, tc := range []struct {
		name string
		id   model.BlobID
		n    uint64
		b    []byte
	}{
		{"zeroID", model.BlobID{}, uint64(len(payload)), frame},
		{"declaredMismatch", id, uint64(len(payload) - 1), frame},
		{"overMaxPayload", id, (1 << 20) + 1, frame},
		{"wrongDigest", otherID, uint64(len(payload)), frame},
	} {
		t.Run("input/"+tc.name, func(t *testing.T) {
			_, err := st.Put(context.Background(), tc.id, tc.n, bytes.NewReader(tc.b))
			requireError(t, err, ErrInvalidArgument)
			if fake.requestCount() != 0 {
				t.Fatalf("unexpected network call on invalid input: %d", fake.requestCount())
			}
		})
	}

	// Put exceeding MaxEncodedBytes rejects before upload.
	smallOpts := gcsTestOptions(srv.URL, "in-b", "", "tok")
	smallOpts.Blob.MaxEncodedBytes = 50
	smallStore := openTestGCS(t, smallOpts)
	_, err := smallStore.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
	requireError(t, err, ErrResourceExhausted)
	if fake.requestCount() != 0 {
		t.Fatalf("unexpected network call when encoded cap exceeded")
	}

	// Upload 200 response with tampered CRC32C fails closed.
	t.Run("uploadCorruptResponseCRC", func(t *testing.T) {
		f2, s2rv := newFakeGCSServer(t, "resp-b", "tok")
		f2.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
			if r.Method == http.MethodPost {
				body, _ := json.Marshal(gcsObjectJSON{
					Name:       blobName(id),
					Bucket:     "resp-b",
					Generation: "1",
					Size:       "42",
					CRC32C:     encodeCRC32C(0x12345678),
				})
				return true, http.StatusOK, map[string]string{"Content-Type": "application/json"}, body
			}
			return false, 0, nil, nil
		}
		s2 := openTestGCS(t, gcsTestOptions(s2rv.URL, "resp-b", "", "tok"))
		_, err := s2.Put(context.Background(), id, uint64(len(payload)), bytes.NewReader(frame))
		requireError(t, err, ErrCorruptData)
		requireError(t, err, ErrOutcomeUnknown)
	})

	// OpenCanonical rejects tampered media stream / truncated body / corrupt CBLOB / bad X-Goog-Hash.
	for _, mode := range []string{"badBodyCRC", "truncatedMedia", "trailingByte", "badEnvelopeMagic", "badGzipFooter", "badXGoogHash"} {
		t.Run("openCanonical/"+mode, func(t *testing.T) {
			f3, s3rv := newFakeGCSServer(t, "read-b", "tok")
			valid := makeCBLOBBytes(t, id, frame, 1, gzip.HuffmanOnly)
			corrupt := append([]byte(nil), valid...)
			switch mode {
			case "badEnvelopeMagic":
				corrupt[0] = 'X'
			case "badGzipFooter":
				corrupt[len(corrupt)-1] ^= 1
			case "trailingByte":
				corrupt = append(corrupt, 0xaa)
			}
			f3.seedObject("read-b", blobName(id), corrupt, map[string]string{
				metaKeyBlobID: blobName(id),
			})
			if mode == "badBodyCRC" {
				// Overwrite stored bytes after seeding so metadata CRC32C mismatches served bytes.
				f3.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
					if r.URL.Query().Get("alt") == "media" {
						tampered := append([]byte(nil), valid...)
						tampered[len(tampered)-2] ^= 1
						return true, http.StatusOK, map[string]string{
							"X-Goog-Generation": "1",
							"Content-Length":    strconv.Itoa(len(tampered)),
						}, tampered
					}
					return false, 0, nil, nil
				}
			} else if mode == "truncatedMedia" {
				f3.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
					if r.URL.Query().Get("alt") == "media" {
						return true, http.StatusOK, map[string]string{
							"X-Goog-Generation": "1",
						}, valid[:len(valid)-5]
					}
					return false, 0, nil, nil
				}
			} else if mode == "badXGoogHash" {
				f3.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
					if r.URL.Query().Get("alt") == "media" {
						return true, http.StatusOK, map[string]string{
							"X-Goog-Generation": "1",
							"X-Goog-Hash":       "crc32c=" + encodeCRC32C(0xbadc0de0),
						}, valid
					}
					return false, 0, nil, nil
				}
			}
			s3 := openTestGCS(t, gcsTestOptions(s3rv.URL, "read-b", "", "tok"))
			rd, err := s3.OpenCanonical(context.Background(), id)
			requireError(t, err, ErrCorruptData)
			if rd != nil {
				_ = rd.Close()
				t.Fatal("corrupt OpenCanonical returned non-nil reader")
			}
		})
	}

	// OpenRange rejects bad Content-Range, unexpected 200 on partial range, Content-Length mismatch, truncated stream, and oversized stream.
	for _, mode := range []string{"badContentRange", "unexpected200", "contentLengthMismatch", "truncatedStream", "oversizedStream"} {
		t.Run("openRange/"+mode, func(t *testing.T) {
			f4, s4rv := newFakeGCSServer(t, "rng-b", "tok")
			valid := makeCBLOBBytes(t, id, frame, 1, gzip.HuffmanOnly)
			f4.seedObject("rng-b", blobName(id), valid, nil)
			f4.onRequest = func(r *http.Request, _ int) (bool, int, map[string]string, []byte) {
				if r.URL.Query().Get("alt") != "media" {
					return false, 0, nil, nil
				}
				switch mode {
				case "badContentRange":
					return true, http.StatusPartialContent, map[string]string{
						"Content-Range":  fmt.Sprintf("bytes 1-10/%d", len(valid)),
						"Content-Length": "10",
					}, valid[1:11]
				case "unexpected200":
					return true, http.StatusOK, map[string]string{
						"Content-Length": strconv.Itoa(len(valid)),
					}, valid
				case "contentLengthMismatch":
					return true, http.StatusPartialContent, map[string]string{
						"Content-Range": fmt.Sprintf("bytes 0-9/%d", len(valid)),
					}, valid[:5]
				}
				return false, 0, nil, nil
			}
			if mode == "truncatedStream" || mode == "oversizedStream" {
				// Use raw handler to flush chunked stream without Content-Length.
				s4rv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Query().Get("alt") != "media" {
						f4.ServeHTTP(w, r)
						return
					}
					w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-9/%d", len(valid)))
					w.WriteHeader(http.StatusPartialContent)
					if fl, ok := w.(http.Flusher); ok {
						fl.Flush()
					}
					if mode == "truncatedStream" {
						_, _ = w.Write(valid[:5])
					} else {
						_, _ = w.Write(valid[:15])
					}
				})
			}
			s4 := openTestGCS(t, gcsTestOptions(s4rv.URL, "rng-b", "", "tok"))
			rr, _, err := s4.OpenRange(context.Background(), id, 0, 10)
			if mode == "truncatedStream" || mode == "oversizedStream" {
				if err != nil {
					t.Fatalf("expected reader before stream read, got %v", err)
				}
				_, readErr := io.ReadAll(rr)
				_ = rr.Close()
				requireError(t, readErr, ErrCorruptData)
			} else {
				requireError(t, err, ErrCorruptData)
				if rr != nil {
					_ = rr.Close()
					t.Fatal("unexpected reader")
				}
			}
		})
	}
}

func TestGCSConcurrencyLifecycleAndCancellation(t *testing.T) {
	fake, srv := newFakeGCSServer(t, "life-b", "tok")
	payload := []byte("lifecycle-fixture")
	id, frame := fixture(t, payload)
	data := makeCBLOBBytes(t, id, frame, 1, gzip.HuffmanOnly)
	fake.seedObject("life-b", blobName(id), data, map[string]string{
		metaKeyBlobID: blobName(id),
	})

	opts := gcsTestOptions(srv.URL, "life-b", "", "tok")
	opts.Blob.MaxConcurrentOps = 1
	s, err := OpenGCS(opts)
	if err != nil {
		t.Fatal(err)
	}

	rd, err := s.OpenCanonical(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}

	// Second concurrent op blocks until deadline when MaxConcurrentOps == 1.
	shortCtx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	_, err = s.Stat(shortCtx, id)
	requireError(t, err, context.DeadlineExceeded)

	// Close refuses while reader is open, then succeeds once closed.
	requireError(t, s.Close(), ErrBusy)
	if err := rd.Close(); err != nil {
		t.Fatal(err)
	}
	requireError(t, s.Close(), nil)
	_, err = s.Stat(context.Background(), id)
	requireError(t, err, ErrClosed)

	// Verify canceled context during backoff returns context.Canceled cleanly.
	f2, s2rv := newFakeGCSServer(t, "cancel-b", "tok")
	f2.onRequest = func(_ *http.Request, _ int) (bool, int, map[string]string, []byte) {
		return true, http.StatusServiceUnavailable, nil, nil
	}
	cOpts := gcsTestOptions(s2rv.URL, "cancel-b", "", "tok")
	cOpts.InitialBackoff = time.Second
	cOpts.MaxBackoff = 2 * time.Second
	s2 := openTestGCS(t, cOpts)
	cctx, ccancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(15 * time.Millisecond)
		ccancel()
	}()
	_, err = s2.Stat(cctx, id)
	requireError(t, err, context.Canceled)
}
