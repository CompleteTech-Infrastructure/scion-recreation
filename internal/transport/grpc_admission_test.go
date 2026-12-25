package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "canopy.local/canopy/api/gen/common/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	"canopy.local/canopy/internal/authz"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	_ "google.golang.org/grpc/encoding/gzip"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type rawBytesCodec struct{}

func (rawBytesCodec) Name() string { return "proto" }
func (rawBytesCodec) Marshal(v any) (mem.BufferSlice, error) {
	if b, ok := v.([]byte); ok {
		return mem.BufferSlice{mem.SliceBuffer(b)}, nil
	}
	msg := messageV2Of(v)
	b, err := proto.Marshal(msg)
	if err != nil {
		return nil, err
	}
	return mem.BufferSlice{mem.SliceBuffer(b)}, nil
}
func (rawBytesCodec) Unmarshal(data mem.BufferSlice, v any) error {
	if b, ok := v.(*[]byte); ok {
		*b = append([]byte(nil), data.Materialize()...)
		return nil
	}
	return proto.Unmarshal(data.Materialize(), messageV2Of(v))
}

type grpcAuthFixture struct {
	idKey     ed25519.PrivateKey
	sessKey   ed25519.PrivateKey
	verifier  *authz.SessionVerifier
	cred      *authz.IdentityCredential
	proof     *authz.SessionProof
	nowMu     sync.Mutex
	nowUnix   int64
	revokedMu sync.Mutex
	revoked   map[string]authz.RevocationState
}

func testIdentityTranscript(c authz.IdentityClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-IDENTITY\x00V1\x00")
	for _, s := range []string{c.Issuer, c.KeyID, c.Subject, string(c.Class), c.Audience} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func testSessionTranscript(c authz.SessionClaims) []byte {
	b := []byte("CANOPY\x00INTERNAL-SESSION\x00V1\x00")
	for _, s := range []string{c.AuthorityIssuer, c.KeyID, c.Principal.Issuer, c.Principal.Subject, string(c.Principal.Class), c.Audience, c.Tenant} {
		b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
		b = append(b, s...)
	}
	b = append(b, c.CredentialHash[:]...)
	b = append(b, c.Repository[:]...)
	b = append(b, c.Session[:]...)
	b = binary.BigEndian.AppendUint64(b, c.Generation)
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	return binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
}

func newGRPCAuthFixture(t *testing.T) *grpcAuthFixture {
	t.Helper()
	f := &grpcAuthFixture{
		idKey:   ed25519.NewKeyFromSeed(bytes.Repeat([]byte{11}, 32)),
		sessKey: ed25519.NewKeyFromSeed(bytes.Repeat([]byte{22}, 32)),
		nowUnix: 150,
		revoked: make(map[string]authz.RevocationState),
	}
	clock := func() (time.Time, error) {
		f.nowMu.Lock()
		defer f.nowMu.Unlock()
		return time.Unix(f.nowUnix, 0), nil
	}
	revCheck := func(_ context.Context, c authz.IdentityClaims) (authz.RevocationState, error) {
		f.revokedMu.Lock()
		defer f.revokedMu.Unlock()
		if st, ok := f.revoked[c.Subject]; ok {
			return st, nil
		}
		return authz.RevocationActive, nil
	}
	resolver, err := authz.NewIdentityResolver(
		"authority",
		map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": f.idKey.Public().(ed25519.PublicKey)}},
		clock,
		revCheck,
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(
		resolver,
		"authority",
		map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": f.sessKey.Public().(ed25519.PublicKey)}},
		clock,
	)
	if err != nil {
		t.Fatal(err)
	}
	f.verifier = verifier
	f.cred, f.proof = f.mint(t, "subject\x00\xff", 1)
	return f
}

func (f *grpcAuthFixture) mint(t *testing.T, subject string, sessionByte byte) (*authz.IdentityCredential, *authz.SessionProof) {
	t.Helper()
	ic := authz.IdentityClaims{
		Issuer:        "issuer-A",
		KeyID:         "key-1",
		Subject:       subject,
		Class:         authz.Human,
		Audience:      "authority",
		NotBeforeUnix: 100,
		ExpiresAtUnix: 200,
	}
	cred := &authz.IdentityCredential{
		Claims:    ic,
		Signature: ed25519.Sign(f.idKey, testIdentityTranscript(ic)),
	}
	h := sha256.New()
	h.Write(testIdentityTranscript(ic))
	h.Write(cred.Signature)
	sc := authz.SessionClaims{
		AuthorityIssuer: "session-issuer",
		KeyID:           "session-key",
		Principal:       authz.PrincipalID{Issuer: "issuer-A", Subject: subject, Class: authz.Human},
		Audience:        "authority",
		Tenant:          "tenant\x00\xff",
		NotBeforeUnix:   110,
		ExpiresAtUnix:   190,
	}
	copy(sc.CredentialHash[:], h.Sum(nil))
	sc.Repository[0] = 1
	sc.Session[0] = sessionByte
	proof := &authz.SessionProof{
		Version:   1,
		Claims:    sc,
		Signature: ed25519.Sign(f.sessKey, testSessionTranscript(sc)),
	}
	return cred, proof
}

type testObjectServer struct {
	objectsv1.UnimplementedObjectServiceServer
	calls          atomic.Int64
	oversizedReply atomic.Bool
	blockCh        chan struct{}
	blockSubject   string
	enteredCh      chan struct{}
	streamStarted  chan struct{}
	streamCancel   chan error
}

func (s *testObjectServer) Capabilities(ctx context.Context, req *objectsv1.CapabilitiesRequest) (*objectsv1.CapabilitiesResponse, error) {
	s.calls.Add(1)
	admitted, ok := AdmittedSessionFromContext(ctx)
	if !ok || admitted.Permit == nil {
		return nil, status.Error(codes.Internal, "missing admitted session")
	}
	shouldBlock := s.blockCh != nil && (s.blockSubject == "" || admitted.Session.Claims().Principal.Subject == s.blockSubject)
	if shouldBlock && s.enteredCh != nil {
		select {
		case s.enteredCh <- struct{}{}:
		default:
		}
	}
	if shouldBlock {
		select {
		case <-s.blockCh:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	if _, ok := admitted.Permit.VerifiedSession(); !ok {
		return nil, status.Error(codes.Internal, "missing verified session on permit")
	}
	// Verify CopyRequest already consumed the request copy slot on this permit.
	if _, err := admitted.Permit.CopyRequest(ctx, &bytes.Buffer{}, bytes.NewReader(nil), authz.AdmissionReadRequest, 0, 1, false); !errors.Is(err, authz.ErrAdmissionInvalid) {
		return nil, status.Errorf(codes.Internal, "expected single CopyRequest enforcement, got %v", err)
	}
	if s.oversizedReply.Load() {
		return &objectsv1.CapabilitiesResponse{
			Metadata: &objectsv1.ResponseMetadata{
				ApiVersion: 1,
				RequestId:  bytes.Repeat([]byte{1}, 16),
				TraceId:    bytes.Repeat([]byte{9}, 16),
			},
			Result: &objectsv1.CapabilitiesResponse_Value{
				Value: &objectsv1.Capabilities{
					Discovery: &commonv1.DiscoveryCapabilities{
						ServingAudience: bytes.Repeat([]byte{'a'}, 2000),
					},
				},
			},
		}, nil
	}
	return &objectsv1.CapabilitiesResponse{
		Metadata: &objectsv1.ResponseMetadata{
			ApiVersion: 1,
			RequestId:  req.GetTransport().GetRequestId(),
			TraceId:    bytes.Repeat([]byte{9}, 16),
		},
	}, nil
}

func (s *testObjectServer) GetObjects(req *objectsv1.GetObjectsRequest, stream grpc.ServerStreamingServer[objectsv1.GetObjectsResponse]) error {
	s.calls.Add(1)
	ctx := stream.Context()
	if _, ok := AdmittedSessionFromContext(ctx); !ok {
		return status.Error(codes.Internal, "missing admitted session in stream")
	}
	if err := stream.Send(&objectsv1.GetObjectsResponse{
		Metadata: &objectsv1.ResponseMetadata{ApiVersion: 1, RequestId: req.GetTransport().GetRequestId(), TraceId: bytes.Repeat([]byte{3}, 16)},
	}); err != nil {
		return err
	}
	if s.streamStarted != nil {
		close(s.streamStarted)
		<-ctx.Done()
		if s.streamCancel != nil {
			s.streamCancel <- ctx.Err()
		}
		return ctx.Err()
	}
	return nil
}

type testUploadServer struct {
	objectsv1.UnimplementedUploadServiceServer
	calls atomic.Int64
}

func (s *testUploadServer) BeginUpload(ctx context.Context, _ *objectsv1.BeginUploadRequest) (*objectsv1.BeginUploadResponse, error) {
	s.calls.Add(1)
	if _, ok := AdmittedSessionFromContext(ctx); !ok {
		return nil, status.Error(codes.Internal, "missing admitted session")
	}
	return &objectsv1.BeginUploadResponse{
		Metadata: &objectsv1.ResponseMetadata{ApiVersion: 1, RequestId: bytes.Repeat([]byte{1}, 16), TraceId: bytes.Repeat([]byte{2}, 16)},
	}, nil
}

func (s *testUploadServer) UploadChunks(ctx context.Context, req *objectsv1.UploadChunksRequest) (*objectsv1.UploadChunksResponse, error) {
	s.calls.Add(1)
	if _, ok := AdmittedSessionFromContext(ctx); !ok {
		return nil, status.Error(codes.Internal, "missing admitted session")
	}
	accepted := uint64(len(req.GetInput().GetChunk()))
	return &objectsv1.UploadChunksResponse{
		Metadata: &objectsv1.ResponseMetadata{ApiVersion: 1, RequestId: bytes.Repeat([]byte{1}, 16), TraceId: bytes.Repeat([]byte{2}, 16)},
		Result: &objectsv1.UploadChunksResponse_Output{
			Output: &commonv1.UploadChunksOutput{
				Result: &commonv1.UploadChunksOutput_Progress{
					Progress: &commonv1.UploadProgress{AcceptedOffset: &accepted},
				},
			},
		},
	}, nil
}

func startTestGRPCServerWithOpts(t *testing.T, opts []grpc.ServerOption, regFn func(*grpc.Server)) (*grpc.ClientConn, func()) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := grpc.NewServer(opts...)
	regFn(srv)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(lis)
	}()
	cc, err := grpc.NewClient(
		"passthrough:///"+lis.Addr().String(),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	if err != nil {
		srv.Stop()
		<-done
		t.Fatal(err)
	}
	return cc, func() {
		_ = cc.Close()
		srv.Stop()
		<-done
	}
}

func startTestGRPCServer(t *testing.T, gate *AdmissionGate, objSrv *testObjectServer, upSrv *testUploadServer) (*grpc.ClientConn, func()) {
	t.Helper()
	return startTestGRPCServerWithOpts(t, gate.ServerOptions(), func(srv *grpc.Server) {
		if objSrv != nil {
			gate.RegisterService(srv, &objectsv1.ObjectService_ServiceDesc, objSrv)
		}
		if upSrv != nil {
			gate.RegisterService(srv, &objectsv1.UploadService_ServiceDesc, upSrv)
		}
	})
}

type spyCodecV2 struct {
	inner          encoding.CodecV2
	unmarshalCalls atomic.Int64
	marshalHook    func()
}

func (s *spyCodecV2) Name() string { return s.inner.Name() }
func (s *spyCodecV2) Marshal(v any) (mem.BufferSlice, error) {
	if s.marshalHook != nil {
		s.marshalHook()
	}
	return s.inner.Marshal(v)
}
func (s *spyCodecV2) Unmarshal(data mem.BufferSlice, v any) error {
	s.unmarshalCalls.Add(1)
	return s.inner.Unmarshal(data, v)
}

func validCapabilitiesRequest() *objectsv1.CapabilitiesRequest {
	v := uint32(1)
	return &objectsv1.CapabilitiesRequest{
		Context: &commonv1.DiscoveryContext{
			ApiVersion:   &v,
			RepositoryId: bytes.Repeat([]byte{1}, 16),
			RequestId:    bytes.Repeat([]byte{2}, 16),
		},
		Transport: &objectsv1.RequestContext{
			ApiVersion: 1,
			RequestId:  bytes.Repeat([]byte{2}, 16),
		},
	}
}

func TestGRPCAdmissionEndToEndAndWireRejections(t *testing.T) {
	f := newGRPCAuthFixture(t)
	limits := authz.DefaultAdmissionLimits()
	limits.Bounds[authz.AdmissionReadRequestBytes] = 1024
	limits.Bounds[authz.AdmissionDepth] = 3
	limits.Bounds[authz.AdmissionResponseBytes] = 1024
	adm, err := authz.NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	objSrv := &testObjectServer{}
	upSrv := &testUploadServer{}
	cc, cleanup := startTestGRPCServer(t, gate, objSrv, upSrv)
	defer cleanup()
	upCC, upCleanup := startTestGRPCServerWithOpts(t, gate.UploadServerOptions(), func(srv *grpc.Server) {
		gate.RegisterService(srv, &objectsv1.UploadService_ServiceDesc, upSrv)
	})
	defer upCleanup()

	client := objectsv1.NewObjectServiceClient(cc)
	upBeginClient := objectsv1.NewUploadServiceClient(cc)
	upChunkClient := objectsv1.NewUploadServiceClient(upCC)

	// 1. Valid authenticated unary & streaming RPCs pass and leave zero retained state.
	ctx, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Capabilities(ctx, validCapabilitiesRequest())
	if err != nil {
		t.Fatalf("Capabilities failed: %v", err)
	}
	if !bytes.Equal(resp.GetMetadata().GetRequestId(), bytes.Repeat([]byte{2}, 16)) {
		t.Fatalf("unexpected metadata: %+v", resp.GetMetadata())
	}

	// UploadChunks uses the 8 MiB AdmissionUploadRequest tier via UploadServerOptions (> 1024 read bound).
	chunkData := bytes.Repeat([]byte{'k'}, 4096)
	upResp, err := upChunkClient.UploadChunks(ctx, &objectsv1.UploadChunksRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{3}, 16)},
		Input:     &commonv1.UploadChunksInput{Chunk: chunkData},
	})
	if err != nil || upResp.GetOutput().GetProgress().GetAcceptedOffset() != 4096 {
		t.Fatalf("UploadChunks failed: resp=%v err=%v", upResp, err)
	}

	// BeginUpload uses the 1024-byte Begin tier: oversized BeginUpload fails before handler.
	beforeCalls := upSrv.calls.Load()
	_ = upBeginClient
	bigBegin := wireField(10, 2, wireField(3, 2, bytes.Repeat([]byte{'x'}, 1100)))
	var rawOut []byte
	err = cc.Invoke(ctx, objectsv1.UploadService_BeginUpload_FullMethodName, bigBegin, &rawOut, grpc.ForceCodecV2(rawBytesCodec{}))
	if status.Code(err) != codes.ResourceExhausted || upSrv.calls.Load() != beforeCalls {
		t.Fatalf("oversized BeginUpload: code=%v err=%v calls=%d/%d", status.Code(err), err, upSrv.calls.Load(), beforeCalls)
	}

	// 2. Oversized read request fails before handler/unmarshal.
	objCallsBefore := objSrv.calls.Load()
	oversizedRead := wireField(2, 2, wireField(8, 2, bytes.Repeat([]byte{'z'}, 1100)))
	err = cc.Invoke(ctx, objectsv1.ObjectService_Capabilities_FullMethodName, oversizedRead, &rawOut, grpc.ForceCodecV2(rawBytesCodec{}))
	if status.Code(err) != codes.ResourceExhausted || objSrv.calls.Load() != objCallsBefore {
		t.Fatalf("oversized read: code=%v err=%v calls=%d/%d", status.Code(err), err, objSrv.calls.Load(), objCallsBefore)
	}

	// 3. Adversarial wire cases: duplicate singular tag, unknown tag, retired tag, deep nesting (depth 4 > 3), non-UTF8 string.
	validWire, err := proto.Marshal(validCapabilitiesRequest())
	if err != nil {
		t.Fatal(err)
	}
	adversarial := []struct {
		name string
		raw  []byte
		code codes.Code
	}{
		{"duplicate_singular", wireJoin(validWire, wireField(2, 2, wireValue(7, 1))), codes.InvalidArgument},
		{"unknown_tag", wireJoin(validWire, wireValue(99, 1)), codes.InvalidArgument},
		{"retired_tag", wireField(2, 2, wireField(1, 2, []byte{1})), codes.InvalidArgument},
		{"nonminimal_varint", wireField(2, 2, []byte{0x38, 0x81, 0x00}), codes.InvalidArgument},
	}
	for _, tc := range adversarial {
		t.Run(tc.name, func(t *testing.T) {
			before := objSrv.calls.Load()
			var out []byte
			err := cc.Invoke(ctx, objectsv1.ObjectService_Capabilities_FullMethodName, tc.raw, &out, grpc.ForceCodecV2(rawBytesCodec{}))
			if status.Code(err) != tc.code || objSrv.calls.Load() != before {
				t.Fatalf("%s: got code=%v err=%v calls=%d/%d", tc.name, status.Code(err), err, objSrv.calls.Load(), before)
			}
		})
	}

	// Verify deep nesting (depth 4 > AdmissionDepth=3) on BeginUploadRequest -> BeginUploadInput -> UploadIntent -> CanonicalObject.
	deepBegin := wireField(10, 2, wireField(2, 2, wireField(1, 2, wireValue(1, 1))))
	beforeUp := upSrv.calls.Load()
	err = cc.Invoke(ctx, objectsv1.UploadService_BeginUpload_FullMethodName, deepBegin, &rawOut, grpc.ForceCodecV2(rawBytesCodec{}))
	if status.Code(err) != codes.ResourceExhausted || upSrv.calls.Load() != beforeUp {
		t.Fatalf("deep BeginUpload: code=%v err=%v calls=%d/%d", status.Code(err), err, upSrv.calls.Load(), beforeUp)
	}

	// 4. Compressed request rejected before decompression/handler.
	beforeObj := objSrv.calls.Load()
	_, err = client.Capabilities(ctx, validCapabilitiesRequest(), grpc.UseCompressor("gzip"))
	if status.Code(err) != codes.InvalidArgument || objSrv.calls.Load() != beforeObj {
		t.Fatalf("compressed request accepted or reached handler: code=%v err=%v calls=%d/%d", status.Code(err), err, objSrv.calls.Load(), beforeObj)
	}

	// 5. Response exceeding AdmissionResponseBytes rejected by StrictCodec.Marshal.
	objSrv.oversizedReply.Store(true)
	_, err = client.Capabilities(ctx, validCapabilitiesRequest())
	if status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("oversized response not rejected: code=%v err=%v", status.Code(err), err)
	}
	objSrv.oversizedReply.Store(false)

	deadline := time.Now().Add(2 * time.Second)
	for adm.Stats() != (authz.AdmissionStats{}) {
		if time.Now().After(deadline) {
			t.Fatalf("admission stats leaked after wire tests: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGRPCAdmissionUpload8MiBTierAndCap(t *testing.T) {
	f := newGRPCAuthFixture(t)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	objSrv := &testObjectServer{}
	upSrv := &testUploadServer{}

	readSpy := &spyCodecV2{inner: gate.Codec()}
	readOpts := append(gate.ServerOptions(), grpc.ForceServerCodecV2(readSpy))
	cc, cleanup := startTestGRPCServerWithOpts(t, readOpts, func(srv *grpc.Server) {
		gate.RegisterService(srv, &objectsv1.ObjectService_ServiceDesc, objSrv)
		gate.RegisterService(srv, &objectsv1.UploadService_ServiceDesc, upSrv)
	})
	defer cleanup()

	upCC, upCleanup := startTestGRPCServerWithOpts(t, gate.UploadServerOptions(), func(srv *grpc.Server) {
		gate.RegisterService(srv, &objectsv1.UploadService_ServiceDesc, upSrv)
		gate.RegisterService(srv, &objectsv1.ObjectService_ServiceDesc, objSrv)
	})
	defer upCleanup()

	upClient := objectsv1.NewUploadServiceClient(upCC)
	ctx, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}

	// Read/Begin listener enforces 2 MiB BEFORE decoding/allocation at the gRPC
	// 5-byte length-prefix stage (StrictCodec.Unmarshal is never even called).
	var rawOut []byte
	threeMiBRead := wireField(2, 2, wireField(8, 2, bytes.Repeat([]byte{'r'}, 3<<20)))
	err = cc.Invoke(ctx, objectsv1.ObjectService_Capabilities_FullMethodName, threeMiBRead, &rawOut, grpc.ForceCodecV2(rawBytesCodec{}))
	if status.Code(err) != codes.ResourceExhausted || objSrv.calls.Load() != 0 || readSpy.unmarshalCalls.Load() != 0 {
		t.Fatalf("3 MiB Read exceeded length-prefix check: code=%v err=%v calls=%d unmarshal=%d", status.Code(err), err, objSrv.calls.Load(), readSpy.unmarshalCalls.Load())
	}
	threeMiBBegin := wireField(10, 2, wireField(3, 2, bytes.Repeat([]byte{'b'}, 3<<20)))
	err = cc.Invoke(ctx, objectsv1.UploadService_BeginUpload_FullMethodName, threeMiBBegin, &rawOut, grpc.ForceCodecV2(rawBytesCodec{}))
	if status.Code(err) != codes.ResourceExhausted || upSrv.calls.Load() != 0 || readSpy.unmarshalCalls.Load() != 0 {
		t.Fatalf("3 MiB BeginUpload exceeded length-prefix check: code=%v err=%v calls=%d unmarshal=%d", status.Code(err), err, upSrv.calls.Load(), readSpy.unmarshalCalls.Load())
	}

	// Upload listener rejects non-upload Read/Begin methods on HEADERS before DATA.
	if _, err := objectsv1.NewObjectServiceClient(upCC).Capabilities(ctx, validCapabilitiesRequest()); status.Code(err) != codes.Unimplemented {
		t.Fatalf("upload listener admitted read method: %v", err)
	}
	if _, err := upClient.BeginUpload(ctx, &objectsv1.BeginUploadRequest{}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("upload listener admitted BeginUpload: %v", err)
	}

	// > 2 MiB (3 MiB) UploadChunks passes on UploadServerOptions because it uses 8 MiB tier.
	chunk3MiB := bytes.Repeat([]byte{'m'}, 3<<20)
	resp, err := upClient.UploadChunks(ctx, &objectsv1.UploadChunksRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{4}, 16)},
		Input:     &commonv1.UploadChunksInput{Chunk: chunk3MiB},
	})
	if err != nil || resp.GetOutput().GetProgress().GetAcceptedOffset() != 3<<20 {
		t.Fatalf("3 MiB UploadChunks failed: resp=%v err=%v", resp, err)
	}

	// > 8 MiB UploadChunks is rejected at length-prefix stage before handler.
	before := upSrv.calls.Load()
	oversizedUpload := wireField(6, 2, wireField(3, 2, bytes.Repeat([]byte{'o'}, (8<<20)+16)))
	err = upCC.Invoke(ctx, objectsv1.UploadService_UploadChunks_FullMethodName, oversizedUpload, &rawOut, grpc.ForceCodecV2(rawBytesCodec{}))
	if status.Code(err) != codes.ResourceExhausted || upSrv.calls.Load() != before {
		t.Fatalf("oversized >8MiB upload: code=%v err=%v calls=%d/%d", status.Code(err), err, upSrv.calls.Load(), before)
	}
	deadline := time.Now().Add(2 * time.Second)
	for adm.Stats() != (authz.AdmissionStats{}) {
		if time.Now().After(deadline) {
			t.Fatalf("stats leaked after upload tier test: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGRPCAdmissionAuthQuotasAndCancellation(t *testing.T) {
	f := newGRPCAuthFixture(t)
	limits := authz.DefaultAdmissionLimits()
	limits.InFlight = 2
	limits.PerPrincipal = 1
	limits.Waiters = 2
	limits.PerPrincipalWaiters = 1
	adm, err := authz.NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	objSrv := &testObjectServer{
		blockCh:      make(chan struct{}),
		blockSubject: "subject\x00\xff",
		enteredCh:    make(chan struct{}, 4),
	}
	cc, cleanup := startTestGRPCServer(t, gate, objSrv, nil)
	defer cleanup()
	client := objectsv1.NewObjectServiceClient(cc)

	// Unauthenticated / tampered / revoked / expired all fail with codes.Unauthenticated before handler.
	before := objSrv.calls.Load()
	if _, err := client.Capabilities(context.Background(), validCapabilitiesRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("missing auth: %v", err)
	}
	badProof := *f.proof
	badProof.Signature = append([]byte(nil), f.proof.Signature...)
	badProof.Signature[0] ^= 0x55
	badCtx, err := AppendSessionMetadata(context.Background(), f.cred, &badProof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Capabilities(badCtx, validCapabilitiesRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("tampered auth: %v", err)
	}

	// Revoked subject fails Unauthenticated.
	revCred, revProof := f.mint(t, "revoked-subject", 3)
	f.revokedMu.Lock()
	f.revoked["revoked-subject"] = authz.RevocationRevoked
	f.revokedMu.Unlock()
	revCtx, err := AppendSessionMetadata(context.Background(), revCred, revProof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Capabilities(revCtx, validCapabilitiesRequest()); status.Code(err) != codes.Unauthenticated {
		t.Fatalf("revoked auth: %v", err)
	}
	if objSrv.calls.Load() != before {
		t.Fatalf("unauthenticated request entered handler: %d != %d", objSrv.calls.Load(), before)
	}

	// Per-principal concurrency + queue bound + unrelated principal isolation.
	ctx1, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	_, proof2 := f.mint(t, "subject\x00\xff", 2)
	ctx1Session2, err := AppendSessionMetadata(context.Background(), f.cred, proof2)
	if err != nil {
		t.Fatal(err)
	}

	errCh1 := make(chan error, 1)
	go func() {
		_, err := client.Capabilities(ctx1, validCapabilitiesRequest())
		errCh1 <- err
	}()
	<-objSrv.enteredCh

	// Queue a second call from the same principal (different session!).
	errCh2 := make(chan error, 1)
	go func() {
		_, err := client.Capabilities(ctx1Session2, validCapabilitiesRequest())
		errCh2 <- err
	}()
	deadline := time.Now().Add(2 * time.Second)
	for adm.Stats().Queued != 1 {
		if time.Now().After(deadline) {
			t.Fatalf("queued count did not reach 1: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}

	// Third call from same principal exceeds PerPrincipalWaiters=1 -> ResourceExhausted immediately.
	if _, err := client.Capabilities(ctx1Session2, validCapabilitiesRequest()); status.Code(err) != codes.ResourceExhausted {
		t.Fatalf("expected ResourceExhausted on saturated per-principal queue, got %v", err)
	}

	// Unrelated principal succeeds WHILE principal 1 is still blocked in handler.
	otherCred, otherProof := f.mint(t, "unrelated-subject", 9)
	otherCtx, err := AppendSessionMetadata(context.Background(), otherCred, otherProof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Capabilities(otherCtx, validCapabilitiesRequest()); err != nil {
		t.Fatalf("unrelated principal blocked while subject 1 held permit: %v", err)
	}
	close(objSrv.blockCh)
	if err := <-errCh1; err != nil {
		t.Fatalf("first call failed: %v", err)
	}
	if err := <-errCh2; err != nil {
		t.Fatalf("queued second call failed: %v", err)
	}

	// Mid-stream cancellation releases permit cleanly.
	objSrv.blockCh = nil
	objSrv.streamStarted = make(chan struct{})
	objSrv.streamCancel = make(chan error, 1)
	streamCtx, cancelStream := context.WithCancel(ctx1)
	stream, err := client.GetObjects(streamCtx, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{5}, 16)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Recv(); err != nil {
		t.Fatal(err)
	}
	<-objSrv.streamStarted
	cancelStream()
	select {
	case cerr := <-objSrv.streamCancel:
		if !errors.Is(cerr, context.Canceled) {
			t.Fatalf("expected context.Canceled on server stream, got %v", cerr)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("server stream did not observe cancellation")
	}

	deadline = time.Now().Add(2 * time.Second)
	for adm.Stats() != (authz.AdmissionStats{}) {
		if time.Now().After(deadline) {
			t.Fatalf("admission stats did not drain to zero: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGRPCAdmissionRawRegisterFallbackEnforcesAuthAndWire(t *testing.T) {
	// Even when a gate wraps services on Server A AND another server B sharing
	// the same gate registers directly without WrapServiceDesc:
	// 1. Server B streaming RPCs enforce auth, StatsHandler admission, and admittedServerStream.
	// 2. Well-formed invalid credentials are rejected in tapHandle before handler or codec.
	// 3. Raw-registered unary handlers fail closed before io.Copy / wire check / proto.Unmarshal.
	f := newGRPCAuthFixture(t)
	limits := authz.DefaultAdmissionLimits()
	limits.InFlight = 2
	limits.PerPrincipal = 1
	limits.Waiters = 1
	limits.PerPrincipalWaiters = 0
	adm, err := authz.NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	if got := gate.maxConcurrentStreams(); got != 3 {
		t.Fatalf("maxConcurrentStreams=%d, want 3 (InFlight+Waiters)", got)
	}

	// Server A uses wrapped registration on the shared gate.
	wrappedObj := &testObjectServer{}
	_, cleanupA := startTestGRPCServer(t, gate, wrappedObj, nil)
	defer cleanupA()

	// Server B shares the SAME gate with raw registration and a spy codec.
	rawObj := &testObjectServer{}
	rawUp := &testUploadServer{}
	spy := &spyCodecV2{inner: gate.Codec()}
	optsB := append(gate.ServerOptions(), grpc.ForceServerCodecV2(spy))
	ccB, cleanupB := startTestGRPCServerWithOpts(t, optsB, func(srv *grpc.Server) {
		objectsv1.RegisterUploadServiceServer(srv, rawUp)
		objectsv1.RegisterObjectServiceServer(srv, rawObj)
	})
	defer cleanupB()

	ctx, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	objClientB := objectsv1.NewObjectServiceClient(ccB)
	upClientB := objectsv1.NewUploadServiceClient(ccB)

	// 1. Raw streaming on Server B still requires auth even though Server A wrapped ObjectService.
	streamNoAuth, err := objClientB.GetObjects(context.Background(), &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{1}, 16)},
	})
	if err == nil {
		_, err = streamNoAuth.Recv()
	}
	if status.Code(err) != codes.Unauthenticated || rawObj.calls.Load() != 0 {
		t.Fatalf("raw stream bypassed unauthenticated check: err=%v calls=%d", err, rawObj.calls.Load())
	}

	badProof := *f.proof
	badProof.Signature = append([]byte(nil), f.proof.Signature...)
	badProof.Signature[0] ^= 0x55
	badCtx, err := AppendSessionMetadata(context.Background(), f.cred, &badProof)
	if err != nil {
		t.Fatal(err)
	}
	streamBadAuth, err := objClientB.GetObjects(badCtx, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{2}, 16)},
	})
	if err == nil {
		_, err = streamBadAuth.Recv()
	}
	if status.Code(err) != codes.Unauthenticated || rawObj.calls.Load() != 0 || spy.unmarshalCalls.Load() != 0 {
		t.Fatalf("raw stream tampered creds reached handler/codec: err=%v calls=%d unmarshal=%d", err, rawObj.calls.Load(), spy.unmarshalCalls.Load())
	}

	// Valid streaming on Server B succeeds with AdmittedSession & Permit bound.
	streamOK, err := objClientB.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{3}, 16)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := streamOK.Recv(); err != nil {
		t.Fatalf("raw stream valid recv failed: %v", err)
	}
	if rawObj.calls.Load() != 1 || spy.unmarshalCalls.Load() != 1 {
		t.Fatalf("expected raw stream to execute 1 handler and 1 StrictCodec call, got calls=%d unmarshal=%d", rawObj.calls.Load(), spy.unmarshalCalls.Load())
	}
	waitAdmissionZero := func(msg string) {
		t.Helper()
		dl := time.Now().Add(2 * time.Second)
		for adm.Stats() != (authz.AdmissionStats{}) {
			if time.Now().After(dl) {
				t.Fatalf("%s: %+v", msg, adm.Stats())
			}
			time.Sleep(time.Millisecond)
		}
	}
	waitAdmissionZero("raw stream did not drain before raw unary subcase")

	// 2. Raw unary fails closed in StrictCodec.Unmarshal before reading/copying/unmarshaling.
	if _, err := upClientB.BeginUpload(badCtx, &objectsv1.BeginUploadRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{4}, 16)},
	}); err == nil || !strings.Contains(err.Error(), "unwrapped unary handler rejected") || rawUp.calls.Load() != 0 {
		t.Fatalf("raw unary invalid creds: err=%v calls=%d", err, rawUp.calls.Load())
	}
	waitAdmissionZero("raw unary invalid creds did not drain")
	if _, err := upClientB.BeginUpload(ctx, &objectsv1.BeginUploadRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{5}, 16)},
	}); err == nil || !strings.Contains(err.Error(), "unwrapped unary handler rejected") || rawUp.calls.Load() != 0 {
		t.Fatalf("raw unary valid creds should fail closed before handler: err=%v calls=%d", err, rawUp.calls.Load())
	}
	waitAdmissionZero("raw unary valid creds did not drain before saturation subcase")
	if err := gate.Codec().Unmarshal(mem.BufferSlice{mem.SliceBuffer(wireValue(1, 1))}, &objectsv1.BeginUploadRequest{}); err == nil {
		t.Fatal("direct Codec.Unmarshal without admittedWireTarget must fail closed")
	}
	if err := gate.Codec().Unmarshal(mem.BufferSlice{mem.SliceBuffer([]byte{1})}, new(int)); err == nil {
		t.Fatal("direct Codec.Unmarshal on non-protobuf target must fail closed")
	}

	// 3. Raw streaming when admission is saturated returns exact ResourceExhausted.
	rawObj.streamStarted = make(chan struct{})
	satCtx, satCancel := context.WithCancel(ctx)
	satStream, err := objClientB.GetObjects(satCtx, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{9}, 16)},
	})
	if err != nil {
		satCancel()
		t.Fatal(err)
	}
	if _, err := satStream.Recv(); err != nil {
		satCancel()
		t.Fatal(err)
	}
	<-rawObj.streamStarted
	satStream2, err := objClientB.GetObjects(ctx, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{11}, 16)},
	})
	if err == nil {
		_, err = satStream2.Recv()
	}
	if status.Code(err) != codes.ResourceExhausted || rawObj.calls.Load() != 2 {
		satCancel()
		t.Fatalf("raw stream saturated admission: code=%v err=%v calls=%d", status.Code(err), err, rawObj.calls.Load())
	}
	satCancel()
	rawObj.streamStarted = nil
	waitSatZero := time.Now().Add(2 * time.Second)
	for adm.Stats() != (authz.AdmissionStats{}) {
		if time.Now().After(waitSatZero) {
			t.Fatalf("saturated admission state did not drain: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}

	// 4. Compressed non-empty unary is rejected before decompression/handler.
	if _, err := upClientB.BeginUpload(ctx, &objectsv1.BeginUploadRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{6}, 16)},
	}, grpc.UseCompressor("gzip")); err == nil || !strings.Contains(err.Error(), "compressed request rejected") || rawUp.calls.Load() != 0 {
		t.Fatalf("fallback accepted compressed call: err=%v calls=%d", err, rawUp.calls.Load())
	}

	deadline := time.Now().Add(2 * time.Second)
	for adm.Stats() != (authz.AdmissionStats{}) {
		if time.Now().After(deadline) {
			t.Fatalf("fallback leaked admission state: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

func TestGRPCAdmissionUnaryPermitHeldThroughSendMsg(t *testing.T) {
	f := newGRPCAuthFixture(t)
	limits := authz.DefaultAdmissionLimits()
	limits.InFlight = 2
	limits.PerPrincipal = 1
	limits.Waiters = 0
	limits.PerPrincipalWaiters = 0
	adm, err := authz.NewAdmission(limits)
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}

	inMarshal := make(chan struct{})
	releaseMarshal := make(chan struct{})
	var pauseOnce sync.Once
	spy := &spyCodecV2{
		inner: gate.Codec(),
		marshalHook: func() {
			pauseOnce.Do(func() {
				close(inMarshal)
				<-releaseMarshal
			})
		},
	}
	objSrv := &testObjectServer{}
	opts := append(gate.ServerOptions(), grpc.ForceServerCodecV2(spy))
	cc, cleanup := startTestGRPCServerWithOpts(t, opts, func(srv *grpc.Server) {
		objectsv1.RegisterObjectServiceServer(gate.Registrar(srv), objSrv)
	})
	defer cleanup()

	ctx, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	client := objectsv1.NewObjectServiceClient(cc)
	errCh := make(chan error, 1)
	go func() {
		_, err := client.Capabilities(ctx, validCapabilitiesRequest())
		errCh <- err
	}()
	<-inMarshal

	// Handler has returned and SendMsg -> Marshal is running; permit MUST still be held.
	if got := adm.Stats(); got.Active != 1 {
		close(releaseMarshal)
		t.Fatalf("permit released before SendMsg completed: stats=%+v", got)
	}
	if _, err := client.Capabilities(ctx, validCapabilitiesRequest()); status.Code(err) != codes.ResourceExhausted {
		close(releaseMarshal)
		t.Fatalf("second RPC overlapped SendMsg response serialization: err=%v", err)
	}
	close(releaseMarshal)
	if err := <-errCh; err != nil {
		t.Fatalf("first RPC failed: %v", err)
	}

	deadline := time.Now().Add(2 * time.Second)
	for adm.Stats() != (authz.AdmissionStats{}) {
		if time.Now().After(deadline) {
			t.Fatalf("stats did not drain to zero: %+v", adm.Stats())
		}
		time.Sleep(time.Millisecond)
	}
}

// Verify StrictCodec never invokes proto.Unmarshal when wire validation fails.
func TestStrictCodecRejectsBeforeProtoUnmarshal(t *testing.T) {
	f := newGRPCAuthFixture(t)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	p, _, err := adm.AcquireSession(context.Background(), f.verifier, f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Release()

	// Duplicate singular field_1 in RequestContext would silently overwrite in proto.Unmarshal,
	// but StrictCodec + ValidateOriginal must reject it before proto.Unmarshal runs.
	dupWire := wireField(2, 2, wireJoin(wireValue(7, 1), wireValue(7, 2)))
	msg := &objectsv1.CapabilitiesRequest{}
	target := &admittedWireTarget{
		ctx:    context.Background(),
		permit: p,
		kind:   authz.AdmissionReadRequest,
		budget: WireBudget{MaxBytes: 2 << 20, MaxWork: 1 << 20, MaxRepeated: 1 << 20, MaxDepth: 16},
		msg:    msg,
	}
	if err := gate.Codec().Unmarshal(mem.BufferSlice{mem.SliceBuffer(dupWire)}, target); err != nil {
		t.Fatalf("expected wrapped target error storage, got direct err=%v", err)
	}
	if status.Code(target.err) != codes.InvalidArgument {
		t.Fatalf("expected InvalidArgument on duplicate singular tag, got %v", target.err)
	}
	// If proto.Unmarshal had run, msg.Transport would be non-nil!
	if msg.Transport != nil {
		t.Fatal("proto.Unmarshal ran despite duplicate singular wire violation")
	}
	// Also verify CopyRequest was called on permit (a second CopyRequest fails).
	if _, err := p.CopyRequest(context.Background(), &bytes.Buffer{}, bytes.NewReader(nil), authz.AdmissionReadRequest, 0, 1, false); !errors.Is(err, authz.ErrAdmissionInvalid) {
		t.Fatalf("expected CopyRequest to have run on permit, got %v", err)
	}
	_ = encoding.Identity
}

func TestGRPCAdmissionTapDoesNotBlockMultiplexedIO(t *testing.T) {
	f := newGRPCAuthFixture(t)
	inRevCheck := make(chan struct{})
	releaseRevCheck := make(chan struct{})
	var blockOnce sync.Once
	clock := func() (time.Time, error) { return time.Unix(150, 0), nil }
	resolver, err := authz.NewIdentityResolver(
		"authority",
		map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": f.idKey.Public().(ed25519.PublicKey)}},
		clock,
		func(ctx context.Context, _ authz.IdentityClaims) (authz.RevocationState, error) {
			blockOnce.Do(func() {
				close(inRevCheck)
				select {
				case <-releaseRevCheck:
				case <-ctx.Done():
				}
			})
			return authz.RevocationActive, nil
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authz.NewSessionVerifier(
		resolver,
		"authority",
		map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": f.sessKey.Public().(ed25519.PublicKey)}},
		clock,
	)
	if err != nil {
		t.Fatal(err)
	}
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}
	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: verifier})
	if err != nil {
		t.Fatal(err)
	}
	objSrv := &testObjectServer{}
	cc, cleanup := startTestGRPCServer(t, gate, objSrv, nil)
	defer cleanup()

	ctx, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	client := objectsv1.NewObjectServiceClient(cc)
	firstDone := make(chan error, 1)
	go func() {
		_, e := client.Capabilities(ctx, validCapabilitiesRequest())
		firstDone <- e
	}()
	<-inRevCheck

	// While RPC 1 is blocked inside VerifySession/revCheck, RPC 2 on the same
	// connection must still hit tapHandle and return Unauthenticated immediately.
	fastCtx, fastCancel := context.WithTimeout(context.Background(), time.Second)
	defer fastCancel()
	if _, err := client.Capabilities(fastCtx, validCapabilitiesRequest()); status.Code(err) != codes.Unauthenticated {
		close(releaseRevCheck)
		t.Fatalf("multiplexed RPC 2 stalled or wrong code while RPC 1 blocked in VerifySession: %v", err)
	}
	close(releaseRevCheck)
	if err := <-firstDone; err != nil {
		t.Fatalf("first RPC failed: %v", err)
	}

	// VerifySession concurrency is bounded by InFlight + Waiters in Admission.AcquireSession:
	// excess callers must be rejected with ErrAdmissionLimit before calling verifier.
	tightLim := authz.DefaultAdmissionLimits()
	tightLim.InFlight = 1
	tightLim.PerPrincipal = 1
	tightLim.Waiters = 0
	tightLim.PerPrincipalWaiters = 0
	tightAdm, err := authz.NewAdmission(tightLim)
	if err != nil {
		t.Fatal(err)
	}
	vEntered := make(chan struct{})
	vRelease := make(chan struct{})
	var vCalls atomic.Int64
	resTight, err := authz.NewIdentityResolver("authority", map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": f.idKey.Public().(ed25519.PublicKey)}}, clock, func(ctx context.Context, _ authz.IdentityClaims) (authz.RevocationState, error) {
		n := vCalls.Add(1)
		if n == 1 {
			close(vEntered)
			<-vRelease
		}
		return authz.RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verTight, err := authz.NewSessionVerifier(resTight, "authority", map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": f.sessKey.Public().(ed25519.PublicKey)}}, clock)
	if err != nil {
		t.Fatal(err)
	}
	done1 := make(chan error, 1)
	go func() {
		p, _, e := tightAdm.AcquireSession(context.Background(), verTight, f.cred, f.proof)
		if p != nil {
			p.Release()
		}
		done1 <- e
	}()
	<-vEntered
	if _, _, err := tightAdm.AcquireSession(context.Background(), verTight, f.cred, f.proof); !errors.Is(err, authz.ErrAdmissionLimit) {
		close(vRelease)
		t.Fatalf("expected ErrAdmissionLimit before VerifySession, got %v", err)
	}
	if vCalls.Load() != 1 {
		close(vRelease)
		t.Fatalf("excess AcquireSession invoked VerifySession (%d calls)", vCalls.Load())
	}
	close(vRelease)
	if err := <-done1; err != nil {
		t.Fatalf("first AcquireSession failed: %v", err)
	}
}

func TestGRPCAdmissionCrossGateIsolation(t *testing.T) {
	fA := newGRPCAuthFixture(t)
	fB := newGRPCAuthFixture(t)
	fB.idKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{33}, 32))
	fB.sessKey = ed25519.NewKeyFromSeed(bytes.Repeat([]byte{44}, 32))
	clock := func() (time.Time, error) { return time.Unix(150, 0), nil }
	resB, err := authz.NewIdentityResolver("authority", map[string]map[string]ed25519.PublicKey{"issuer-A": {"key-1": fB.idKey.Public().(ed25519.PublicKey)}}, clock, func(context.Context, authz.IdentityClaims) (authz.RevocationState, error) {
		return authz.RevocationActive, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	verB, err := authz.NewSessionVerifier(resB, "authority", map[string]map[string]ed25519.PublicKey{"session-issuer": {"session-key": fB.sessKey.Public().(ed25519.PublicKey)}}, clock)
	if err != nil {
		t.Fatal(err)
	}

	admA, _ := authz.NewAdmission(authz.DefaultAdmissionLimits())
	admB, _ := authz.NewAdmission(authz.DefaultAdmissionLimits())
	gateA, err := NewAdmissionGate(GateConfig{Admission: admA, Verifier: fA.verifier})
	if err != nil {
		t.Fatal(err)
	}
	gateB, err := NewAdmissionGate(GateConfig{Admission: admB, Verifier: verB})
	if err != nil {
		t.Fatal(err)
	}

	// Server options come from gateA, but ObjectService is wrapped with gateB:
	// gateB MUST NOT trust gateA's slot or admittedServerStream.
	objSrv := &testObjectServer{}
	cc, cleanup := startTestGRPCServerWithOpts(t, gateA.ServerOptions(), func(srv *grpc.Server) {
		gateB.RegisterService(srv, &objectsv1.ObjectService_ServiceDesc, objSrv)
	})
	defer cleanup()

	ctxA, err := AppendSessionMetadata(context.Background(), fA.cred, fA.proof)
	if err != nil {
		t.Fatal(err)
	}
	client := objectsv1.NewObjectServiceClient(cc)
	if _, err := client.Capabilities(ctxA, validCapabilitiesRequest()); status.Code(err) != codes.Unauthenticated || objSrv.calls.Load() != 0 {
		t.Fatalf("gateB trusted gateA unary slot: code=%v err=%v calls=%d", status.Code(err), err, objSrv.calls.Load())
	}
	streamA, err := client.GetObjects(ctxA, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{1}, 16)},
	})
	if err == nil {
		_, err = streamA.Recv()
	}
	if status.Code(err) != codes.Unauthenticated || objSrv.calls.Load() != 0 {
		t.Fatalf("gateB trusted gateA stream wrapper: code=%v err=%v calls=%d", status.Code(err), err, objSrv.calls.Load())
	}
}

type testCtxStreamWrapper struct {
	grpc.ServerStream
	ctx context.Context
}

func (w testCtxStreamWrapper) Context() context.Context { return w.ctx }

func TestGRPCAdmissionPolicyOverrideAndUploadOnlyDefense(t *testing.T) {
	f := newGRPCAuthFixture(t)
	adm, err := authz.NewAdmission(authz.DefaultAdmissionLimits())
	if err != nil {
		t.Fatal(err)
	}

	// Reclassifying built-in Read or BeginUpload to AdmissionUploadRequest must fail.
	for _, method := range []string{
		objectsv1.ObjectService_Capabilities_FullMethodName,
		objectsv1.UploadService_BeginUpload_FullMethodName,
	} {
		if _, err := NewAdmissionGate(GateConfig{
			Admission: adm,
			Verifier:  f.verifier,
			MethodPolicies: map[string]MethodPolicy{
				method: {Kind: authz.AdmissionUploadRequest},
			},
		}); !errors.Is(err, authz.ErrAdmissionInvalid) {
			t.Fatalf("reclassifying %s to Upload should fail closed, got %v", method, err)
		}
	}

	gate, err := NewAdmissionGate(GateConfig{Admission: adm, Verifier: f.verifier})
	if err != nil {
		t.Fatal(err)
	}
	// Verify uploadOnly defense-in-depth outside InTapHandle (ServeHTTP path).
	sh := &gateStatsHandler{gate: gate, uploadOnly: true}
	ctx := sh.TagRPC(context.Background(), &stats.RPCTagInfo{FullMethodName: objectsv1.ObjectService_Capabilities_FullMethodName})
	slot, _ := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot)
	if slot == nil || !slot.uploadRejected || status.Code(slot.err) != codes.Unimplemented {
		t.Fatalf("uploadOnly TagRPC failed to reject Read RPC: %+v", slot)
	}
	if _, err := gate.unaryServerInterceptor(true)(context.Background(), nil, &grpc.UnaryServerInfo{FullMethod: objectsv1.UploadService_BeginUpload_FullMethodName}, func(context.Context, any) (any, error) {
		t.Fatal("handler must not execute")
		return nil, nil
	}); status.Code(err) != codes.Unimplemented {
		t.Fatalf("uploadOnly UnaryServerInterceptor code=%v, want Unimplemented", status.Code(err))
	}

	// Verify nil AdmissionGate fails closed on NewServer / WrapServiceDesc / ServerOptions.
	var nilGate *AdmissionGate
	if _, err := nilGate.NewServer(); !errors.Is(err, authz.ErrAdmissionInvalid) {
		t.Fatalf("nil gate NewServer err=%v, want ErrAdmissionInvalid", err)
	}
	if _, err := nilGate.NewUploadServer(); !errors.Is(err, authz.ErrAdmissionInvalid) {
		t.Fatalf("nil gate NewUploadServer err=%v, want ErrAdmissionInvalid", err)
	}
	nilDesc := nilGate.WrapServiceDesc(&objectsv1.ObjectService_ServiceDesc)
	if _, err := nilDesc.Methods[0].Handler(nil, context.Background(), nil, nil); status.Code(err) != codes.PermissionDenied {
		t.Fatalf("nil gate wrapped unary code=%v, want PermissionDenied", status.Code(err))
	}
	if len(nilGate.ServerOptions()) == 0 {
		t.Fatal("nil gate ServerOptions must fail closed, not return empty options")
	}

	// Verify AdmittedServer enforces WrapServiceDesc via RegisterService,
	// runs inner interceptors strictly AFTER gate admission, and does not expose http.Handler.
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var innerCalls, innerStreamCalls atomic.Int64
	type wrappedStreamKey struct{}
	admSrv, err := gate.NewServer(
		WithInnerUnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			if _, ok := AdmittedSessionFromContext(ctx); !ok {
				t.Fatal("inner unary interceptor ran before AdmissionGate established AdmittedSession")
			}
			innerCalls.Add(1)
			return handler(ctx, req)
		}),
		WithInnerStreamInterceptor(func(srv any, ss grpc.ServerStream, _ *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
			if _, ok := AdmittedSessionFromContext(ss.Context()); !ok {
				t.Fatal("inner stream interceptor ran before AdmissionGate established AdmittedSession")
			}
			innerStreamCalls.Add(1)
			// Wrap ServerStream in a concrete middleware type with extended context;
			// WrapServiceDesc must NOT double-wrap into a second admittedServerStream.
			return handler(srv, testCtxStreamWrapper{ServerStream: ss, ctx: context.WithValue(ss.Context(), wrappedStreamKey{}, true)})
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := any(admSrv).(http.Handler); ok {
		t.Fatal("AdmittedServer must not expose ServeHTTP / http.Handler")
	}
	objSrv := &testObjectServer{}
	objectsv1.RegisterObjectServiceServer(admSrv, objSrv)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = admSrv.Serve(lis)
	}()
	cc, err := grpc.NewClient("passthrough:///"+lis.Addr().String(), grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		admSrv.Stop()
		<-done
		t.Fatal(err)
	}
	defer func() {
		_ = cc.Close()
		admSrv.Stop()
		<-done
	}()
	client := objectsv1.NewObjectServiceClient(cc)
	if _, err := client.Capabilities(context.Background(), validCapabilitiesRequest()); status.Code(err) != codes.Unauthenticated || innerCalls.Load() != 0 {
		t.Fatalf("unauthenticated call reached inner interceptor: err=%v innerCalls=%d", err, innerCalls.Load())
	}
	noAuthStream, err := client.GetObjects(context.Background(), &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{1}, 16)},
	})
	if err == nil {
		_, err = noAuthStream.Recv()
	}
	if status.Code(err) != codes.Unauthenticated || innerStreamCalls.Load() != 0 {
		t.Fatalf("unauthenticated stream reached inner interceptor: err=%v innerStreamCalls=%d", err, innerStreamCalls.Load())
	}
	ctxAuth, err := AppendSessionMetadata(context.Background(), f.cred, f.proof)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Capabilities(ctxAuth, validCapabilitiesRequest()); err != nil || objSrv.calls.Load() != 1 || innerCalls.Load() != 1 {
		t.Fatalf("AdmittedServer Capabilities failed: err=%v calls=%d inner=%d", err, objSrv.calls.Load(), innerCalls.Load())
	}
	streamOK, err := client.GetObjects(ctxAuth, &objectsv1.GetObjectsRequest{
		Transport: &objectsv1.RequestContext{ApiVersion: 1, RequestId: bytes.Repeat([]byte{2}, 16)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := streamOK.Recv(); err != nil {
		t.Fatalf("AdmittedServer GetObjects with wrapped inner stream interceptor failed: %v", err)
	}
	if objSrv.calls.Load() != 2 || innerStreamCalls.Load() != 1 {
		t.Fatalf("AdmittedServer GetObjects counts wrong: calls=%d innerStream=%d", objSrv.calls.Load(), innerStreamCalls.Load())
	}
}
