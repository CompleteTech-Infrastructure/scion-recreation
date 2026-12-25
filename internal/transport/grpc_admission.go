package transport

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"net"
	"strings"

	controlv1 "canopy.local/canopy/api/gen/control/v1"
	objectsv1 "canopy.local/canopy/api/gen/objects/v1"
	workflowsv1 "canopy.local/canopy/api/gen/workflows/v1"
	"canopy.local/canopy/internal/authz"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/mem"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/stats"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/tap"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/protoadapt"
	"google.golang.org/protobuf/reflect/protoreflect"
)

const (
	// IdentityMetadataKey and SessionMetadataKey carry bounded binary-encoded
	// internal IdentityCredential and SessionProof values in gRPC metadata.
	// They are transport envelopes only and establish no rights until verified
	// by authz.SessionVerifier.
	IdentityMetadataKey = "canopy-identity-v1-bin"
	SessionMetadataKey  = "canopy-session-v1-bin"

	identityHeaderMagic    = "CANOPY-ID1"
	sessionHeaderMagic     = "CANOPY-SESS1"
	maxIdentityClaimBytes  = 4096
	maxIdentityHeaderBytes = 24576
	maxSessionHeaderBytes  = 32768
	maxWireBudgetBytes     = 2 << 20
	maxUploadWireBytes     = 8 << 20
	defaultWireWork        = 1 << 20
	defaultWireRepeated    = 1 << 20
	defaultWireDepth       = 16
)

// MethodPolicy defines the server-selected admission kind and original-wire
// validation budget for one gRPC full method name.
type MethodPolicy struct {
	Kind authz.AdmissionRequestKind
	Wire WireBudget
}

// SessionExtractor extracts internal identity and session proofs from incoming
// gRPC context and metadata without mutating or trusting unverified claims.
// Extractors run per-RPC before AcquireSession's verifying cap (bounded per
// connection by MaxConcurrentStreams) and must remain O(1) non-blocking header
// parsing (never performing blocking I/O).
type SessionExtractor func(ctx context.Context, md metadata.MD) (*authz.IdentityCredential, *authz.SessionProof, error)

// GateConfig configures an AdmissionGate for gRPC servers.
type GateConfig struct {
	Admission      *authz.Admission
	Verifier       *authz.SessionVerifier
	Extractor      SessionExtractor
	MethodPolicies map[string]MethodPolicy
	WireDefaults   WireBudget
}

// AdmissionGate enforces authenticated session-bound per-principal admission,
// uncompressed wire limits, bounded CopyRequest, and pre-decode original-wire
// validation before protobuf Unmarshal on gRPC servers.
type AdmissionGate struct {
	admission       *authz.Admission
	verifier        *authz.SessionVerifier
	extractor       SessionExtractor
	customExtractor bool
	policies        map[string]MethodPolicy
	messageKinds    map[protoreflect.FullName]authz.AdmissionRequestKind
	wireDefaults    WireBudget
	codec           *StrictCodec
}

type admittedSessionContextKey struct{}
type rpcAdmissionSlotKey struct{}

// AdmittedSession holds the verified session and active request permit bound to
// an admitted gRPC invocation.
type AdmittedSession struct {
	gate          *AdmissionGate
	streamWrapped bool
	Permit        *authz.AdmissionPermit
	Session       authz.VerifiedSession
}

type rpcAdmissionSlot struct {
	gate           *AdmissionGate
	fullMethod     string
	policy         MethodPolicy
	hasPolicy      bool
	uploadRejected bool
	permit         *authz.AdmissionPermit
	session        authz.VerifiedSession
	err            error
}

type admittedWireTarget struct {
	ctx     context.Context
	permit  *authz.AdmissionPermit
	kind    authz.AdmissionRequestKind
	budget  WireBudget
	msg     proto.Message
	err     error
	decided bool
}

// ContextWithAdmittedSession attaches an admitted permit and verified session to ctx.
func ContextWithAdmittedSession(ctx context.Context, permit *authz.AdmissionPermit, session authz.VerifiedSession) context.Context {
	return context.WithValue(ctx, admittedSessionContextKey{}, AdmittedSession{Permit: permit, Session: session})
}

func contextWithGateAdmittedSession(ctx context.Context, gate *AdmissionGate, permit *authz.AdmissionPermit, session authz.VerifiedSession) context.Context {
	return context.WithValue(ctx, admittedSessionContextKey{}, AdmittedSession{gate: gate, Permit: permit, Session: session})
}

func contextWithGateAdmittedStream(ctx context.Context, gate *AdmissionGate, permit *authz.AdmissionPermit, session authz.VerifiedSession) context.Context {
	return context.WithValue(ctx, admittedSessionContextKey{}, AdmittedSession{gate: gate, streamWrapped: true, Permit: permit, Session: session})
}

// AdmittedSessionFromContext returns the authenticated session and admission
// permit bound to the current RPC context, if present.
func AdmittedSessionFromContext(ctx context.Context) (AdmittedSession, bool) {
	if ctx == nil {
		return AdmittedSession{}, false
	}
	v, ok := ctx.Value(admittedSessionContextKey{}).(AdmittedSession)
	return v, ok && v.Permit != nil
}

// DefaultMethodPolicies returns trusted per-method admission classifications
// across all Canopy v1 gRPC services.
func DefaultMethodPolicies() map[string]MethodPolicy {
	readBudget := WireBudget{
		MaxBytes:    maxWireBudgetBytes,
		MaxWork:     defaultWireWork,
		MaxRepeated: defaultWireRepeated,
		MaxDepth:    defaultWireDepth,
	}
	uploadBudget := WireBudget{
		MaxBytes:    maxUploadWireBytes,
		MaxWork:     defaultWireWork,
		MaxRepeated: defaultWireRepeated,
		MaxDepth:    defaultWireDepth,
	}
	readMethods := []string{
		objectsv1.ObjectService_GetObjects_FullMethodName,
		objectsv1.ObjectService_GetRangePlan_FullMethodName,
		objectsv1.ObjectService_GetObjectRange_FullMethodName,
		objectsv1.ObjectService_Capabilities_FullMethodName,
		controlv1.ChangesetService_CreateChangeset_FullMethodName,
		controlv1.ChangesetService_GetChangeset_FullMethodName,
		controlv1.ChangesetService_GetOperationStatus_FullMethodName,
		controlv1.ChangesetService_ApplyPathEdits_FullMethodName,
		controlv1.RefService_GetRef_FullMethodName,
		controlv1.RefService_CompareAndSwapRef_FullMethodName,
		controlv1.QueryService_GetRootView_FullMethodName,
		controlv1.QueryService_IsAncestor_FullMethodName,
		controlv1.QueryService_MergeBases_FullMethodName,
		controlv1.QueryService_Diff_FullMethodName,
		controlv1.QueryService_PathHistory_FullMethodName,
		controlv1.QueryService_Blame_FullMethodName,
		controlv1.QueryService_FindCopies_FullMethodName,
		controlv1.EditService_Merge_FullMethodName,
		controlv1.EditService_CherryPick_FullMethodName,
		controlv1.EditService_Rebase_FullMethodName,
		controlv1.EditService_Revert_FullMethodName,
		controlv1.IdentityPolicyService_GetPolicy_FullMethodName,
		controlv1.IdentityPolicyService_UpdatePolicy_FullMethodName,
		controlv1.IdentityPolicyService_IssueObjectGrants_FullMethodName,
		controlv1.IdentityPolicyService_PolicyFreshness_FullMethodName,
		workflowsv1.ReviewService_CreateChangeRequest_FullMethodName,
		workflowsv1.ReviewService_AddPatchset_FullMethodName,
		workflowsv1.ReviewService_GetChangeRequest_FullMethodName,
		workflowsv1.ReviewService_AddThread_FullMethodName,
		workflowsv1.ReviewService_ResolveThread_FullMethodName,
		workflowsv1.ReviewService_ReviewPatchset_FullMethodName,
		workflowsv1.ReviewService_EvaluateApprovalPolicy_FullMethodName,
		workflowsv1.ReviewService_LandChange_FullMethodName,
		workflowsv1.ReviewService_GetLandingRecord_FullMethodName,
		workflowsv1.CIService_ScheduleValidation_FullMethodName,
		workflowsv1.CIService_RecordValidation_FullMethodName,
		workflowsv1.CIService_AuthorizeDeploy_FullMethodName,
		workflowsv1.CIService_Bisect_FullMethodName,
		workflowsv1.CIService_ProposeRemediation_FullMethodName,
	}
	policies := make(map[string]MethodPolicy, len(readMethods)+3)
	for _, m := range readMethods {
		policies[m] = MethodPolicy{Kind: authz.AdmissionReadRequest, Wire: readBudget}
	}
	policies[objectsv1.UploadService_BeginUpload_FullMethodName] = MethodPolicy{Kind: authz.AdmissionBeginRequest, Wire: readBudget}
	policies[objectsv1.UploadService_UploadChunks_FullMethodName] = MethodPolicy{Kind: authz.AdmissionUploadRequest, Wire: uploadBudget}
	policies[objectsv1.UploadService_FinishUpload_FullMethodName] = MethodPolicy{Kind: authz.AdmissionUploadRequest, Wire: uploadBudget}
	return policies
}

func defaultMessageKinds() map[protoreflect.FullName]authz.AdmissionRequestKind {
	return map[protoreflect.FullName]authz.AdmissionRequestKind{
		(&objectsv1.BeginUploadRequest{}).ProtoReflect().Descriptor().FullName():  authz.AdmissionBeginRequest,
		(&objectsv1.UploadChunksRequest{}).ProtoReflect().Descriptor().FullName(): authz.AdmissionUploadRequest,
		(&objectsv1.FinishUploadRequest{}).ProtoReflect().Descriptor().FullName(): authz.AdmissionUploadRequest,
	}
}

// NewAdmissionGate constructs a fail-closed gRPC pre-decode admission gate.
func NewAdmissionGate(cfg GateConfig) (*AdmissionGate, error) {
	if cfg.Admission == nil || cfg.Verifier == nil {
		return nil, authz.ErrAdmissionInvalid
	}
	depthBound, err := cfg.Admission.DepthBound()
	if err != nil || depthBound < 1 || depthBound > defaultWireDepth {
		return nil, authz.ErrAdmissionInvalid
	}
	wireDefaults := cfg.WireDefaults
	if wireDefaults == (WireBudget{}) {
		wireDefaults = WireBudget{
			MaxBytes:    maxWireBudgetBytes,
			MaxWork:     defaultWireWork,
			MaxRepeated: defaultWireRepeated,
			MaxDepth:    int(depthBound),
		}
	}
	if wireDefaults.MaxWork == 0 || wireDefaults.MaxWork > defaultWireWork ||
		wireDefaults.MaxRepeated == 0 || wireDefaults.MaxRepeated > defaultWireRepeated ||
		wireDefaults.MaxDepth < 1 || wireDefaults.MaxDepth > int(depthBound) {
		return nil, authz.ErrAdmissionInvalid
	}

	rawPolicies := DefaultMethodPolicies()
	if len(cfg.MethodPolicies) != 0 {
		for method, p := range cfg.MethodPolicies {
			if bp, isBuiltin := rawPolicies[method]; isBuiltin && bp.Kind != authz.AdmissionUploadRequest && p.Kind == authz.AdmissionUploadRequest {
				return nil, authz.ErrAdmissionInvalid
			}
		}
		maps.Copy(rawPolicies, cfg.MethodPolicies)
	}
	policies := make(map[string]MethodPolicy, len(rawPolicies))
	for method, p := range rawPolicies {
		bound, err := cfg.Admission.RequestBound(p.Kind)
		if err != nil || p.Kind == authz.AdmissionResponse || bound == 0 {
			return nil, authz.ErrAdmissionInvalid
		}
		w := p.Wire
		if w == (WireBudget{}) {
			w = wireDefaults
		}
		if w.MaxBytes == 0 || w.MaxBytes > bound {
			w.MaxBytes = bound
		}
		if w.MaxDepth == 0 || w.MaxDepth > int(depthBound) {
			w.MaxDepth = int(depthBound)
		}
		if w.MaxWork == 0 || w.MaxWork > defaultWireWork {
			w.MaxWork = defaultWireWork
		}
		if w.MaxRepeated == 0 || w.MaxRepeated > defaultWireRepeated {
			w.MaxRepeated = defaultWireRepeated
		}
		policies[method] = MethodPolicy{Kind: p.Kind, Wire: w}
	}

	extractor := cfg.Extractor
	customExtractor := extractor != nil
	if extractor == nil {
		extractor = ExtractSessionMetadata
	}
	g := &AdmissionGate{
		admission:       cfg.Admission,
		verifier:        cfg.Verifier,
		extractor:       extractor,
		customExtractor: customExtractor,
		policies:        policies,
		messageKinds:    defaultMessageKinds(),
		wireDefaults:    wireDefaults,
	}
	g.codec = &StrictCodec{gate: g}
	return g, nil
}

// Codec returns the pre-decode StrictCodec bound to this AdmissionGate.
func (g *AdmissionGate) Codec() *StrictCodec {
	if g == nil {
		return nil
	}
	return g.codec
}

func (g *AdmissionGate) maxReadOrBeginRecvMsgSize() int {
	var maxBytes uint64
	for _, k := range []authz.AdmissionRequestKind{
		authz.AdmissionReadRequest,
		authz.AdmissionBeginRequest,
	} {
		if b, err := g.admission.RequestBound(k); err == nil && b > maxBytes {
			maxBytes = b
		}
	}
	if maxBytes == 0 || maxBytes > maxWireBudgetBytes {
		return maxWireBudgetBytes
	}
	return int(maxBytes)
}

func (g *AdmissionGate) maxUploadRecvMsgSize() int {
	b, err := g.admission.RequestBound(authz.AdmissionUploadRequest)
	if err != nil || b == 0 || b > maxUploadWireBytes {
		return maxUploadWireBytes
	}
	return int(b)
}

func (g *AdmissionGate) maxSendMsgSize() int {
	b, err := g.admission.RequestBound(authz.AdmissionResponse)
	if err != nil || b == 0 || b > 16<<20 {
		return 16 << 20
	}
	return int(b)
}

func (g *AdmissionGate) maxConcurrentStreams() uint32 {
	total := g.admission.ConcurrencyBound()
	if total == 0 {
		return 1
	}
	if total > math.MaxUint32-1 {
		return math.MaxUint32 - 1
	}
	return uint32(total)
}

func nilGateServerOptions() []grpc.ServerOption {
	return []grpc.ServerOption{
		grpc.MaxRecvMsgSize(1),
		grpc.MaxSendMsgSize(1),
		grpc.MaxConcurrentStreams(1),
		grpc.InTapHandle(func(ctx context.Context, _ *tap.Info) (context.Context, error) {
			return ctx, status.Error(codes.PermissionDenied, "admission gate unconfigured")
		}),
		grpc.ChainUnaryInterceptor(func(context.Context, any, *grpc.UnaryServerInfo, grpc.UnaryHandler) (any, error) {
			return nil, status.Error(codes.PermissionDenied, "admission gate unconfigured")
		}),
		grpc.ChainStreamInterceptor(func(any, grpc.ServerStream, *grpc.StreamServerInfo, grpc.StreamHandler) error {
			return status.Error(codes.PermissionDenied, "admission gate unconfigured")
		}),
	}
}

// ServerOptions returns the grpc.ServerOption set for read and BeginUpload RPCs
// (2 MiB max receive ceiling enforced before allocation at the length-prefix
// stage), bounded stream concurrency, and strict pre-decode admission.
// Callers must register services via AdmittedServer / RegisterService / Registrar
// (raw unary registration invokes dec before UnaryServerInterceptor) and must use
// Serve(net.Listener) (grpc.Server.ServeHTTP is unsupported).
func (g *AdmissionGate) ServerOptions() []grpc.ServerOption {
	if g == nil {
		return nilGateServerOptions()
	}
	return g.serverOptionsForTier(g.maxReadOrBeginRecvMsgSize(), false, nil, nil, nil)
}

// UploadServerOptions returns the grpc.ServerOption set for upload chunk/finish
// listeners (8 MiB max receive ceiling enforced at the length-prefix stage),
// rejecting non-upload methods on HTTP/2 headers before reading DATA frames.
// Callers must use Serve(net.Listener) (grpc.Server.ServeHTTP is unsupported).
func (g *AdmissionGate) UploadServerOptions() []grpc.ServerOption {
	if g == nil {
		return nilGateServerOptions()
	}
	return g.serverOptionsForTier(g.maxUploadRecvMsgSize(), true, nil, nil, nil)
}

func (g *AdmissionGate) serverOptionsForTier(maxRecv int, uploadOnly bool, creds credentials.TransportCredentials, innerUnary []grpc.UnaryServerInterceptor, innerStream []grpc.StreamServerInterceptor) []grpc.ServerOption {
	tapFn := g.tapHandle
	if uploadOnly {
		tapFn = g.tapHandleUpload
	}
	unary := make([]grpc.UnaryServerInterceptor, 0, 1+len(innerUnary))
	unary = append(unary, g.unaryServerInterceptor(uploadOnly))
	for _, fn := range innerUnary {
		if fn != nil {
			unary = append(unary, fn)
		}
	}
	stream := make([]grpc.StreamServerInterceptor, 0, 1+len(innerStream))
	stream = append(stream, g.streamServerInterceptor(uploadOnly))
	for _, fn := range innerStream {
		if fn != nil {
			stream = append(stream, fn)
		}
	}
	opts := make([]grpc.ServerOption, 0, 10)
	if creds != nil {
		opts = append(opts, grpc.Creds(creds))
	}
	opts = append(opts,
		grpc.MaxRecvMsgSize(maxRecv),
		grpc.MaxSendMsgSize(g.maxSendMsgSize()),
		grpc.MaxConcurrentStreams(g.maxConcurrentStreams()),
		grpc.RPCDecompressor(rejectGzipDecompressor{}),
		grpc.InTapHandle(tapFn),
		grpc.ForceServerCodecV2(g.codec),
		grpc.StatsHandler(&gateStatsHandler{gate: g, uploadOnly: uploadOnly}),
		grpc.ChainUnaryInterceptor(unary...),
		grpc.ChainStreamInterceptor(stream...),
	)
	return opts
}

// AdmittedServerOption configures an AdmittedServer without allowing overrides
// of AdmissionGate size limits, codec, tap handle, concurrency caps, or outer
// admission interceptors.
type AdmittedServerOption func(*admittedServerConfig)

type admittedServerConfig struct {
	creds  credentials.TransportCredentials
	unary  []grpc.UnaryServerInterceptor
	stream []grpc.StreamServerInterceptor
}

// WithServerCredentials attaches transport credentials to an AdmittedServer.
func WithServerCredentials(creds credentials.TransportCredentials) AdmittedServerOption {
	return func(c *admittedServerConfig) {
		c.creds = creds
	}
}

// WithInnerUnaryInterceptor appends unary interceptors inner to (after)
// AdmissionGate authentication, quota, and policy enforcement.
func WithInnerUnaryInterceptor(interceptors ...grpc.UnaryServerInterceptor) AdmittedServerOption {
	return func(c *admittedServerConfig) {
		c.unary = append(c.unary, interceptors...)
	}
}

// WithInnerStreamInterceptor appends stream interceptors inner to (after)
// AdmissionGate authentication, quota, and policy enforcement.
func WithInnerStreamInterceptor(interceptors ...grpc.StreamServerInterceptor) AdmittedServerOption {
	return func(c *admittedServerConfig) {
		c.stream = append(c.stream, interceptors...)
	}
}

// AdmittedServer encapsulates *grpc.Server without exposing raw RegisterService
// or http.Handler ServeHTTP, ensuring every registered service goes through
// AdmissionGate.WrapServiceDesc and net.Listener transport bounds apply.
type AdmittedServer struct {
	srv  *grpc.Server
	gate *AdmissionGate
}

// RegisterService wraps desc via AdmissionGate and registers impl on the server.
func (s *AdmittedServer) RegisterService(desc *grpc.ServiceDesc, impl any) {
	if s == nil || s.srv == nil {
		return
	}
	s.gate.RegisterService(s.srv, desc, impl)
}

// Serve accepts incoming connections on lis until stopped or closed.
func (s *AdmittedServer) Serve(lis net.Listener) error { return s.srv.Serve(lis) }

// Stop stops the server immediately.
func (s *AdmittedServer) Stop() { s.srv.Stop() }

// GracefulStop stops the server gracefully.
func (s *AdmittedServer) GracefulStop() { s.srv.GracefulStop() }

// GetServiceInfo returns metadata about registered services.
func (s *AdmittedServer) GetServiceInfo() map[string]grpc.ServiceInfo {
	return s.srv.GetServiceInfo()
}

// NewServer constructs a Read/Begin gRPC server configured with ServerOptions
// whose RegisterService enforces WrapServiceDesc before protobuf decoding.
func (g *AdmissionGate) NewServer(extra ...AdmittedServerOption) (*AdmittedServer, error) {
	if g == nil {
		return nil, authz.ErrAdmissionInvalid
	}
	var cfg admittedServerConfig
	for _, opt := range extra {
		if opt != nil {
			opt(&cfg)
		}
	}
	opts := g.serverOptionsForTier(g.maxReadOrBeginRecvMsgSize(), false, cfg.creds, cfg.unary, cfg.stream)
	return &AdmittedServer{srv: grpc.NewServer(opts...), gate: g}, nil
}

// NewUploadServer constructs an Upload gRPC server configured with
// UploadServerOptions whose RegisterService enforces WrapServiceDesc.
func (g *AdmissionGate) NewUploadServer(extra ...AdmittedServerOption) (*AdmittedServer, error) {
	if g == nil {
		return nil, authz.ErrAdmissionInvalid
	}
	var cfg admittedServerConfig
	for _, opt := range extra {
		if opt != nil {
			opt(&cfg)
		}
	}
	opts := g.serverOptionsForTier(g.maxUploadRecvMsgSize(), true, cfg.creds, cfg.unary, cfg.stream)
	return &AdmittedServer{srv: grpc.NewServer(opts...), gate: g}, nil
}

type rejectGzipDecompressor struct{}

func (rejectGzipDecompressor) Type() string { return "gzip" }
func (rejectGzipDecompressor) Do(io.Reader) ([]byte, error) {
	return nil, status.Error(codes.InvalidArgument, "compressed request rejected")
}

func (g *AdmissionGate) methodPolicy(fullMethod string) (MethodPolicy, bool) {
	p, ok := g.policies[fullMethod]
	return p, ok
}

type gateRegistrar struct {
	gate *AdmissionGate
	reg  grpc.ServiceRegistrar
}

func (r gateRegistrar) RegisterService(desc *grpc.ServiceDesc, impl any) {
	r.gate.RegisterService(r.reg, desc, impl)
}

// Registrar adapts reg so generated pb.Register*Server helpers automatically
// wrap service descriptors with AdmissionGate.
func (g *AdmissionGate) Registrar(reg grpc.ServiceRegistrar) grpc.ServiceRegistrar {
	return gateRegistrar{gate: g, reg: reg}
}

// RegisterService wraps desc so authentication, per-principal admission, and
// bounded CopyRequest/ValidateOriginal run before protobuf message decoding, and
// registers it with reg.
func (g *AdmissionGate) RegisterService(reg grpc.ServiceRegistrar, desc *grpc.ServiceDesc, impl any) {
	reg.RegisterService(g.WrapServiceDesc(desc), impl)
}

// WrapServiceDesc returns a shallow copy of desc whose unary and streaming
// handlers enforce VerifiedSession-bound admission and CopyRequest + original
// wire validation before protobuf Unmarshal.
func (g *AdmissionGate) WrapServiceDesc(desc *grpc.ServiceDesc) *grpc.ServiceDesc {
	if desc == nil {
		return nil
	}
	wrapped := *desc
	if g == nil {
		if len(desc.Methods) != 0 {
			wrapped.Methods = make([]grpc.MethodDesc, len(desc.Methods))
			for i, md := range desc.Methods {
				wrapped.Methods[i] = grpc.MethodDesc{
					MethodName: md.MethodName,
					Handler: func(any, context.Context, func(any) error, grpc.UnaryServerInterceptor) (any, error) {
						return nil, status.Error(codes.PermissionDenied, "admission gate unconfigured")
					},
				}
			}
		}
		if len(desc.Streams) != 0 {
			wrapped.Streams = make([]grpc.StreamDesc, len(desc.Streams))
			for i, sd := range desc.Streams {
				wrapped.Streams[i] = grpc.StreamDesc{
					StreamName:    sd.StreamName,
					ServerStreams: sd.ServerStreams,
					ClientStreams: sd.ClientStreams,
					Handler: func(any, grpc.ServerStream) error {
						return status.Error(codes.PermissionDenied, "admission gate unconfigured")
					},
				}
			}
		}
		return &wrapped
	}
	if len(desc.Methods) != 0 {
		wrapped.Methods = make([]grpc.MethodDesc, len(desc.Methods))
		for i, md := range desc.Methods {
			fullMethod := "/" + desc.ServiceName + "/" + md.MethodName
			orig := md.Handler
			policy, hasPolicy := g.methodPolicy(fullMethod)
			wrapped.Methods[i] = grpc.MethodDesc{
				MethodName: md.MethodName,
				Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					if !hasPolicy {
						return nil, status.Error(codes.Unimplemented, "unimplemented")
					}
					if err := checkIncomingCompression(ctx); err != nil {
						return nil, err
					}
					var permit *authz.AdmissionPermit
					var vs authz.VerifiedSession
					if slot, ok := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot); ok && slot != nil && slot.gate == g {
						if slot.err != nil {
							return nil, slot.err
						}
						if slot.permit != nil {
							// Keep slot.permit held through stream.SendMsg until stats.End.
							permit, vs = slot.permit, slot.session
						}
					}
					if permit == nil {
						var err error
						permit, vs, err = g.authenticateAndAcquire(ctx)
						if err != nil {
							return nil, err
						}
						defer permit.Release()
					}
					ctx = contextWithGateAdmittedSession(ctx, g, permit, vs)
					wrappedDec := func(msg any) error {
						pm := messageV2Of(msg)
						if pm == nil {
							return status.Error(codes.InvalidArgument, "invalid request")
						}
						target := &admittedWireTarget{
							ctx:    ctx,
							permit: permit,
							kind:   policy.Kind,
							budget: policy.Wire,
							msg:    pm,
						}
						if err := dec(target); err != nil {
							if target.err != nil {
								return target.err
							}
							return mapWireOrAdmissionError(err)
						}
						if target.err != nil {
							return target.err
						}
						if !target.decided {
							return status.Error(codes.InvalidArgument, "invalid request")
						}
						return nil
					}
					resp, err := orig(srv, ctx, wrappedDec, interceptor)
					if err != nil {
						return nil, err
					}
					if msg := messageV2Of(resp); msg != nil {
						if err := g.admission.Check(authz.AdmissionResponseBytes, uint64(proto.Size(msg))); err != nil {
							return nil, mapWireOrAdmissionError(err)
						}
					}
					return resp, nil
				},
			}
		}
	}
	if len(desc.Streams) != 0 {
		wrapped.Streams = make([]grpc.StreamDesc, len(desc.Streams))
		for i, sd := range desc.Streams {
			fullMethod := "/" + desc.ServiceName + "/" + sd.StreamName
			orig := sd.Handler
			policy, hasPolicy := g.methodPolicy(fullMethod)
			clientStreams := sd.ClientStreams
			wrapped.Streams[i] = grpc.StreamDesc{
				StreamName:    sd.StreamName,
				ServerStreams: sd.ServerStreams,
				ClientStreams: sd.ClientStreams,
				Handler: func(srv any, ss grpc.ServerStream) error {
					ctx := ss.Context()
					if admitted, ok := ctx.Value(admittedSessionContextKey{}).(AdmittedSession); ok && admitted.Permit != nil && admitted.gate == g && admitted.streamWrapped {
						return orig(srv, ss)
					}
					if !hasPolicy {
						return status.Error(codes.Unimplemented, "unimplemented")
					}
					if err := checkIncomingCompression(ctx); err != nil {
						return err
					}
					var permit *authz.AdmissionPermit
					var vs authz.VerifiedSession
					if slot, ok := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot); ok && slot != nil && slot.gate == g {
						if slot.err != nil {
							return slot.err
						}
						if slot.permit != nil {
							permit, vs = slot.permit, slot.session
						}
					}
					if permit == nil {
						var err error
						permit, vs, err = g.authenticateAndAcquire(ctx)
						if err != nil {
							return err
						}
						defer permit.Release()
					}
					ctx = contextWithGateAdmittedStream(ctx, g, permit, vs)
					return orig(srv, &admittedServerStream{
						ServerStream: ss,
						ctx:          ctx,
						gate:         g,
						permit:       permit,
						policy:       policy,
						clientStream: clientStreams,
					})
				},
			}
		}
	}
	return &wrapped
}

type admittedServerStream struct {
	grpc.ServerStream
	ctx          context.Context
	gate         *AdmissionGate
	permit       *authz.AdmissionPermit
	policy       MethodPolicy
	clientStream bool
}

func (s *admittedServerStream) Context() context.Context { return s.ctx }

func (s *admittedServerStream) SendMsg(m any) error {
	if s.gate != nil {
		if msg := messageV2Of(m); msg != nil {
			if err := s.gate.admission.Check(authz.AdmissionResponseBytes, uint64(proto.Size(msg))); err != nil {
				return mapWireOrAdmissionError(err)
			}
		}
	}
	return s.ServerStream.SendMsg(m)
}

func (s *admittedServerStream) RecvMsg(m any) error {
	if _, alreadyTarget := m.(*admittedWireTarget); alreadyTarget {
		return s.ServerStream.RecvMsg(m)
	}
	pm := messageV2Of(m)
	if pm == nil {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	target := &admittedWireTarget{
		ctx:    s.ctx,
		permit: s.permit,
		kind:   s.policy.Kind,
		budget: s.policy.Wire,
		msg:    pm,
	}
	if err := s.ServerStream.RecvMsg(target); err != nil {
		if target.err != nil {
			return target.err
		}
		return mapWireOrAdmissionError(err)
	}
	if target.err != nil {
		return target.err
	}
	if !target.decided {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	return nil
}

// tapHandle rejects compressed requests, unknown methods, and missing/invalid
// credential proofs on HTTP/2 HEADERS before any DATA frame is read.
// It never blocks on Admission queues because HTTP/2 connection mutexes are held.
func (g *AdmissionGate) tapHandle(ctx context.Context, info *tap.Info) (context.Context, error) {
	return g.tapCheck(ctx, info, false)
}

func (g *AdmissionGate) tapHandleUpload(ctx context.Context, info *tap.Info) (context.Context, error) {
	return g.tapCheck(ctx, info, true)
}

// tapCheck performs only O(1) bounded local checks on HTTP/2 HEADERS (compression,
// policy/tier membership, and credential envelope framing) so multiplexed I/O on
// the connection goroutine never blocks on revocation lookups or queues.
func (g *AdmissionGate) tapCheck(ctx context.Context, info *tap.Info, uploadOnly bool) (context.Context, error) {
	if info == nil {
		return ctx, status.Error(codes.InvalidArgument, "invalid request")
	}
	if err := checkMetadataCompression(info.Header); err != nil {
		return ctx, err
	}
	p, ok := g.methodPolicy(info.FullMethodName)
	if !ok {
		return ctx, status.Error(codes.Unimplemented, "unimplemented")
	}
	if uploadOnly && p.Kind != authz.AdmissionUploadRequest {
		return ctx, status.Error(codes.Unimplemented, "upload listener admits upload RPCs only")
	}
	if !g.customExtractor {
		if _, _, err := ExtractSessionMetadata(ctx, info.Header); err != nil {
			return ctx, status.Error(codes.Unauthenticated, "unauthenticated")
		}
	}
	return ctx, nil
}

func checkMetadataCompression(md metadata.MD) error {
	for _, enc := range md.Get("grpc-encoding") {
		if enc != "" && !strings.EqualFold(enc, encoding.Identity) {
			return status.Error(codes.InvalidArgument, "compressed request rejected")
		}
	}
	return nil
}

func checkIncomingCompression(ctx context.Context) error {
	md, ok := metadata.FromIncomingContext(ctx)
	if !ok {
		return nil
	}
	return checkMetadataCompression(md)
}

func (g *AdmissionGate) authenticateAndAcquire(ctx context.Context) (*authz.AdmissionPermit, authz.VerifiedSession, error) {
	if ctx == nil {
		return nil, authz.VerifiedSession{}, status.Error(codes.InvalidArgument, "invalid context")
	}
	if err := ctx.Err(); err != nil {
		return nil, authz.VerifiedSession{}, mapWireOrAdmissionError(err)
	}
	md, _ := metadata.FromIncomingContext(ctx)
	cred, proof, err := g.extractor(ctx, md)
	if err != nil {
		return nil, authz.VerifiedSession{}, status.Error(codes.Unauthenticated, "unauthenticated")
	}
	permit, vs, err := g.admission.AcquireSession(ctx, g.verifier, cred, proof)
	if err != nil {
		return nil, authz.VerifiedSession{}, mapWireOrAdmissionError(err)
	}
	return permit, vs, nil
}

type gateStatsHandler struct {
	gate       *AdmissionGate
	uploadOnly bool
}

func (h *gateStatsHandler) TagRPC(ctx context.Context, info *stats.RPCTagInfo) context.Context {
	if info == nil {
		return ctx
	}
	p, ok := h.gate.methodPolicy(info.FullMethodName)
	slot := &rpcAdmissionSlot{
		gate:       h.gate,
		fullMethod: info.FullMethodName,
		policy:     p,
		hasPolicy:  ok,
	}
	if h.uploadOnly && ok && p.Kind != authz.AdmissionUploadRequest {
		slot.uploadRejected = true
		slot.err = status.Error(codes.Unimplemented, "upload listener admits upload RPCs only")
	}
	return context.WithValue(ctx, rpcAdmissionSlotKey{}, slot)
}

func (h *gateStatsHandler) HandleRPC(ctx context.Context, rs stats.RPCStats) {
	slot, ok := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot)
	if !ok || slot == nil || slot.gate != h.gate {
		return
	}
	switch s := rs.(type) {
	case *stats.InHeader:
		if s.Compression != "" && !strings.EqualFold(s.Compression, encoding.Identity) {
			slot.err = status.Error(codes.InvalidArgument, "compressed request rejected")
		}
	case *stats.Begin:
		if slot.err != nil {
			return
		}
		if !slot.hasPolicy {
			slot.err = status.Error(codes.Unimplemented, "unimplemented")
			return
		}
		if err := checkIncomingCompression(ctx); err != nil {
			slot.err = err
			return
		}
		permit, vs, err := h.gate.authenticateAndAcquire(ctx)
		if err != nil {
			slot.err = err
			return
		}
		slot.permit = permit
		slot.session = vs
	case *stats.End:
		if slot.permit != nil {
			slot.permit.Release()
			slot.permit = nil
		}
	}
}

func (h *gateStatsHandler) TagConn(ctx context.Context, _ *stats.ConnTagInfo) context.Context {
	return ctx
}
func (h *gateStatsHandler) HandleConn(context.Context, stats.ConnStats) {}

// UnaryServerInterceptor ensures authenticated session admission and rejects
// unwrapped unary handlers without masking slot or FailedPrecondition errors.
func (g *AdmissionGate) UnaryServerInterceptor() grpc.UnaryServerInterceptor {
	return g.unaryServerInterceptor(false)
}

func (g *AdmissionGate) unaryServerInterceptor(uploadOnly bool) grpc.UnaryServerInterceptor {
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if admitted, ok := ctx.Value(admittedSessionContextKey{}).(AdmittedSession); ok && admitted.Permit != nil && admitted.gate == g {
			if slot, ok := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot); ok && slot != nil && slot.gate == g && slot.err != nil {
				return nil, slot.err
			}
			return handler(ctx, req)
		}
		if err := checkIncomingCompression(ctx); err != nil {
			return nil, err
		}
		if info == nil {
			return nil, status.Error(codes.Unimplemented, "unimplemented")
		}
		p, ok := g.methodPolicy(info.FullMethod)
		if !ok {
			return nil, status.Error(codes.Unimplemented, "unimplemented")
		}
		if uploadOnly && p.Kind != authz.AdmissionUploadRequest {
			return nil, status.Error(codes.Unimplemented, "upload listener admits upload RPCs only")
		}
		if slot, ok := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot); ok && slot != nil && slot.gate == g {
			if slot.err != nil {
				return nil, slot.err
			}
		} else {
			permit, vs, err := g.authenticateAndAcquire(ctx)
			if err != nil {
				return nil, err
			}
			permit.Release()
			_ = vs
		}
		return nil, status.Error(codes.FailedPrecondition, "unwrapped unary handler rejected: register via AdmissionGate")
	}
}

// StreamServerInterceptor ensures authenticated session admission and
// pre-decode request checks for streaming RPCs even without WrapServiceDesc.
func (g *AdmissionGate) StreamServerInterceptor() grpc.StreamServerInterceptor {
	return g.streamServerInterceptor(false)
}

func (g *AdmissionGate) streamServerInterceptor(uploadOnly bool) grpc.StreamServerInterceptor {
	return func(srv any, ss grpc.ServerStream, info *grpc.StreamServerInfo, handler grpc.StreamHandler) error {
		ctx := ss.Context()
		if admitted, ok := ctx.Value(admittedSessionContextKey{}).(AdmittedSession); ok && admitted.Permit != nil && admitted.gate == g && admitted.streamWrapped {
			return handler(srv, ss)
		}
		if info == nil {
			return status.Error(codes.Unimplemented, "unimplemented")
		}
		if err := checkIncomingCompression(ctx); err != nil {
			return err
		}
		policy, hasPolicy := g.methodPolicy(info.FullMethod)
		if !hasPolicy {
			return status.Error(codes.Unimplemented, "unimplemented")
		}
		if uploadOnly && policy.Kind != authz.AdmissionUploadRequest {
			return status.Error(codes.Unimplemented, "upload listener admits upload RPCs only")
		}
		if slot, ok := ctx.Value(rpcAdmissionSlotKey{}).(*rpcAdmissionSlot); ok && slot != nil && slot.gate == g {
			if slot.err != nil {
				return slot.err
			}
			if slot.permit != nil {
				ctx = contextWithGateAdmittedStream(ctx, g, slot.permit, slot.session)
				return handler(srv, &admittedServerStream{
					ServerStream: ss,
					ctx:          ctx,
					gate:         g,
					permit:       slot.permit,
					policy:       policy,
					clientStream: info.IsClientStream,
				})
			}
		}
		permit, vs, err := g.authenticateAndAcquire(ctx)
		if err != nil {
			return err
		}
		defer permit.Release()
		ctx = contextWithGateAdmittedStream(ctx, g, permit, vs)
		return handler(srv, &admittedServerStream{
			ServerStream: ss,
			ctx:          ctx,
			gate:         g,
			permit:       permit,
			policy:       policy,
			clientStream: info.IsClientStream,
		})
	}
}

// StrictCodec implements grpc/encoding.CodecV2 with bounded pre-decode
// CopyRequest and strict original-wire structural/depth/work validation before
// protobuf Unmarshal, and bounded response sizing on Marshal.
type StrictCodec struct {
	gate *AdmissionGate
}

func (c *StrictCodec) Name() string { return "proto" }

func (c *StrictCodec) Marshal(v any) (mem.BufferSlice, error) {
	msg := messageV2Of(v)
	if msg == nil {
		return nil, status.Error(codes.InvalidArgument, "invalid message")
	}
	size := proto.Size(msg)
	if c != nil && c.gate != nil {
		if err := c.gate.admission.Check(authz.AdmissionResponseBytes, uint64(size)); err != nil {
			return nil, mapWireOrAdmissionError(err)
		}
	}
	opts := proto.MarshalOptions{UseCachedSize: true}
	if mem.IsBelowBufferPoolingThreshold(size) {
		b, err := opts.Marshal(msg)
		if err != nil {
			return nil, err
		}
		return mem.BufferSlice{mem.SliceBuffer(b)}, nil
	}
	pool := mem.DefaultBufferPool()
	buf := pool.Get(size)
	if _, err := opts.MarshalAppend((*buf)[:0], msg); err != nil {
		pool.Put(buf)
		return nil, err
	}
	return mem.BufferSlice{mem.NewBuffer(buf, pool)}, nil
}

func (c *StrictCodec) Unmarshal(data mem.BufferSlice, v any) error {
	if target, ok := v.(*admittedWireTarget); ok {
		if target.decided {
			return status.Error(codes.InvalidArgument, "invalid request")
		}
		target.decided = true
		if err := c.unmarshalAdmitted(data, target); err != nil {
			// Store the exact mapped status error and return nil so gRPC's
			// serverStream.RecvMsg does not overwrite the code with codes.Internal.
			target.err = err
		}
		return nil
	}
	return c.unmarshalFallback(data, v)
}

func (c *StrictCodec) unmarshalAdmitted(data mem.BufferSlice, target *admittedWireTarget) error {
	if target.msg == nil || target.permit == nil || c == nil || c.gate == nil {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	if err := target.ctx.Err(); err != nil {
		return mapWireOrAdmissionError(err)
	}
	n := data.Len()
	if n < 0 {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	size := uint64(n)
	bound, err := c.gate.admission.RequestBound(target.kind)
	if err != nil {
		return mapWireOrAdmissionError(err)
	}
	if size > bound || size > target.budget.MaxBytes {
		return status.Error(codes.ResourceExhausted, "resource exhausted")
	}
	reader := data.Reader()
	defer func() { _ = reader.Close() }()
	var rawBuf bytes.Buffer
	copied, err := target.permit.CopyRequest(target.ctx, &rawBuf, reader, target.kind, size, 1, false)
	if err != nil {
		return mapWireOrAdmissionError(err)
	}
	if copied != size || uint64(rawBuf.Len()) != size {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	raw := rawBuf.Bytes()
	desc := target.msg.ProtoReflect().Descriptor()
	if err := validateWireForKind(target.ctx, raw, desc, target.budget, target.kind); err != nil {
		return mapWireOrAdmissionError(err)
	}
	if err := proto.Unmarshal(raw, target.msg); err != nil {
		return status.Error(codes.InvalidArgument, "invalid request")
	}
	return nil
}

func (c *StrictCodec) unmarshalFallback(_ mem.BufferSlice, _ any) error {
	// Raw-registered unary handlers bypass WrapServiceDesc; fail closed without
	// reading, copying, validating, or unmarshaling any request bytes.
	return status.Error(codes.FailedPrecondition, "unwrapped unary handler rejected: register via AdmissionGate")
}

func validateWireForKind(ctx context.Context, raw []byte, desc protoreflect.MessageDescriptor, budget WireBudget, kind authz.AdmissionRequestKind) error {
	if kind != authz.AdmissionUploadRequest {
		return ValidateOriginal(ctx, raw, desc, budget)
	}
	if ctx == nil {
		return ErrWireInvalid
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if nilDescriptor(desc) || budget.MaxBytes == 0 || budget.MaxBytes > maxUploadWireBytes ||
		budget.MaxDepth < 1 || budget.MaxDepth > defaultWireDepth || budget.MaxWork == 0 || budget.MaxWork > defaultWireWork ||
		budget.MaxRepeated == 0 || budget.MaxRepeated > defaultWireRepeated {
		return ErrWireInvalid
	}
	if uint64(len(raw)) > budget.MaxBytes {
		return ErrWireLimit
	}
	v := wireValidator{ctx: ctx, budget: budget}
	if err := v.message(raw, desc, 1); err != nil {
		return err
	}
	return ctx.Err()
}

func messageV2Of(v any) proto.Message {
	switch m := v.(type) {
	case protoadapt.MessageV1:
		return protoadapt.MessageV2Of(m)
	case protoadapt.MessageV2:
		return m
	default:
		return nil
	}
}

func mapWireOrAdmissionError(err error) error {
	if err == nil {
		return nil
	}
	if _, ok := status.FromError(err); ok {
		return err
	}
	switch {
	case errors.Is(err, context.Canceled):
		return status.Error(codes.Canceled, "canceled")
	case errors.Is(err, context.DeadlineExceeded):
		return status.Error(codes.DeadlineExceeded, "deadline exceeded")
	case errors.Is(err, authz.ErrUnauthenticated):
		return status.Error(codes.Unauthenticated, "unauthenticated")
	case errors.Is(err, authz.ErrAdmissionLimit), errors.Is(err, authz.ErrAdmissionReleased), errors.Is(err, ErrWireLimit):
		return status.Error(codes.ResourceExhausted, "resource exhausted")
	case errors.Is(err, authz.ErrAdmissionInvalid), errors.Is(err, ErrWireInvalid), errors.Is(err, io.ErrUnexpectedEOF):
		return status.Error(codes.InvalidArgument, "invalid request")
	default:
		return status.Error(codes.InvalidArgument, "invalid request")
	}
}

// AppendSessionMetadata encodes an IdentityCredential and SessionProof into
// outgoing gRPC metadata headers. This framing conveys opaque internal proofs to
// the peer's SessionVerifier; it performs no signing or authorization itself.
func AppendSessionMetadata(ctx context.Context, cred *authz.IdentityCredential, proof *authz.SessionProof) (context.Context, error) {
	if ctx == nil {
		return nil, authz.ErrUnauthenticated
	}
	idBytes, err := encodeIdentityCredential(cred)
	if err != nil {
		return nil, err
	}
	sessBytes, err := encodeSessionProof(proof)
	if err != nil {
		return nil, err
	}
	return metadata.AppendToOutgoingContext(ctx, IdentityMetadataKey, string(idBytes), SessionMetadataKey, string(sessBytes)), nil
}

// ExtractSessionMetadata decodes bounded IdentityCredential and SessionProof
// values from incoming gRPC metadata without normalizing strings or verifying signatures.
func ExtractSessionMetadata(ctx context.Context, md metadata.MD) (*authz.IdentityCredential, *authz.SessionProof, error) {
	if ctx == nil || md == nil {
		return nil, nil, authz.ErrUnauthenticated
	}
	idVals := md.Get(IdentityMetadataKey)
	sessVals := md.Get(SessionMetadataKey)
	if len(idVals) != 1 || len(sessVals) != 1 {
		return nil, nil, authz.ErrUnauthenticated
	}
	cred, err := decodeIdentityCredential([]byte(idVals[0]))
	if err != nil {
		return nil, nil, err
	}
	proof, err := decodeSessionProof([]byte(sessVals[0]))
	if err != nil {
		return nil, nil, err
	}
	return cred, proof, nil
}

func appendFramedString(dst []byte, s string) ([]byte, error) {
	if len(s) == 0 || len(s) > maxIdentityClaimBytes {
		return nil, authz.ErrUnauthenticated
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...), nil
}

func readFramedString(src *[]byte) (string, error) {
	if len(*src) < 4 {
		return "", authz.ErrUnauthenticated
	}
	n := binary.BigEndian.Uint32((*src)[:4])
	*src = (*src)[4:]
	if n == 0 || n > maxIdentityClaimBytes || int(n) > len(*src) {
		return "", authz.ErrUnauthenticated
	}
	s := string((*src)[:n])
	*src = (*src)[n:]
	return s, nil
}

func encodeIdentityCredential(c *authz.IdentityCredential) ([]byte, error) {
	if c == nil || len(c.Signature) != 64 {
		return nil, authz.ErrUnauthenticated
	}
	b := []byte(identityHeaderMagic)
	var err error
	for _, s := range []string{c.Claims.Issuer, c.Claims.KeyID, c.Claims.Subject, string(c.Claims.Class), c.Claims.Audience} {
		b, err = appendFramedString(b, s)
		if err != nil {
			return nil, err
		}
	}
	b = binary.BigEndian.AppendUint64(b, uint64(c.Claims.NotBeforeUnix))
	b = binary.BigEndian.AppendUint64(b, uint64(c.Claims.ExpiresAtUnix))
	b = append(b, c.Signature...)
	if len(b) > maxIdentityHeaderBytes {
		return nil, authz.ErrUnauthenticated
	}
	return b, nil
}

func decodeIdentityCredential(raw []byte) (*authz.IdentityCredential, error) {
	if len(raw) < len(identityHeaderMagic)+16+64 || len(raw) > maxIdentityHeaderBytes || string(raw[:len(identityHeaderMagic)]) != identityHeaderMagic {
		return nil, authz.ErrUnauthenticated
	}
	b := raw[len(identityHeaderMagic):]
	var parts [5]string
	var err error
	for i := range parts {
		parts[i], err = readFramedString(&b)
		if err != nil {
			return nil, err
		}
	}
	if len(b) != 16+64 {
		return nil, authz.ErrUnauthenticated
	}
	nb := int64(binary.BigEndian.Uint64(b[:8]))
	exp := int64(binary.BigEndian.Uint64(b[8:16]))
	sig := append([]byte(nil), b[16:80]...)
	return &authz.IdentityCredential{
		Claims: authz.IdentityClaims{
			Issuer:        parts[0],
			KeyID:         parts[1],
			Subject:       parts[2],
			Class:         authz.PrincipalClass(parts[3]),
			Audience:      parts[4],
			NotBeforeUnix: nb,
			ExpiresAtUnix: exp,
		},
		Signature: sig,
	}, nil
}

func encodeSessionProof(p *authz.SessionProof) ([]byte, error) {
	if p == nil || p.Version != 1 || len(p.Signature) != 64 {
		return nil, authz.ErrUnauthenticated
	}
	c := p.Claims
	b := make([]byte, 0, 256)
	b = append(b, sessionHeaderMagic...)
	b = append(b, p.Version)
	var err error
	for _, s := range []string{c.AuthorityIssuer, c.KeyID, c.Principal.Issuer, c.Principal.Subject, string(c.Principal.Class), c.Audience, c.Tenant} {
		b, err = appendFramedString(b, s)
		if err != nil {
			return nil, err
		}
	}
	b = append(b, c.CredentialHash[:]...)
	b = append(b, c.Repository[:]...)
	b = append(b, c.Session[:]...)
	b = binary.BigEndian.AppendUint64(b, c.Generation)
	b = binary.BigEndian.AppendUint64(b, uint64(c.NotBeforeUnix))
	b = binary.BigEndian.AppendUint64(b, uint64(c.ExpiresAtUnix))
	b = append(b, p.Signature...)
	if len(b) > maxSessionHeaderBytes {
		return nil, fmt.Errorf("%w: session header exceeds bound", authz.ErrUnauthenticated)
	}
	return b, nil
}

func decodeSessionProof(raw []byte) (*authz.SessionProof, error) {
	if len(raw) < len(sessionHeaderMagic)+1+32+16+32+24+64 || len(raw) > maxSessionHeaderBytes || string(raw[:len(sessionHeaderMagic)]) != sessionHeaderMagic {
		return nil, authz.ErrUnauthenticated
	}
	b := raw[len(sessionHeaderMagic):]
	ver := b[0]
	b = b[1:]
	if ver != 1 {
		return nil, authz.ErrUnauthenticated
	}
	var parts [7]string
	var err error
	for i := range parts {
		parts[i], err = readFramedString(&b)
		if err != nil {
			return nil, err
		}
	}
	if len(b) != 32+16+32+24+64 {
		return nil, authz.ErrUnauthenticated
	}
	var c authz.SessionClaims
	c.AuthorityIssuer = parts[0]
	c.KeyID = parts[1]
	c.Principal = authz.PrincipalID{
		Issuer:  parts[2],
		Subject: parts[3],
		Class:   authz.PrincipalClass(parts[4]),
	}
	c.Audience = parts[5]
	c.Tenant = parts[6]
	copy(c.CredentialHash[:], b[:32])
	copy(c.Repository[:], b[32:48])
	copy(c.Session[:], b[48:80])
	c.Generation = binary.BigEndian.Uint64(b[80:88])
	c.NotBeforeUnix = int64(binary.BigEndian.Uint64(b[88:96]))
	c.ExpiresAtUnix = int64(binary.BigEndian.Uint64(b[96:104]))
	sig := append([]byte(nil), b[104:168]...)
	return &authz.SessionProof{
		Version:   ver,
		Claims:    c,
		Signature: sig,
	}, nil
}
