// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	pdpv1 "github.com/permguard/sdk-go/internal/grpc/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

const (
	grpcErrorClass = "permguard-error-class"
	grpcErrorCode  = "permguard-error-code"
	grpcDPoPNonce  = "dpop-nonce"
	// grpcConfigurationMethod is the discovery call, which asks no credential.
	grpcConfigurationMethod = "/permguard.data.v1.PolicyDecisionPoint/GetConfiguration"
)

// grpcTransport is a gRPC channel to the data plane. With an attestation, the channel is the
// attestation's: when the attestation is replaced, a new channel shows the new one, and the old is
// closed once the calls it carries had their time, so a certificate, its token and the connection
// that shows them rotate together.
type grpcTransport struct {
	target  string
	address string
	tls     *tlsBase
	auth    authorizer
	timeout time.Duration

	mu      sync.Mutex
	channel *grpc.ClientConn
	shown   *attestation
	closed  bool
	// retired are the channels of attestations replaced, closed once their calls had their time.
	retired []*grpc.ClientConn
	// refusedHandshake is why the client refused the last connection's handshake, which gRPC
	// reports only as a connection that failed; none once a handshake succeeds.
	refusedHandshake atomic.Pointer[Refusal]
}

// retire closes a channel of an attestation replaced.
func (transport *grpcTransport) retire(channel *grpc.ClientConn) {
	transport.mu.Lock()
	for index, held := range transport.retired {
		if held == channel {
			transport.retired = append(transport.retired[:index], transport.retired[index+1:]...)
			break
		}
	}
	transport.mu.Unlock()
	_ = channel.Close()
}

func newGRPCTransport(endpoint *url.URL, base tlsBase, auth authorizer, timeout time.Duration) (*grpcTransport, error) {
	transport := &grpcTransport{
		target:  hostPort(endpoint),
		address: hostPort(endpoint),
		auth:    auth,
		timeout: timeout,
	}
	if endpoint.Scheme == "grpcs" {
		transport.tls = &base
	}
	var shown *attestation
	if auth != nil {
		var err error
		if shown, err = auth.attested(); err != nil {
			return nil, err
		}
	}
	channel, err := transport.dial(shown)
	if err != nil {
		return nil, err
	}
	transport.channel, transport.shown = channel, shown
	return transport, nil
}

// dial makes the channel of the attestation `shown`.
func (transport *grpcTransport) dial(shown *attestation) (*grpc.ClientConn, error) {
	options := []grpc.DialOption{grpc.WithUnaryInterceptor(transport.intercept)}
	if transport.tls == nil {
		options = append(options, grpc.WithTransportCredentials(insecure.NewCredentials()))
	} else {
		options = append(options, grpc.WithTransportCredentials(&showingTLS{transport: transport, shown: shown}))
	}
	if transport.auth != nil {
		options = append(options, grpc.WithPerRPCCredentials(&perCall{transport: transport}))
	}
	channel, err := grpc.NewClient(transport.target, options...)
	if err != nil {
		return nil, fmt.Errorf("create Permguard gRPC client: %w", err)
	}
	return channel, nil
}

// client is the client of the channel of the attestation held now.
func (transport *grpcTransport) client() (pdpv1.PolicyDecisionPointClient, error) {
	var shown *attestation
	if transport.auth != nil {
		var err error
		if shown, err = transport.auth.attested(); err != nil {
			return nil, err
		}
	}
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if shown != transport.shown && !transport.closed {
		channel, err := transport.dial(shown)
		if err != nil {
			return nil, err
		}
		// The calls on the channel of the attestation replaced have their time, then it closes.
		old := transport.channel
		transport.retired = append(transport.retired, old)
		time.AfterFunc(transport.timeout, func() { transport.retire(old) })
		transport.channel, transport.shown = channel, shown
	}
	return pdpv1.NewPolicyDecisionPointClient(transport.channel), nil
}

func (transport *grpcTransport) evaluate(
	ctx context.Context,
	request *EvaluateRequest,
	many bool,
) (*EvaluateResponse, error) {
	wire, err := requestToProto(request)
	if err != nil {
		return nil, fmt.Errorf("encode Permguard gRPC request: %w", err)
	}
	client, err := transport.client()
	if err != nil {
		return nil, err
	}
	var header metadata.MD
	var trailer metadata.MD
	var response *pdpv1.EvaluateResponse
	if many {
		response, err = client.EvaluateMany(ctx, wire, grpc.Header(&header), grpc.Trailer(&trailer))
	} else {
		response, err = client.Evaluate(ctx, wire, grpc.Header(&header), grpc.Trailer(&trailer))
	}
	if err != nil {
		return nil, transport.refusal(ctx, err, header, trailer)
	}
	return responseFromProto(response), nil
}

func (transport *grpcTransport) configuration(ctx context.Context) (*Configuration, error) {
	client, err := transport.client()
	if err != nil {
		return nil, err
	}
	var header metadata.MD
	var trailer metadata.MD
	response, err := client.GetConfiguration(ctx, &pdpv1.GetConfigurationRequest{},
		grpc.Header(&header), grpc.Trailer(&trailer))
	if err != nil {
		return nil, transport.refusal(ctx, err, header, trailer)
	}
	return configurationFromProto(response), nil
}

// callState is what one call's credential said, for its interceptor to read.
type callState struct {
	refusal error
	proved  bool
}

type callStateKey struct{}

// intercept runs a call, keeps the DPoP nonce its answer gives for its connection, and, when a
// proof was refused for its nonce, signs again with the new one and sends the call once more on
// the same connection; a second refusal is the answer.
func (transport *grpcTransport) intercept(
	ctx context.Context,
	method string,
	request, reply any,
	channel *grpc.ClientConn,
	invoker grpc.UnaryInvoker,
	options ...grpc.CallOption,
) error {
	for attempt := 0; ; attempt++ {
		state := &callState{}
		var reached peer.Peer
		var header, trailer metadata.MD
		call := append(append([]grpc.CallOption(nil), options...), grpc.Peer(&reached), grpc.Header(&header), grpc.Trailer(&trailer))
		err := invoker(context.WithValue(ctx, callStateKey{}, state), method, request, reply, channel, call...)
		if state.refusal != nil {
			return state.refusal
		}
		nonce := firstOf(trailer, header, grpcDPoPNonce)
		if held, ok := reached.AuthInfo.(*connInfo); ok && nonce != "" {
			held.setNonce(nonce)
		}
		if err == nil {
			return nil
		}
		code := firstOf(trailer, header, grpcErrorCode)
		if code == CodeUseDPoPNonce && state.proved && nonce != "" && attempt == 0 {
			continue
		}
		if status.Code(err) == codes.Unauthenticated && code != CodeUseDPoPNonce && transport.auth != nil {
			transport.auth.refused()
		}
		return err
	}
}

func firstOf(trailer, header metadata.MD, key string) string {
	if value := trailer.Get(key); len(value) > 0 {
		return value[0]
	}
	if value := header.Get(key); len(value) > 0 {
		return value[0]
	}
	return ""
}

// connInfo is what a connection's handshake showed: the listener's profile, the attestation shown
// and the DPoP nonce its replica gave last.
type connInfo struct {
	credentials.TLSInfo
	listener listener
	shown    *attestation

	mu    sync.Mutex
	nonce string
}

func (c *connInfo) setNonce(nonce string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.nonce = nonce
}

func (c *connInfo) heldNonce() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.nonce
}

// showingTLS is TLS that shows the attestation of its channel when the server asks for a
// certificate, and tells each connection's listener profile by whether it asked. A client whose
// credential has no certificate refuses a listener that asks for one, before anything is sent.
type showingTLS struct {
	transport *grpcTransport
	shown     *attestation
}

func (s *showingTLS) ClientHandshake(ctx context.Context, authority string, raw net.Conn) (net.Conn, credentials.AuthInfo, error) {
	host, _, err := net.SplitHostPort(authority)
	if err != nil {
		host = authority
	}
	var asked atomic.Bool
	secured := tls.Client(raw, s.transport.tls.handshakeConfig(host, s.shown, &asked, []string{"h2"}))
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		// gRPC reports a failed handshake only as an unavailable connection: the client's own
		// refusal, such as another identity than the one expected, is kept to answer with.
		var refusal *Refusal
		if errors.As(err, &refusal) {
			s.transport.refusedHandshake.Store(refusal)
			return nil, nil, refusal
		}
		return nil, nil, err
	}
	if auth := s.transport.auth; asked.Load() && s.shown == nil && auth != nil {
		_, _, err := auth.headers(ctx, listenerMTLS, s.transport.address, nil, "POST", "", "")
		var refusal *Refusal
		if errors.As(err, &refusal) {
			s.transport.refusedHandshake.Store(refusal)
			_ = secured.Close()
			return nil, nil, refusal
		}
	}
	s.transport.refusedHandshake.Store(nil)
	info := &connInfo{
		TLSInfo: credentials.TLSInfo{
			State:          secured.ConnectionState(),
			CommonAuthInfo: credentials.CommonAuthInfo{SecurityLevel: credentials.PrivacyAndIntegrity},
		},
		listener: listenerTLS,
		shown:    s.shown,
	}
	if asked.Load() {
		info.listener = listenerMTLS
	}
	return secured, info, nil
}

func (s *showingTLS) ServerHandshake(net.Conn) (net.Conn, credentials.AuthInfo, error) {
	return nil, nil, fmt.Errorf("a Permguard client serves no connection")
}

func (s *showingTLS) Info() credentials.ProtocolInfo {
	return credentials.ProtocolInfo{SecurityProtocol: "tls"}
}

func (s *showingTLS) Clone() credentials.TransportCredentials {
	return &showingTLS{transport: s.transport, shown: s.shown}
}

func (s *showingTLS) OverrideServerName(string) error { return nil }

// grpcURL is the URL a gRPC call's DPoP proof names, the Planes' gRPC profile of RFC 9449:
// `https://<host>:<port>/<service>/<method>`, on TLS whatever the endpoint's scheme says.
func grpcURL(address, method string) string { return "https://" + address + method }

// perCall is the credential of each call: the token toward the data plane for the connection the
// call goes on, and toward a TLS listener its DPoP proof, whose `htu` is
// `https://<host>:<port>/<service>/<method>`.
type perCall struct{ transport *grpcTransport }

func (p *perCall) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	info, ok := credentials.RequestInfoFromContext(ctx)
	if !ok || info.Method == grpcConfigurationMethod {
		return nil, nil
	}
	held, ok := info.AuthInfo.(*connInfo)
	if !ok {
		return nil, status.Error(codes.Unauthenticated, "the connection was made without the client's TLS")
	}
	headers, proved, err := p.transport.auth.headers(ctx, held.listener, p.transport.address, held.shown, "POST",
		grpcURL(p.transport.address, info.Method), held.heldNonce())
	state, _ := ctx.Value(callStateKey{}).(*callState)
	if err != nil {
		if state != nil {
			state.refusal = err
		}
		return nil, status.Error(codes.Unauthenticated, err.Error())
	}
	if state != nil {
		state.proved = proved
	}
	values := make(map[string]string, len(headers))
	for _, header := range headers {
		values[strings.ToLower(header[0])] = header[1]
	}
	return values, nil
}

func (p *perCall) RequireTransportSecurity() bool { return true }

// refusal is the refusal of a call that failed: the client's own, when it refused the
// connection's handshake, else what gRPC says.
func (transport *grpcTransport) refusal(ctx context.Context, err error, header, trailer metadata.MD) error {
	if status.Code(err) == codes.Unavailable {
		if refused := transport.refusedHandshake.Load(); refused != nil {
			return refused
		}
	}
	return refusalFromGRPC(ctx, err, header, trailer)
}

func refusalFromGRPC(ctx context.Context, err error, header, trailer metadata.MD) error {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal
	}
	held, ok := status.FromError(err)
	if !ok {
		return clientFailure(ctx, dataPlaneNamed, err)
	}
	lookup := func(key string) string { return firstOf(trailer, header, key) }
	// What the client's own gRPC library reported, not the data plane: a timeout, the caller's
	// cancellation, or a data plane it could not reach, as the HTTP transport reports them
	// (BUG-0284). A status the data plane sent carries its own class and code.
	if lookup(grpcErrorCode) == "" {
		switch held.Code() {
		case codes.Canceled:
			if ctx.Err() != nil {
				return ctx.Err()
			}
		case codes.DeadlineExceeded:
			return &Refusal{
				Class:    ClassUnavailable,
				Code:     CodeTimeout,
				Message:  "the data plane did not answer within the call's timeout",
				GRPCCode: held.Code(),
			}
		case codes.Unavailable:
			return &Refusal{
				Class:    ClassUnavailable,
				Code:     CodeConnectFailed,
				Message:  "the data plane could not be reached: " + held.Message(),
				GRPCCode: held.Code(),
			}
		}
	}
	class := lookup(grpcErrorClass)
	if class == "" {
		class = grpcClass(held.Code())
	}
	code := lookup(grpcErrorCode)
	if code == "" {
		code = strings.ToLower(held.Code().String())
	}
	return &Refusal{
		Class:    class,
		Code:     code,
		Message:  held.Message(),
		GRPCCode: held.Code(),
	}
}

func grpcClass(code codes.Code) string {
	switch code {
	case codes.InvalidArgument, codes.OutOfRange:
		return ClassValidation
	case codes.FailedPrecondition, codes.AlreadyExists, codes.Aborted:
		return ClassConflict
	case codes.Unauthenticated, codes.PermissionDenied:
		return ClassAuthorization
	case codes.NotFound:
		return ClassNotFound
	case codes.Unavailable, codes.DeadlineExceeded:
		return ClassUnavailable
	default:
		return ClassInternal
	}
}

// close is safe to call more than once: a channel already closed is not an error (BUG-0317).
func (transport *grpcTransport) close() error {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	if transport.closed {
		return nil
	}
	transport.closed = true
	for _, channel := range transport.retired {
		_ = channel.Close()
	}
	transport.retired = nil
	return transport.channel.Close()
}
