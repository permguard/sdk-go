// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"syscall"
)

// maxIdleConnections bounds the connections a client keeps open between calls.
const maxIdleConnections = 16

type httpTransport struct {
	endpoint *url.URL
	base     string
	address  string
	tls      tlsBase
	auth     authorizer

	mu     sync.Mutex
	idle   []*wireConn
	closed bool
}

func newHTTPTransport(endpoint *url.URL, tls tlsBase, auth authorizer) *httpTransport {
	return &httpTransport{
		endpoint: endpoint,
		base:     httpBase(endpoint),
		address:  hostPort(endpoint),
		tls:      tls,
		auth:     auth,
	}
}

// httpBase is where an HTTP endpoint's calls go: its scheme, its host and port, and its path,
// written without a trailing `/`.
func httpBase(endpoint *url.URL) string {
	return endpoint.Scheme + "://" + endpoint.Host + strings.TrimRight(endpoint.EscapedPath(), "/")
}

// httpURL is the URL of an HTTP call, the one its DPoP proof's `htu` names: the endpoint's base,
// then the operation's path.
func httpURL(base, path string) string { return base + path }

func (transport *httpTransport) evaluate(
	ctx context.Context,
	request *EvaluateRequest,
	many bool,
) (*EvaluateResponse, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return nil, fmt.Errorf("encode Permguard evaluation request: %w", err)
	}
	path := evaluationPath
	if many {
		path = evaluationsPath
	}

	var response EvaluateResponse
	if err := transport.call(ctx, http.MethodPost, path, body, true, &response); err != nil {
		return nil, err
	}
	return &response, nil
}

// configuration reads the discovery document, which asks no credential.
func (transport *httpTransport) configuration(ctx context.Context) (*Configuration, error) {
	var configuration Configuration
	if err := transport.call(ctx, http.MethodGet, configurationPath, nil, false, &configuration); err != nil {
		return nil, err
	}
	return &configuration, nil
}

// call sends one request on a connection of the client's, with the credential when `credential`
// says so. A DPoP proof refused for its nonce is signed again with the nonce the answer gave and
// sent once more on the same connection; a second refusal is the answer.
func (transport *httpTransport) call(
	ctx context.Context,
	method string,
	path string,
	body []byte,
	credential bool,
	target any,
) error {
	// The connection shows the certificate whatever the call, so a listener with mutual TLS
	// answers the discovery document too; only an operation's call carries a token.
	conn, err := transport.take(ctx, transport.auth)
	if err != nil {
		return err
	}
	auth := transport.auth
	if !credential {
		auth = nil
	}
	request, err := newRequest(method, httpURL(transport.base, path), "application/json", body)
	if err != nil {
		conn.close()
		return fmt.Errorf("create Permguard HTTP request: %w", err)
	}
	var response *http.Response
	var payload []byte
	for attempt := 0; ; attempt++ {
		proved := false
		if auth != nil {
			var headers [][2]string
			headers, proved, err = auth.headers(ctx, conn.listener, transport.address, conn.shown, method, httpURL(transport.base, path), conn.nonce)
			if err != nil {
				transport.put(conn)
				return err
			}
			for _, header := range headers {
				request.Header.Set(header[0], header[1])
			}
		}
		request.Body, request.ContentLength = nopBody(body), int64(len(body))
		response, payload, err = conn.roundTrip(ctx, request)
		if err != nil && conn.reused && attempt == 0 && conn.answered == 0 && closedIdle(err) && ctx.Err() == nil {
			// A kept connection its listener closed while it was idle: nothing came back, and the
			// request goes once on a new connection, whose handshake tells its listener again.
			conn.close()
			if conn, err = transport.take(ctx, auth); err != nil {
				return err
			}
			attempt--
			continue
		}
		// An error here is an answer the data plane never gave (BUG-0284).
		if err != nil {
			conn.close()
			return clientFailure(ctx, dataPlaneNamed, err)
		}
		if _, again := asksNonce(response, payload); again && proved && attempt == 0 && !conn.broken {
			continue
		}
		break
	}
	transport.put(conn)

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		if _, nonce := asksNonce(response, payload); response.StatusCode == http.StatusUnauthorized && auth != nil && !nonce {
			auth.refused()
		}
		return refusalFromHTTP(response.StatusCode, payload)
	}
	if err := json.Unmarshal(payload, target); err != nil {
		return &Refusal{
			Class: ClassUnavailable, Code: CodeMalformedResponse,
			Message: fmt.Sprintf("the data plane's answer does not read: %v", err),
		}
	}
	return nil
}

// take is an idle connection showing the certificate the credential holds now, or a new one: a
// connection that shows a certificate replaced since is closed, so a certificate, its token and
// the connection that shows them rotate together.
func (transport *httpTransport) take(ctx context.Context, auth authorizer) (*wireConn, error) {
	var shown *Certificate
	if auth != nil {
		var err error
		if shown, err = auth.certificate(ctx); err != nil {
			return nil, err
		}
	}
	var stale []*wireConn
	transport.mu.Lock()
	var kept *wireConn
	for len(transport.idle) > 0 && kept == nil {
		conn := transport.idle[len(transport.idle)-1]
		transport.idle = transport.idle[:len(transport.idle)-1]
		if sameCertificate(conn.shown, shown) {
			kept = conn
		} else {
			stale = append(stale, conn)
		}
	}
	transport.mu.Unlock()
	for _, conn := range stale {
		conn.close()
	}
	if kept != nil {
		kept.reused = true
		return kept, nil
	}
	conn, err := dialWire(ctx, transport.endpoint, transport.tls, shown)
	if err != nil {
		return nil, clientFailure(ctx, dataPlaneNamed, err)
	}
	return conn, nil
}

// closedIdle says whether a request failed because its kept connection was closed by its peer: a
// write refused, or the end of the stream where the answer was to begin.
func closedIdle(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// put keeps a connection that can carry another request, or closes it.
func (transport *httpTransport) put(conn *wireConn) {
	transport.mu.Lock()
	keep := !conn.broken && !transport.closed && len(transport.idle) < maxIdleConnections
	if keep {
		transport.idle = append(transport.idle, conn)
	}
	transport.mu.Unlock()
	if !keep {
		conn.close()
	}
}

func refusalFromHTTP(status int, payload []byte) error {
	refusal := &Refusal{HTTPStatus: status}
	if err := json.Unmarshal(payload, refusal); err != nil || refusal.Message == "" {
		refusal.Message = printable(strings.TrimSpace(string(payload)), 1024)
		if refusal.Message == "" {
			refusal.Message = http.StatusText(status)
		}
	}
	if refusal.Class == "" {
		refusal.Class = httpClass(status)
	}
	if refusal.Code == "" {
		refusal.Code = CodeHTTPStatus
	}
	return refusal
}

func httpClass(status int) string {
	switch status {
	case http.StatusBadRequest, http.StatusUnprocessableEntity:
		return ClassValidation
	case http.StatusConflict:
		return ClassConflict
	case http.StatusUnauthorized, http.StatusForbidden:
		return ClassAuthorization
	case http.StatusNotFound:
		return ClassNotFound
	case http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return ClassUnavailable
	default:
		return ClassInternal
	}
}

// close closes every connection kept; it is safe to call more than once.
func (transport *httpTransport) close() error {
	transport.mu.Lock()
	defer transport.mu.Unlock()
	transport.closed = true
	for _, conn := range transport.idle {
		conn.close()
	}
	transport.idle = nil
	return nil
}
