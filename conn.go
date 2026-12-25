// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"time"
)

// The client's own HTTP/1.1 connections. A connection is the unit the target's rules speak of:
// its handshake tells the listener's profile, a listener that asks for a client certificate runs
// mutual TLS and one that asks for none runs TLS; it shows one certificate, the one its tokens
// are bound to; it keeps the DPoP nonce its replica gave, and a request refused `use_dpop_nonce` is
// sent again on it, so the retry reaches the replica whose nonce it is.

// listener is how the listener a connection reached authenticates its callers, as its handshake
// showed.
type listener int

const (
	// listenerPlain is a connection without TLS: nothing is presented on it.
	listenerPlain listener = iota
	// listenerTLS asked for no client certificate: a token bound to a key travels with a DPoP proof.
	listenerTLS
	// listenerMTLS asked for one: a token bound to the certificate travels beside it.
	listenerMTLS
)

// maxResponseBytes bounds an answer read.
const maxResponseBytes = 16 << 20

// tlsBase is the client's TLS configuration: the authorities a server's certificate is checked
// against, and, for a server that must prove an identifier, that identifier.
type tlsBase struct {
	config *tls.Config
	// expect is the identifier a server's certificate must name as its one URI SAN, when set.
	expect string
}

// byDNSName is the base that proves a server of the partition by its DNS name alone: the Platform
// Plane and the Authority Plane, never by the identifier expected of the data plane.
func (b tlsBase) byDNSName() tlsBase {
	return tlsBase{config: b.config}
}

// handshakeConfig is the configuration of one handshake toward `serverName`, showing `shown` when
// the server asks for a certificate, recording in `asked` whether it did.
func (b tlsBase) handshakeConfig(serverName string, shown *Certificate, asked *atomic.Bool, protocols []string) *tls.Config {
	config := &tls.Config{MinVersion: tls.VersionTLS12}
	if b.config != nil {
		config = b.config.Clone()
	}
	if config.ServerName == "" {
		config.ServerName = serverName
	}
	config.NextProtos = protocols
	// Every connection makes a full handshake, so it tells whether its listener asks for a
	// certificate: a resumed session would not.
	config.ClientSessionCache = nil
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		asked.Store(true)
		if shown == nil {
			return &tls.Certificate{}, nil
		}
		return &shown.certificate, nil
	}
	if b.expect != "" {
		expect := b.expect
		config.VerifyConnection = func(state tls.ConnectionState) error {
			return provesIdentifier(state.PeerCertificates, expect)
		}
	}
	return config
}

// provesIdentifier refuses a server whose certificate does not name `expect` as its one URI SAN:
// a server reached that is not the Plane named, `identity_mismatch`.
func provesIdentifier(chain []*x509.Certificate, expect string) error {
	if len(chain) == 0 || len(chain[0].URIs) != 1 || chain[0].URIs[0].String() != expect {
		return &Refusal{
			Class:   ClassConflict,
			Code:    CodeIdentityMismatch,
			Message: fmt.Sprintf("the server is not %s: its certificate names no such URI SAN", expect),
		}
	}
	return nil
}

// wireConn is one connection of the client's.
type wireConn struct {
	conn     net.Conn
	reader   *bufio.Reader
	listener listener
	// shown is the certificate the handshake showed, nil when none was.
	shown *Certificate
	// nonce is the DPoP nonce the connection's replica gave last.
	nonce string
	// broken is a connection that can carry no other request.
	broken bool
	// reused is a connection kept from an earlier request.
	reused bool
	// answered counts the bytes read of the answer to the request on it now.
	answered int64
}

// counting counts the bytes a connection reads.
type counting struct {
	conn  net.Conn
	count *int64
}

func (c counting) Read(buffer []byte) (int, error) {
	read, err := c.conn.Read(buffer)
	*c.count += int64(read)
	return read, err
}

func newWireConn(conn net.Conn, on listener, shown *Certificate) *wireConn {
	held := &wireConn{conn: conn, listener: on, shown: shown}
	held.reader = bufio.NewReader(counting{conn: conn, count: &held.answered})
	return held
}

// dialWire connects to `endpoint` (`http`, `https`, `grpcs` hosts alike), over TLS unless it is
// `http`, showing `shown` when the server asks for a certificate.
func dialWire(ctx context.Context, endpoint *url.URL, base tlsBase, shown *Certificate) (*wireConn, error) {
	address := hostPort(endpoint)
	var dialer net.Dialer
	raw, err := dialer.DialContext(ctx, "tcp", address)
	if err != nil {
		return nil, err
	}
	if endpoint.Scheme == "http" {
		return newWireConn(raw, listenerPlain, nil), nil
	}
	var asked atomic.Bool
	secured := tls.Client(raw, base.handshakeConfig(endpoint.Hostname(), shown, &asked, []string{"http/1.1"}))
	if err := secured.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	if asked.Load() {
		return newWireConn(secured, listenerMTLS, shown), nil
	}
	return newWireConn(secured, listenerTLS, shown), nil
}

// roundTrip sends `request` on the connection and reads its answer whole, at most
// maxResponseBytes. The context bounds both; a connection the context interrupted, or whose
// answer asked to close it, carries nothing more.
func (c *wireConn) roundTrip(ctx context.Context, request *http.Request) (*http.Response, []byte, error) {
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.conn.SetDeadline(deadline)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() {
			c.broken = true
		}
		_ = c.conn.SetDeadline(time.Time{})
	}()
	c.answered = int64(c.reader.Buffered())
	var buffered bytes.Buffer
	if err := request.Write(&buffered); err != nil {
		c.broken = true
		return nil, nil, err
	}
	// One write, so a listener that closes after reading the request never meets a second one.
	if _, err := c.conn.Write(buffered.Bytes()); err != nil {
		c.broken = true
		return nil, nil, err
	}
	response, err := http.ReadResponse(c.reader, request)
	if err != nil {
		c.broken = true
		return nil, nil, err
	}
	defer response.Body.Close()
	payload, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes+1))
	if err != nil {
		c.broken = true
		return nil, nil, err
	}
	if len(payload) > maxResponseBytes {
		c.broken = true
		return nil, nil, &Refusal{
			Class: ClassUnavailable, Code: CodeMalformedResponse,
			Message: fmt.Sprintf("the answer exceeds %d bytes", maxResponseBytes),
		}
	}
	if response.Close {
		c.broken = true
	}
	if nonce := response.Header.Get("DPoP-Nonce"); nonce != "" {
		c.nonce = nonce
	}
	return response, payload, nil
}

func (c *wireConn) close() { _ = c.conn.Close() }

// hostPort is the endpoint's host and port, the scheme's when it names none: 443 over TLS, 80 in
// plaintext, as the Permguard command line has it (BUG-0317).
func hostPort(endpoint *url.URL) string {
	if endpoint.Port() != "" {
		return endpoint.Host
	}
	port := "443"
	if endpoint.Scheme == "http" || endpoint.Scheme == "grpc" {
		port = "80"
	}
	return net.JoinHostPort(endpoint.Hostname(), port)
}

// newRequest is a request of `method` to `target` with `body`, asking JSON.
func newRequest(method, target, contentType string, body []byte) (*http.Request, error) {
	request, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", contentType)
	}
	return request, nil
}

// asksNonce says whether an answer refuses a DPoP proof for its nonce (RFC 9449, section 8), by
// its challenge, its error or its code, and gives the nonce to sign with.
func asksNonce(response *http.Response, payload []byte) (string, bool) {
	nonce := response.Header.Get("DPoP-Nonce")
	if nonce == "" || (response.StatusCode != http.StatusUnauthorized && response.StatusCode != http.StatusBadRequest) {
		return "", false
	}
	if strings.Contains(response.Header.Get("WWW-Authenticate"), CodeUseDPoPNonce) ||
		bytes.Contains(payload, []byte(`"`+CodeUseDPoPNonce+`"`)) {
		return nonce, true
	}
	return "", false
}

// nopBody is a request's body of `body`, read once.
func nopBody(body []byte) io.ReadCloser { return io.NopCloser(bytes.NewReader(body)) }
