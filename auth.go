// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// What a client sends to authenticate, through its Credential (`req1-iam-community.md` SDKs, Token
// profiles, After the token), toward the one data plane the caller names.
//
// | Listener | Asked of the credential       | Token                   | Sent as                                       |
// | -------- | ----------------------------- | ----------------------- | --------------------------------------------- |
// | mTLS     | its certificate, then a token | Bound by `cnf.x5t#S256` | `Authorization: Bearer`, the same certificate |
// | TLS      | its proof key, then a token   | Bound by `cnf.jkt`      | `Authorization: DPoP` and a `DPoP` proof      |
//
// A credential without a certificate never reaches a listener that asks for one: the client
// refuses before anything is sent. A token is held per destination, binding, certificate shown and
// proof key's thumbprint, while it serves, and asked again of the credential when a
// third of its lifetime is left; none outlives the certificate shown, and none is asked with an
// expired one. A token is used only once checked to be what was asked: of the type and bound to the
// thumbprint the listener's profile asks. Nothing here prints a token.

// authorizer is what a client sends to authenticate: asked by the transports for the certificate a
// new connection shows, and for the headers of every request on a connection.
type authorizer interface {
	// certificate is the certificate a new connection shows; nil for a credential without one.
	certificate(ctx context.Context) (*Certificate, error)
	// headers are the headers of one request of `method` to `url` (without query) on a connection
	// to `on` at `address`, showing `shown`, with the `nonce` the connection was given: the
	// `Authorization` header and, toward a TLS listener, its DPoP proof, which `proved` says.
	headers(ctx context.Context, on listener, address string, shown *Certificate, method, url, nonce string) (headers [][2]string, proved bool, err error)
	// refused drops the tokens held: a listener refused one, and the next request asks another.
	refused()
}

// certificateRequired is the refusal of a listener at `address` that asks for a client
// certificate, toward a credential that shows none: before anything is sent.
func certificateRequired(address string) *Refusal {
	return &Refusal{
		Class: ClassValidation,
		Code:  CodeTLSClientCertificateRequired,
		Message: address + " asks for a client certificate, and the credential shows none: use a certificate (" +
			EnvCredentialCert + ", " + EnvCredentialKey + ") or an SVID (" + EnvCredentialSPIFFESocket +
			"), or a listener without mutual TLS.",
	}
}

// heldKey is what a held token is kept under: its destination, its binding, the certificate shown
// and the thumbprint of the proof key toward a TLS listener, so a certificate or a proof key that
// changes never meets a token of the one before.
type heldKey struct {
	resource    string
	binding     Binding
	certificate string
	proofKey    string
}

// held is a token and how long before its end it is asked again: a third of its lifetime.
type held struct {
	token Token
	ahead time.Duration
}

func (h held) serves(now time.Time) bool { return now.Add(h.ahead).Before(h.token.ExpiresAt) }

func (h held) valid(now time.Time) bool { return now.Before(h.token.ExpiresAt) }

// credentialAuthorizer sends the tokens a credential gives toward one resource.
type credentialAuthorizer struct {
	credential Credential
	resource   string
	// platform is the Platform Plane the token endpoint is read at; nil when none is named, which
	// only a credential that never exchanges at the token endpoint does without.
	platform *platformSource
	tls      tlsBase

	mu   sync.Mutex
	held map[heldKey]held
	// asking serializes the asks, so concurrent calls wait for one token rather than ask many; a
	// call waits for it only until its own context ends.
	asking chan struct{}
}

func newCredentialAuthorizer(credential Credential, resource string, platform *platformSource, tls tlsBase) *credentialAuthorizer {
	return &credentialAuthorizer{
		credential: credential, resource: resource, platform: platform, tls: tls.byDNSName(),
		held: map[heldKey]held{}, asking: make(chan struct{}, 1),
	}
}

func (a *credentialAuthorizer) certificate(ctx context.Context) (*Certificate, error) {
	return a.credential.Certificate(ctx)
}

func (a *credentialAuthorizer) headers(ctx context.Context, on listener, address string, shown *Certificate, method, url, nonce string) ([][2]string, bool, error) {
	request := TokenRequest{Resource: a.resource, Binding: BindingDPoP}
	var key *ProofKey
	switch on {
	case listenerMTLS:
		if shown == nil {
			return nil, false, certificateRequired(address)
		}
		request.Binding = BindingCertificate
	default:
		var err error
		if key, err = a.credential.ProofKey(ctx); err != nil {
			return nil, false, err
		}
		if key == nil {
			return nil, false, usage("the credential gives no proof key: a token toward a listener without mutual TLS is bound by DPoP")
		}
	}
	token, err := a.token(ctx, request, shown, key)
	if err != nil {
		return nil, false, err
	}
	if token.Type != TokenTypeDPoP {
		return [][2]string{{"authorization", "Bearer " + token.Value}}, false, nil
	}
	proof, err := key.proof(method, url, token.Value, nonce, time.Now())
	if err != nil {
		return nil, false, usage(err.Error())
	}
	return [][2]string{{"authorization", "DPoP " + token.Value}, {"dpop", proof}}, true, nil
}

// token is the token for `request` on a connection showing `shown`, proved by `key` toward a TLS
// listener: the one held while it serves, otherwise the credential's. Once the certificate has
// expired no new token is asked; the one held serves until it ends, and so does it while the
// Authority Plane cannot give another.
func (a *credentialAuthorizer) token(ctx context.Context, request TokenRequest, shown *Certificate, key *ProofKey) (Token, error) {
	keyed := heldKey{resource: request.Resource, binding: request.Binding}
	if shown != nil {
		keyed.certificate = shown.x5t
	}
	if request.Binding == BindingDPoP && key != nil {
		keyed.proofKey = key.jkt
	}
	if kept, ok := a.serving(keyed); ok {
		return kept.token, nil
	}
	select {
	case a.asking <- struct{}{}:
		defer func() { <-a.asking }()
	case <-ctx.Done():
		return Token{}, clientFailure(ctx, authorityPlaneNamed, ctx.Err())
	}
	if kept, ok := a.serving(keyed); ok {
		return kept.token, nil
	}
	var token Token
	var err error
	if shown != nil && !time.Now().Before(shown.notAfter) {
		err = usage(fmt.Sprintf("the certificate of %s expired at %s: no new token is asked with it; renew the certificate",
			shown.identifier, shown.notAfter.UTC().Format(time.RFC3339)))
	} else {
		request.Endpoint = &TokenEndpoint{
			platform: a.platform, tls: a.tls, resource: request.Resource, binding: request.Binding,
			certificate: shown, proofKey: key,
		}
		if token, err = a.credential.Token(ctx, request); err == nil {
			err = checkToken(token, keyed)
		}
	}
	now := time.Now()
	a.mu.Lock()
	defer a.mu.Unlock()
	if err != nil {
		// While the Authority Plane cannot be reached, the token held serves until it ends; a
		// credential it refused is refused now.
		var refusal *Refusal
		if kept, ok := a.held[keyed]; ok && kept.valid(now) && errors.As(err, &refusal) && refusal.Class == ClassUnavailable {
			return kept.token, nil
		}
		delete(a.held, keyed)
		return Token{}, err
	}
	if shown != nil && shown.notAfter.Before(token.ExpiresAt) {
		token.ExpiresAt = shown.notAfter
	}
	for kept, held := range a.held {
		if !held.valid(now) {
			delete(a.held, kept)
		}
	}
	a.held[keyed] = held{token: token, ahead: token.ExpiresAt.Sub(now) / 3}
	return token, nil
}

// checkToken refuses a token a credential gave that is not the one asked: of the type the binding
// asks, bound to the confirmation asked, one printable word, not yet expired. Nothing is held, and
// nothing is sent.
func checkToken(token Token, asked heldKey) error {
	refused := func(why string) error {
		return &Refusal{Class: ClassAuthorization, Code: CodeUnauthenticated, Message: "the credential gave " + why}
	}
	expected, confirmation := TokenTypeBearer, asked.certificate
	if asked.binding == BindingDPoP {
		expected, confirmation = TokenTypeDPoP, asked.proofKey
	}
	switch {
	case !printableWord(token.Value):
		return refused("a token that is not one printable word")
	case token.Type != expected:
		return refused(fmt.Sprintf("a %s token where a %s one was asked", token.Type, expected))
	case token.Bound != confirmation:
		return refused("a token bound to another confirmation than the one asked")
	case !time.Now().Before(token.ExpiresAt):
		return refused("a token that has expired")
	}
	return nil
}

// serving is the token held for `keyed` while it serves.
func (a *credentialAuthorizer) serving(keyed heldKey) (held, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	kept, ok := a.held[keyed]
	return kept, ok && kept.serves(time.Now())
}

// refused drops every token held: a listener refused one, and the next request asks another.
func (a *credentialAuthorizer) refused() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.held = map[heldKey]held{}
}
