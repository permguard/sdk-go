// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"time"
)

// authorizer is what a client sends to authenticate: asked by the transports for the attestation
// a new connection shows, and for the headers of every request on a connection.
type authorizer interface {
	// attested is the attestation a new connection shows; nil for a client without one.
	attested() (*attestation, error)
	// headers are the headers of one request of `method` to `url` (without query) on a connection
	// to `on` at `address`, showing `shown`, with the `nonce` the connection was given: the
	// `Authorization` header and, toward a TLS listener, its DPoP proof, which `proved` says.
	headers(ctx context.Context, on listener, address string, shown *attestation, method, url, nonce string) (headers [][2]string, proved bool, err error)
	// refused drops the token a listener refused: the next request obtains another.
	refused()
}

// tokenAuthorizer sends the tokens a credential obtains toward one resource.
type tokenAuthorizer struct {
	source   *tokenSource
	resource string
}

func (a *tokenAuthorizer) attested() (*attestation, error) {
	if a.source.credentials.attestation == nil {
		return nil, nil
	}
	return a.source.credentials.attestation.current()
}

func (a *tokenAuthorizer) headers(ctx context.Context, on listener, address string, shown *attestation, method, url, nonce string) ([][2]string, bool, error) {
	issued, err := a.source.token(ctx, a.resource, on, address, shown)
	if err != nil {
		return nil, false, err
	}
	if issued.profile != profileDPoP {
		return [][2]string{{"authorization", "Bearer " + issued.token}}, false, nil
	}
	proof, err := a.source.proofKeyFor(shown).proof(method, url, issued.token, nonce, time.Now())
	if err != nil {
		return nil, false, usage(err.Error())
	}
	return [][2]string{{"authorization", "DPoP " + issued.token}, {"dpop", proof}}, true, nil
}

func (a *tokenAuthorizer) refused() { a.source.forget() }

// givenToken sends a token the caller obtained elsewhere, as it is: a bearer, on TLS only.
type givenToken struct{ token string }

func (givenToken) attested() (*attestation, error) { return nil, nil }

// String never shows the token.
func (givenToken) String() string { return "a token given by the caller" }

// GoString never shows the token.
func (givenToken) GoString() string { return "a token given by the caller" }

func (g givenToken) headers(_ context.Context, on listener, address string, _ *attestation, _, _, _ string) ([][2]string, bool, error) {
	if on == listenerMTLS {
		return nil, false, &Refusal{
			Class: ClassValidation,
			Code:  CodeTLSClientCertificateRequired,
			Message: address + " asks for a client certificate, and this client holds only a token. " +
				"Use a certificate (PERMGUARD_TLS_CERT_FILE, PERMGUARD_TLS_KEY_FILE) or a listener without mutual TLS.",
		}
	}
	return [][2]string{{"authorization", "Bearer " + g.token}}, false, nil
}

func (givenToken) refused() {}

// checkGivenToken refuses a given token that is not an access key's bearer for `resource`: an
// access token (`typ` `at+jwt`), bound to no key (no `cnf`), whose `aud` is the resource. It is
// refused before anything is sent, as in every Permguard SDK.
func checkGivenToken(token, resource string) error {
	header, claims, ok := jwtParts(token)
	if !ok || header["typ"] != "at+jwt" {
		return usage("the token given is not an access token, a JWT of `typ` at+jwt")
	}
	if _, bound := claims["cnf"]; bound {
		return usage("the token given is bound to a key (`cnf`): only an access key's bearer is given; " +
			"a credential with a key gets its own tokens")
	}
	if claims["aud"] != resource {
		return usage("the token given is not for " + resource + ": its `aud` names another destination")
	}
	return nil
}
