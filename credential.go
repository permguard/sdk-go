// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"time"
)

// What a client proves itself with (`req1-iam-community.md` SDKs, D31): one Credential, which the
// client asks three questions, and nothing else.
//
// | Question    | Asked                                      | Answer                                                         |
// | ----------- | ------------------------------------------ | -------------------------------------------------------------- |
// | Certificate | for every connection, before its handshake | The certificate the connection shows, or none                  |
// | ProofKey    | for a token bound by DPoP                  | The key every DPoP proof of its requests is signed with        |
// | Token       | when no token held serves                  | A token for the resource, bound as the listener's profile asks |
//
// The SDK builds in a certificate with its key (CredentialFromFiles), an SVID of the SPIFFE
// Workload API (CredentialFromSPIFFE), a JWT of an `oidc` Identity Source read from a file
// (CredentialFromJWTFile) or asked of a provider (CredentialFromJWTProvider), and a token given
// with the key it is bound to (CredentialFromToken, CredentialFromTokenWithCertificate);
// CredentialFromEnv takes the one the environment names. A package outside the SDK implements
// Credential for a credential of its own, and may exchange it at the Authority Plane through
// TokenRequest.Endpoint.

// Credential is what a client proves itself with. Its methods are called concurrently.
type Credential interface {
	// Certificate is the client certificate, with its key and chain, every connection to the data
	// plane and to the Authority Plane shows: read each time it is asked, so a certificate
	// replaced is the one the next connection shows. Nil for a credential without one, which
	// reaches no listener that asks for a client certificate.
	Certificate(ctx context.Context) (*Certificate, error)
	// ProofKey is the key DPoP proofs are signed with: a certificate's own key; for a JWT, a key
	// the credential makes once, in memory; for a token given, the key it is bound to.
	ProofKey(ctx context.Context) (*ProofKey, error)
	// Token is a token for request.Resource, bound as request.Binding asks.
	Token(ctx context.Context, request TokenRequest) (Token, error)
}

// Binding is how a token is bound to its holder's key (`req1-iam-community.md` Token profiles):
// exactly one, as the listener's profile asks.
type Binding int

const (
	// BindingCertificate binds the token to the certificate shown, `cnf.x5t#S256`: toward a
	// listener that asks for a client certificate, the token sent as `Bearer` beside it.
	BindingCertificate Binding = iota + 1
	// BindingDPoP binds the token to the proof key, `cnf.jkt`: toward a listener that asks for
	// none, the token sent as `DPoP` with a proof of the key.
	BindingDPoP
)

func (b Binding) String() string {
	switch b {
	case BindingCertificate:
		return "certificate"
	case BindingDPoP:
		return "DPoP"
	default:
		return "no binding"
	}
}

// TokenRequest is what a client asks its credential a token for.
type TokenRequest struct {
	// Resource is the identifier of the data plane the token is for, its `aud`: the one the
	// caller named, never one a server said.
	Resource string
	// Binding is how the token is bound: to the certificate shown, or to the proof key.
	Binding Binding
	// Endpoint is the token endpoint of the Authority Plane the Platform Plane names, where a
	// credential exchanges a certificate or a JWT for a token.
	Endpoint *TokenEndpoint
}

// TokenType is a token's scheme in the `Authorization` header.
type TokenType string

const (
	// TokenTypeDPoP is a token bound by `cnf.jkt`, sent with a DPoP proof of its key.
	TokenTypeDPoP TokenType = "DPoP"
	// TokenTypeBearer is a token bound by `cnf.x5t#S256` to the certificate it is sent beside.
	TokenTypeBearer TokenType = "Bearer"
)

// Token is an access token and what it is bound to. Its String never shows its value.
type Token struct {
	// Value is the token itself.
	Value string
	// Type is its scheme: DPoP for a token bound to a key, Bearer for one bound to a certificate.
	Type TokenType
	// ExpiresAt is when it stops being valid.
	ExpiresAt time.Time
	// Bound is the thumbprint it is bound to: the proof key's `jkt` for a DPoP token, the
	// certificate's `x5t#S256` for a Bearer one.
	Bound string
}

// String names the token, never its value.
func (t Token) String() string {
	return string(t.Type) + " token bound to " + t.Bound + " until " + t.ExpiresAt.UTC().Format(time.RFC3339)
}

// GoString names the token, never its value, as String does.
func (t Token) GoString() string { return t.String() }
