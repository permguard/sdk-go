// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

// The classes of a Refusal: those of the Permguard contracts' registry (`contracts/codes.json`),
// and ClassAuthorization, the class every Permguard SDK gives a credential refused or a caller
// without the permission, which the Planes answer as a denial, `401` or `403`, without a class.
const (
	ClassValidation    = "validation"
	ClassAuthorization = "authorization"
	ClassNotFound      = "not_found"
	ClassConflict      = "conflict"
	ClassUnavailable   = "unavailable"
	ClassInternal      = "internal"
)

// The stable codes this SDK answers with, or reads in a Plane's answer, each the one of the
// Permguard contracts' registry (`contracts/codes.json`). A Plane answers many more: a Refusal
// carries whatever code it sent.
const (
	// CodeUsage is a client used as it cannot be: a credential, a resource or an endpoint missing,
	// malformed, or one that cannot go together with another.
	CodeUsage = "usage"
	// CodeTimeout is a call whose timeout, or whose context's deadline, passed.
	CodeTimeout = "timeout"
	// CodeConnectFailed is a Plane the client could not reach, whatever kept it from answering: a
	// refused, reset or closed connection, a name that does not resolve, a TLS handshake that
	// fails. With CodeTimeout, class ClassUnavailable, it is the refusal of a call that failed in
	// the client, the same on HTTP and gRPC (BUG-0284). A caller's own cancellation is not a
	// refusal: it is the context's error.
	CodeConnectFailed = "connect_failed"
	// CodeTLSClientCertificateRequired is a listener that asks for a client certificate, reached
	// with a credential that shows none: a JWT, or a token given bound to a key.
	CodeTLSClientCertificateRequired = "tls_client_certificate_required"
	// CodeIdentityMismatch is a server reached that is not the Plane the client named: its
	// certificate does not name the resource as its URI SAN (WithExpectIdentifier).
	CodeIdentityMismatch = "identity_mismatch"
	// CodeMalformedResponse is an answer that does not read as the contract's: the data plane's, the
	// Platform Plane's document or the Authority Plane's token answer. Class ClassUnavailable.
	CodeMalformedResponse = "malformed_response"
	// CodeHTTPStatus is an HTTP answer that carried no code of its own.
	CodeHTTPStatus = "http_status"
	// CodeUnauthenticated is a credential refused, or a token the client will not send.
	CodeUnauthenticated = "unauthenticated"
	// CodeForbidden is a caller without the permission for what it asked.
	CodeForbidden = "forbidden"
	// CodeInvalidArgument is an identifier, a prefix, a reference or a resource refused.
	CodeInvalidArgument = "invalid_argument"
	// CodeInvalidSelector is a selector refused: another resource profile, none, or `profile/*`.
	CodeInvalidSelector = "invalid_selector"
	// CodeUseDPoPNonce is a DPoP proof without the replica's current nonce: the client signs again
	// with the nonce the answer gives, once.
	CodeUseDPoPNonce = "use_dpop_nonce"
	// CodeInvalidDPoPProof is a DPoP proof refused; at the token endpoint, a JWT presented without
	// the proof its token is bound by.
	CodeInvalidDPoPProof = "invalid_dpop_proof"
	// CodeInvalidTarget is a `resource` that is not among the caller's destinations.
	CodeInvalidTarget = "invalid_target"
	// CodeTenantForbidden is a caller reaching outside its tenant.
	CodeTenantForbidden = "tenant_forbidden"
	// CodeTenantFenced is a call about a tenant its fence does not serve.
	CodeTenantFenced = "tenant_fenced"
	// CodeLedgerExpired is a call on a zone whose mirrors expired.
	CodeLedgerExpired = "ledger_expired"
	// CodePayloadMalformed is a request that is not JSON.
	CodePayloadMalformed = "payload_malformed"
	// CodeValueUnrepresentable is an integer past what both transports carry exactly.
	CodeValueUnrepresentable = "value_unrepresentable"
)
