<!--
Copyright (c) 2022 Nitro Agility S.r.l.
SPDX-License-Identifier: Apache-2.0
-->

# Permguard Go SDK

[![Go Reference](https://pkg.go.dev/badge/github.com/permguard/sdk-go.svg)](https://pkg.go.dev/github.com/permguard/sdk-go)
[![licence](https://img.shields.io/badge/licence-Apache--2.0-blue)](https://www.apache.org/licenses/LICENSE-2.0)

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-go/main/assets/readme/hero.png?v=3" alt="Permguard SDK for Go. Ask Permguard, from Go: the official Go client of the Permguard Policy Decision Point, Go 1.23.5 or newer, over HTTP or gRPC, Apache-2.0. Beside it, a Go window creates a client for grpc://localhost:7443 and evaluates whether the User alice may read in the ledger main-ledger of the zone acme; the answer is permit." width="820">
</p>

<p align="center">
  <a href="https://github.com/permguard/permguard"><b>Permguard</b></a> ·
  <a href="https://docs.permguard.com/"><b>Documentation</b></a> ·
  <a href="#install"><b>Install</b></a> ·
  <a href="#quick-start"><b>Quick start</b></a> ·
  <a href="#develop"><b>Develop</b></a>
</p>

**The official Go client of the Permguard Policy Decision Point.**

Before your code acts, it asks Permguard whether a subject may perform an action on a resource, and Permguard answers from the policies of a ledger.
This SDK is how Go code asks: one client for the native, stateless PDP interface `permguard.api.pdp.native.v1`, over HTTP/JSON or gRPC, with the same request and the same answer on both.

<p align="center">
  <img src="https://raw.githubusercontent.com/permguard/sdk-go/main/assets/readme/flow.png?v=2" alt="How a decision is asked. Your Go code asks before it acts: who, User alice; does what, read; on what, Document budget-2026. The Permguard Go SDK, one client with Evaluate and EvaluateMany, sends it as JSON to an http or https endpoint or over gRPC to a grpc or grpcs endpoint. The Permguard data plane, the PDP of the native v1 interface, decides with the policies of the ledger main-ledger in the zone acme, under the profile gateway, on Cedar, Rego or Dogwood. The answer is a permit, a deny, which is a normal answer, or a *permguard.Refusal with its class and code." width="820">
</p>

<p align="center"><sub>Your code asks, the SDK carries the question, the data plane decides with the ledger's policies.</sub></p>

## Install

The SDK needs Go 1.23.5 or newer.

```bash
go get github.com/permguard/sdk-go
```

It needs a Permguard data plane to ask: by default it listens on port `7443`, for HTTP and gRPC alike.
See the [Permguard repository](https://github.com/permguard/permguard) to run one.

## Quick start

```go
package main

import (
	"context"
	"errors"
	"fmt"
	"log"

	permguard "github.com/permguard/sdk-go"
)

func main() {
	// The one credential the environment names: a certificate and its key, an SVID of the SPIFFE
	// Workload API, or a JWT of an issuer (see Credential).
	credential, err := permguard.CredentialFromEnv()
	if err != nil {
		log.Fatal(err)
	}
	// grpcs:// speaks gRPC; https:// speaks JSON. The resource is the data plane's identifier:
	// the destination of the tokens the client gets and renews on its own.
	client, err := permguard.NewClient("grpcs://dp-01.billing.acme.internal:7443",
		permguard.WithResource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"),
		permguard.WithCredential(credential))
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	response, err := client.Evaluate(context.Background(), &permguard.EvaluateRequest{
		Zone:      "acme",
		Ledger:    "main-ledger",
		Subject:   &permguard.Entity{Type: "User", ID: "alice"},
		Resource:  &permguard.Entity{Type: "Document", ID: "budget-2026"},
		Action:    &permguard.Action{Name: "read"},
		RequestID: "example-1",
	})
	if err != nil {
		var refusal *permguard.Refusal
		if errors.As(err, &refusal) {
			log.Fatalf("refused: class=%s code=%s message=%s", refusal.Class, refusal.Code, refusal.Message)
		}
		log.Fatal(err)
	}

	fmt.Println("permitted:", response.Decision)
}
```

The same program is in [examples/terminal](examples/terminal/cmd/main.go): `PERMGUARD_PDP_URL` names the data plane, `PERMGUARD_RESOURCE` its identifier.
A development data plane, as `permguard-all-in-one` serves it from its local configuration, answers in the clear and without a credential: `permguard.NewClient("grpc://localhost:7443")`.

A request that names no `profile` is decided by the ledger's `default` profile: the manifest `permguard init` writes declares it, with one partition, `cedar`.
A ledger whose manifest declares other profiles is asked with the profile's name, and its partition inputs are keyed by that profile's partitions.
That profile is the ledger's, a set of partitions: it is not the resource profile `native` of identifiers and selectors.

### The request

| Field             | What it says                                                            |
| ----------------- | ----------------------------------------------------------------------- |
| `Tenant`          | the tenant the zone belongs to; empty is `platform`                     |
| `Zone`, `Ledger`  | the ledger whose policies decide, in its zone                           |
| `Profile`         | the profile of the ledger's manifest that selects the partitions to run |
| `Subject`         | who asks: a type and an id, with optional properties                    |
| `Resource`        | what is acted on: a type and an id, with optional properties            |
| `Action`          | what is done: a name, with optional properties                          |
| `Context`         | any other fact the policies read                                        |
| `PartitionInputs` | runtime data for the partitions of the profile, see below               |
| `RequestID`       | your id for the call, given back in the answer                          |

### The answer

A deny is not an error: it is a successful response with `Decision == false`.
Validation, authorization, availability and server failures are returned as `*permguard.Refusal`, with their stable `Class` and `Code`.
A call that fails in the client is a `*permguard.Refusal` too, the same on HTTP and gRPC: class `unavailable` with code `timeout` when the call's timeout or the context's deadline passed, code `connect_failed` when the data plane, the Platform Plane or the Authority Plane could not be reached.
Could not be reached means it never answered: a refused, reset or closed connection, a name that does not resolve, or a TLS handshake that fails.
A cancellation of your own context is not a refusal: the call returns the context's error.

## Partition inputs

Runtime data is addressed to the partition name the ledger's profile declares:

```go
request.PartitionInputs = permguard.PartitionInputs{
	"cedar": {
		Type: "permguard.cedar.entities.v1",
		Data: []any{
			map[string]any{
				"uid":     map[string]any{"type": "Team", "id": "engineering"},
				"attrs":   map[string]any{"active": true},
				"parents": []any{},
			},
		},
	},
}
```

The map key must be a partition name from the selected profile.
`Type` asserts the partition's input contract; it does not select a policy runtime.

## Many evaluations at once

Set the defaults at the top level, list the `Evaluations`, and call `EvaluateMany`:

```go
response, err := client.EvaluateMany(ctx, &permguard.EvaluateRequest{
	Zone:    "acme",
	Ledger:  "main-ledger",
	Subject: &permguard.Entity{Type: "User", ID: "alice"},
	Evaluations: []permguard.Evaluation{
		{
			Resource:  &permguard.Entity{Type: "Document", ID: "budget-2026"},
			Action:    &permguard.Action{Name: "read"},
			RequestID: "read",
		},
		{
			Resource:  &permguard.Entity{Type: "Document", ID: "budget-2026"},
			Action:    &permguard.Action{Name: "update"},
			RequestID: "update",
		},
	},
	Options: &permguard.EvaluationOptions{
		EvaluationsSemantic: permguard.ExecuteAll,
	},
})
```

Each evaluation inherits what it does not set from the request.

## Endpoints and options

| Endpoint   | Transport                                                     |
| ---------- | ------------------------------------------------------------- |
| `http://`  | JSON over HTTP, without a credential                          |
| `https://` | JSON over HTTPS                                               |
| `grpc://`  | `permguard.data.v1.PolicyDecisionPoint`, without a credential |
| `grpcs://` | `permguard.data.v1.PolicyDecisionPoint` on TLS                |

An endpoint without a port uses the one its scheme implies, as the Permguard command line does: `443` over TLS, `80` in plaintext.
An `http://` or `https://` endpoint may also name a path, where a gateway serves the data plane: `https://gateway.acme.example/billing` sends every call below `/billing`, and its DPoP proofs name that URL; a `grpc://` or `grpcs://` endpoint names none.
A data plane listens on `7443` by default, so name its port.

`NewClient` takes options after the endpoint:

| Option                 | Sets                                                                                                                     |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------ |
| `WithResource`         | the data plane's identifier, the destination of every token; required with a credential, never taken from the server     |
| `WithCredential`       | the one credential the client proves itself with, see Credential                                                         |
| `WithPlatformEndpoint` | the Platform Plane's address; `PERMGUARD_PLATFORM_ENDPOINT` when not set                                                 |
| `WithCAFile`           | a PEM file of the authorities every server is checked against, read when the client is built; the system's otherwise     |
| `WithExpectIdentifier` | the data plane's certificate must name `resource` as its one URI SAN, else `identity_mismatch` before anything is sent   |
| `WithTimeout`          | the timeout of every call, five seconds by default, or the context's deadline when sooner                                |

`WithCAFile` refuses, with `usage` before any connection, a file holding a certificate that does not read or an authority whose name constraints state a URI subtree, permitted or excluded.
TLS clients cannot verify a certificate under a URI subtree, so limit the CA with a DNS subtree instead, `nameConstraints=critical,permitted;DNS:<domain>`, as the server asks of a CA whose certificates are credentials.

`client.GetConfiguration(ctx)` reads the data plane's discovery document, which asks no credential.
The client keeps its connections and its gRPC channel: create it once, and call `Close` when it is no longer needed; a second `Close` is no error.

## Credential

A data plane admits a call only with an access token of its partition's Authority Plane, issued for that data plane and bound to the caller's key.
The client gets that token itself, from its credential, and asks again when a third of its lifetime is left.
Permguard keeps no secret of any identity: a credential is a certificate, an SVID or a JWT that an Identity Source of the Authority Plane proves, or a token given with the key it is bound to.

| Credential  | Environment                                                                                           | In code                                                                                     |
| ----------- | ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------- |
| Certificate | `PERMGUARD_CREDENTIAL_CERT`, `PERMGUARD_CREDENTIAL_KEY`, and `PERMGUARD_CREDENTIAL_CHAIN` when needed | `CredentialFromFiles(cert, key, chain)`                                                     |
| SPIFFE      | `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, and `PERMGUARD_CREDENTIAL_SPIFFE_ID` among several SVIDs        | `CredentialFromSPIFFE(socket, id)`                                                          |
| JWT         | `PERMGUARD_CREDENTIAL_JWT_FILE`: one JWT of an `oidc` Identity Source, read again for each token      | `CredentialFromJWTFile(path)`, `CredentialFromJWTProvider(provider)`                        |
| Token given | none: a token obtained elsewhere, with the key it is bound to, never renewed                          | `CredentialFromToken(token, key)`, `CredentialFromTokenWithCertificate(token, certificate)` |

`CredentialFromEnv()` takes the one credential the environment names, the variables a Host and the Permguard CLI read for theirs, and refuses none, more than one, or a part of one without the rest, naming the variables.
`PERMGUARD_CREDENTIAL_CHAIN` holds the intermediates up to the Identity Source's CA, when the certificate chains to it through them.
`SPIFFE_ENDPOINT_SOCKET` alone is no credential: the environment chooses an SVID only by `PERMGUARD_CREDENTIAL_SPIFFE_SOCKET`, and `CredentialFromSPIFFE("", id)` reads the socket `SPIFFE_ENDPOINT_SOCKET` names only because the code chose SPIFFE.
A JWT provider is a function of the application, `func(ctx context.Context) (string, error)`, asked a JWT for each token, since a JWT is spent at the token endpoint.
`CredentialFromToken` takes a DPoP token with the private key of its `cnf.jkt`, `ProofKeyFromPEM(pem)`; `CredentialFromTokenWithCertificate` a token bound by `cnf.x5t#S256` with its certificate and key, `NewCertificate(chainPEM, keyPEM)`.
A token given must be an access token (`typ` `at+jwt`) bound to the key or the certificate it is given with, naming its `exp` and its `aud`, a string or an array of one: it is refused `usage` when the credential is made otherwise.
It is sent only to its own `aud`, refused `usage` toward another, and until it expires, refused `unauthenticated` after.

A private key or a JWT file is read only as the Permguard CLI reads them: the reader's own file, named, not linked to, that nobody else may read (`chmod 600`), or a file root owns that its group may only read (`chmod 440`), as an orchestrator mounts a secret; any other is refused, and the refusal says which `chmod` to run.
On Windows the owner-only rule is the file's access list: the Java and .NET SDKs refuse a file whose access list lets anybody but its owner, SYSTEM and the Administrators read it; the Go, Node, Python and Rust SDKs, whose standard libraries read no access list, do not check it there, and the deployment keeps the file its owner's.
A certificate, its key and its chain are read when the credential is made, so a missing or wrong file is refused `usage` then, and again when they change: a renewed certificate is the one the next token is asked with and the next connection shows.
While what is read holds no certificate and its key, as halfway through a replacement, the certificate held serves until it expires.

A credential that exchanges at the token endpoint, a certificate, an SVID or a JWT, also needs `PERMGUARD_PLATFORM_ENDPOINT`, or `WithPlatformEndpoint`: the client reads there the address and the issuer of its Authority Plane, when it first needs a token and again every five minutes.
Of the Platform Plane's document the SDK checks what the specification asks a client, the same in every Permguard SDK: its `version`, 1, its `org` and `partition`, and the Authority Plane's `identifier`, of that org and partition, `url`, an `https://` address, and `issuer`; it ignores every other member.
It holds the Authority Plane it read first: a later document that names another is another installation, never followed, and nothing is sent toward it; a new address or issuer of the one held applies at once.
Before it asks a token, the SDK refuses with `usage` a `resource` outside the Authority Plane's org and partition, so no credential is ever shown to another installation.
A token given exchanges nothing, so it needs no Platform Plane.

The token takes the profile of the listener the client reached, which its TLS handshake tells:

| Credential          | Listener without mutual TLS                                         | Listener with mutual TLS                                          |
| ------------------- | ------------------------------------------------------------------- | ----------------------------------------------------------------- |
| Certificate or SVID | `token_type` `DPoP`, bound by `cnf.jkt`, a DPoP proof on every call | bound by `cnf.x5t#S256`, the same certificate on the connection   |
| JWT                 | `token_type` `DPoP`, bound by `cnf.jkt` of a key made in memory     | refused, `tls_client_certificate_required`: it has no certificate |
| Token given, `jkt`  | sent with proofs of its key                                         | refused, `tls_client_certificate_required`                        |
| Token given, `x5t`  | refused, `usage`: it is sent beside its certificate only            | sent beside its certificate                                       |

A certificate or an SVID is exchanged with `tls_client_auth` (RFC 8705); a JWT as an RFC 7523 client assertion, `private_key_jwt`, on a connection that shows no certificate, always with a DPoP proof.
A certificate's `client_id` is the Permguard ID its one `permguard://` URI SAN names, and an SVID's its SPIFFE ID.
A certificate an external PKI names by its own names alone, DNS names or a URI of its own, carries no Permguard ID: it is sent without a `client_id`, and its Identity Source's mapping rules name it at the Authority Plane.
A certificate naming two Permguard IDs is refused when the credential is made: a credential proves one.
A DPoP proof carries the nonce its connection's replica gave: refused `use_dpop_nonce`, the call is signed again with the new nonce and sent once more on the same connection, and a second refusal is the answer.
Its proofs follow Permguard's DPoP vectors, in [testdata/contracts](testdata/contracts): an EC P-256 or P-384 key signs `ES256` or `ES384`, an Ed25519 key `EdDSA`, an RSA key `PS256`.
A token the Authority Plane gives is held only when it is the one asked: its type, its confirmation, its audience, the resource, and its issuer, the one the Platform Plane publishes; anything else is refused `unauthenticated` and never sent.
While the Authority Plane cannot answer, a refusal of class `unavailable`, the token held serves until it ends; any other failure to get a new one, such as `invalid_client` for an identity suspended, drops it.
No token is asked with an expired certificate, refused `usage`, and none outlives it.
A credential is sent only over `https://` or `grpcs://`.
The client trusts a server by its DNS name; `WithExpectIdentifier` also requires the data plane's certificate to name the resource as its URI SAN, on every connection, HTTP and gRPC, so a decision provably comes from that data plane: any other server is refused in the handshake, class `conflict`, code `identity_mismatch`, before a token is asked or a request sent.
The client connects to every Plane itself and reads no proxy from the environment (`HTTPS_PROXY`, `HTTP_PROXY`): a connection is what its listener's profile, its certificate and its DPoP nonce belong to.

### A credential of your own

`Credential` is an interface the client asks three questions, and a package of yours implements it for a credential the SDK does not build in, with no change to the SDK:

| Method        | The client asks it                                                                                       |
| ------------- | -------------------------------------------------------------------------------------------------------- |
| `Certificate` | for each connection: the certificate it shows, with its key and chain, or `nil`                          |
| `ProofKey`    | toward a listener without mutual TLS: the key the DPoP proofs of its token are signed with               |
| `Token`       | when no token held serves: a token for `request.Resource`, bound as `request.Binding` asks, with its end |

`request.Endpoint` is the token endpoint of the Authority Plane the Platform Plane names: `ExchangeCertificate` and `ExchangeAssertion` exchange a certificate or a JWT there, and check the answer.
A credential may also give a token of its own, from an Authority Plane of another product: the client checks that its `Type` is the one the binding asks, that `Bound` is the thumbprint asked, and that it has not expired, before it sends it.

An example: a workload whose platform hands it a JWT of an `oidc` Identity Source over a local endpoint.

```go
// handedJWT is a JWT the workload's platform hands it at a local endpoint, bound by DPoP to a key
// made in memory.
type handedJWT struct {
	endpoint string
	key      *permguard.ProofKey
}

func newHandedJWT(endpoint string) (*handedJWT, error) {
	key, err := permguard.GenerateProofKey()
	if err != nil {
		return nil, err
	}
	return &handedJWT{endpoint: endpoint, key: key}, nil
}

func (h *handedJWT) Certificate(context.Context) (*permguard.Certificate, error) { return nil, nil }

func (h *handedJWT) ProofKey(context.Context) (*permguard.ProofKey, error) { return h.key, nil }

func (h *handedJWT) Token(ctx context.Context, request permguard.TokenRequest) (permguard.Token, error) {
	ask, err := http.NewRequestWithContext(ctx, http.MethodGet, h.endpoint, nil)
	if err != nil {
		return permguard.Token{}, err
	}
	answer, err := http.DefaultClient.Do(ask)
	if err != nil {
		return permguard.Token{}, err
	}
	defer answer.Body.Close()
	jwt, err := io.ReadAll(io.LimitReader(answer.Body, 64<<10))
	if err != nil {
		return permguard.Token{}, err
	}
	// A JWT is spent at the token endpoint: one asked of the platform for each token.
	return request.Endpoint.ExchangeAssertion(ctx, string(jwt))
}
```

`permguard.WithCredential(credential)` takes it as it takes a built-in; with no certificate to show, it reaches TLS listeners only, as a built-in JWT does.

## Identifiers, references and selectors

Permguard names every Plane, Host, identity pool and pool object by a Permguard ID, `permguard://{org}/{partition}/{region}/{tenant}/{kind}[/{name}[/{object-kind}/{id}]]`, and what a Control or Data Plane holds by a reference or a selector, the resource profile `native` before every zone.
The tenant is `platform` or an Account ID, 16 decimal digits; a name is a UUID v7 or a chosen name; every kind and object kind of the grammar is read, Enterprise's included, and Community serves the object kinds `identity`, `workload`, `application` and `identity-source`.
The SDK reads and writes each in its one canonical form, as the server does, and refuses any other spelling, never normalising it.

| Form         | Read with                | Written with                                                      | Example                                                                                                               |
| ------------ | ------------------------ | ----------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| Permguard ID | `ParsePermguardID`       | `NewSingleton`, `NewInstance`, `NewIdentityPool`, `NewPoolObject` | `permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01`                                             |
| SPIFFE ID    | `ParseSPIFFEID`          | `PermguardID.SPIFFEID`                                            | `spiffe://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01`                                                |
| Prefix       | `ParsePermguardIDPrefix` | `NewPermguardIDPrefixForScope`, `…ForTenant`, `…ForInstances`, …  | `permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/`                                      |
| Reference    | `ParseReference`         | `NewReference`                                                    | `permguard://acme.com/global/eu-west-1/platform/control-plane/billing/tenants/platform/profile/native/zones/invoices` |
| Resource     | `ParseResource`          | `NewResource`                                                     | `plane/data/tenant/platform/profile/native/zone/<zone id>/ledger/<ledger id>`                                         |
| Selector     | `ParseSelector`          | `NewSelector`                                                     | `plane/data/tenant/platform/profile/native/zone/<zone id>/*`                                                          |

```go
scope, err := permguard.NewScope("acme.com", "global", "eu-west-1")
if err != nil {
	return err
}
pool, err := permguard.ParseName("default")
if err != nil {
	return err
}
mario, err := permguard.ParseName("mario")
if err != nil {
	return err
}
identity, err := permguard.NewPoolObject(scope, permguard.TenantPlatform, pool, permguard.ObjectKindIdentity, mario)
// permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/mario
controlPlanes, err := permguard.NewPermguardIDPrefixForInstances(scope, permguard.TenantPlatform, permguard.KindControlPlane)
// permguard://acme.com/global/eu-west-1/platform/control-plane/
```

`Tenant`, `Kind`, `ObjectKind` and `Name` are opaque: a value is one of the SDK's own, `TenantPlatform`, `KindControlPlane` or `ObjectKindIdentity` among them, or read by `ParseTenant`, `ParseKind`, `ParseObjectKind` or `ParseName`, so `permguard.Tenant("x")` does not compile and an invalid part cannot be built.
Their zero value is no part at all: every constructor refuses it, for the reason the parser gives a missing part, and `IsZero` says when an accessor has none to return.
Each reads and writes its text with `String`, `MarshalText` and `UnmarshalText`, which refuses what its parser refuses.
`NewPermguardIDPrefixForScope`, `…ForTenant`, `…ForInstances`, `…ForPool` and `…ForPoolObjects` build a prefix from the scope and the same typed parts, so a prefix is never written by hand; `NewPermguardIDPrefixForInstances` refuses a singleton's kind, below which nothing lies, `covers_nothing`, and a kind only `platform` has under an Account ID, `platform_kind`.
A prefix's `Region`, `Tenant`, `Kind`, `Pool` and `ObjectKind` are the zero value where it stops before them.
`NewReference` reads each part back as given, or refuses it: a zone `delivery/ledgers/main` or a ledger `main@v1` is refused `catalog_name`, never read as a zone and a ledger, or a ledger and a ref.

A refused identifier, prefix, reference, name or SPIFFE ID is a `*permguard.ParseError` whose `Reason` is the token of Permguard's shared vectors, such as `no_tenant` for the form before Permguard IDs; `errors.As` finds the `*permguard.Refusal` it is, `invalid_argument` of class `validation`.
The client never makes a name: the server that creates a resource does.
A resource or a selector with another profile than `native`, with none where a zone follows, or with `profile/*` is refused, never read as native: `invalid_argument` for an identifier, a reference or a resource, `invalid_selector` for a selector.
`PermguardIDPrefix.Covers` and `Selector.Covers` compare segment by segment, so `…/zone/app/*` never covers `…/zone/application2`.

## Compatibility

This major version implements `permguard.api.pdp.native.v1`.
Compatibility is tied to that versioned interface, not to a server minor version.

The contract this release carries is the one of the Permguard [PERMGUARD_CONTRACT](PERMGUARD_CONTRACT) names, a release tag or, until the iteration's release, a commit: its `pdp.proto`, in `proto/v1`, and its shared vectors of identifiers, selectors and DPoP proofs and its registry of stable codes, in `testdata/contracts`.
CI fails when a copy differs from it, and runs the end-to-end tests against that Permguard's data plane, over HTTP on TLS and gRPC on mutual TLS, with a certificate.
An answer that does not read as the contract's, the data plane's, the Platform Plane's document or the Authority Plane's token answer, is refused `malformed_response`, class `unavailable`.
It covers the decision interface: a request may ask for a signed response with `RequestNonce`, and the answer carries the plane's `Attestation` and each decision's `Context.Evidence`; the discovery document carries the version, lifecycle, limits and response signing.
The temporal interface, `permguard.api.pdp.temporal.v1alpha1`, is not covered by this SDK.

## Develop

```bash
make protoc
make test
make lint
```

`proto/v1/pdp.proto` is the canonical contract of the Permguard build `PERMGUARD_CONTRACT` names, with the Go package option added; `bash scripts/check-contract.sh proto/v1/pdp.proto` checks it, and `bash scripts/check-vectors.sh` checks the copies in `testdata/contracts`.
A change to the contract regenerates the Go bindings and passes both the HTTP and the gRPC contract tests.
`bash scripts/e2e-server.sh` starts that build twice, from its `config.local-tls.yml` and its `config.local-mtls.yml`, each with a ledger and an application's certificate the end-to-end tests use, and writes their variables to `e2e.env` in the directory it prints: `source <directory>/e2e.env && go test -tags e2e ./...`.
It takes the binaries from `E2E_PERMGUARD_BIN` when set, else the release or the commit it names; `E2E_PORT_OFFSET` moves its ports when another server holds them, the mutual-TLS server's 200 above, and `bash scripts/e2e-server.sh stop <directory>` stops both.

## License

Apache License 2.0: see [LICENSE](LICENSE), [NOTICE.md](NOTICE.md) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

Permguard is a trademark of Nitro Agility S.r.l., see [TRADEMARKS.md](TRADEMARKS.md).
Go and the Go logo are trademarks of Google LLC, shown only to name the language this SDK is for.
