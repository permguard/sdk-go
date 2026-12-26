// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func refusalCode(err error) string {
	var refusal *Refusal
	if errors.As(err, &refusal) {
		return refusal.Code
	}
	return ""
}

// SDKs, Token profiles: a certificate's token toward a listener that asks for no certificate is
// bound to its key, `token_type` DPoP and `cnf.jkt`, asked with a proof at the token endpoint and
// sent with one on every call; each proof follows its replica's nonce, refused once and signed
// again on the same connection. The token is held while it serves: two calls, one token.
func TestACertificatesTokenTowardATLSListenerIsBoundToItsKeyWithDPoP(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, check := plane(t, ca, false)
			key := newECKey(t)
			certFile, keyFile := ca.credentialFiles(t, t.TempDir(), key, testOrders, time.Now().Add(time.Hour))
			credential := fromFiles(t, certFile, keyFile)
			client := clientOf(t, ca, authority, endpoint, credential)
			permitted(t, client)
			permitted(t, client)
			proof, _ := newProofKey(key)
			if calls := check.calls(); len(calls) != 2 || calls[0] != "dpop:"+proof.jkt || calls[1] != calls[0] {
				t.Fatalf("the plane saw %v", calls)
			}
			if authority.issued.Load() != 1 || authority.nonces.Load() != 1 {
				t.Fatalf("tokens issued %d, nonces asked %d", authority.issued.Load(), authority.nonces.Load())
			}
			ask := authority.lastAsk()
			if ask.form.Get("client_id") != testOrders || ask.form.Get("resource") != testResource || !ask.certificate || !ask.proved {
				t.Fatalf("the token was asked as %+v", ask)
			}
			if _, err := client.GetConfiguration(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// SDKs, Token profiles: toward a listener that asks for a certificate, the certificate's token is
// bound to the certificate, `cnf.x5t#S256`, and sent as a bearer beside it, without a proof.
func TestACertificatesTokenTowardAMutualTLSListenerIsBoundToItsCertificate(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, check := plane(t, ca, true)
			certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
			credential := fromFiles(t, certFile, keyFile)
			permitted(t, clientOf(t, ca, authority, endpoint, credential))
			if calls := check.calls(); len(calls) != 1 || !strings.HasPrefix(calls[0], "certificate:") {
				t.Fatalf("the plane saw %v", calls)
			}
			if authority.nonces.Load() != 0 {
				t.Fatal("a proof was sent toward mutual TLS")
			}
		})
	}
}

// SEC-004 and SEC-017, the client's part: a token is never sent as another profile than the one
// asked. A token for another destination, of another type or bound otherwise, is refused,
// `unauthenticated`, and nothing reaches the Data Plane.
func TestSec017ATokenThatIsNotTheOneAskedIsNeverSent(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.audience = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02"
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	credential := fromFiles(t, certFile, keyFile)
	endpoint, check := testHTTPPlane(t, ca, false, "")
	_, err := clientOf(t, ca, authority, endpoint, credential).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if refusalCode(err) != CodeUnauthenticated || !strings.Contains(err.Error(), "not for "+testResource) {
		t.Fatalf("a token for another destination: %v", err)
	}
	if len(check.calls()) != 0 {
		t.Fatalf("the plane saw %v", check.calls())
	}

	certificate, err := credential.Certificate(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	header := b64([]byte(`{"typ":"at+jwt","alg":"EdDSA"}`))
	token := func(claims string) string { return header + "." + b64([]byte(claims)) + ".c2ln" }
	certificateBound := `{"iss":"i","aud":"` + testResource + `","cnf":{"x5t#S256":"` + certificate.X5t() + `"}}`
	keyBound := `{"iss":"i","aud":"` + testResource + `","cnf":{"jkt":"` + certificate.proof.JKT() + `"}}`
	both := `{"iss":"i","aud":"` + testResource + `","cnf":{"jkt":"` + certificate.proof.JKT() + `","x5t#S256":"` + certificate.X5t() + `"}}`
	endpointOf := func(binding Binding) *TokenEndpoint {
		return &TokenEndpoint{resource: testResource, binding: binding, certificate: certificate, proofKey: certificate.proof}
	}
	for _, refused := range []struct {
		answer tokenAnswer
		asked  Binding
	}{
		{tokenAnswer{AccessToken: token(certificateBound), TokenType: "Bearer"}, BindingDPoP},
		{tokenAnswer{AccessToken: token(keyBound), TokenType: "Bearer"}, BindingDPoP},
		{tokenAnswer{AccessToken: token(certificateBound), TokenType: "DPoP"}, BindingDPoP},
		{tokenAnswer{AccessToken: token(keyBound), TokenType: "DPoP"}, BindingCertificate},
		{tokenAnswer{AccessToken: token(both), TokenType: "Bearer"}, BindingCertificate},
		{tokenAnswer{AccessToken: token(`{"iss":"i","aud":"` + testResource + `"}`), TokenType: "Bearer"}, BindingCertificate},
		{tokenAnswer{AccessToken: token(`{"iss":"another","aud":"` + testResource + `","cnf":{"x5t#S256":"` + certificate.X5t() + `"}}`), TokenType: "Bearer"}, BindingCertificate},
		{tokenAnswer{AccessToken: "not.a.jwt", TokenType: "Bearer"}, BindingCertificate},
	} {
		if _, err := endpointOf(refused.asked).check(refused.answer, certificate, "i"); refusalCode(err) != CodeUnauthenticated {
			t.Errorf("%s asked as %s: %v", refused.answer.TokenType, refused.asked, err)
		}
	}
	if checked, err := endpointOf(BindingDPoP).check(tokenAnswer{AccessToken: token(keyBound), TokenType: "DPoP"}, certificate, "i"); err != nil ||
		checked.Type != TokenTypeDPoP || checked.Bound != certificate.proof.JKT() {
		t.Errorf("the token asked: %+v %v", checked, err)
	}
}

// SEC-020, the client's part: a certificate replaced on disk is the one the next connection shows
// and the next token is asked with, so a certificate, its token and the connection that shows them
// rotate together.
func TestSec020ACertificateItsTokenAndItsConnectionRotateTogether(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, check := plane(t, ca, true)
			directory := t.TempDir()
			certFile, keyFile := ca.credentialFiles(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
			credential := fromFiles(t, certFile, keyFile)
			client := clientOf(t, ca, authority, endpoint, credential)
			permitted(t, client)
			ca.credentialFiles(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
			time.Sleep(rereadEvery + 100*time.Millisecond)
			permitted(t, client)
			calls := check.calls()
			if len(calls) != 2 || calls[0] == calls[1] || authority.issued.Load() != 2 {
				t.Fatalf("the plane saw %v, %d tokens issued", calls, authority.issued.Load())
			}
		})
	}
}

// Run a Plane with its credential, Certificate expired: no new token is asked with a certificate
// past its `notAfter`, and no token held outlives it.
func TestNoTokenIsAskedWithAnExpiredCertificate(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(-time.Minute))
	credential := fromFiles(t, certFile, keyFile)
	endpoint, _ := testHTTPPlane(t, ca, false, "")
	_, err := clientOf(t, ca, authority, endpoint, credential).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "expired") || authority.issued.Load() != 0 {
		t.Fatalf("an expired certificate: %v", err)
	}
}

// Configuration, Token renewal: a token is obtained again when a third of its lifetime is left; a
// held token serves until then, and is still sent, until it ends, while no other can be had.
func TestATokenIsRenewedWhenAThirdOfItsLifetimeIsLeft(t *testing.T) {
	now := time.Now()
	held := held{token: Token{ExpiresAt: now.Add(600 * time.Second)}, ahead: 200 * time.Second}
	if !held.serves(now.Add(399*time.Second)) || held.serves(now.Add(400*time.Second)) || !held.valid(now.Add(599*time.Second)) {
		t.Fatal("a ten-minute token is renewed with 200 seconds left")
	}
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.lifetime = 3
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	endpoint, _ := testHTTPPlane(t, ca, false, "")
	client := clientOf(t, ca, authority, endpoint, fromFiles(t, certFile, keyFile))
	permitted(t, client)
	permitted(t, client)
	time.Sleep(2100 * time.Millisecond)
	permitted(t, client)
	if authority.issued.Load() != 2 {
		t.Fatalf("%d tokens issued", authority.issued.Load())
	}
}

// D-G6.s-2: while the Authority Plane cannot answer (a 5xx, class unavailable) the token held serves
// until it ends; a refusal (invalid_client) drops it, so nothing is sent with it again.
func TestAHeldTokenServesWhileTheAuthorityPlaneIsUnavailableAndARefusalDropsIt(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.lifetime = 6
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client := clientOf(t, ca, authority, endpoint, fromFiles(t, certFile, keyFile))
	permitted(t, client)
	time.Sleep(4100 * time.Millisecond)
	for _, status := range []int{http.StatusInternalServerError, http.StatusServiceUnavailable} {
		authority.refusing.Store(int32(status))
		permitted(t, client)
	}
	if calls := len(check.calls()); calls != 3 {
		t.Fatalf("the token held served %d calls", calls)
	}
	authority.refusing.Store(http.StatusUnauthorized)
	_, err := client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization || refusal.Code != "invalid_client" {
		t.Fatalf("a refusal: %v", err)
	}
	authority.refusing.Store(http.StatusServiceUnavailable)
	_, err = client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if !errors.As(err, &refusal) || refusal.Class != ClassUnavailable {
		t.Fatalf("the refusal dropped the token held: %v", err)
	}
	if calls := len(check.calls()); calls != 3 || authority.issued.Load() != 1 {
		t.Fatalf("%d calls, %d tokens issued", calls, authority.issued.Load())
	}
}

// SDKs, `expect_identifier`: the client checks that the server's URI SAN equals the resource, so a
// decision provably comes from that Data Plane; a server whose certificate names another is refused.
func TestTheServerIsProvedToBeTheResourceWhenAsked(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	credential := fromFiles(t, certFile, keyFile)
	proved, _ := testHTTPPlane(t, ca, false, testResource)
	permitted(t, clientOf(t, ca, authority, proved, credential, WithExpectIdentifier()))
	other, check := testHTTPPlane(t, ca, false, "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02")
	_, err := clientOf(t, ca, authority, other, credential, WithExpectIdentifier()).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassConflict || refusal.Code != CodeIdentityMismatch ||
		!strings.Contains(err.Error(), "is not "+testResource) || len(check.calls()) != 0 {
		t.Fatalf("another data plane: %v", err)
	}
	// Over gRPC too: the channel's own handshake refuses a server that names no such URI SAN.
	unnamed, grpcCheck := testGRPCPlane(t, ca, false)
	_, err = clientOf(t, ca, authority, unnamed, credential, WithExpectIdentifier()).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if !errors.As(err, &refusal) || refusal.Class != ClassConflict || refusal.Code != CodeIdentityMismatch || len(grpcCheck.calls()) != 0 {
		t.Fatalf("another data plane over gRPC: %v", err)
	}
	if _, err := NewClient(proved, WithExpectIdentifier()); refusalCode(err) != CodeUsage {
		t.Fatalf("expect without a resource: %v", err)
	}
}

// A client with a credential names the data plane its tokens are for, and, when it names its
// Platform Plane, reaches it over https; a resource of another kind is refused. A credential that
// exchanges at the token endpoint without a Platform Plane named is refused at its first call,
// naming the variable, before anything reaches the data plane.
func TestAClientWithACredentialNamesItsResourceAndItsPlatformPlane(t *testing.T) {
	ca := newTestCA(t)
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	credential := fromFiles(t, certFile, keyFile)
	t.Setenv(EnvPlatformEndpoint, "")
	for _, options := range [][]Option{
		{WithCredential(credential), WithPlatformEndpoint("https://platform.acme.com:11443")},
		{WithCredential(credential), WithResource(testResource), WithPlatformEndpoint("http://platform.acme.com:11443")},
		{
			WithCredential(credential), WithResource("permguard://acme.com/global/eu-west-1/platform/control-plane/billing"),
			WithPlatformEndpoint("https://platform.acme.com:11443"),
		},
	} {
		if _, err := NewClient("https://dp-01.billing.acme.internal:7443", options...); refusalCode(err) != CodeUsage {
			t.Errorf("refused: %v", err)
		}
	}
	// D-G6.s-10: the same words in the six SDKs.
	_, err := NewClient("https://dp-01.billing.acme.internal:7443", WithCredential(credential), WithResource(testResource),
		WithPlatformEndpoint("https://p.acme.com/platform"))
	refusedSaying(t, "a Platform Plane with a path", err, `the Platform Plane's endpoint is an https:// address with no path, query, fragment or user: not "https://p.acme.com/platform"`)
	if _, err := NewClient("http://dp-01.billing.acme.internal:7443", WithCredential(credential), WithResource(testResource)); refusalCode(err) != CodeUsage {
		t.Errorf("a credential over the clear: %v", err)
	}
	if _, err := NewClient("https://dp-01.billing.acme.internal:7443", WithResource("permguard://acme.com/global/eu-west-1/platform/data-plane/")); refusalCode(err) != CodeInvalidArgument {
		t.Errorf("a prefix as the resource: %v", err)
	}
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client, err := NewClient(endpoint, WithCAFile(ca.file), WithResource(testResource), WithCredential(credential))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_, err = client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), EnvPlatformEndpoint) || len(check.calls()) != 0 {
		t.Fatalf("no Platform Plane named: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	writeFile(t, empty, []byte("no certificate"), 0o644)
	if _, err := NewClient("https://dp-01.billing.acme.internal:7443", WithCAFile(empty)); err == nil {
		t.Error("a CA file without a certificate")
	}
}

// Credentials, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI
// names, permitted or excluded, is refused before any connection, naming the file and the DNS
// form; a CA constrained to DNS names is trusted as any other, and a call goes through it.
func TestACAFileThatConstrainsURINamesIsRefused(t *testing.T) {
	for name, constrain := range map[string]func(*x509.Certificate){
		"permitted": func(ca *x509.Certificate) { ca.PermittedURIDomains = []string{"acme.com"} },
		"excluded":  func(ca *x509.Certificate) { ca.ExcludedURIDomains = []string{"evil.example"} },
	} {
		ca := newConstrainedTestCA(t, constrain)
		_, err := NewClient("https://localhost:7443", WithCAFile(ca.file))
		if refusalCode(err) != CodeUsage {
			t.Fatalf("%s: a CA constraining URI names: %v", name, err)
		}
		for _, says := range []string{ca.file, "constrains URI names", "DNS:<domain>"} {
			if !strings.Contains(err.Error(), says) {
				t.Errorf("%s: the refusal does not say %q: %v", name, says, err)
			}
		}
	}
	ca := newConstrainedTestCA(t, func(ca *x509.Certificate) {
		ca.PermittedDNSDomainsCritical = true
		ca.PermittedDNSDomains = []string{"localhost"}
	})
	// A token given with its key: the data plane is reached without an Authority Plane.
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	given, err := CredentialFromToken(givenAccessToken(testResource, map[string]any{"jkt": key.JKT()}, time.Now().Add(time.Hour)), key)
	if err != nil {
		t.Fatal(err)
	}
	// The listener's certificate names `localhost`, inside the DNS subtree, and the data plane's
	// identifier as its URI SAN, which a DNS subtree leaves alone: proved with WithExpectIdentifier.
	endpoint, _ := testHTTPPlane(t, ca, false, testResource)
	client, err := NewClient(strings.Replace(endpoint, "127.0.0.1", "localhost", 1), WithCAFile(ca.file),
		WithResource(testResource), WithExpectIdentifier(), WithCredential(given))
	if err != nil {
		t.Fatalf("a CA constrained to DNS names: %v", err)
	}
	defer client.Close()
	permitted(t, client)
	bad := filepath.Join(t.TempDir(), "bad.pem")
	writeFile(t, bad, []byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"), 0o644)
	if _, err := NewClient("https://localhost:7443", WithCAFile(bad)); refusalCode(err) != CodeUsage {
		t.Errorf("a CA file holding a certificate that does not read: %v", err)
	}
}

// The key is the identity: a credential's key is its certificate's; a certificate without a URI SAN,
// as an external PKI names one by a DNS name, is read, its Identity Source's rules naming it.
func TestACertificateIsOneIdentifierAndTheKeyOfItsCertificate(t *testing.T) {
	ca := newTestCA(t)
	directory := t.TempDir()
	certFile, _ := ca.credentialFiles(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	_, otherKey := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	if _, err := CredentialFromFiles(certFile, otherKey, ""); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "not the key") {
		t.Fatalf("another key: %v", err)
	}
	certFile, keyFile_ := ca.credentialFiles(t, directory, newECKey(t), "", time.Now().Add(time.Hour))
	if credential, err := CredentialFromFiles(certFile, keyFile_, ""); err != nil {
		t.Fatalf("no URI SAN: %v", err)
	} else if certificate, err := credential.Certificate(context.Background()); err != nil || certificate.ClientID() != "" {
		t.Fatalf("no URI SAN names no client_id: %v", err)
	}
	if _, err := CredentialFromFiles("", keyFile_, ""); refusalCode(err) != CodeUsage {
		t.Fatalf("no certificate: %v", err)
	}
}

// ARCH-004, the client's part: a DPoP proof is RFC 9449's, signed with the credential's key of
// each kind a proof is signed with, its `jwk` the public key whose RFC 7638 thumbprint is `cnf.jkt`,
// and its `htu` the URL without query.
func TestArch004AProofIsRFC9449sForEveryKindOfKey(t *testing.T) {
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	for name, signer := range map[string]crypto.Signer{"ES256": newECKey(t), "ES384": p384, "EdDSA": ed, "PS256": rsaKey} {
		key, err := newProofKey(signer)
		if err != nil || key.alg != name {
			t.Fatalf("%s: %v", name, err)
		}
		proof, err := key.proof("POST", "https://dp-01.billing.acme.internal:7443/access/v1/evaluation?x=1", "the-token", "n", time.Now())
		if err != nil {
			t.Fatal(err)
		}
		claims, jkt, err := verifiedProof(proof, "POST", "https://dp-01.billing.acme.internal:7443/access/v1/evaluation", "the-token")
		if err != nil || jkt != key.jkt || claims["nonce"] != "n" {
			t.Fatalf("%s: %v", name, err)
		}
	}
	// RFC 7638, section 3.1: the thumbprint of its example key.
	example := map[string]string{
		"kty": "RSA", "e": "AQAB",
		"n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
	}
	if got, ok := thumbprint(example); !ok || got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("the RFC 7638 example's thumbprint is %s", got)
	}
}

// SDKs, Platform Plane, Version: a client checks of the document what the specification asks a
// client, the same in every SDK: its version, 1, its org and partition, and the Authority Plane's
// `identifier`, an `authority-plane` of that org and partition, `url`, an https address, and
// `issuer`. Every other member is a Host's, or unknown, and is read past: the Platform Plane's
// identifier, the Audit and Inventory Planes and their history, the infrastructure's sources and
// the digest.
func TestThePlatformPlanesDocumentIsCheckedAsTheSpecificationAsksAClient(t *testing.T) {
	served, err := os.ReadFile(filepath.Join("testdata", "platform", "document.json"))
	if err != nil {
		t.Fatal(err)
	}
	authority, why := decodePlatform(served)
	if why != "" || authority.identifier.String() != "permguard://cluster.local/global/local-region/platform/authority-plane" ||
		authority.issuer == "" || !strings.HasPrefix(authority.url, "https://") {
		t.Fatalf("the document a Platform Plane serves: %s", why)
	}
	const checked = `{"version":1,"org":"acme.com","partition":"global","authority":{"identifier":"permguard://acme.com/global/eu-west-1/platform/authority-plane","url":"https://ap.acme.com:8443","issuer":"https://ap.acme.com:8443"}}`
	for name, read := range map[string]string{
		"the members a client checks only": checked,
		"a member it does not know":        strings.Replace(string(served), `"version":1`, `"later":{"sources":[]},"version":1`, 1),
		"another digest":                   strings.Replace(string(served), `"digest":"sha256:f`, `"digest":"sha256:0`, 1),
		"another platform kind":            strings.Replace(string(served), `platform/platform-plane"`, `platform/audit-plane/default"`, 1),
		"an audit plane of another kind":   strings.Replace(string(served), `audit-plane/default"`, `inventory-plane/default"`, 1),
		"no infrastructure":                strings.Replace(string(served), `"infrastructure":{"sources":[{"kind":"x509","name":"local"}]},`, ``, 1),
		"every member a Host's all wrong": strings.Replace(checked, `"version":1`, `"version":1,"platform":"not an identifier",`+
			`"audit":{"identifier":7,"url":"http://audit","history":"none"},"inventory":[],"infrastructure":"none",`+
			`"digest":"sha256:not-the-digest","later":{"added":"by a later minor version"}`, 1),
	} {
		if read == string(served) {
			t.Fatalf("%s: the document was not changed", name)
		}
		if authority, why := decodePlatform([]byte(read)); why != "" || authority.issuer == "" {
			t.Errorf("%s: the document is refused: %s", name, why)
		}
	}
	for name, refused := range map[string]string{
		"no version":                      strings.Replace(checked, `"version":1,`, ``, 1),
		"version 2":                       strings.Replace(checked, `"version":1`, `"version":2`, 1),
		"version a string":                strings.Replace(checked, `"version":1`, `"version":"1"`, 1),
		"no org":                          strings.Replace(checked, `"org":"acme.com",`, ``, 1),
		"an empty org":                    strings.Replace(checked, `"org":"acme.com"`, `"org":""`, 1),
		"no partition":                    strings.Replace(checked, `"partition":"global",`, ``, 1),
		"an empty partition":              strings.Replace(checked, `"partition":"global"`, `"partition":""`, 1),
		"no authority":                    `{"version":1,"org":"acme.com","partition":"global"}`,
		"no identifier":                   strings.Replace(checked, `"identifier":"permguard://acme.com/global/eu-west-1/platform/authority-plane",`, ``, 1),
		"an identifier not an identifier": strings.Replace(checked, `"permguard://acme.com/global/eu-west-1/platform/authority-plane"`, `"not an identifier"`, 1),
		"an identifier of another kind":   strings.Replace(checked, `platform/authority-plane"`, `platform/audit-plane/default"`, 1),
		"an identifier of another org":    strings.Replace(checked, `"org":"acme.com"`, `"org":"other.com"`, 1),
		"an identifier of another partition": strings.Replace(checked, `"partition":"global"`,
			`"partition":"0198f2aa-0000-7000-8000-000000000010"`, 1),
		"the served one of another partition": strings.Replace(string(served), `"partition":"global"`,
			`"partition":"0198f2aa-0000-7000-8000-000000000010"`, 1),
		"the served one of another kind": strings.Replace(string(served), `platform/authority-plane"`, `platform/audit-plane/default"`, 1),
		"an http url":                    strings.Replace(checked, `"url":"https://ap.acme.com:8443"`, `"url":"http://ap.acme.com:8443"`, 1),
		"no url":                         strings.Replace(checked, `"url":"https://ap.acme.com:8443",`, ``, 1),
		"a url no host":                  strings.Replace(checked, `"url":"https://ap.acme.com:8443"`, `"url":"https://"`, 1),
		"no issuer":                      strings.Replace(checked, `,"issuer":"https://ap.acme.com:8443"`, ``, 1),
		"an empty issuer":                strings.Replace(checked, `"issuer":"https://ap.acme.com:8443"`, `"issuer":""`, 1),
		"two documents":                  checked + `{}`,
		"not a document":                 `[]`,
	} {
		if refused == checked || refused == string(served) {
			t.Fatalf("%s: the document was not changed", name)
		}
		if _, why := decodePlatform([]byte(refused)); why == "" {
			t.Errorf("%s: the document reads", name)
		}
	}
}

// Platform Plane, Refresh: a new address of the same Authority Plane applies at once; a document
// naming another Authority Plane is another installation, never followed.
func TestANewAuthorityPlaneIsNeverFollowed(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	source, err := newPlatformSource(authority.server.URL, tlsBase{config: &tls.Config{RootCAs: ca.pool}})
	if err != nil {
		t.Fatal(err)
	}
	held, err := source.authority(context.Background())
	if err != nil || held.url != authority.server.URL || held.issuer != "https://issuer.acme.com" {
		t.Fatalf("the Authority Plane: %+v %v", held, err)
	}
	other := *source.held
	other.identifier, _ = ParsePermguardID("permguard://acme.com/global/us-east-1/platform/authority-plane")
	other.url = "https://us.acme.com"
	source.held, source.readAt = &other, time.Time{}
	if held, err := source.authority(context.Background()); err != nil || held.identifier.String() != other.identifier.String() ||
		held.url != other.url {
		t.Fatalf("another Authority Plane was followed: %+v %v", held, err)
	}
	if time.Since(source.readAt) > time.Minute {
		t.Fatalf("a document not followed is read again at once: %v", source.readAt)
	}
	moved := *source.held
	moved.identifier, _ = ParsePermguardID("permguard://acme.com/global/eu-west-1/platform/authority-plane")
	moved.url, moved.issuer = "https://old.acme.com", "https://old"
	source.held, source.readAt = &moved, time.Time{}
	if held, err := source.authority(context.Background()); err != nil || held.url != authority.server.URL ||
		held.issuer != "https://issuer.acme.com" {
		t.Fatalf("a new address and issuer were not followed: %+v %v", held, err)
	}
}

// Platform Plane, Refresh; SDKs: a refresh whose document names another Authority Plane, at its own
// address, is never followed: the next token is asked of the Authority Plane held, and nothing, no
// connection, assertion or token, reaches the other.
func TestARefreshNamingAnotherAuthorityPlaneSendsNothingTowardIt(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	other := newTestAuthority(t, ca)
	var reached atomic.Int32
	other.server.Config.ConnState = func(net.Conn, http.ConnState) { reached.Add(1) }
	platform, err := newPlatformSource(authority.server.URL, tlsBase{config: &tls.Config{RootCAs: ca.pool}})
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := &TokenEndpoint{
		platform: platform, tls: tlsBase{config: &tls.Config{RootCAs: ca.pool}}, resource: testResource,
		binding: BindingDPoP, proofKey: key,
	}
	if _, err := endpoint.ExchangeAssertion(context.Background(), issuerJWT("billing")); err != nil ||
		authority.issued.Load() != 1 {
		t.Fatalf("the first token: %v", err)
	}
	for _, names := range []*testNamed{
		{"permguard://acme.com/global/us-east-1/platform/authority-plane", "acme.com", "global", other.server.URL},
		{"permguard://evil.com/global/eu-west-1/platform/authority-plane", "evil.com", "global", other.server.URL},
	} {
		authority.mu.Lock()
		authority.names = names
		authority.mu.Unlock()
		platform.mu.Lock()
		platform.readAt = time.Time{}
		platform.mu.Unlock()
		documents, issued := authority.documents.Load(), authority.issued.Load()
		if _, err := endpoint.ExchangeAssertion(context.Background(), issuerJWT("billing")); err != nil {
			t.Fatalf("%s: a token of the Authority Plane held: %v", names.identifier, err)
		}
		if authority.documents.Load() != documents+1 || authority.issued.Load() != issued+1 {
			t.Fatalf("%s: documents read %d, tokens issued %d", names.identifier, authority.documents.Load(), authority.issued.Load())
		}
		if _, err := endpoint.ExchangeAssertion(context.Background(), issuerJWT("billing")); err != nil ||
			authority.documents.Load() != documents+1 {
			t.Fatalf("%s: a document not followed is read again at once: %v", names.identifier, err)
		}
	}
	if other.requests.Load() != 0 || reached.Load() != 0 || len(other.asks) != 0 {
		t.Fatalf("the other Authority Plane was reached: %d requests, %d connection states", other.requests.Load(), reached.Load())
	}
	if held, _ := platform.fresh(); held.identifier.String() != "permguard://acme.com/global/eu-west-1/platform/authority-plane" ||
		held.url != authority.server.URL {
		t.Fatalf("the Authority Plane held is %+v", held)
	}
}

// SDKs (`resource`): a token is asked only toward a data plane of the Authority Plane's org and
// partition; another org's or partition's is refused `usage` before anything reaches the Authority
// Plane or the data plane.
func TestAResourceOfAnotherPartitionGetsNoToken(t *testing.T) {
	ca := newTestCA(t)
	for name, resource := range map[string]string{
		"another partition": "permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/platform/data-plane/billing-dp-01",
		"another org":       "permguard://other.com/global/eu-west-1/platform/data-plane/billing-dp-01",
	} {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
			endpoint, check := testHTTPPlane(t, ca, false, "")
			client, err := NewClient(endpoint, WithCAFile(ca.file), WithResource(resource),
				WithCredential(fromFiles(t, certFile, keyFile)), WithPlatformEndpoint(authority.server.URL))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_, err = client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Class != ClassValidation || refusal.Code != CodeUsage ||
				refusal.Message != "the resource "+resource+" is not of the Platform Plane's partition, acme.com/global: "+
					"its tokens would be asked of another installation" {
				t.Fatalf("a resource of %s: %v", name, err)
			}
			if authority.issued.Load() != 0 || len(authority.asks) != 0 || len(check.calls()) != 0 {
				t.Fatalf("a resource of %s: %d tokens issued, %d asked, the plane saw %v", name,
					authority.issued.Load(), len(authority.asks), check.calls())
			}
		})
	}
}

// A listener with mutual TLS answers the discovery document to a client with a certificate: the
// connection shows it, and the call carries no token.
func TestTheDiscoveryDocumentOfAMutualTLSListener(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, _ := plane(t, ca, true)
			certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
			credential := fromFiles(t, certFile, keyFile)
			if _, err := clientOf(t, ca, authority, endpoint, credential).GetConfiguration(context.Background()); err != nil {
				t.Fatal(err)
			}
			if authority.issued.Load() != 0 {
				t.Fatal("a token was asked for the discovery document")
			}
		})
	}
}

// A certificate halfway through its replacement, its new certificate written before its new key:
// the certificate held serves while it is valid, and the new one is taken once both are there.
func TestACertificateHalfwayThroughItsReplacementKeepsTheOneHeld(t *testing.T) {
	ca := newTestCA(t)
	directory := t.TempDir()
	certFile, keyFile := ca.credentialFiles(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	credential := fromFiles(t, certFile, keyFile)
	held, _ := credential.Certificate(context.Background())
	other := t.TempDir()
	newCert, newKey := ca.credentialFiles(t, other, newECKey(t), testOrders, time.Now().Add(time.Hour))
	written, _ := os.ReadFile(newCert)
	writeFile(t, certFile, written, 0o644)
	time.Sleep(rereadEvery + 100*time.Millisecond)
	if current, err := credential.Certificate(context.Background()); err != nil || current != held {
		t.Fatalf("halfway: %v", err)
	}
	written, _ = os.ReadFile(newKey)
	writeFile(t, keyFile, written, 0o600)
	time.Sleep(rereadEvery + 100*time.Millisecond)
	if current, err := credential.Certificate(context.Background()); err != nil || sameCertificate(current, held) {
		t.Fatalf("replaced: %v", err)
	}
}
