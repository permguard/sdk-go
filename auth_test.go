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
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// SDKs, Token profiles: an attestation's token toward a listener that asks for no certificate is
// bound to its key, `token_type` DPoP and `cnf.jkt`, asked with a proof at the token endpoint and
// sent with one on every call; each proof follows its replica's nonce, refused once and signed
// again on the same connection. The token is held while it serves: two calls, one token.
func TestAnAttestationTokenTowardATLSListenerIsBoundToItsKeyWithDPoP(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, check := plane(t, ca, false)
			key := newECKey(t)
			certFile, keyFile := ca.attestation(t, t.TempDir(), key, testOrders, time.Now().Add(time.Hour))
			credentials, err := CredentialsFromFiles(certFile, keyFile)
			if err != nil {
				t.Fatal(err)
			}
			client := clientOf(t, ca, authority, endpoint, credentials)
			permitted(t, client)
			permitted(t, client)
			proof, _ := newProofKey(key)
			if calls := check.calls(); len(calls) != 2 || calls[0] != "dpop:"+proof.jkt || calls[1] != calls[0] {
				t.Fatalf("the plane saw %v", calls)
			}
			if authority.issued.Load() != 1 || authority.nonces.Load() != 1 {
				t.Fatalf("tokens issued %d, nonces asked %d", authority.issued.Load(), authority.nonces.Load())
			}
			ask := authority.asks[len(authority.asks)-1]
			if ask.Get("client_id") != testOrders || ask.Get("resource") != testResource {
				t.Fatalf("the token was asked as %v", ask)
			}
			if _, err := client.GetConfiguration(context.Background()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// SDKs, Token profiles: toward a listener that asks for a certificate, the attestation's token is
// bound to the certificate, `cnf.x5t#S256`, and sent as a bearer beside it, without a proof.
func TestAnAttestationTokenTowardAMutualTLSListenerIsBoundToItsCertificate(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, check := plane(t, ca, true)
			certFile, keyFile := ca.attestation(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
			credentials, err := CredentialsFromFiles(certFile, keyFile)
			if err != nil {
				t.Fatal(err)
			}
			permitted(t, clientOf(t, ca, authority, endpoint, credentials))
			if calls := check.calls(); len(calls) != 1 || !strings.HasPrefix(calls[0], "certificate:") {
				t.Fatalf("the plane saw %v", calls)
			}
			if authority.nonces.Load() != 0 {
				t.Fatal("a proof was sent toward mutual TLS")
			}
		})
	}
}

// SDKs, Who can use mTLS, Example 4: an access key gets a bearer toward a TLS listener; toward one
// that asks for a certificate it is refused before anything is sent, naming the listener and what
// to do.
func TestAnAccessKeyIsABearerTowardTLSAndRefusedTowardMutualTLS(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			credentials, err := CredentialsFromSecretKeyFile(keyFile(t))
			if err != nil {
				t.Fatal(err)
			}
			endpoint, check := plane(t, ca, false)
			permitted(t, clientOf(t, ca, authority, endpoint, credentials))
			if calls := check.calls(); len(calls) != 1 || calls[0] != "bearer" {
				t.Fatalf("the plane saw %v", calls)
			}
			endpoint, check = plane(t, ca, true)
			_, err = clientOf(t, ca, authority, endpoint, credentials).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
			if refusalCode(err) != CodeTLSClientCertificateRequired || !strings.Contains(err.Error(), "access key") {
				t.Fatalf("an access key toward mutual TLS: %v", err)
			}
			if len(check.calls()) != 0 || authority.issued.Load() != 1 {
				t.Fatalf("something was sent: %v, %d tokens", check.calls(), authority.issued.Load())
			}
		})
	}
}

// Token profiles, DPoP: "an access key whose client bound a key". An Authority Plane that binds
// every token refuses a bearer ask `invalid_dpop_proof`: the client binds a key of its own, kept in
// memory, and asks again with a proof; the token is a DPoP one, proved on every call.
func TestAnAccessKeyBindsAKeyWhenTheAuthorityPlaneRequiresOne(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.regulated = true
	credentials, err := CredentialsFromSecretKeyFile(keyFile(t))
	if err != nil {
		t.Fatal(err)
	}
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client := clientOf(t, ca, authority, endpoint, credentials)
	permitted(t, client)
	permitted(t, client)
	if calls := check.calls(); len(calls) != 2 || !strings.HasPrefix(calls[0], "dpop:") || calls[0] != calls[1] {
		t.Fatalf("the plane saw %v", calls)
	}
	if authority.issued.Load() != 1 {
		t.Fatalf("%d tokens issued", authority.issued.Load())
	}
}

// SEC-004 and SEC-017, the client's part: a token is never sent as another profile than the one
// asked. A token for another destination, of another type or bound otherwise, is refused,
// `unauthenticated`, and nothing reaches the Data Plane.
func TestSec017ATokenThatIsNotTheOneAskedIsNeverSent(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.audience = "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02"
	certFile, keyFile := ca.attestation(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	credentials, err := CredentialsFromFiles(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, check := testHTTPPlane(t, ca, false, "")
	_, err = clientOf(t, ca, authority, endpoint, credentials).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if refusalCode(err) != CodeUnauthenticated || !strings.Contains(err.Error(), "not for "+testResource) {
		t.Fatalf("a token for another destination: %v", err)
	}
	if len(check.calls()) != 0 {
		t.Fatalf("the plane saw %v", check.calls())
	}

	source := &tokenSource{credentials: credentials, held: map[heldKey]issued{}}
	attested, _ := credentials.attestation.current()
	header := b64([]byte(`{"typ":"at+jwt","alg":"EdDSA"}`))
	token := func(claims string) string { return header + "." + b64([]byte(claims)) + ".c2ln" }
	sum := sha256.Sum256(attested.certificate.Certificate[0])
	certificateBound := `{"iss":"i","aud":"` + testResource + `","cnf":{"x5t#S256":"` + b64(sum[:]) + `"}}`
	keyBound := `{"iss":"i","aud":"` + testResource + `","cnf":{"jkt":"` + attested.proof.jkt + `"}}`
	for _, refused := range []struct {
		answer tokenAnswer
		asked  profile
	}{
		{tokenAnswer{AccessToken: token(certificateBound), TokenType: "Bearer"}, profileDPoP},
		{tokenAnswer{AccessToken: token(keyBound), TokenType: "Bearer"}, profileDPoP},
		{tokenAnswer{AccessToken: token(keyBound), TokenType: "DPoP"}, profileCertificate},
		{tokenAnswer{AccessToken: token(`{"iss":"i","aud":"` + testResource + `"}`), TokenType: "Bearer"}, profileCertificate},
		{tokenAnswer{AccessToken: token(certificateBound), TokenType: "Bearer"}, profileBearer},
		{tokenAnswer{AccessToken: token(`{"iss":"another","aud":"` + testResource + `","cnf":{"x5t#S256":"` + b64(sum[:]) + `"}}`), TokenType: "Bearer"}, profileCertificate},
		{tokenAnswer{AccessToken: "not.a.jwt", TokenType: "Bearer"}, profileCertificate},
	} {
		if err := source.check(refused.answer, refused.asked, attested, testResource, "i"); refusalCode(err) != CodeUnauthenticated {
			t.Errorf("%s asked as %d: %v", refused.answer.TokenType, refused.asked, err)
		}
	}
	if err := source.check(tokenAnswer{AccessToken: token(keyBound), TokenType: "DPoP"}, profileDPoP, attested, testResource, "i"); err != nil {
		t.Errorf("the token asked: %v", err)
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
			certFile, keyFile := ca.attestation(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
			credentials, err := CredentialsFromFiles(certFile, keyFile)
			if err != nil {
				t.Fatal(err)
			}
			client := clientOf(t, ca, authority, endpoint, credentials)
			permitted(t, client)
			ca.attestation(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
			time.Sleep(rereadEvery + 100*time.Millisecond)
			permitted(t, client)
			calls := check.calls()
			if len(calls) != 2 || calls[0] == calls[1] || authority.issued.Load() != 2 {
				t.Fatalf("the plane saw %v, %d tokens issued", calls, authority.issued.Load())
			}
		})
	}
}

// Run a Plane with its attestation, Certificate expired: no new token is asked with an attestation
// past its `notAfter`, and no token held outlives it.
func TestNoTokenIsAskedWithAnExpiredAttestation(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	certFile, keyFile := ca.attestation(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(-time.Minute))
	credentials, err := CredentialsFromFiles(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	endpoint, _ := testHTTPPlane(t, ca, false, "")
	_, err = clientOf(t, ca, authority, endpoint, credentials).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "expired") || authority.issued.Load() != 0 {
		t.Fatalf("an expired attestation: %v", err)
	}
}

// Configuration, Token renewal: a token is obtained again when a third of its lifetime is left; a
// held token serves until then, and is still sent, until it ends, while no other can be had.
func TestATokenIsRenewedWhenAThirdOfItsLifetimeIsLeft(t *testing.T) {
	now := time.Now()
	held := issued{expiresAt: now.Add(600 * time.Second), ahead: 200 * time.Second}
	if !held.serves(now.Add(399*time.Second)) || held.serves(now.Add(400*time.Second)) || !held.valid(now.Add(599*time.Second)) {
		t.Fatal("a ten-minute token is renewed with 200 seconds left")
	}
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.lifetime = 3
	credentials, err := CredentialsFromSecretKeyFile(keyFile(t))
	if err != nil {
		t.Fatal(err)
	}
	endpoint, _ := testHTTPPlane(t, ca, false, "")
	client := clientOf(t, ca, authority, endpoint, credentials)
	permitted(t, client)
	permitted(t, client)
	time.Sleep(2100 * time.Millisecond)
	permitted(t, client)
	if authority.issued.Load() != 2 {
		t.Fatalf("%d tokens issued", authority.issued.Load())
	}
}

// SDKs, Token (as today): a token given by the caller is sent as it is, a bearer, over TLS only:
// never over a connection in the clear, and never toward a listener that asks for a certificate.
func TestAGivenTokenIsABearerOverTLSOnly(t *testing.T) {
	ca := newTestCA(t)
	credentials, err := CredentialsFromToken("eyJ0eXAiOiJhdCtqd3QifQ.eyJhdWQiOiJwZXJtZ3VhcmQ6Ly9hY21lLmNvbS9nbG9iYWwvZXUtd2VzdC0xL2RhdGEtcGxhbmUvYmlsbGluZy1kcC0wMSJ9.c2ln")
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"http://127.0.0.1:7443", "grpc://127.0.0.1:7443"} {
		if _, err := NewClient(endpoint, WithCredentials(credentials)); refusalCode(err) != CodeUsage {
			t.Fatalf("%s: a token over the clear: %v", endpoint, err)
		}
	}
	trust := WithCAFile(ca.file)
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client, err := NewClient(endpoint, trust, WithResource(testResource), WithCredentials(credentials))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	permitted(t, client)
	if calls := check.calls(); len(calls) != 1 || calls[0] != "bearer" {
		t.Fatalf("the plane saw %v", calls)
	}
	endpoint, _ = testHTTPPlane(t, ca, true, "")
	mutual, err := NewClient(endpoint, trust, WithResource(testResource), WithCredentials(credentials))
	if err != nil {
		t.Fatal(err)
	}
	defer mutual.Close()
	if _, err := mutual.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"}); refusalCode(err) != CodeTLSClientCertificateRequired {
		t.Fatalf("a token toward mutual TLS: %v", err)
	}
	if _, err := CredentialsFromToken("two words"); refusalCode(err) != CodeUsage {
		t.Fatalf("a token of two words: %v", err)
	}
	// A given token is a bearer for one data plane: the resource is required, and the token must
	// be an access token, bound to no key, whose audience is the resource.
	segment := func(value string) string { return base64.RawURLEncoding.EncodeToString([]byte(value)) }
	for name, given := range map[string]string{
		"another audience": segment(`{"typ":"at+jwt"}`) + "." + segment(`{"aud":"permguard://acme.com/global/eu-west-1/data-plane/other"}`) + ".c2ln",
		"bound to a key":   segment(`{"typ":"at+jwt"}`) + "." + segment(`{"aud":"`+testResource+`","cnf":{"jkt":"x"}}`) + ".c2ln",
		"no access token":  segment(`{"typ":"JWT"}`) + "." + segment(`{"aud":"`+testResource+`"}`) + ".c2ln",
		"no JWT":           "opaque-token",
	} {
		token, err := CredentialsFromToken(given)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := NewClient(endpoint, trust, WithResource(testResource), WithCredentials(token)); refusalCode(err) != CodeUsage {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewClient(endpoint, trust, WithCredentials(credentials)); refusalCode(err) != CodeUsage {
		t.Errorf("a given token without the resource: %v", err)
	}
}

// SDKs, `expect_identifier`: the client checks that the server's URI SAN equals the resource, so a
// decision provably comes from that Data Plane; a server attested as another is refused.
func TestTheServerIsProvedToBeTheResourceWhenAsked(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	certFile, keyFile := ca.attestation(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	credentials, err := CredentialsFromFiles(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	proved, _ := testHTTPPlane(t, ca, false, testResource)
	permitted(t, clientOf(t, ca, authority, proved, credentials, WithExpectIdentifier()))
	other, check := testHTTPPlane(t, ca, false, "permguard://acme.com/global/eu-west-1/data-plane/billing-dp-02")
	_, err = clientOf(t, ca, authority, other, credentials, WithExpectIdentifier()).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassConflict || refusal.Code != CodeIdentityMismatch ||
		!strings.Contains(err.Error(), "is not "+testResource) || len(check.calls()) != 0 {
		t.Fatalf("another data plane: %v", err)
	}
	// Over gRPC too: the channel's own handshake refuses a server that names no such URI SAN.
	unnamed, grpcCheck := testGRPCPlane(t, ca, false)
	_, err = clientOf(t, ca, authority, unnamed, credentials, WithExpectIdentifier()).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if !errors.As(err, &refusal) || refusal.Class != ClassConflict || refusal.Code != CodeIdentityMismatch || len(grpcCheck.calls()) != 0 {
		t.Fatalf("another data plane over gRPC: %v", err)
	}
	if _, err := NewClient(proved, WithExpectIdentifier()); refusalCode(err) != CodeUsage {
		t.Fatalf("expect without a resource: %v", err)
	}
}

// A client that gets its tokens names the data plane they are for, and reaches its Platform Plane
// over https; a resource of another kind is refused.
func TestAClientThatGetsTokensNamesItsResourceAndItsPlatformPlane(t *testing.T) {
	credentials, err := CredentialsFromSecretKeyFile(keyFile(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvPlatformEndpoint, "")
	for _, options := range [][]Option{
		{WithCredentials(credentials), WithPlatformEndpoint("https://platform.acme.com:11443")},
		{WithCredentials(credentials), WithResource(testResource)},
		{WithCredentials(credentials), WithResource(testResource), WithPlatformEndpoint("http://platform.acme.com:11443")},
		{
			WithCredentials(credentials), WithResource("permguard://acme.com/global/eu-west-1/control-plane/billing"),
			WithPlatformEndpoint("https://platform.acme.com:11443"),
		},
	} {
		if _, err := NewClient("https://dp-01.billing.acme.internal:7443", options...); refusalCode(err) != CodeUsage {
			t.Errorf("refused: %v", err)
		}
	}
	if _, err := NewClient("https://dp-01.billing.acme.internal:7443", WithResource("permguard://acme.com/global/eu-west-1/data-plane/")); refusalCode(err) != CodeInvalidArgument {
		t.Errorf("a prefix as the resource: %v", err)
	}
	empty := filepath.Join(t.TempDir(), "empty.pem")
	writeFile(t, empty, []byte("no certificate"), 0o644)
	if _, err := NewClient("https://dp-01.billing.acme.internal:7443", WithCAFile(empty)); err == nil {
		t.Error("a CA file without a certificate")
	}
}

// Attestation, 1. Create the CA (D-1141): a CA file holding an authority that constrains URI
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
	credentials, err := CredentialsFromToken("eyJ0eXAiOiJhdCtqd3QifQ.eyJhdWQiOiJwZXJtZ3VhcmQ6Ly9hY21lLmNvbS9nbG9iYWwvZXUtd2VzdC0xL2RhdGEtcGxhbmUvYmlsbGluZy1kcC0wMSJ9.c2ln")
	if err != nil {
		t.Fatal(err)
	}
	// The listener's certificate names `localhost`, inside the DNS subtree, and the data plane's
	// identifier as its URI SAN, which a DNS subtree leaves alone: proved with WithExpectIdentifier.
	endpoint, _ := testHTTPPlane(t, ca, false, testResource)
	client, err := NewClient(strings.Replace(endpoint, "127.0.0.1", "localhost", 1), WithCAFile(ca.file),
		WithResource(testResource), WithExpectIdentifier(), WithCredentials(credentials))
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

// SDKs: the credential from the environment, the one it names, never two; an access key's file
// and an attestation's key are refused when others may read them.
func TestCredentialsFromTheEnvironment(t *testing.T) {
	ca := newTestCA(t)
	directory := t.TempDir()
	certFile, keyFile_ := ca.attestation(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	secret := keyFile(t)
	clear := func() {
		for _, name := range []string{EnvSecretKeyFile, EnvTLSCertFile, EnvTLSKeyFile, EnvSPIFFESocket} {
			t.Setenv(name, "")
		}
	}
	clear()
	if _, err := CredentialsFromEnv(); refusalCode(err) != CodeUsage {
		t.Fatalf("no credential: %v", err)
	}
	t.Setenv(EnvSecretKeyFile, secret)
	if credentials, err := CredentialsFromEnv(); err != nil || credentials.keyFile != secret {
		t.Fatalf("an access key: %v", err)
	}
	t.Setenv(EnvTLSCertFile, certFile)
	t.Setenv(EnvTLSKeyFile, keyFile_)
	if _, err := CredentialsFromEnv(); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "more than one") {
		t.Fatalf("two credentials: %v", err)
	}
	clear()
	t.Setenv(EnvTLSCertFile, certFile)
	t.Setenv(EnvTLSKeyFile, keyFile_)
	credentials, err := CredentialsFromEnv()
	if err != nil || credentials.attestation == nil || strings.Contains(credentials.String(), "PRIVATE") {
		t.Fatalf("an attestation: %v", err)
	}
	clear()
	t.Setenv(EnvTLSCertFile, certFile)
	if _, err := CredentialsFromEnv(); refusalCode(err) != CodeUsage {
		t.Fatalf("a certificate without its key: %v", err)
	}
	clear()
	t.Setenv(EnvSPIFFESocket, "unix:///run/spire/sockets/agent.sock")
	t.Setenv(EnvSecretKeyFile, secret)
	if _, err := CredentialsFromEnv(); refusalCode(err) != CodeUsage {
		t.Fatalf("an SVID beside an access key: %v", err)
	}

	if err := os.Chmod(secret, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := CredentialsFromSecretKeyFile(secret); refusalCode(err) != CodeUsage ||
		!strings.Contains(err.Error(), "the secret key file "+secret+": may be read by others than its owner: chmod 600 it") {
		t.Fatalf("a key file others read: %v", err)
	}
	// The CLI's rule: the reader's own file is named, not linked to.
	if err := os.Chmod(secret, 0o600); err != nil {
		t.Fatal(err)
	}
	linked := filepath.Join(directory, "linked.key")
	if err := os.Symlink(secret, linked); err != nil {
		t.Fatal(err)
	}
	if _, err := CredentialsFromSecretKeyFile(linked); refusalCode(err) != CodeUsage ||
		!strings.Contains(err.Error(), "is a link: name the file itself") {
		t.Fatalf("a key file reached through a link: %v", err)
	}
	if err := os.Chmod(keyFile_, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := CredentialsFromFiles(certFile, keyFile_); refusalCode(err) != CodeUsage {
		t.Fatalf("an attestation key others read: %v", err)
	}
	notAKey := filepath.Join(directory, "empty.key")
	writeFile(t, notAKey, []byte("secret_key: nothing\n"), 0o600)
	if _, err := CredentialsFromSecretKeyFile(notAKey); refusalCode(err) != CodeUsage {
		t.Fatalf("a file without an access key: %v", err)
	}
}

// The key is the identity: an attestation's key is its certificate's, and its certificate names
// exactly one URI, the workload's identifier.
func TestAnAttestationIsOneIdentifierAndTheKeyOfItsCertificate(t *testing.T) {
	ca := newTestCA(t)
	directory := t.TempDir()
	certFile, _ := ca.attestation(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	_, otherKey := ca.attestation(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	if _, err := CredentialsFromFiles(certFile, otherKey); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "not the key") {
		t.Fatalf("another key: %v", err)
	}
	certFile, keyFile_ := ca.attestation(t, directory, newECKey(t), "", time.Now().Add(time.Hour))
	if _, err := CredentialsFromFiles(certFile, keyFile_); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "URI SAN") {
		t.Fatalf("no URI SAN: %v", err)
	}
	if _, err := CredentialsFromFiles("", keyFile_); refusalCode(err) != CodeUsage {
		t.Fatalf("no certificate: %v", err)
	}
}

// ARCH-004, the client's part: a DPoP proof is RFC 9449's, signed with the attestation's key of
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

// Platform Plane: the document a Platform Plane serves reads, its digest the RFC 8785 one; a
// document with another digest, a member the contract does not name, or a Plane of another kind or
// partition is no document.
func TestThePlatformPlanesDocumentIsCheckedWhole(t *testing.T) {
	served, err := os.ReadFile(filepath.Join("testdata", "platform", "document.json"))
	if err != nil {
		t.Fatal(err)
	}
	platform, authority, why := decodePlatform(served)
	if why != "" || platform.Kind() != KindPlatformPlane ||
		authority.identifier.String() != "permguard://localhost/global/local/authority-plane" ||
		authority.issuer == "" || !strings.HasPrefix(authority.url, "https://") {
		t.Fatalf("the served document: %s", why)
	}
	for name, tampered := range map[string]string{
		"digest":    strings.Replace(string(served), `"digest":"sha256:3`, `"digest":"sha256:4`, 1),
		"member":    strings.Replace(string(served), `"version":1`, `"version":1,"secret":"x"`, 1),
		"kind":      strings.Replace(string(served), `local/authority-plane"`, `local/audit-plane"`, 1),
		"partition": strings.Replace(string(served), `"partition":"global"`, `"partition":"0198f2aa-0000-7000-8000-000000000010"`, 1),
		"https":     strings.Replace(string(served), `"url":"https://localhost:28923"`, `"url":"http://localhost:28923"`, 1),
		"version":   strings.Replace(string(served), `"version":1`, `"version":2`, 1),
	} {
		if tampered == string(served) {
			t.Fatalf("%s: the document was not changed", name)
		}
		if _, _, why := decodePlatform([]byte(tampered)); why == "" {
			t.Errorf("%s: a tampered document reads", name)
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
	if err != nil || held.url != authority.server.URL {
		t.Fatalf("the Authority Plane: %+v %v", held, err)
	}
	other := *source.held
	other.identifier, _ = ParseIdentifier("permguard://acme.com/global/us-east-1/authority-plane")
	source.held, source.readAt = &other, time.Time{}
	if held, err := source.authority(context.Background()); err != nil || held.identifier.String() != other.identifier.String() {
		t.Fatalf("another Authority Plane was followed: %+v %v", held, err)
	}
	moved := *source.held
	moved.identifier, _ = ParseIdentifier("permguard://acme.com/global/eu-west-1/authority-plane")
	moved.url = "https://old.acme.com"
	source.held, source.readAt = &moved, time.Time{}
	if held, err := source.authority(context.Background()); err != nil || held.url != authority.server.URL {
		t.Fatalf("a new address was not followed: %+v %v", held, err)
	}
}

// SDKs (`resource`): a token is asked only toward a data plane of the partition the Platform Plane
// serves; another org's or partition's is refused before anything reaches the Authority Plane.
func TestAResourceOfAnotherPartitionGetsNoToken(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	credentials, err := CredentialsFromSecretKeyFile(keyFile(t))
	if err != nil {
		t.Fatal(err)
	}
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client, err := NewClient(endpoint, WithCAFile(ca.file),
		WithResource("permguard://acme.com/0198f2aa-0000-7000-8000-000000000010/eu-west-1/data-plane/billing-dp-01"),
		WithCredentials(credentials), WithPlatformEndpoint(authority.server.URL))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if _, err := client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"}); refusalCode(err) != CodeUsage ||
		authority.issued.Load() != 0 || len(check.calls()) != 0 {
		t.Fatalf("a resource of another partition: %v", err)
	}
}

// A listener with mutual TLS answers the discovery document to a client with an attestation: the
// connection shows it, and the call carries no token.
func TestTheDiscoveryDocumentOfAMutualTLSListener(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			endpoint, _ := plane(t, ca, true)
			certFile, keyFile := ca.attestation(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
			credentials, err := CredentialsFromFiles(certFile, keyFile)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := clientOf(t, ca, authority, endpoint, credentials).GetConfiguration(context.Background()); err != nil {
				t.Fatal(err)
			}
			if authority.issued.Load() != 0 {
				t.Fatal("a token was asked for the discovery document")
			}
		})
	}
}

// A certificate halfway through its replacement, its new certificate written before its new key:
// the attestation held serves while it is valid, and the new one is taken once both are there.
func TestACertificateHalfwayThroughItsReplacementKeepsTheOneHeld(t *testing.T) {
	ca := newTestCA(t)
	directory := t.TempDir()
	certFile, keyFile := ca.attestation(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	credentials, err := CredentialsFromFiles(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}
	held, _ := credentials.attestation.current()
	other := t.TempDir()
	newCert, newKey := ca.attestation(t, other, newECKey(t), testOrders, time.Now().Add(time.Hour))
	written, _ := os.ReadFile(newCert)
	writeFile(t, certFile, written, 0o644)
	time.Sleep(rereadEvery + 100*time.Millisecond)
	if current, err := credentials.attestation.current(); err != nil || current != held {
		t.Fatalf("halfway: %v", err)
	}
	written, _ = os.ReadFile(newKey)
	writeFile(t, keyFile, written, 0o600)
	time.Sleep(rereadEvery + 100*time.Millisecond)
	if current, err := credentials.attestation.current(); err != nil || current == held {
		t.Fatalf("replaced: %v", err)
	}
}
