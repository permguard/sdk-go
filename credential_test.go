// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// clearCredentialEnv leaves the environment naming no credential, the old variables included.
func clearCredentialEnv(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		EnvCredentialCert, EnvCredentialKey, EnvCredentialChain, EnvCredentialSPIFFESocket,
		EnvCredentialSPIFFEID, EnvCredentialJWTFile, EnvSPIFFEEndpointSocket,
	} {
		t.Setenv(name, "")
	}
}

// refusedNaming fails unless `err` is a usage refusal whose message says each of `says`.
func refusedNaming(t *testing.T, what string, err error, says ...string) {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassValidation || refusal.Code != CodeUsage {
		t.Fatalf("%s: %v", what, err)
	}
	for _, said := range says {
		if !strings.Contains(refusal.Message, said) {
			t.Errorf("%s: the refusal does not say %q: %s", what, said, refusal.Message)
		}
	}
}

// refusedSaying fails unless `err` is a `usage` refusal whose message is `says`, word for word.
func refusedSaying(t *testing.T, what string, err error, says string) {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassValidation || refusal.Code != CodeUsage || refusal.Message != says {
		t.Fatalf("%s: %v", what, err)
	}
}

// writeJWT writes `jwt` to `path`, owner-only, as an issuer's agent keeps it.
func writeJWT(t *testing.T, path, jwt string) {
	t.Helper()
	writeFile(t, path, []byte(jwt+"\n"), 0o600)
}

// SDKs: the credential from the environment, exactly one, the variables a Host and the CLI read.
// None, a part of one without the rest, or two are refused, each naming the variables; the old
// variables and SPIFFE_ENDPOINT_SOCKET alone are no credential.
func TestTheCredentialOfTheEnvironment(t *testing.T) {
	ca := newTestCA(t)
	directory := t.TempDir()
	certFile, keyFile := ca.credentialFiles(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	jwtFile := filepath.Join(directory, "permguard.jwt")
	writeJWT(t, jwtFile, issuerJWT("billing"))

	clearCredentialEnv(t)
	t.Setenv("PERMGUARD_TLS_CERT_FILE", certFile)
	t.Setenv("PERMGUARD_TLS_KEY_FILE", keyFile)
	t.Setenv("PERMGUARD_SECRET_KEY_FILE", keyFile)
	t.Setenv(EnvSPIFFEEndpointSocket, "unix:///run/spire/sockets/agent.sock")
	_, err := CredentialFromEnv()
	// D-G6.s-8: the same words in the six SDKs.
	refusedSaying(t, "none", err, "the environment names no credential: a certificate, PERMGUARD_CREDENTIAL_CERT and "+
		"PERMGUARD_CREDENTIAL_KEY (PERMGUARD_CREDENTIAL_CHAIN for its intermediates); an SVID, "+
		"PERMGUARD_CREDENTIAL_SPIFFE_SOCKET (PERMGUARD_CREDENTIAL_SPIFFE_ID when it gives several); or a JWT, "+
		"PERMGUARD_CREDENTIAL_JWT_FILE. SPIFFE_ENDPOINT_SOCKET alone names none")

	pair := "a certificate is named by both PERMGUARD_CREDENTIAL_CERT and PERMGUARD_CREDENTIAL_KEY"
	for name, set := range map[string]struct {
		vars map[string]string
		says string
	}{
		"a certificate without its key":  {map[string]string{EnvCredentialCert: certFile}, pair},
		"a key without its certificate":  {map[string]string{EnvCredentialKey: keyFile}, pair},
		"a chain without a certificate":  {map[string]string{EnvCredentialChain: certFile}, pair},
		"an SVID named without a socket": {map[string]string{EnvCredentialSPIFFEID: "spiffe://acme.com/ns/a/sa/b"}, "an SVID is read from the Workload API PERMGUARD_CREDENTIAL_SPIFFE_SOCKET names: PERMGUARD_CREDENTIAL_SPIFFE_ID alone names none"},
		"a certificate and a JWT": {
			map[string]string{EnvCredentialCert: certFile, EnvCredentialKey: keyFile, EnvCredentialJWTFile: jwtFile},
			"the environment names more than one credential (PERMGUARD_CREDENTIAL_CERT, PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one",
		},
		"a key without its certificate, and a JWT": {
			map[string]string{EnvCredentialKey: keyFile, EnvCredentialJWTFile: jwtFile},
			"the environment names more than one credential (PERMGUARD_CREDENTIAL_KEY, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one",
		},
		"an SVID and a JWT": {
			map[string]string{EnvCredentialSPIFFESocket: "unix:///run/spire/sockets/agent.sock", EnvCredentialJWTFile: jwtFile},
			"the environment names more than one credential (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, PERMGUARD_CREDENTIAL_JWT_FILE): a client has one",
		},
	} {
		clearCredentialEnv(t)
		for variable, value := range set.vars {
			t.Setenv(variable, value)
		}
		_, err := CredentialFromEnv()
		refusedSaying(t, name, err, set.says)
	}

	clearCredentialEnv(t)
	t.Setenv(EnvCredentialCert, certFile)
	t.Setenv(EnvCredentialKey, keyFile)
	credential, err := CredentialFromEnv()
	if err != nil {
		t.Fatalf("a certificate: %v", err)
	}
	if certificate, err := credential.Certificate(context.Background()); err != nil || certificate.ClientID() != testOrders ||
		strings.Contains(fmt.Sprint(credential), "PRIVATE") {
		t.Fatalf("the certificate of the environment: %v", err)
	}
	clearCredentialEnv(t)
	t.Setenv(EnvCredentialJWTFile, jwtFile)
	credential, err = CredentialFromEnv()
	if err != nil {
		t.Fatalf("a JWT: %v", err)
	}
	if certificate, err := credential.Certificate(context.Background()); err != nil || certificate != nil {
		t.Fatalf("a JWT shows no certificate: %v", err)
	}
}

// newIntermediateCA is a CA signed by `root`, whose certificates chain to it through this one.
func newIntermediateCA(t *testing.T, root *testCA) (*testCA, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "acme.com issuing CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root.certificate, &key.PublicKey, root.key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	return &testCA{certificate: certificate, key: key}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// SDKs, Certificate: a certificate that chains to its Identity Source's CA through intermediates
// is shown with them, PERMGUARD_CREDENTIAL_CHAIN, at the token endpoint and on mutual TLS; without
// them its source does not prove it.
func TestACertificateIsShownWithItsChain(t *testing.T) {
	root := newTestCA(t)
	issuing, chainPEM := newIntermediateCA(t, root)
	directory := t.TempDir()
	certFile, keyFile := issuing.credentialFiles(t, directory, newECKey(t), testOrders, time.Now().Add(time.Hour))
	chainFile := filepath.Join(directory, "chain.pem")
	writeFile(t, chainFile, chainPEM, 0o644)

	authority := newTestAuthority(t, root)
	endpoint, check := testHTTPPlane(t, root, true, "")
	unchained := fromFiles(t, certFile, keyFile)
	_, err := clientOf(t, root, authority, endpoint, unchained).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if refusalCode(err) != "invalid_client" || len(check.calls()) != 0 {
		t.Fatalf("a certificate without its intermediates: %v", err)
	}
	credential, err := CredentialFromFiles(certFile, keyFile, chainFile)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := credential.Certificate(context.Background())
	if err != nil || len(certificate.certificate.Certificate) != 2 {
		t.Fatalf("the certificate and its chain: %v", err)
	}
	permitted(t, clientOf(t, root, authority, endpoint, credential))
	if calls := check.calls(); len(calls) != 1 || calls[0] != "certificate:"+certificate.X5t() {
		t.Fatalf("the plane saw %v", calls)
	}
	if _, err := CredentialFromFiles(certFile, keyFile, filepath.Join(directory, "missing.pem")); refusalCode(err) != CodeUsage {
		t.Fatalf("a chain file that is not there: %v", err)
	}
}

// An external PKI, 5. Exchange it for a token (step 4): a certificate an external PKI names by its
// own names, DNS names or a URI of its own, is read and asks its token with no `client_id`, its
// source's rules naming it; one with its `permguard://` URI SAN among them sends that Permguard ID;
// one naming two Permguard IDs is refused, from its files and given with a token alike.
func TestACertificateSendsAClientIDOnlyWhenItNamesAPermguardID(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	endpoint, _ := testHTTPPlane(t, ca, true, "")
	for name, names := range map[string]struct {
		uris, dns []string
		clientID  string
	}{
		"DNS names only":            {nil, []string{"orders.apps.acme.internal"}, ""},
		"a URI of the PKI's own":    {[]string{"https://id.acme.internal/app/orders"}, nil, ""},
		"a Permguard ID among them": {[]string{"https://id.acme.internal/app/orders", testOrders}, []string{"orders.acme.com"}, testOrders},
		"a Permguard ID":            {[]string{testOrders}, nil, testOrders},
	} {
		key := newECKey(t)
		certFile, keyFile := ca.credentialFilesOf(t, t.TempDir(), key, ca.issueNamed(t, key.Public(), names.uris, names.dns, time.Now().Add(time.Hour)))
		credential := fromFiles(t, certFile, keyFile)
		if certificate, err := credential.Certificate(context.Background()); err != nil || certificate.ClientID() != names.clientID {
			t.Fatalf("%s: the certificate read: %v", name, err)
		}
		permitted(t, clientOf(t, ca, authority, endpoint, credential))
		ask := authority.lastAsk()
		if ask.form.Has("client_id") != (names.clientID != "") || ask.form.Get("client_id") != names.clientID || !ask.certificate {
			t.Fatalf("%s: the token was asked as %+v", name, ask)
		}
	}
	key := newECKey(t)
	two := ca.issueNamed(t, key.Public(), []string{testOrders, "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/invoices"}, nil, time.Now().Add(time.Hour))
	certFile, keyFile := ca.credentialFilesOf(t, t.TempDir(), key, two)
	if _, err := CredentialFromFiles(certFile, keyFile, ""); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "2 Permguard IDs") {
		t.Fatalf("a certificate naming two Permguard IDs: %v", err)
	}
	chainPEM, _ := os.ReadFile(certFile)
	keyPEM, _ := os.ReadFile(keyFile)
	if _, err := NewCertificate(chainPEM, keyPEM); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "2 Permguard IDs") {
		t.Fatalf("a certificate naming two Permguard IDs, given with a token: %v", err)
	}
}

// SDKs, JWT; Present the JWT at `/token`: a JWT of an `oidc` source, read from its file again for
// each token, is presented as an RFC 7523 client assertion with a DPoP proof, on a connection that
// shows no certificate and names no `client_id`; its token is bound to the key the credential made,
// `cnf.jkt`, and every call to the data plane carries a proof of that key.
func TestAJWTFileIsExchangedAsAnAssertionAndItsTokenBoundByDPoP(t *testing.T) {
	ca := newTestCA(t)
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			authority := newTestAuthority(t, ca)
			authority.lifetime = 3
			endpoint, check := plane(t, ca, false)
			path := filepath.Join(t.TempDir(), "permguard.jwt")
			first, second := issuerJWT("billing"), issuerJWT("billing")
			writeJWT(t, path, first)
			credential, err := CredentialFromJWTFile(path)
			if err != nil {
				t.Fatal(err)
			}
			key, err := credential.ProofKey(context.Background())
			if err != nil || key == nil {
				t.Fatalf("the JWT's proof key: %v", err)
			}
			client := clientOf(t, ca, authority, endpoint, credential)
			permitted(t, client)
			ask := authority.lastAsk()
			if ask.form.Get("client_assertion") != first || ask.form.Get("client_assertion_type") != assertionType ||
				ask.form.Get("grant_type") != "client_credentials" || ask.form.Get("resource") != testResource ||
				ask.form.Has("client_id") || ask.certificate || !ask.proved {
				t.Fatalf("the JWT was presented as %+v", ask)
			}
			// The issuer's agent writes a new JWT: the next token is asked with it.
			writeJWT(t, path, second)
			time.Sleep(2100 * time.Millisecond)
			permitted(t, client)
			if ask := authority.lastAsk(); ask.form.Get("client_assertion") != second {
				t.Fatalf("the JWT was not read again: %+v", ask)
			}
			if calls := check.calls(); len(calls) != 2 || calls[0] != "dpop:"+key.JKT() || calls[1] != calls[0] {
				t.Fatalf("the plane saw %v", calls)
			}
		})
	}
}

// A JWT file is read as the CLI reads it: owner-only, holding one compact JWS.
func TestAJWTFileIsOwnerOnlyAndHoldsOneJWT(t *testing.T) {
	directory := t.TempDir()
	open := filepath.Join(directory, "open.jwt")
	writeFile(t, open, []byte(issuerJWT("billing")), 0o644)
	_, err := CredentialFromJWTFile(open)
	refusedNaming(t, "a JWT file others read", err, "the JWT file "+open+": may be read by others than its owner: chmod 600 it")
	notAJWT := filepath.Join(directory, "not.jwt")
	writeFile(t, notAJWT, []byte("not a jwt"), 0o600)
	_, err = CredentialFromJWTFile(notAJWT)
	refusedNaming(t, "a file holding no JWT", err, notAJWT, "holds no JWT")
	_, err = CredentialFromJWTFile("")
	refusedNaming(t, "no file", err, EnvCredentialJWTFile)
}

// SDKs, JWT: a provider, a function of the application, is asked a JWT for each token; what it
// refuses is the refusal.
func TestAJWTProviderIsAskedForEachToken(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	authority.lifetime = 3
	endpoint, check := testHTTPPlane(t, ca, false, "")
	var asked atomic.Int32
	credential, err := CredentialFromJWTProvider(func(context.Context) (string, error) {
		asked.Add(1)
		return issuerJWT("billing"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
	client := clientOf(t, ca, authority, endpoint, credential)
	permitted(t, client)
	permitted(t, client)
	time.Sleep(2100 * time.Millisecond)
	permitted(t, client)
	if asked.Load() != 2 || authority.issued.Load() != 2 || len(check.calls()) != 3 {
		t.Fatalf("JWTs asked %d, tokens issued %d, calls %v", asked.Load(), authority.issued.Load(), check.calls())
	}

	refusing, err := CredentialFromJWTProvider(func(context.Context) (string, error) {
		return "", usage("the issuer's agent is not ready")
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = clientOf(t, ca, authority, endpoint, refusing).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	refusedNaming(t, "a provider that refuses", err, "the issuer's agent is not ready")
	_, err = CredentialFromJWTProvider(nil)
	refusedNaming(t, "no provider", err, "provider")
}

// Who can use mTLS: a credential without a certificate, a JWT or a DPoP token given, never reaches
// a listener that asks for one: refused before anything is sent, naming what to use, and no token
// is asked.
func TestACredentialWithoutACertificateIsRefusedTowardMutualTLS(t *testing.T) {
	ca := newTestCA(t)
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	given, err := CredentialFromToken(givenAccessToken(testResource, map[string]any{"jkt": key.JKT()}, time.Now().Add(time.Hour)), key)
	if err != nil {
		t.Fatal(err)
	}
	jwt, err := CredentialFromJWTProvider(func(context.Context) (string, error) { return issuerJWT("billing"), nil })
	if err != nil {
		t.Fatal(err)
	}
	for name, plane := range testPlanes {
		for credentialName, credential := range map[string]Credential{"a JWT": jwt, "a DPoP token given": given} {
			t.Run(name+", "+credentialName, func(t *testing.T) {
				authority := newTestAuthority(t, ca)
				endpoint, check := plane(t, ca, true)
				_, err := clientOf(t, ca, authority, endpoint, credential).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
				var refusal *Refusal
				if !errors.As(err, &refusal) || refusal.Class != ClassValidation || refusal.Code != CodeTLSClientCertificateRequired ||
					!strings.Contains(refusal.Message, "the credential shows none") || !strings.Contains(refusal.Message, EnvCredentialCert) ||
					!strings.Contains(refusal.Message, EnvCredentialSPIFFESocket) {
					t.Fatalf("toward mutual TLS: %v", err)
				}
				if len(check.calls()) != 0 || authority.issued.Load() != 0 {
					t.Fatalf("something was sent: %v, %d tokens", check.calls(), authority.issued.Load())
				}
			})
		}
	}
}

// Present the JWT at `/token`: an assertion is exchanged for a DPoP token only, and only when it is
// one compact JWS; a token endpoint without a Platform Plane named exchanges nothing. Nothing
// reaches the Authority Plane in each case.
func TestTheTokenEndpointRefusesWhatItCannotExchange(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	platform, err := newPlatformSource(authority.server.URL, tlsBase{})
	if err != nil {
		t.Fatal(err)
	}
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	endpoint := &TokenEndpoint{platform: platform, resource: testResource, binding: BindingCertificate, proofKey: key}
	if _, err := endpoint.ExchangeAssertion(context.Background(), issuerJWT("billing")); refusalCode(err) != CodeTLSClientCertificateRequired {
		t.Fatalf("an assertion bound to a certificate: %v", err)
	}
	endpoint.binding = BindingDPoP
	_, err = endpoint.ExchangeAssertion(context.Background(), "two words")
	refusedNaming(t, "no compact JWS", err, "compact JWS")
	_, err = endpoint.ExchangeCertificate(context.Background())
	refusedNaming(t, "no certificate shown", err, "no certificate")
	endpoint.platform = nil
	_, err = endpoint.ExchangeAssertion(context.Background(), issuerJWT("billing"))
	refusedNaming(t, "no Platform Plane", err, EnvPlatformEndpoint)
	if len(authority.asks) != 0 {
		t.Fatalf("the Authority Plane was asked %+v", authority.asks)
	}
}

// SDKs, Token given: a DPoP token given with the private key of its `cnf.jkt` is sent with proofs
// of that key, never exchanged nor renewed, for its own data plane only, until it expires. One not
// bound to the key it is given with, without its end or its audience, or no access token, is
// refused when the credential is made.
func TestATokenGivenWithItsKeyIsProvedByItAndNeverRenewed(t *testing.T) {
	ca := newTestCA(t)
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			endpoint, check := plane(t, ca, false)
			expires := time.Now().Add(2 * time.Second)
			token := givenAccessToken(testResource, map[string]any{"jkt": key.JKT()}, expires)
			given, err := CredentialFromToken(token, key)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(fmt.Sprint(given), token) || strings.Contains(fmt.Sprintf("%#v", given), token) {
				t.Fatal("a token given is printed")
			}
			// No Platform Plane: a token given exchanges nothing.
			client, err := NewClient(endpoint, WithCAFile(ca.file), WithResource(testResource), WithCredential(given))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			permitted(t, client)
			if calls := check.calls(); len(calls) != 1 || calls[0] != "dpop:"+key.JKT() {
				t.Fatalf("the plane saw %v", calls)
			}
			time.Sleep(time.Until(time.Unix(expires.Unix(), 0)) + 100*time.Millisecond)
			_, err = client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization || refusal.Code != CodeUnauthenticated ||
				refusal.Message != "the token given expired at "+time.Unix(expires.Unix(), 0).UTC().Format(time.RFC3339)+
					": a token given is never renewed" {
				t.Fatalf("a token given, expired: %v", err)
			}
			if len(check.calls()) != 1 {
				t.Fatalf("an expired token was sent: %v", check.calls())
			}

			other, err := NewClient(endpoint, WithCAFile(ca.file), WithCredential(given),
				WithResource("permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02"))
			if err != nil {
				t.Fatal(err)
			}
			defer other.Close()
			_, err = other.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
			refusedSaying(t, "another data plane", err,
				"the token given is not for permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-02: its `aud` names another destination")
			if len(check.calls()) != 1 {
				t.Fatalf("a token was sent to another data plane: %v", check.calls())
			}
		})
	}

	otherKey, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	segment := func(value string) string { return b64([]byte(value)) }
	for name, token := range map[string]string{
		"bound to another key":   givenAccessToken(testResource, map[string]any{"jkt": otherKey.JKT()}, time.Now().Add(time.Hour)),
		"bound to a certificate": givenAccessToken(testResource, map[string]any{"x5t#S256": "x"}, time.Now().Add(time.Hour)),
		"bound to nothing":       givenAccessToken(testResource, map[string]any{}, time.Now().Add(time.Hour)),
		"without an end":         segment(`{"typ":"at+jwt"}`) + "." + segment(`{"aud":"`+testResource+`","cnf":{"jkt":"`+key.JKT()+`"}}`) + ".c2ln",
		"without an audience":    segment(`{"typ":"at+jwt"}`) + "." + segment(`{"exp":9999999999,"cnf":{"jkt":"`+key.JKT()+`"}}`) + ".c2ln",
		"no access token":        segment(`{"typ":"JWT"}`) + "." + segment(`{"aud":"`+testResource+`","exp":9999999999,"cnf":{"jkt":"`+key.JKT()+`"}}`) + ".c2ln",
		"two words":              "two words",
	} {
		if _, err := CredentialFromToken(token, key); refusalCode(err) != CodeUsage {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := CredentialFromToken(givenAccessToken(testResource, map[string]any{"jkt": key.JKT()}, time.Now().Add(time.Hour)), nil); refusalCode(err) != CodeUsage {
		t.Errorf("a token given without its key: %v", err)
	}
}

// SDKs, Token given: a token bound to a certificate, given with that certificate and its key, is
// sent beside it toward a listener with mutual TLS; toward one without, it is refused, nothing sent.
func TestATokenGivenWithItsCertificateIsSentBesideItOnMutualTLSOnly(t *testing.T) {
	ca := newTestCA(t)
	certFile, keyFile := ca.credentialFiles(t, t.TempDir(), newECKey(t), testOrders, time.Now().Add(time.Hour))
	chainPEM, _ := os.ReadFile(certFile)
	keyPEM, _ := os.ReadFile(keyFile)
	certificate, err := NewCertificate(chainPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	given, err := CredentialFromTokenWithCertificate(
		givenAccessToken(testResource, map[string]any{"x5t#S256": certificate.X5t()}, time.Now().Add(time.Hour)), certificate)
	if err != nil {
		t.Fatal(err)
	}
	for name, plane := range testPlanes {
		t.Run(name, func(t *testing.T) {
			mutual, check := plane(t, ca, true)
			client, err := NewClient(mutual, WithCAFile(ca.file), WithResource(testResource), WithCredential(given))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			permitted(t, client)
			if calls := check.calls(); len(calls) != 1 || calls[0] != "certificate:"+certificate.X5t() {
				t.Fatalf("the plane saw %v", calls)
			}
			plain, check := plane(t, ca, false)
			client, err = NewClient(plain, WithCAFile(ca.file), WithResource(testResource), WithCredential(given))
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			_, err = client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
			// D-G6.s-1: the same code and words in the six SDKs.
			refusedSaying(t, "toward TLS", err, "the token given is bound to its certificate (cnf.x5t#S256) and is "+
				"sent beside it to listeners with mutual TLS only: this listener asks for no client certificate")
			if len(check.calls()) != 0 {
				t.Fatalf("the plane saw %v", check.calls())
			}
		})
	}
	key, _ := GenerateProofKey()
	if _, err := CredentialFromTokenWithCertificate(
		givenAccessToken(testResource, map[string]any{"jkt": key.JKT()}, time.Now().Add(time.Hour)), certificate); refusalCode(err) != CodeUsage {
		t.Errorf("a DPoP token given with a certificate: %v", err)
	}
	if _, err := NewCertificate(chainPEM, []byte("no key")); refusalCode(err) != CodeUsage {
		t.Errorf("a certificate without its key: %v", err)
	}
}

// localIssuer is a credential of a package outside the SDK, as an extension writes one: its
// platform hands it a JWT, which it exchanges at the token endpoint the SDK gives.
type localIssuer struct {
	key    *ProofKey
	handed atomic.Int32
}

func (l *localIssuer) Certificate(context.Context) (*Certificate, error) { return nil, nil }

func (l *localIssuer) ProofKey(context.Context) (*ProofKey, error) { return l.key, nil }

func (l *localIssuer) Token(ctx context.Context, request TokenRequest) (Token, error) {
	l.handed.Add(1)
	return request.Endpoint.ExchangeAssertion(ctx, issuerJWT("pipeline"))
}

// ownToken is a credential of a package outside the SDK that gives a token of its own.
type ownToken struct {
	key   *ProofKey
	token Token
}

func (o ownToken) Certificate(context.Context) (*Certificate, error) { return nil, nil }

func (o ownToken) ProofKey(context.Context) (*ProofKey, error) { return o.key, nil }

func (o ownToken) Token(context.Context, TokenRequest) (Token, error) { return o.token, nil }

// D31: a package outside the SDK adds a credential of its own without a change to the SDK. One that
// exchanges at the token endpoint the SDK gives gets its token bound to its key and proved on every
// call; one that gives a token of its own has it checked as every token is: of the type the
// listener's profile asks, bound to the key asked, not expired, else refused and never sent.
func TestACredentialOfAnotherPackageIsAskedAsTheBuiltInsAre(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	extension := &localIssuer{key: key}
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client := clientOf(t, ca, authority, endpoint, extension)
	permitted(t, client)
	permitted(t, client)
	if calls := check.calls(); extension.handed.Load() != 1 || len(calls) != 2 || calls[0] != "dpop:"+key.JKT() {
		t.Fatalf("the extension was asked %d times, the plane saw %v", extension.handed.Load(), calls)
	}
	if ask := authority.lastAsk(); ask.form.Get("client_assertion") == "" || ask.form.Has("client_id") || ask.certificate {
		t.Fatalf("the extension's JWT was presented as %+v", ask)
	}

	otherKey, _ := GenerateProofKey()
	value := givenAccessToken(testResource, map[string]any{"jkt": key.JKT()}, time.Now().Add(time.Hour))
	for name, token := range map[string]Token{
		"bound to another key": {Value: value, Type: TokenTypeDPoP, ExpiresAt: time.Now().Add(time.Hour), Bound: otherKey.JKT()},
		"of another type":      {Value: value, Type: TokenTypeBearer, ExpiresAt: time.Now().Add(time.Hour), Bound: key.JKT()},
		"expired":              {Value: value, Type: TokenTypeDPoP, ExpiresAt: time.Now().Add(-time.Second), Bound: key.JKT()},
		"two words":            {Value: "two words", Type: TokenTypeDPoP, ExpiresAt: time.Now().Add(time.Hour), Bound: key.JKT()},
	} {
		endpoint, check := testHTTPPlane(t, ca, false, "")
		_, err := clientOf(t, ca, authority, endpoint, ownToken{key: key, token: token}).Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
		var refusal *Refusal
		if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization || refusal.Code != CodeUnauthenticated ||
			!strings.HasPrefix(refusal.Message, "the credential gave") || len(check.calls()) != 0 {
			t.Errorf("%s: %v, the plane saw %v", name, err, check.calls())
		}
		if strings.Contains(fmt.Sprint(token), value) {
			t.Errorf("%s: a token is printed", name)
		}
	}
	endpoint, check = testHTTPPlane(t, ca, false, "")
	permitted(t, clientOf(t, ca, authority, endpoint,
		ownToken{key: key, token: Token{Value: value, Type: TokenTypeDPoP, ExpiresAt: time.Now().Add(time.Hour), Bound: key.JKT()}}))
	if calls := check.calls(); len(calls) != 1 || calls[0] != "dpop:"+key.JKT() {
		t.Fatalf("the plane saw %v", calls)
	}
}

// rotatingIssuer is a credential of a package outside the SDK whose proof key it rotates itself.
type rotatingIssuer struct {
	mu     sync.Mutex
	key    *ProofKey
	handed atomic.Int32
}

func (r *rotatingIssuer) Certificate(context.Context) (*Certificate, error) { return nil, nil }

func (r *rotatingIssuer) ProofKey(context.Context) (*ProofKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.key, nil
}

func (r *rotatingIssuer) Token(ctx context.Context, request TokenRequest) (Token, error) {
	r.handed.Add(1)
	return request.Endpoint.ExchangeAssertion(ctx, issuerJWT("pipeline"))
}

// A token is held under its destination, its binding, the certificate shown and its proof key's
// thumbprint: a credential that rotates its proof key gets a new token bound to the new key, never
// one bound to the key before.
func TestARotatedProofKeyGetsANewToken(t *testing.T) {
	ca := newTestCA(t)
	authority := newTestAuthority(t, ca)
	first, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	rotating := &rotatingIssuer{key: first}
	endpoint, check := testHTTPPlane(t, ca, false, "")
	client := clientOf(t, ca, authority, endpoint, rotating)
	permitted(t, client)
	permitted(t, client)
	if rotating.handed.Load() != 1 {
		t.Fatalf("asked %d times while the key is the same", rotating.handed.Load())
	}
	second, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	rotating.mu.Lock()
	rotating.key = second
	rotating.mu.Unlock()
	permitted(t, client)
	calls := check.calls()
	if rotating.handed.Load() != 2 || len(calls) != 3 || calls[0] != "dpop:"+first.JKT() || calls[2] != "dpop:"+second.JKT() {
		t.Fatalf("asked %d times, the plane saw %v", rotating.handed.Load(), calls)
	}
}

// RFC 7519: a token given whose `aud` is an array of one names that one data plane; an array of
// more names none.
func TestATokenGivenNamesItsDataPlaneAsAStringOrAnArrayOfOne(t *testing.T) {
	key, err := GenerateProofKey()
	if err != nil {
		t.Fatal(err)
	}
	segment := func(value string) string { return b64([]byte(value)) }
	given := func(audience string) string {
		return segment(`{"typ":"at+jwt"}`) + "." +
			segment(`{"aud":`+audience+`,"exp":9999999999,"cnf":{"jkt":"`+key.JKT()+`"}}`) + ".c2ln"
	}
	if _, err := CredentialFromToken(given(`["`+testResource+`"]`), key); err != nil {
		t.Fatalf("an aud of one: %v", err)
	}
	_, err = CredentialFromToken(given(`["`+testResource+`","permguard://acme.com/global/eu-west-1/platform/authority-plane"]`), key)
	refusedSaying(t, "an aud of two", err, "the token given names no `aud`, the one Plane it is for: a string, or an array of one")
}
