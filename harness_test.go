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
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	pdpv1 "github.com/permguard/sdk-go/internal/grpc/v1"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	grpccredentials "google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"
)

// A test partition: a CA, a Platform Plane and an Authority Plane in one TLS server, and Data
// Planes over HTTP and gRPC, TLS or mutual TLS, each checking what a Plane checks of a token and
// its proof: the profile its listener takes, the DPoP proof with the replica's nonce, the key or
// the certificate the token is bound to, and the audience.

const (
	testResource = "permguard://acme.com/global/eu-west-1/platform/data-plane/billing-dp-01"
	testOrders   = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders"
)

type testCA struct {
	certificate *x509.Certificate
	key         *ecdsa.PrivateKey
	pool        *x509.CertPool
	// file holds the CA's certificate, PEM, as WithCAFile reads it.
	file string
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	return newConstrainedTestCA(t, nil)
}

// newConstrainedTestCA is a test CA whose template `constrain` changes first, when given: the
// name constraints it states.
func newConstrainedTestCA(t *testing.T, constrain func(*x509.Certificate)) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "acme.com CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	if constrain != nil {
		constrain(template)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(certificate)
	file := filepath.Join(t.TempDir(), "ca.pem")
	writeFile(t, file, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	return &testCA{certificate: certificate, key: key, pool: pool, file: file}
}

// issue signs a certificate for `public`, naming `uri` when given, `localhost` and 127.0.0.1.
func (ca *testCA) issue(t *testing.T, public crypto.PublicKey, uri string, notAfter time.Time) []byte {
	t.Helper()
	var uris []string
	if uri != "" {
		uris = []string{uri}
	}
	return ca.issueNamed(t, public, uris, []string{"localhost"}, notAfter)
}

// issueNamed signs a certificate for `public` naming `uris` and `dns` as its SANs, and 127.0.0.1.
func (ca *testCA) issueNamed(t *testing.T, public crypto.PublicKey, uris, dns []string, notAfter time.Time) []byte {
	t.Helper()
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "workload"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: notAfter,
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		DNSNames:    dns, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	for _, uri := range uris {
		parsed, _ := url.Parse(uri)
		template.URIs = append(template.URIs, parsed)
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.certificate, public, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// server is a TLS certificate for a server of the partition, naming `uri` when given.
func (ca *testCA) server(t *testing.T, uri string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der := ca.issue(t, &key.PublicKey, uri, time.Now().Add(time.Hour))
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// credentialFiles writes a certificate of `uri` with a key of `signer` to files, the key's mode 0600.
func (ca *testCA) credentialFiles(t *testing.T, directory string, signer crypto.Signer, uri string, notAfter time.Time) (string, string) {
	t.Helper()
	return ca.credentialFilesOf(t, directory, signer, ca.issue(t, signer.Public(), uri, notAfter))
}

// credentialFilesOf writes the certificate `der` with a key of `signer` to files, the key's mode 0600.
func (ca *testCA) credentialFilesOf(t *testing.T, directory string, signer crypto.Signer, der []byte) (string, string) {
	t.Helper()
	pkcs8, err := x509.MarshalPKCS8PrivateKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	certFile, keyFile := filepath.Join(directory, "workload.pem"), filepath.Join(directory, "workload.key")
	writeFile(t, certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
	writeFile(t, keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8}), 0o600)
	return certFile, keyFile
}

func writeFile(t *testing.T, path string, content []byte, mode os.FileMode) {
	t.Helper()
	if err := os.WriteFile(path+".new", content, mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(path+".new", path); err != nil {
		t.Fatal(err)
	}
}

func newECKey(t *testing.T) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// verifiedProof checks a DPoP proof as a Plane does and gives its claims and the thumbprint of its
// key.
func verifiedProof(proof, method, target, token string) (map[string]any, string, error) {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return nil, "", fmt.Errorf("not a compact JWS")
	}
	var header struct {
		Typ string            `json:"typ"`
		Alg string            `json:"alg"`
		JWK map[string]string `json:"jwk"`
	}
	var claims map[string]any
	headerBytes, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claimBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if json.Unmarshal(headerBytes, &header) != nil || json.Unmarshal(claimBytes, &claims) != nil {
		return nil, "", fmt.Errorf("does not read")
	}
	if header.Typ != proofType {
		return nil, "", fmt.Errorf("typ %s", header.Typ)
	}
	signed := []byte(parts[0] + "." + parts[1])
	decode := func(name string) []byte {
		value, _ := base64.RawURLEncoding.DecodeString(header.JWK[name])
		return value
	}
	var valid bool
	switch header.Alg {
	case "ES256", "ES384":
		curve, digest := elliptic.P256(), sha256Of(signed)
		if header.Alg == "ES384" {
			sum := sha512.Sum384(signed)
			curve, digest = elliptic.P384(), sum[:]
		}
		size := len(signature) / 2
		public := &ecdsa.PublicKey{Curve: curve, X: new(big.Int).SetBytes(decode("x")), Y: new(big.Int).SetBytes(decode("y"))}
		valid = ecdsa.Verify(public, digest, new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]))
	case "EdDSA":
		valid = ed25519.Verify(decode("x"), signed, signature)
	case "PS256":
		public := &rsa.PublicKey{N: new(big.Int).SetBytes(decode("n")), E: int(new(big.Int).SetBytes(decode("e")).Int64())}
		valid = rsa.VerifyPSS(public, crypto.SHA256, sha256Of(signed), signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}
	if !valid {
		return nil, "", fmt.Errorf("the signature does not verify (%s)", header.Alg)
	}
	if claims["htm"] != method || claims["htu"] != target {
		return nil, "", fmt.Errorf("htm %v htu %v", claims["htm"], claims["htu"])
	}
	if token != "" {
		if claims["ath"] != b64(sha256Of([]byte(token))) {
			return nil, "", fmt.Errorf("ath")
		}
	} else if _, present := claims["ath"]; present {
		return nil, "", fmt.Errorf("ath at the token endpoint")
	}
	if iat, _ := claims["iat"].(float64); time.Since(time.Unix(int64(iat), 0)).Abs() > time.Minute {
		return nil, "", fmt.Errorf("iat")
	}
	if jti, _ := claims["jti"].(string); len(jti) < 16 {
		return nil, "", fmt.Errorf("jti")
	}
	jkt, _ := thumbprint(header.JWK)
	return claims, jkt, nil
}

// testAuthority is a Platform Plane and an Authority Plane at one TLS listener that asks for a
// client certificate without requiring one. Its token endpoint takes a certificate of its CA,
// `tls_client_auth`, or a JWT, `private_key_jwt` with a DPoP proof, as the specification's does.
type testAuthority struct {
	t      *testing.T
	ca     *testCA
	server *httptest.Server
	// audience overrides the token's `aud`, to give a token for another destination.
	audience string
	lifetime int64
	// refusing is a status every token request is answered with, `invalid_client` for a 401; none
	// when zero.
	refusing atomic.Int32
	issued   atomic.Int32
	nonces   atomic.Int32
	// requests counts every request it received, documents the Platform Plane's documents served.
	requests  atomic.Int32
	documents atomic.Int32
	mu        sync.Mutex
	asks      []testAsk
	// names, when set, is the Authority Plane its document names in place of its own, an
	// identifier, its org and partition, and its address.
	names *testNamed
	// spent are the JWTs presented: a JWT is spent at `/token`, and one presented again refused.
	spent map[string]bool
}

// testNamed is an Authority Plane a Platform Plane's document names.
type testNamed struct {
	identifier, org, partition, url string
}

// testAsk is what one request to the token endpoint carried.
type testAsk struct {
	form url.Values
	// certificate is whether its connection showed a client certificate.
	certificate bool
	// proved is whether it carried a DPoP proof.
	proved bool
}

func newTestAuthority(t *testing.T, ca *testCA) *testAuthority {
	t.Helper()
	authority := &testAuthority{t: t, ca: ca, lifetime: 600, spent: map[string]bool{}}
	authority.server = httptest.NewUnstartedServer(http.HandlerFunc(authority.serve))
	authority.server.TLS = &tls.Config{
		Certificates: []tls.Certificate{ca.server(t, "")},
		ClientAuth:   tls.RequestClientCert,
	}
	authority.server.StartTLS()
	t.Cleanup(authority.server.Close)
	return authority
}

func (a *testAuthority) document() []byte {
	body := map[string]any{
		"version": 1, "platform": "permguard://acme.com/global/eu-west-1/platform/platform-plane",
		"org": "acme.com", "partition": "global",
		"infrastructure": map[string]any{"sources": []any{map[string]any{"name": "acme-ca", "kind": "x509"}}},
		"authority": map[string]any{
			"identifier": "permguard://acme.com/global/eu-west-1/platform/authority-plane",
			"url":        a.server.URL, "issuer": "https://issuer.acme.com",
		},
		"audit": map[string]any{
			"identifier": "permguard://acme.com/global/eu-west-1/platform/audit-plane/default",
			"peer":       "https://audit.acme.internal:5445", "url": "https://audit.acme.com:9443", "history": []any{},
		},
		"inventory": map[string]any{
			"identifier": "permguard://acme.com/global/eu-west-1/platform/inventory-plane/default",
			"peer":       "https://inventory.acme.internal:5445", "url": "https://inventory.acme.com:10443", "history": []any{},
		},
	}
	// The digest is a Host's to check, never a client's: any serves (D-G6-5).
	body["digest"] = "sha256:" + strings.Repeat("0", 64)
	a.mu.Lock()
	names := a.names
	a.mu.Unlock()
	if names != nil {
		body["org"], body["partition"] = names.org, names.partition
		body["authority"] = map[string]any{"identifier": names.identifier, "url": names.url, "issuer": "https://issuer.acme.com"}
	}
	encoded, _ := json.Marshal(body)
	return encoded
}

func (a *testAuthority) serve(response http.ResponseWriter, request *http.Request) {
	refuse := func(status int, code string) {
		response.Header().Set("Content-Type", "application/json")
		response.WriteHeader(status)
		_, _ = fmt.Fprintf(response, `{"error":%q,"error_description":"refused by the test"}`, code)
	}
	a.requests.Add(1)
	switch request.URL.Path {
	case platformPath:
		a.documents.Add(1)
		_, _ = response.Write(a.document())
		return
	case tokenPath:
	default:
		http.NotFound(response, request)
		return
	}
	if status := int(a.refusing.Load()); status == http.StatusUnauthorized {
		refuse(status, "invalid_client")
		return
	} else if status != 0 {
		refuse(status, "server_error")
		return
	}
	_ = request.ParseForm()
	certificates := request.TLS.PeerCertificates
	proof := request.Header.Get("DPoP")
	a.mu.Lock()
	a.asks = append(a.asks, testAsk{form: request.PostForm, certificate: len(certificates) > 0, proved: proof != ""})
	a.mu.Unlock()
	if request.PostForm.Get("grant_type") != "client_credentials" {
		refuse(http.StatusBadRequest, "unsupported_grant_type")
		return
	}
	assertion := request.PostForm.Get("client_assertion")
	if assertion != "" && (len(certificates) > 0 || request.PostForm.Get("client_assertion_type") != assertionType) {
		refuse(http.StatusBadRequest, "invalid_request")
		return
	}
	// A JWT's token is bound to the caller's key, always.
	if assertion != "" && proof == "" {
		refuse(http.StatusBadRequest, "invalid_dpop_proof")
		return
	}
	confirmation := map[string]any{}
	if proof != "" {
		claims, jkt, err := verifiedProof(proof, http.MethodPost, a.server.URL+tokenPath, "")
		if err != nil {
			a.t.Errorf("a proof at /token: %v", err)
			refuse(http.StatusBadRequest, "invalid_dpop_proof")
			return
		}
		if claims["nonce"] != "authority-nonce" {
			a.nonces.Add(1)
			response.Header().Set("DPoP-Nonce", "authority-nonce")
			refuse(http.StatusBadRequest, "use_dpop_nonce")
			return
		}
		confirmation["jkt"] = jkt
	}
	var subject string
	switch {
	case assertion != "":
		_, claims, ok := jwtParts(assertion)
		a.mu.Lock()
		replayed := a.spent[assertion]
		a.spent[assertion] = true
		a.mu.Unlock()
		if !ok || replayed || claims["sub"] == nil {
			refuse(http.StatusUnauthorized, "invalid_client")
			return
		}
		subject = "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/workload/" + claims["sub"].(string)
	case len(certificates) > 0:
		intermediates := x509.NewCertPool()
		for _, intermediate := range certificates[1:] {
			intermediates.AddCert(intermediate)
		}
		if _, err := certificates[0].Verify(x509.VerifyOptions{
			Roots: a.ca.pool, Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}); err != nil {
			refuse(http.StatusUnauthorized, "invalid_client")
			return
		}
		// A `client_id`, when sent, is one the certificate names; without one, the lab's source
		// maps the PKI's own names to `orders`.
		subject = testOrders
		if request.PostForm.Has("client_id") {
			subject = request.PostForm.Get("client_id")
			named := false
			for _, uri := range certificates[0].URIs {
				named = named || uri.String() == subject
			}
			if !named {
				refuse(http.StatusUnauthorized, "invalid_client")
				return
			}
		}
		if len(confirmation) == 0 {
			sum := sha256.Sum256(certificates[0].Raw)
			confirmation["x5t#S256"] = b64(sum[:])
		}
	default:
		refuse(http.StatusUnauthorized, "invalid_client")
		return
	}
	audience := request.PostForm.Get("resource")
	if a.audience != "" {
		audience = a.audience
	}
	claims := map[string]any{"iss": "https://issuer.acme.com", "sub": subject, "aud": audience, "cnf": confirmation}
	tokenType := "Bearer"
	if _, bound := confirmation["jkt"]; bound {
		tokenType = "DPoP"
	}
	header, _ := json.Marshal(map[string]string{"typ": "at+jwt", "alg": "EdDSA"})
	payload, _ := json.Marshal(claims)
	token := b64(header) + "." + b64(payload) + "." + b64([]byte(fmt.Sprintf("signature-%d", a.issued.Add(1))))
	response.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(response).Encode(map[string]any{"access_token": token, "token_type": tokenType, "expires_in": a.lifetime})
}

// claimsOfToken reads the claims a token carries.
func claimsOfToken(token string) map[string]any {
	_, claims, _ := jwtParts(token)
	return claims
}

// planeCheck is what a test Data Plane checks of a call, as a Plane does: the profile its listener
// takes, the DPoP proof with the replica's nonce, the confirmation and the audience. It answers
// the error code of a refusal, empty when the call is served.
type planeCheck struct {
	t     *testing.T
	nonce string
	mu    sync.Mutex
	seen  []string
}

func (p *planeCheck) check(authorization, proof, method, target string, peerCertificates []*x509.Certificate) (string, string) {
	scheme, token, _ := strings.Cut(authorization, " ")
	claims := claimsOfToken(token)
	if claims == nil {
		return CodeUnauthenticated, ""
	}
	if claims["aud"] != testResource {
		return CodeUnauthenticated, ""
	}
	confirmation, _ := claims["cnf"].(map[string]any)
	p.mu.Lock()
	defer p.mu.Unlock()
	switch {
	case len(peerCertificates) > 0:
		sum := sha256.Sum256(peerCertificates[0].Raw)
		if scheme != "Bearer" || confirmation["x5t#S256"] != b64(sum[:]) || proof != "" {
			return CodeUnauthenticated, ""
		}
		p.seen = append(p.seen, "certificate:"+b64(sum[:]))
	case confirmation["jkt"] == nil:
		return CodeUnauthenticated, ""
	default:
		proved, jkt, err := verifiedProof(proof, method, target, token)
		if scheme != "DPoP" || err != nil || confirmation["jkt"] != jkt {
			p.t.Errorf("a DPoP call: %s %v", scheme, err)
			return CodeInvalidDPoPProof, ""
		}
		if proved["nonce"] != p.nonce {
			return CodeUseDPoPNonce, p.nonce
		}
		p.seen = append(p.seen, "dpop:"+jkt)
	}
	return "", ""
}

func (p *planeCheck) calls() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.seen...)
}

// testHTTPPlane is a Data Plane over HTTP, its listener asking for a certificate when `mutual`.
func testHTTPPlane(t *testing.T, ca *testCA, mutual bool, uri string) (string, *planeCheck) {
	t.Helper()
	check := &planeCheck{t: t, nonce: "replica-nonce"}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(response http.ResponseWriter, request *http.Request) {
		if request.URL.Path == configurationPath {
			if request.Header.Get("Authorization") != "" {
				t.Errorf("the discovery document was asked with a credential")
			}
			_, _ = response.Write([]byte(`{"interface":"permguard.api.pdp.native.v1"}`))
			return
		}
		code, nonce := check.check(request.Header.Get("Authorization"), request.Header.Get("DPoP"),
			request.Method, "https://"+request.Host+request.URL.Path, request.TLS.PeerCertificates)
		if nonce != "" {
			response.Header().Set("DPoP-Nonce", nonce)
		}
		if code != "" {
			if code == CodeUseDPoPNonce {
				response.Header().Set("WWW-Authenticate", `DPoP error="use_dpop_nonce"`)
			}
			response.WriteHeader(http.StatusUnauthorized)
			_, _ = fmt.Fprintf(response, `{"code":%q,"message":"refused by the test"}`, code)
			return
		}
		_, _ = response.Write([]byte(`{"decision":true}`))
	}))
	server.TLS = &tls.Config{Certificates: []tls.Certificate{ca.server(t, uri)}}
	if mutual {
		server.TLS.ClientAuth = tls.RequireAnyClientCert
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL, check
}

// testGRPCPlane is a Data Plane over gRPC, its listener asking for a certificate when `mutual`.
func testGRPCPlane(t *testing.T, ca *testCA, mutual bool) (string, *planeCheck) {
	t.Helper()
	check := &planeCheck{t: t, nonce: "replica-nonce"}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	config := &tls.Config{Certificates: []tls.Certificate{ca.server(t, "")}}
	if mutual {
		config.ClientAuth = tls.RequireAnyClientCert
	}
	address := listener.Addr().String()
	server := grpc.NewServer(grpc.Creds(grpccredentials.NewTLS(config)),
		grpc.UnaryInterceptor(func(ctx context.Context, request any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			held, _ := metadata.FromIncomingContext(ctx)
			first := func(key string) string {
				if values := held.Get(key); len(values) > 0 {
					return values[0]
				}
				return ""
			}
			if info.FullMethod == pdpv1.PolicyDecisionPoint_GetConfiguration_FullMethodName {
				if first("authorization") != "" {
					t.Errorf("the discovery document was asked with a credential")
				}
				return handler(ctx, request)
			}
			var certificates []*x509.Certificate
			if reached, ok := peer.FromContext(ctx); ok {
				if info, ok := reached.AuthInfo.(grpccredentials.TLSInfo); ok {
					certificates = info.State.PeerCertificates
				}
			}
			code, nonce := check.check(first("authorization"), first("dpop"), "POST",
				"https://"+address+info.FullMethod, certificates)
			if nonce != "" {
				_ = grpc.SetTrailer(ctx, metadata.Pairs(grpcDPoPNonce, nonce))
			}
			if code != "" {
				_ = grpc.SetTrailer(ctx, metadata.Pairs(grpcErrorCode, code))
				return nil, status.Error(codes.Unauthenticated, "refused by the test")
			}
			return handler(ctx, request)
		}))
	pdpv1.RegisterPolicyDecisionPointServer(server, &permittingPDP{})
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return "grpcs://" + address, check
}

// testPlanes are a Data Plane over each transport.
var testPlanes = map[string]func(*testing.T, *testCA, bool) (string, *planeCheck){
	"HTTP": func(t *testing.T, ca *testCA, mutual bool) (string, *planeCheck) {
		return testHTTPPlane(t, ca, mutual, "")
	},
	"gRPC": testGRPCPlane,
}

type permittingPDP struct{}

func (permittingPDP) Evaluate(context.Context, *pdpv1.EvaluateRequest) (*pdpv1.EvaluateResponse, error) {
	return &pdpv1.EvaluateResponse{Decision: true}, nil
}

func (permittingPDP) EvaluateMany(context.Context, *pdpv1.EvaluateRequest) (*pdpv1.EvaluateResponse, error) {
	return &pdpv1.EvaluateResponse{Decision: true}, nil
}

func (permittingPDP) GetConfiguration(context.Context, *pdpv1.GetConfigurationRequest) (*pdpv1.GetConfigurationResponse, error) {
	return &pdpv1.GetConfigurationResponse{Interface: "permguard.api.pdp.native.v1"}, nil
}

// clientOf is a client of `endpoint` with `credential`, trusting the test CA.
func clientOf(t *testing.T, ca *testCA, authority *testAuthority, endpoint string, credential Credential, more ...Option) *Client {
	t.Helper()
	options := append([]Option{
		WithCAFile(ca.file),
		WithResource(testResource), WithCredential(credential), WithPlatformEndpoint(authority.server.URL),
	}, more...)
	client, err := NewClient(endpoint, options...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	return client
}

// fromFiles is the credential of the certificate and key in `certFile` and `keyFile`.
func fromFiles(t *testing.T, certFile, keyFile string) Credential {
	t.Helper()
	credential, err := CredentialFromFiles(certFile, keyFile, "")
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

// lastAsk is the last request the token endpoint received.
func (a *testAuthority) lastAsk() testAsk {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.asks[len(a.asks)-1]
}

func permitted(t *testing.T, client *Client) {
	t.Helper()
	response, err := client.Evaluate(context.Background(), &EvaluateRequest{Zone: "z", Ledger: "l"})
	if err != nil || !response.Decision {
		t.Fatalf("evaluate: %+v %v", response, err)
	}
}

// givenAccessToken is an access token for `audience`, its `cnf` the one given, until `expires`, as
// an Authority Plane issues one elsewhere: its signature is not the client's to check.
func givenAccessToken(audience string, confirmation map[string]any, expires time.Time) string {
	header, _ := json.Marshal(map[string]string{"typ": "at+jwt", "alg": "EdDSA"})
	claims, _ := json.Marshal(map[string]any{
		"iss": "https://issuer.acme.com", "sub": "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/application/orders",
		"aud": audience, "cnf": confirmation, "exp": expires.Unix(),
	})
	return b64(header) + "." + b64(claims) + ".c2lnbmF0dXJl"
}

// issuerJWT is a JWT an `oidc` Identity Source issues for `subject`, as the client presents it: a
// compact JWS whose signature the Authority Plane checks, never the client.
func issuerJWT(subject string) string {
	header, _ := json.Marshal(map[string]string{"typ": "JWT", "alg": "ES256", "kid": "corp-1"})
	jti := make([]byte, 8)
	_, _ = rand.Read(jti)
	claims, _ := json.Marshal(map[string]any{
		"iss": "https://idp.acme.com", "aud": "permguard", "sub": subject, "jti": b64(jti),
		"exp": time.Now().Add(5 * time.Minute).Unix(),
	})
	return b64(header) + "." + b64(claims) + ".c2lnbmF0dXJl"
}
