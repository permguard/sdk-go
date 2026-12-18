// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/url"
	"reflect"
	"strings"
	"testing"
	"time"
)

// The DPoP vectors of Permguard's contracts, `testdata/contracts/dpop.json`, a copy of the one of
// the build PERMGUARD_CONTRACT names (`scripts/check-vectors.sh` checks it), run whole: the keys
// load as the client's proof keys with their RFC 7638 thumbprints, every thumbprint, `ath` and
// `htu` is computed exactly, and for every proof the client builds the proof of the same key,
// request, token, `jti`, `iat` and nonce. An accepted proof's header and claims are the vector's,
// and its signature verifies with the key's public JWK; an Ed25519 or RSASSA-PKCS1-v1_5 proof is
// the vector's to the byte. A refused proof differs from the client's at the member its check
// names, where the client decides that member; `htu.compare` is the Planes' comparison, which the
// client never makes.

type dpopVectors struct {
	Version    int      `json:"version"`
	Now        int64    `json:"now"`
	Nonce      string   `json:"nonce"`
	Algorithms []string `json:"algorithms"`
	Keys       []struct {
		Name       string            `json:"name"`
		Alg        string            `json:"alg"`
		TestKey    bool              `json:"test_key"`
		PrivateJWK map[string]string `json:"private_jwk"`
		PublicJWK  map[string]string `json:"public_jwk"`
		Thumbprint string            `json:"thumbprint"`
	} `json:"keys"`
	Thumbprints []struct {
		Name       string            `json:"name"`
		JWK        map[string]string `json:"jwk"`
		Thumbprint *string           `json:"thumbprint"`
	} `json:"thumbprints"`
	Ath []struct {
		AccessToken string `json:"access_token"`
		Ath         string `json:"ath"`
	} `json:"ath"`
	Htu struct {
		URLOf []struct {
			PublicURL string `json:"public_url"`
			Path      string `json:"path"`
			Htu       string `json:"htu"`
		} `json:"url_of"`
	} `json:"htu"`
	Proofs []dpopProofVector `json:"proofs"`
}

type dpopProofVector struct {
	Name        string `json:"name"`
	Plane       string `json:"plane"`
	Key         string `json:"key"`
	PublicURL   string `json:"public_url"`
	Path        string `json:"path"`
	Request     struct{ Method, URL string }
	AccessToken *string        `json:"access_token"`
	Jkt         *string        `json:"jkt"`
	Header      map[string]any `json:"header"`
	Claims      map[string]any `json:"claims"`
	Proof       string         `json:"proof"`
	Outcomes    []struct {
		Accepted bool   `json:"accepted"`
		Jkt      string `json:"jkt"`
		Code     string `json:"code"`
		Check    string `json:"check"`
	} `json:"outcomes"`
}

func readDPoPVectors(t *testing.T) dpopVectors {
	t.Helper()
	var vectors dpopVectors
	readContract(t, "dpop.json", &vectors)
	if vectors.Version != 1 {
		t.Fatalf("dpop.json version %d", vectors.Version)
	}
	return vectors
}

func jwkInt(t *testing.T, jwk map[string]string, name string) *big.Int {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(jwk[name])
	if err != nil || jwk[name] == "" {
		t.Fatalf("%s does not read: %v", name, err)
	}
	return new(big.Int).SetBytes(raw)
}

// vectorProofKey is the vector key `private` as the client's proof key, signing the algorithm the
// client gives that key: its public JWK and thumbprint are the ones the client writes from the key,
// never the vector's.
func vectorProofKey(t *testing.T, private map[string]string) *proofKey {
	t.Helper()
	var signer crypto.Signer
	switch private["kty"] {
	case "EC":
		curve := elliptic.P256()
		if private["crv"] == "P-384" {
			curve = elliptic.P384()
		}
		signer = &ecdsa.PrivateKey{
			PublicKey: ecdsa.PublicKey{Curve: curve, X: jwkInt(t, private, "x"), Y: jwkInt(t, private, "y")},
			D:         jwkInt(t, private, "d"),
		}
	case "OKP":
		seed, _ := base64.RawURLEncoding.DecodeString(private["d"])
		signer = ed25519.NewKeyFromSeed(seed)
	case "RSA":
		key := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: jwkInt(t, private, "n"), E: int(jwkInt(t, private, "e").Int64())},
			D:         jwkInt(t, private, "d"),
			Primes:    []*big.Int{jwkInt(t, private, "p"), jwkInt(t, private, "q")},
		}
		if err := key.Validate(); err != nil {
			t.Fatalf("the RSA key: %v", err)
		}
		key.Precompute()
		signer = key
	default:
		t.Fatalf("no key type %s", private["kty"])
	}
	key, err := newProofKey(signer)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// verifiedVectorProof is `proof`'s header and claims, its signature verified under its `alg` with
// `public`, the vector key's public JWK.
func verifiedVectorProof(t *testing.T, proof string, public map[string]string) (map[string]any, map[string]any) {
	t.Helper()
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		t.Fatalf("not a JWS: %s", proof)
	}
	var header, claims map[string]any
	headerBytes, _ := base64.RawURLEncoding.DecodeString(parts[0])
	claimBytes, _ := base64.RawURLEncoding.DecodeString(parts[1])
	signature, _ := base64.RawURLEncoding.DecodeString(parts[2])
	if json.Unmarshal(headerBytes, &header) != nil || json.Unmarshal(claimBytes, &claims) != nil {
		t.Fatalf("does not read: %s", proof)
	}
	signed := []byte(parts[0] + "." + parts[1])
	var valid bool
	switch header["alg"] {
	case "ES256", "ES384":
		curve, digest := elliptic.P256(), sha256Of(signed)
		if header["alg"] == "ES384" {
			sum := sha512.Sum384(signed)
			curve, digest = elliptic.P384(), sum[:]
		}
		size := len(signature) / 2
		key := &ecdsa.PublicKey{Curve: curve, X: jwkInt(t, public, "x"), Y: jwkInt(t, public, "y")}
		valid = ecdsa.Verify(key, digest, new(big.Int).SetBytes(signature[:size]), new(big.Int).SetBytes(signature[size:]))
	case "EdDSA":
		x, _ := base64.RawURLEncoding.DecodeString(public["x"])
		valid = ed25519.Verify(x, signed, signature)
	case "PS256":
		key := &rsa.PublicKey{N: jwkInt(t, public, "n"), E: int(jwkInt(t, public, "e").Int64())}
		valid = rsa.VerifyPSS(key, crypto.SHA256, sha256Of(signed), signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash}) == nil
	}
	if !valid {
		t.Fatalf("the proof does not verify with its key: %s", proof)
	}
	return header, claims
}

// vectorURLOf is the URL the client calls for `path` at `publicURL`: a gRPC method over
// `grpcs://`, the token endpoint at the Authority Plane's address, any other path at the data
// plane's HTTPS endpoint.
func vectorURLOf(t *testing.T, publicURL, path string) string {
	t.Helper()
	switch {
	case strings.HasPrefix(path, "/permguard."):
		endpoint, err := url.Parse(strings.Replace(strings.TrimRight(publicURL, "/"), "https://", "grpcs://", 1))
		if err != nil {
			t.Fatal(err)
		}
		return grpcURL(hostPort(endpoint), path)
	case path == tokenPath:
		return tokenURL(publicURL)
	default:
		endpoint, err := url.Parse(publicURL)
		if err != nil {
			t.Fatal(err)
		}
		return httpURL(httpBase(endpoint), path)
	}
}

func TestDPoPVectorsKeysLoadAsProofKeysWithTheirThumbprints(t *testing.T) {
	vectors := readDPoPVectors(t)
	algorithms := map[string]int{}
	for _, entry := range vectors.Keys {
		if !entry.TestKey {
			t.Fatalf("%s is not a test key", entry.Name)
		}
		key := vectorProofKey(t, entry.PrivateJWK)
		if key.alg != entry.Alg || !reflect.DeepEqual(key.jwk, entry.PublicJWK) || key.jkt != entry.Thumbprint {
			t.Fatalf("%s: alg %s jwk %v jkt %s", entry.Name, key.alg, key.jwk, key.jkt)
		}
		algorithms[key.alg]++
	}
	if want := map[string]int{"ES256": 1, "ES384": 1, "EdDSA": 1, "PS256": 1}; !reflect.DeepEqual(algorithms, want) {
		t.Fatalf("keys by algorithm %v", algorithms)
	}
}

func TestDPoPVectorsThumbprintsAthAndHtuAreComputedExactly(t *testing.T) {
	vectors := readDPoPVectors(t)
	if len(vectors.Thumbprints) != 7 || len(vectors.Ath) != 3 || len(vectors.Htu.URLOf) != 5 {
		t.Fatalf("sections %d %d %d", len(vectors.Thumbprints), len(vectors.Ath), len(vectors.Htu.URLOf))
	}
	for _, entry := range vectors.Thumbprints {
		got, ok := thumbprint(entry.JWK)
		if entry.Thumbprint == nil {
			if ok {
				t.Fatalf("%s: a thumbprint %s for a key no proof is signed with", entry.Name, got)
			}
			continue
		}
		if !ok || got != *entry.Thumbprint {
			t.Fatalf("%s: thumbprint %s, want %s", entry.Name, got, *entry.Thumbprint)
		}
	}
	for _, entry := range vectors.Ath {
		if got := b64(sha256Of([]byte(entry.AccessToken))); got != entry.Ath {
			t.Fatalf("ath of %s is %s, want %s", entry.AccessToken, got, entry.Ath)
		}
	}
	for _, entry := range vectors.Htu.URLOf {
		if got := vectorURLOf(t, entry.PublicURL, entry.Path); got != entry.Htu {
			t.Fatalf("%s %s: htu %s, want %s", entry.PublicURL, entry.Path, got, entry.Htu)
		}
	}
}

// checkedMember is the member of a proof a refusal's check names; false for a check the builder
// does not decide (the clock's `iat`, the replica's `jti` cache).
func checkedMember(check string, header, claims map[string]any) (any, bool) {
	switch check {
	case "htm", "htu", "ath", "jti", "nonce":
		return claims[check], true
	case "typ", "alg", "jwk":
		return header[check], true
	case "nonce_type":
		return claims["nonce"], true
	case "private_key":
		return header["jwk"], true
	}
	return nil, false
}

func TestDPoPVectorsProofsAreTheOnesTheClientBuilds(t *testing.T) {
	vectors := readDPoPVectors(t)
	keys := map[string]int{}
	for index, entry := range vectors.Keys {
		keys[entry.Name] = index
	}
	accepted, refused, asserted, bytesEqual := 0, 0, 0, 0
	byAlgorithm, notProduced := map[string]int{}, map[string]int{}
	// The algorithms the vectors list, and those the client signs: `RS256` is listed, and an RSA
	// key signs `PS256` only.
	listed := map[string]bool{}
	for _, name := range vectors.Algorithms {
		listed[name] = true
	}
	offered := map[string]bool{"ES256": true, "ES384": true, "EdDSA": true, "PS256": true}
	for _, vector := range vectors.Proofs {
		name := vector.Name
		entry := vectors.Keys[keys[vector.Key]]
		public := entry.PublicJWK
		alg, _ := vector.Header["alg"].(string)
		key := vectorProofKey(t, entry.PrivateJWK)
		target := vectorURLOf(t, vector.PublicURL, vector.Path)
		if target != vector.Request.URL {
			t.Fatalf("%s: the client calls %s, the vector %s", name, target, vector.Request.URL)
		}
		token := ""
		if vector.AccessToken != nil {
			token = *vector.AccessToken
		}
		if (token != "") != (vector.Plane == "data-plane") {
			t.Fatalf("%s: a token with a data plane's request only", name)
		}
		jti, ok := vector.Claims["jti"].(string)
		if !ok {
			jti = "a-jti-of-the-client"
		}
		iat := vectors.Now
		if given, ok := vector.Claims["iat"].(float64); ok {
			iat = int64(given)
		}
		built, err := key.proofWithJTI(jti, vector.Request.Method, target, token, vectors.Nonce, time.Unix(iat, 0))
		if err != nil {
			t.Fatal(err)
		}
		header, written := verifiedVectorProof(t, built, public)
		if header["typ"] != proofType || !reflect.DeepEqual(header["jwk"], toAny(public)) {
			t.Fatalf("%s: header %v", name, header)
		}
		if jkt, _ := thumbprint(public); jkt != entry.Thumbprint || key.jkt != entry.Thumbprint {
			t.Fatalf("%s: thumbprint %s", name, key.jkt)
		}
		if written["htm"] != vector.Request.Method || written["htu"] != vector.Request.URL || written["nonce"] != vectors.Nonce {
			t.Fatalf("%s: claims %v", name, written)
		}
		if ath, has := written["ath"]; has != (token != "") || (token != "" && ath != b64(sha256Of([]byte(token)))) {
			t.Fatalf("%s: ath %v", name, ath)
		}
		outcome := vector.Outcomes[0]
		if listed[alg] && !offered[alg] {
			// An algorithm the client does not offer: given the same key, it signs the one it
			// offers for that key, never this one.
			if header["alg"] == alg || header["alg"] != entry.Alg {
				t.Fatalf("%s: the client signs %v with the %s key", name, header["alg"], entry.Name)
			}
			notProduced[alg]++
			continue
		}
		if outcome.Accepted {
			accepted++
			byAlgorithm[alg]++
			if outcome.Jkt != entry.Thumbprint || (vector.Jkt != nil && *vector.Jkt != key.jkt) {
				t.Fatalf("%s: jkt %s", name, outcome.Jkt)
			}
			if !reflect.DeepEqual(header, vector.Header) {
				t.Fatalf("%s: header %v, want %v", name, header, vector.Header)
			}
			// The vector's own proof verifies with the key too, and decodes to its header.
			if theirs, _ := verifiedVectorProof(t, vector.Proof, public); !reflect.DeepEqual(theirs, vector.Header) {
				t.Fatalf("%s: the vector's header %v", name, theirs)
			}
			if written["htu"] == vector.Claims["htu"] {
				if !reflect.DeepEqual(written, vector.Claims) {
					t.Fatalf("%s: claims %v, want %v", name, written, vector.Claims)
				}
				if alg == "EdDSA" {
					if built != vector.Proof {
						t.Fatalf("%s: the bytes differ:\n%s\n%s", name, built, vector.Proof)
					}
					bytesEqual++
				}
			} else {
				// A client that sent the query, the fragment or another case: the client sends the
				// URL it calls, which the Planes compare the same.
				sent := map[string]any{}
				for member, value := range vector.Claims {
					sent[member] = value
				}
				sent["htu"] = vector.Request.URL
				if !reflect.DeepEqual(written, sent) {
					t.Fatalf("%s: claims %v, want %v", name, written, sent)
				}
			}
			// A replay: the client's next proof of the same request carries a new `jti`.
			if len(vector.Outcomes) > 1 {
				again, err1 := key.proof(vector.Request.Method, target, token, vectors.Nonce, time.Unix(iat, 0))
				next, err2 := key.proof(vector.Request.Method, target, token, vectors.Nonce, time.Unix(iat, 0))
				if err1 != nil || err2 != nil {
					t.Fatal(err1, err2)
				}
				_, first := verifiedVectorProof(t, again, public)
				_, second := verifiedVectorProof(t, next, public)
				if first["jti"] == second["jti"] || vector.Outcomes[1].Check != "jti_replayed" {
					t.Fatalf("%s: the same jti twice", name)
				}
				asserted++
			}
			continue
		}
		refused++
		switch check := outcome.Check; check {
		case "signature":
			// Signed with another key type's algorithm, or altered after signing: the client's proof
			// is signed under its key's algorithm and verifies.
			if vector.Header["alg"] == "none" || header["alg"] != key.alg {
				t.Fatalf("%s: alg %v", name, header["alg"])
			}
			asserted++
		case "jkt":
			// Proved with another key than the token's: the client proves the key it holds.
			if vector.Jkt == nil || *vector.Jkt == entry.Thumbprint || key.jkt != entry.Thumbprint {
				t.Fatalf("%s: jkt", name)
			}
			asserted++
		case "iat":
			if _, number := vector.Claims["iat"].(float64); number {
				// An `iat` outside the window: the client's clock decides it, not the builder.
				break
			}
			// An `iat` that is not a number: the client writes the time as one.
			if _, number := written["iat"].(float64); !number {
				t.Fatalf("%s: iat %v", name, written["iat"])
			}
			asserted++
		default:
			ours, decided := checkedMember(check, header, written)
			if !decided {
				t.Fatalf("%s: check %s", name, check)
			}
			theirs, _ := checkedMember(check, vector.Header, vector.Claims)
			if ours == nil || reflect.DeepEqual(ours, theirs) {
				t.Fatalf("%s: the client writes %s as the vector does: %v", name, check, ours)
			}
			if check == "private_key" {
				if _, has := ours.(map[string]any)["d"]; has {
					t.Fatalf("%s: the client's jwk carries d", name)
				}
			}
			if _, text := ours.(string); check == "nonce_type" && !text {
				t.Fatalf("%s: nonce %v", name, ours)
			}
			asserted++
		}
	}
	if accepted != 10 || refused != 27 || bytesEqual != 2 {
		t.Fatalf("accepted %d refused %d bytes equal %d", accepted, refused, bytesEqual)
	}
	// The replay, and every refusal but the two of an `iat` outside the window.
	if asserted != 1+25 {
		t.Fatalf("asserted %d", asserted)
	}
	if want := map[string]int{"EdDSA": 2, "ES256": 6, "ES384": 1, "PS256": 1}; !reflect.DeepEqual(byAlgorithm, want) {
		t.Fatalf("accepted by algorithm %v", byAlgorithm)
	}
	if want := map[string]int{"RS256": 1}; !reflect.DeepEqual(notProduced, want) {
		t.Fatalf("not produced by algorithm %v", notProduced)
	}
}

func toAny(jwk map[string]string) map[string]any {
	converted := make(map[string]any, len(jwk))
	for name, value := range jwk {
		converted[name] = value
	}
	return converted
}
