// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"
)

// DPoP (RFC 9449) on the client's side: the proof a client signs with its key for every request to
// a listener without mutual TLS, and at the token endpoint when it asks a token bound to that key.
//
// | Member       | Value                                                                       |
// | ------------ | --------------------------------------------------------------------------- |
// | `typ`        | `dpop+jwt`                                                                  |
// | `alg`        | `ES256`, `ES384`, `EdDSA` or `PS256`, the key's                             |
// | `jwk`        | The key's public half                                                       |
// | `htm`        | The request's method; `POST` on gRPC                                        |
// | `htu`        | The URL called, without query; on gRPC `https://<host>:<port>/<service>/<method>` |
// | `iat`, `jti` | Now, and 128 random bits                                                    |
// | `nonce`      | The one the connection was given, once it was given one                     |
// | `ath`        | The SHA-256 of the access token, beside a token; none at the token endpoint |

const proofType = "dpop+jwt"

// ProofKey is the key DPoP proofs are signed with: a certificate's own key, one a credential
// generated in memory, or the key a token given is bound to. Its String never shows the key.
type ProofKey struct {
	signer crypto.Signer
	alg    string
	jwk    map[string]string
	// jkt is the RFC 7638 thumbprint of the public key: what `cnf.jkt` names.
	jkt string
}

// GenerateProofKey is a new EC P-256 key, kept in memory only: what a JWT's tokens are bound to.
func GenerateProofKey() (*ProofKey, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, usage(fmt.Sprintf("the system's random source refused a key: %v", err))
	}
	return newProofKey(private)
}

// ProofKeyFromPEM reads a PEM private key a proof is signed with: PKCS#8, an EC key (SEC 1) or an
// RSA key (PKCS#1), of EC P-256 or P-384, Ed25519 or RSA.
func ProofKeyFromPEM(keyPEM []byte) (*ProofKey, error) {
	signer, err := readPrivateKey(keyPEM)
	if err != nil {
		return nil, usage(err.Error())
	}
	key, err := newProofKey(signer)
	if err != nil {
		return nil, usage(err.Error())
	}
	return key, nil
}

// JKT is the RFC 7638 thumbprint of the key's public half: the `cnf.jkt` of a token bound to it.
func (k *ProofKey) JKT() string { return k.jkt }

// String names the key by its thumbprint, never its private half.
func (k *ProofKey) String() string { return "the key " + k.jkt }

// GoString names the key by its thumbprint, as String does.
func (k *ProofKey) GoString() string { return k.String() }

// newProofKey is the proof key of `signer`: EC P-256 or P-384, Ed25519, or RSA.
func newProofKey(signer crypto.Signer) (*ProofKey, error) {
	key := &ProofKey{signer: signer}
	switch public := signer.Public().(type) {
	case *ecdsa.PublicKey:
		size := (public.Curve.Params().BitSize + 7) / 8
		switch public.Curve {
		case elliptic.P256():
			key.alg = "ES256"
		case elliptic.P384():
			key.alg = "ES384"
		default:
			return nil, errors.New("the key is on a curve no proof is signed with: P-256 or P-384")
		}
		point, err := public.ECDH()
		if err != nil {
			return nil, fmt.Errorf("the key does not read: %w", err)
		}
		raw := point.Bytes()
		key.jwk = map[string]string{
			"kty": "EC", "crv": public.Curve.Params().Name,
			"x": b64(raw[1 : 1+size]), "y": b64(raw[1+size:]),
		}
	case ed25519.PublicKey:
		key.alg = "EdDSA"
		key.jwk = map[string]string{"kty": "OKP", "crv": "Ed25519", "x": b64(public)}
	case *rsa.PublicKey:
		key.alg = "PS256"
		key.jwk = map[string]string{
			"kty": "RSA", "n": b64(public.N.Bytes()), "e": b64(big.NewInt(int64(public.E)).Bytes()),
		}
	default:
		return nil, errors.New("the key is none a proof is signed with: EC P-256, P-384, Ed25519 or RSA")
	}
	key.jkt, _ = thumbprint(key.jwk)
	return key, nil
}

// thumbprint is the RFC 7638 thumbprint of a JWK: its required members, in order, without spaces;
// false for a key type a proof is never signed with, a symmetric key among them.
func thumbprint(jwk map[string]string) (string, bool) {
	var members []string
	switch jwk["kty"] {
	case "EC":
		members = []string{"crv", "kty", "x", "y"}
	case "OKP":
		members = []string{"crv", "kty", "x"}
	case "RSA":
		members = []string{"e", "kty", "n"}
	default:
		return "", false
	}
	parts := make([]string, 0, len(members))
	for _, name := range members {
		value, _ := json.Marshal(jwk[name])
		parts = append(parts, fmt.Sprintf("%q:%s", name, value))
	}
	sum := sha256.Sum256([]byte("{" + strings.Join(parts, ",") + "}"))
	return b64(sum[:]), true
}

// proofJWK is a public JWK as a proof's header carries it: `kty` first, then the members of its
// type in the order RFC 7518 lists them.
type proofJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
	N   string `json:"n,omitempty"`
	E   string `json:"e,omitempty"`
}

// proofHeader and proofClaims are a proof's header and claims, in the order of the specification's
// example, so an Ed25519 or RSASSA-PKCS1-v1_5 proof is the DPoP vectors' to the byte.
type proofHeader struct {
	Typ string   `json:"typ"`
	Alg string   `json:"alg"`
	JWK proofJWK `json:"jwk"`
}

type proofClaims struct {
	JTI   string `json:"jti"`
	HTM   string `json:"htm"`
	HTU   string `json:"htu"`
	IAT   int64  `json:"iat"`
	Nonce string `json:"nonce,omitempty"`
	ATH   string `json:"ath,omitempty"`
}

// proof is a proof of a request of `method` to `url`, beside `token` when there is one, carrying
// `nonce` once the connection was given one.
func (k *ProofKey) proof(method, url, token, nonce string, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", fmt.Errorf("the system's random source refused: %w", err)
	}
	return k.proofWithJTI(b64(jti), method, url, token, nonce, now)
}

// proofWithJTI is the proof of `proof` with its `jti` given: what the DPoP vectors fix.
func (k *ProofKey) proofWithJTI(jti, method, url, token, nonce string, now time.Time) (string, error) {
	if cut := strings.IndexAny(url, "?#"); cut >= 0 {
		url = url[:cut]
	}
	claims := proofClaims{JTI: jti, HTM: method, HTU: url, IAT: now.Unix(), Nonce: nonce}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims.ATH = b64(sum[:])
	}
	jwk := proofJWK{Kty: k.jwk["kty"], Crv: k.jwk["crv"], X: k.jwk["x"], Y: k.jwk["y"], N: k.jwk["n"], E: k.jwk["e"]}
	header, err := compactJSON(proofHeader{Typ: proofType, Alg: k.alg, JWK: jwk})
	if err != nil {
		return "", err
	}
	payload, err := compactJSON(claims)
	if err != nil {
		return "", err
	}
	signing := b64(header) + "." + b64(payload)
	signature, err := k.sign([]byte(signing))
	if err != nil {
		return "", fmt.Errorf("the proof could not be signed: %w", err)
	}
	return signing + "." + b64(signature), nil
}

// compactJSON is `value` as JSON without spaces, `<`, `>` and `&` written as they are.
func compactJSON(value any) ([]byte, error) {
	var written bytes.Buffer
	encoder := json.NewEncoder(&written)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(written.Bytes(), []byte("\n")), nil
}

// sign signs as JWS asks of the key's algorithm: ECDSA as `r ‖ s`, RSA as PSS.
func (k *ProofKey) sign(message []byte) ([]byte, error) {
	switch k.alg {
	case "EdDSA":
		return k.signer.Sign(rand.Reader, message, crypto.Hash(0))
	case "PS256":
		digest := sha256.Sum256(message)
		return k.signer.Sign(rand.Reader, digest[:], &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256,
		})
	}
	digest, size, hash := sha256Of(message), 32, crypto.SHA256
	if k.alg == "ES384" {
		sum := sha512.Sum384(message)
		digest, size, hash = sum[:], 48, crypto.SHA384
	}
	der, err := k.signer.Sign(rand.Reader, digest, hash)
	if err != nil {
		return nil, err
	}
	var signature struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(der, &signature); err != nil {
		return nil, err
	}
	raw := make([]byte, 2*size)
	signature.R.FillBytes(raw[:size])
	signature.S.FillBytes(raw[size:])
	return raw, nil
}

func sha256Of(data []byte) []byte {
	sum := sha256.Sum256(data)
	return sum[:]
}

func b64(data []byte) string { return base64.RawURLEncoding.EncodeToString(data) }
