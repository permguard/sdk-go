// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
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

// proofKey signs DPoP proofs: an attestation's key, or one an access key's client generated.
type proofKey struct {
	signer crypto.Signer
	alg    string
	jwk    map[string]string
	// jkt is the RFC 7638 thumbprint of the public key: what `cnf.jkt` names.
	jkt string
}

// newProofKey is the proof key of `signer`: EC P-256 or P-384, Ed25519, or RSA.
func newProofKey(signer crypto.Signer) (*proofKey, error) {
	key := &proofKey{signer: signer}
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
	key.jkt = thumbprint(key.jwk)
	return key, nil
}

// generatedProofKey is a new EC P-256 key, kept in memory only: what binds an access key's tokens
// when its client must prove a key.
func generatedProofKey() (*proofKey, error) {
	private, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("the system's random source refused a key: %w", err)
	}
	return newProofKey(private)
}

// thumbprint is the RFC 7638 thumbprint of a JWK: its required members, in order, without spaces.
func thumbprint(jwk map[string]string) string {
	var members []string
	switch jwk["kty"] {
	case "EC":
		members = []string{"crv", "kty", "x", "y"}
	case "OKP":
		members = []string{"crv", "kty", "x"}
	default:
		members = []string{"e", "kty", "n"}
	}
	parts := make([]string, 0, len(members))
	for _, name := range members {
		value, _ := json.Marshal(jwk[name])
		parts = append(parts, fmt.Sprintf("%q:%s", name, value))
	}
	sum := sha256.Sum256([]byte("{" + strings.Join(parts, ",") + "}"))
	return b64(sum[:])
}

// proof is a proof of a request of `method` to `url`, beside `token` when there is one, carrying
// `nonce` once the connection was given one.
func (k *proofKey) proof(method, url, token, nonce string, now time.Time) (string, error) {
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", fmt.Errorf("the system's random source refused: %w", err)
	}
	if cut := strings.IndexAny(url, "?#"); cut >= 0 {
		url = url[:cut]
	}
	claims := map[string]any{"jti": b64(jti), "htm": method, "htu": url, "iat": now.Unix()}
	if token != "" {
		sum := sha256.Sum256([]byte(token))
		claims["ath"] = b64(sum[:])
	}
	if nonce != "" {
		claims["nonce"] = nonce
	}
	header, err := json.Marshal(map[string]any{"typ": proofType, "alg": k.alg, "jwk": k.jwk})
	if err != nil {
		return "", err
	}
	payload, err := json.Marshal(claims)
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

// sign signs as JWS asks of the key's algorithm: ECDSA as `r ‖ s`, RSA as PSS.
func (k *proofKey) sign(message []byte) ([]byte, error) {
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
