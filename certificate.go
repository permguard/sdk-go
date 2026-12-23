// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"crypto"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
)

// fileMaxBytes bounds every credential file read.
const fileMaxBytes = 1 << 20

// Certificate is a client certificate with its key and chain, as a connection shows it: its one
// URI SAN is the identifier its Identity Source maps, and its key is the one DPoP proofs are
// signed with. Its String never shows the key.
type Certificate struct {
	// identifier is the one URI SAN of the certificate: the `client_id` at the token endpoint.
	identifier  string
	certificate tls.Certificate
	// x5t is the SHA-256 of the certificate in DER: what `cnf.x5t#S256` names.
	x5t string
	// proof signs DPoP proofs with the certificate's key: its thumbprint is what `cnf.jkt` names.
	proof *ProofKey
	// notAfter is when the certificate stops being valid: no token outlives it.
	notAfter time.Time
	// digest tells this certificate from another: the SHA-256 of the chain and the key read.
	digest [sha256.Size]byte
}

// NewCertificate reads a certificate, the intermediates after it, and its private key, as PEM: the
// certificate names exactly one URI SAN, and the key is the certificate's.
func NewCertificate(chainPEM, keyPEM []byte) (*Certificate, error) {
	certificate, err := readCertificate(chainPEM, keyPEM)
	if err != nil {
		return nil, usage(err.Error())
	}
	return certificate, nil
}

// Identifier is the certificate's one URI SAN.
func (c *Certificate) Identifier() string { return c.identifier }

// X5t is the base64url SHA-256 of the certificate in DER: the `cnf.x5t#S256` of a token bound to it.
func (c *Certificate) X5t() string { return c.x5t }

// NotAfter is when the certificate stops being valid.
func (c *Certificate) NotAfter() time.Time { return c.notAfter }

// String names the certificate, never its key.
func (c *Certificate) String() string { return "the certificate of " + c.identifier }

// GoString names the certificate, never its key, as String does.
func (c *Certificate) GoString() string { return c.String() }

// sameCertificate says whether two certificates are the same one with the same key: a connection
// showing the one shows the other.
func sameCertificate(left, right *Certificate) bool {
	if left == nil || right == nil {
		return left == right
	}
	return left.digest == right.digest
}

// readCertificate reads a certificate chain and its key, as PEM: the certificate's one URI SAN,
// its end of validity, its thumbprint, and the key, refused unless it is the certificate's.
func readCertificate(chainPEM, keyPEM []byte) (*Certificate, error) {
	var chain [][]byte
	for rest := chainPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type == "CERTIFICATE" {
			chain = append(chain, block.Bytes)
		}
	}
	if len(chain) == 0 {
		return nil, errors.New("the file holds no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, fmt.Errorf("the certificate does not read: %w", err)
	}
	if len(leaf.URIs) != 1 {
		return nil, fmt.Errorf("the certificate holds %d URI SANs: a credential's certificate holds "+
			"exactly one, the identifier its Identity Source maps", len(leaf.URIs))
	}
	signer, err := readPrivateKey(keyPEM)
	if err != nil {
		return nil, err
	}
	proof, err := newProofKey(signer)
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(signer.Public(), leaf.PublicKey) {
		return nil, errors.New("the key is not the key of the certificate")
	}
	sum := sha256.Sum256(chain[0])
	return &Certificate{
		identifier:  leaf.URIs[0].String(),
		certificate: tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf},
		x5t:         base64.RawURLEncoding.EncodeToString(sum[:]),
		proof:       proof,
		notAfter:    leaf.NotAfter,
		digest:      sha256.Sum256(append(append([]byte{}, chainPEM...), keyPEM...)),
	}, nil
}

// readPrivateKey reads a PEM private key: PKCS#8, an EC key (SEC 1) or an RSA key (PKCS#1).
func readPrivateKey(keyPEM []byte) (crypto.Signer, error) {
	for rest := keyPEM; ; {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return nil, errors.New("the key is not a PEM private key")
		}
		var key any
		var err error
		switch block.Type {
		case "PRIVATE KEY":
			key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
		case "EC PRIVATE KEY":
			key, err = x509.ParseECPrivateKey(block.Bytes)
		case "RSA PRIVATE KEY":
			key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
		default:
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("the key does not read: %w", err)
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return nil, errors.New("the key signs nothing")
		}
		return signer, nil
	}
}

func publicKeysEqual(left, right crypto.PublicKey) bool {
	held, ok := left.(interface{ Equal(crypto.PublicKey) bool })
	return ok && held.Equal(right)
}

// readPrivateFile reads a file holding a key or a JWT as the Permguard CLI reads one: the reader's
// own file, named, not linked to, that nobody else may read (0600), or root's that its group may
// only read (0440), as an orchestrator mounts a secret; refused otherwise, in the CLI's words.
func readPrivateFile(path, what string) ([]byte, error) {
	named, err := os.Lstat(path)
	if err != nil {
		return nil, usage(fmt.Sprintf("%s %s: %v", what, path, err))
	}
	linked := named.Mode()&os.ModeSymlink != 0
	file, err := os.Open(path)
	if err != nil {
		return nil, usage(fmt.Sprintf("%s %s: %v", what, path, err))
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, usage(fmt.Sprintf("%s %s: %v", what, path, err))
	}
	if !info.Mode().IsRegular() {
		return nil, usage(fmt.Sprintf("%s %s is not a regular file", what, path))
	}
	if why := openToOthers(info, linked); why != "" {
		return nil, usage(fmt.Sprintf("%s %s: %s", what, path, why))
	}
	return readBounded(file, path, what)
}

// readPublicFile reads a file holding certificates, which anyone may read.
func readPublicFile(path, what string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, usage(fmt.Sprintf("%s %s: %v", what, path, err))
	}
	defer file.Close()
	return readBounded(file, path, what)
}

func readBounded(reader io.Reader, path, what string) ([]byte, error) {
	text, err := io.ReadAll(io.LimitReader(reader, fileMaxBytes+1))
	if err != nil {
		return nil, usage(fmt.Sprintf("%s %s: %v", what, path, err))
	}
	if len(text) > fileMaxBytes {
		return nil, usage(fmt.Sprintf("%s %s takes more than %d bytes", what, path, fileMaxBytes))
	}
	return text, nil
}

// openToOthers says why a private file is refused, by its owner, its mode and whether its path
// named a link, or nothing: the Permguard CLI's rule. On Windows the Go standard library reads no
// access list: nothing is said there, as the README says.
func openToOthers(info os.FileInfo, linked bool) string {
	if runtime.GOOS == "windows" {
		return ""
	}
	owner, ok := fileOwner(info)
	if !ok {
		return ""
	}
	mode := info.Mode().Perm()
	switch {
	case owner == uint32(os.Getuid()):
		if linked {
			return "is a link: name the file itself"
		}
		if mode&0o077 != 0 {
			return "may be read by others than its owner: chmod 600 it"
		}
	case owner == 0:
		if mode&0o037 != 0 {
			return "is root's and may be written by its group or read by others: chmod 440 it"
		}
	default:
		return "belongs to another user"
	}
	return ""
}

func usage(message string) error {
	return &Refusal{Class: ClassValidation, Code: CodeUsage, Message: message}
}

// printableWord says whether a token is one word of printable ASCII, as a header carries it.
func printableWord(text string) bool {
	for index := 0; index < len(text); index++ {
		if text[index] < 0x21 || text[index] > 0x7e {
			return false
		}
	}
	return text != ""
}
