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
	"strings"
	"time"
)

// fileMaxBytes bounds every credential file read.
const fileMaxBytes = 1 << 20

// Certificate is a client certificate with its key and chain, as a connection shows it: its key
// is the one DPoP proofs are signed with. Its `client_id` at the token endpoint is the Permguard ID
// its one `permguard://` URI SAN names, or an X.509-SVID's SPIFFE ID; a certificate an external PKI
// names by its own names, a URI or a DNS name its Identity Source's rules map, names none and is
// sent without one (`req1-iam-community.md` An external PKI, 5. Exchange it for a token, step 4).
// Its String never shows the key.
type Certificate struct {
	// clientID is the `client_id` at the token endpoint, empty when the certificate names none.
	clientID    string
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

// NewCertificate reads a certificate, the intermediates after it, and its private key, as PEM:
// refused when the certificate names two Permguard IDs as URI SANs, or the key is not its own.
func NewCertificate(chainPEM, keyPEM []byte) (*Certificate, error) {
	certificate, err := readCertificate(chainPEM, keyPEM)
	if err != nil {
		return nil, usage(err.Error())
	}
	return certificate, nil
}

// ClientID is the `client_id` at the token endpoint: the Permguard ID the certificate's one
// `permguard://` URI SAN names, or an X.509-SVID's SPIFFE ID; empty for a certificate an external
// PKI names by its own names, which its Identity Source's rules map.
func (c *Certificate) ClientID() string { return c.clientID }

// X5t is the base64url SHA-256 of the certificate in DER: the `cnf.x5t#S256` of a token bound to it.
func (c *Certificate) X5t() string { return c.x5t }

// NotAfter is when the certificate stops being valid.
func (c *Certificate) NotAfter() time.Time { return c.notAfter }

// String names the certificate by its `client_id`, else by its thumbprint, never its key.
func (c *Certificate) String() string {
	if c.clientID == "" {
		return "the certificate x5t#S256 " + c.x5t
	}
	return "the certificate of " + c.clientID
}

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

// readCertificate reads a certificate chain and its key, as PEM: the certificate's `client_id`,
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
	uris := make([]string, 0, len(leaf.URIs))
	for _, uri := range leaf.URIs {
		uris = append(uris, uri.String())
	}
	clientID, err := clientIDOf(uris)
	if err != nil {
		return nil, err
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
		clientID:    clientID,
		certificate: tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf},
		x5t:         base64.RawURLEncoding.EncodeToString(sum[:]),
		proof:       proof,
		notAfter:    leaf.NotAfter,
		digest:      sha256.Sum256(append(append([]byte{}, chainPEM...), keyPEM...)),
	}, nil
}

// clientIDOf is the `client_id` a certificate whose URI SANs are `uris` is asked a token with: its
// one `permguard://` URI SAN, the Permguard ID it names; an X.509-SVID's SPIFFE ID, its one URI SAN;
// none for a certificate an external PKI names by its own names, a URI or a DNS name the rules of
// its Identity Source map. Two Permguard IDs are refused: a credential proves one.
func clientIDOf(uris []string) (string, error) {
	var named []string
	for _, uri := range uris {
		if strings.HasPrefix(uri, identifierScheme) {
			named = append(named, uri)
		}
	}
	switch {
	case len(named) == 1:
		return named[0], nil
	case len(named) > 1:
		return "", fmt.Errorf("the certificate names %d Permguard IDs as URI SANs: a credential proves one", len(named))
	case len(uris) == 1 && strings.HasPrefix(uris[0], spiffeScheme):
		return uris[0], nil
	}
	return "", nil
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
