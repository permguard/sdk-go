// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"bytes"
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
	"sync"
	"time"
)

// The environment a client reads its credential from: one of them, never two.
const (
	// EnvSecretKeyFile names the key file `permguard authority keys create` wrote: an access key.
	EnvSecretKeyFile = "PERMGUARD_SECRET_KEY_FILE"
	// EnvTLSCertFile and EnvTLSKeyFile name an attestation: a certificate and its private key.
	EnvTLSCertFile = "PERMGUARD_TLS_CERT_FILE"
	EnvTLSKeyFile  = "PERMGUARD_TLS_KEY_FILE"
	// EnvSPIFFESocket names the SPIFFE Workload API, as every SPIFFE library reads it.
	EnvSPIFFESocket = "SPIFFE_ENDPOINT_SOCKET"
)

// fileMaxBytes bounds every credential file read.
const fileMaxBytes = 1 << 20

// rereadEvery is how often an attestation's files are read again to see whether they changed.
const rereadEvery = time.Second

// Credentials is what a client proves who it is with: an access key, an attestation (a
// certificate and its key, or an X.509-SVID of the SPIFFE Workload API), or a token obtained
// elsewhere. With the first two the client gets its tokens from the Authority Plane and renews
// them before they expire; a given token is sent as it is, never renewed. Its String never shows
// a secret.
type Credentials struct {
	keyFile     string
	attestation *attestationSource
	token       string
}

// String names the credential, never its secret.
func (c Credentials) String() string {
	switch {
	case c.keyFile != "":
		return "the access key of " + c.keyFile
	case c.attestation != nil:
		return c.attestation.String()
	case c.token != "":
		return "a token given by the caller"
	default:
		return "no credential"
	}
}

// GoString names the credential, never its secret, as String does.
func (c Credentials) GoString() string { return c.String() }

// CredentialsFromEnv reads the one credential the environment names: an access key's file
// (PERMGUARD_SECRET_KEY_FILE), a certificate and its key (PERMGUARD_TLS_CERT_FILE and
// PERMGUARD_TLS_KEY_FILE), or the SPIFFE Workload API (SPIFFE_ENDPOINT_SOCKET). None, or more than
// one, is refused.
func CredentialsFromEnv() (*Credentials, error) {
	keyFile := os.Getenv(EnvSecretKeyFile)
	certFile, certKey := os.Getenv(EnvTLSCertFile), os.Getenv(EnvTLSKeyFile)
	socket := os.Getenv(EnvSPIFFESocket)
	named := []string{}
	if keyFile != "" {
		named = append(named, EnvSecretKeyFile)
	}
	if certFile != "" || certKey != "" {
		named = append(named, EnvTLSCertFile+" and "+EnvTLSKeyFile)
	}
	if socket != "" {
		named = append(named, EnvSPIFFESocket)
	}
	switch len(named) {
	case 0:
		return nil, usage(fmt.Sprintf("the environment names no credential: %s, %s and %s, or %s",
			EnvSecretKeyFile, EnvTLSCertFile, EnvTLSKeyFile, EnvSPIFFESocket))
	case 1:
	default:
		return nil, usage(fmt.Sprintf("the environment names more than one credential (%s): a client "+
			"has one, an access key, a certificate or an SVID", strings.Join(named, ", ")))
	}
	switch {
	case keyFile != "":
		return CredentialsFromSecretKeyFile(keyFile)
	case socket != "":
		return CredentialsFromSPIFFE(socket, "")
	default:
		return CredentialsFromFiles(certFile, certKey)
	}
}

// CredentialsFromFiles is the attestation in the files named: the certificate, with its chain
// after it, and its private key. Both are read again when they change, so a renewed certificate
// is the one the next token is asked with and the next connection shows.
func CredentialsFromFiles(certFile, keyFile string) (*Credentials, error) {
	if certFile == "" || keyFile == "" {
		return nil, usage(fmt.Sprintf("an attestation names its certificate and its key: %s and %s",
			EnvTLSCertFile, EnvTLSKeyFile))
	}
	source := &attestationSource{certFile: certFile, keyFile: keyFile}
	if _, err := source.current(); err != nil {
		return nil, err
	}
	return &Credentials{attestation: source}, nil
}

// CredentialsFromSecretKeyFile is the access key in the file `permguard authority keys create`
// wrote, its `access_key:` and `secret_key:` lines. It is read again for every token, so a key
// replaced in the file is the one the next token is asked with.
func CredentialsFromSecretKeyFile(path string) (*Credentials, error) {
	if path == "" {
		return nil, usage("an access key names its key file: " + EnvSecretKeyFile)
	}
	if _, _, err := readKeyFile(path); err != nil {
		return nil, err
	}
	return &Credentials{keyFile: path}, nil
}

// CredentialsFromSPIFFE is the X.509-SVID the SPIFFE Workload API at `socket` gives
// (`unix:///path` or `tcp://address:port`): the one of `spiffeID`, or the only one when
// `spiffeID` is empty. It is read again as SPIRE rotates it.
func CredentialsFromSPIFFE(socket, spiffeID string) (*Credentials, error) {
	api, err := newWorkloadAPI(socket, spiffeID)
	if err != nil {
		return nil, err
	}
	return &Credentials{attestation: &attestationSource{svid: api}}, nil
}

// CredentialsFromToken is an access token obtained elsewhere, sent as it is and never renewed: a
// bearer, so only an access key's token, toward a listener without mutual TLS.
func CredentialsFromToken(token string) (*Credentials, error) {
	token = strings.TrimSpace(token)
	if token == "" || !printableWord(token) {
		return nil, usage("a token is one printable word")
	}
	return &Credentials{token: token}, nil
}

// obtains says whether the credential gets its tokens from the Authority Plane.
func (c *Credentials) obtains() bool { return c != nil && c.token == "" }

// readKeyFile reads an access key's file: its access key and its secret key.
func readKeyFile(path string) (string, []byte, error) {
	text, err := readPrivateFile(path, "the secret key file")
	if err != nil {
		return "", nil, err
	}
	var accessKey string
	var secretKey []byte
	for _, line := range strings.Split(string(text), "\n") {
		line = strings.TrimSpace(line)
		if value, ok := strings.CutPrefix(line, "access_key:"); ok {
			accessKey = strings.TrimSpace(value)
		}
		if value, ok := strings.CutPrefix(line, "secret_key:"); ok {
			secretKey = []byte(strings.TrimSpace(value))
		}
	}
	if !strings.HasPrefix(accessKey, "pgak_") || !bytes.HasPrefix(secretKey, []byte("pgsk_")) {
		return "", nil, usage(fmt.Sprintf("%s holds no access key: an `access_key: pgak_…` and a "+
			"`secret_key: pgsk_…` line, as `permguard authority keys create` writes them", path))
	}
	return accessKey, secretKey, nil
}

// readPrivateFile reads a file holding a secret as the Permguard CLI reads its secret key file:
// the reader's own file, named, not linked to, that nobody else may read (0600), or root's that its
// group may only read (0440), as an orchestrator mounts a secret; refused otherwise, in the CLI's
// words.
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

// openToOthers says why a secret's file is refused, by its owner, its mode and whether its path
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

// attestation is an attestation as read now: its certificate and chain, its key, its identifier
// and what a token is bound to.
type attestation struct {
	// identifier is the one URI SAN of the certificate: the `client_id` at the token endpoint.
	identifier  string
	certificate tls.Certificate
	// x5t is the SHA-256 of the certificate in DER: what `cnf.x5t#S256` names.
	x5t string
	// proof signs DPoP proofs with the attestation's key: its thumbprint is what `cnf.jkt` names.
	proof *proofKey
	// notAfter is when the certificate stops being valid: no token outlives it.
	notAfter time.Time
	// digest tells this attestation from another: the SHA-256 of what was read.
	digest [sha256.Size]byte
}

// attestationSource is an attestation kept in files or read from the Workload API: read again
// when it may have changed, a new attestation only when what it reads changed.
type attestationSource struct {
	certFile string
	keyFile  string
	svid     *workloadAPI

	mu     sync.Mutex
	held   *attestation
	readAt time.Time
}

func (s *attestationSource) String() string {
	if s.svid != nil {
		return s.svid.String()
	}
	return "the attestation of " + s.certFile
}

// current is the attestation as its source holds it now.
func (s *attestationSource) current() (*attestation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	if s.held != nil && now.Sub(s.readAt) < rereadEvery {
		return s.held, nil
	}
	var chainPEM, keyPEM []byte
	var err error
	if s.svid != nil {
		chainPEM, keyPEM, err = s.svid.fetch()
	} else {
		chainPEM, keyPEM, err = s.readFiles()
	}
	var read *attestation
	if err == nil {
		digest := sha256.Sum256(append(append([]byte{}, chainPEM...), keyPEM...))
		if s.held != nil && s.held.digest == digest {
			s.readAt = now
			return s.held, nil
		}
		if read, err = readAttestation(chainPEM, keyPEM); err != nil {
			err = usage(fmt.Sprintf("%s: %v", s, err))
		} else {
			read.digest = digest
		}
	}
	if err != nil {
		// Files halfway through their replacement, or a Workload API down for a moment: the
		// attestation held serves while it is valid, and is read again a second later.
		if s.held != nil && now.Before(s.held.notAfter) {
			s.readAt = now
			return s.held, nil
		}
		return nil, err
	}
	s.held, s.readAt = read, now
	return read, nil
}

func (s *attestationSource) readFiles() ([]byte, []byte, error) {
	file, err := os.Open(s.certFile)
	if err != nil {
		return nil, nil, usage(fmt.Sprintf("the certificate %s: %v", s.certFile, err))
	}
	defer file.Close()
	chainPEM, err := readBounded(file, s.certFile, "the certificate")
	if err != nil {
		return nil, nil, err
	}
	keyPEM, err := readPrivateFile(s.keyFile, "the private key")
	if err != nil {
		return nil, nil, err
	}
	return chainPEM, keyPEM, nil
}

// readAttestation reads a certificate chain and its key, as PEM: the certificate's one URI SAN,
// its end of validity, its thumbprint, and the key, refused unless it is the certificate's.
func readAttestation(chainPEM, keyPEM []byte) (*attestation, error) {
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
		return nil, fmt.Errorf("the certificate holds %d URI SANs: an attestation holds exactly one, "+
			"the workload's identifier", len(leaf.URIs))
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
	return &attestation{
		identifier:  leaf.URIs[0].String(),
		certificate: tls.Certificate{Certificate: chain, PrivateKey: signer, Leaf: leaf},
		x5t:         base64.RawURLEncoding.EncodeToString(sum[:]),
		proof:       proof,
		notAfter:    leaf.NotAfter,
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
