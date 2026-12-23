// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"
)

// The credentials the SDK builds in (`req1-iam-community.md` SDKs), each named by what it is.
//
// | Credential  | Constructor                           | Environment                                                      | Token                                   |
// | ----------- | ------------------------------------- | ---------------------------------------------------------------- | --------------------------------------- |
// | Certificate | CredentialFromFiles                   | PERMGUARD_CREDENTIAL_CERT, _KEY, and _CHAIN for intermediates    | Exchanged with the certificate, renewed |
// | SPIFFE      | CredentialFromSPIFFE                  | PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, and _SPIFFE_ID among several | Exchanged with the SVID, renewed        |
// | JWT         | CredentialFromJWTFile, …JWTProvider   | PERMGUARD_CREDENTIAL_JWT_FILE                                    | Exchanged with the JWT and a DPoP proof |
// | Token given | CredentialFromToken, …WithCertificate | None                                                             | Itself until it expires, never renewed  |
//
// SPIFFE_ENDPOINT_SOCKET alone is no credential: CredentialFromEnv never reads it.

// The environment a client reads its credential from, the variables a Host and the CLI read for
// theirs: one credential, never two.
const (
	// EnvCredentialCert names the certificate's file, PEM.
	EnvCredentialCert = "PERMGUARD_CREDENTIAL_CERT"
	// EnvCredentialKey names the certificate's private key's file, PEM, owner-only.
	EnvCredentialKey = "PERMGUARD_CREDENTIAL_KEY"
	// EnvCredentialChain names the intermediates up to the Identity Source's CA, PEM, when the
	// certificate chains to it through them.
	EnvCredentialChain = "PERMGUARD_CREDENTIAL_CHAIN"
	// EnvCredentialSPIFFESocket names the SPIFFE Workload API: `unix:///path` or `tcp://ip:port`.
	EnvCredentialSPIFFESocket = "PERMGUARD_CREDENTIAL_SPIFFE_SOCKET"
	// EnvCredentialSPIFFEID names the SVID to take when the Workload API gives more than one.
	EnvCredentialSPIFFEID = "PERMGUARD_CREDENTIAL_SPIFFE_ID"
	// EnvCredentialJWTFile names a file holding one JWT of an `oidc` Identity Source, owner-only.
	EnvCredentialJWTFile = "PERMGUARD_CREDENTIAL_JWT_FILE"
	// EnvSPIFFEEndpointSocket is the Workload API's socket as every SPIFFE library reads it: where
	// CredentialFromSPIFFE looks when it is given none, never a credential by itself.
	EnvSPIFFEEndpointSocket = "SPIFFE_ENDPOINT_SOCKET"
)

// rereadEvery is how often a certificate's files are read again to see whether they changed.
const rereadEvery = time.Second

// CredentialFromEnv is the one credential the environment names: a certificate and its key
// (PERMGUARD_CREDENTIAL_CERT, PERMGUARD_CREDENTIAL_KEY, and PERMGUARD_CREDENTIAL_CHAIN when given),
// an SVID of the SPIFFE Workload API (PERMGUARD_CREDENTIAL_SPIFFE_SOCKET, and
// PERMGUARD_CREDENTIAL_SPIFFE_ID when given), or a JWT of an `oidc` Identity Source
// (PERMGUARD_CREDENTIAL_JWT_FILE). None, or more than one, is refused, naming the variables.
func CredentialFromEnv() (Credential, error) {
	certFile, keyFile, chainFile := os.Getenv(EnvCredentialCert), os.Getenv(EnvCredentialKey), os.Getenv(EnvCredentialChain)
	socket, spiffeID := os.Getenv(EnvCredentialSPIFFESocket), os.Getenv(EnvCredentialSPIFFEID)
	jwtFile := os.Getenv(EnvCredentialJWTFile)
	switch {
	case certFile == "" && keyFile != "":
		return nil, usage(fmt.Sprintf("%s names a key without its certificate: set %s too", EnvCredentialKey, EnvCredentialCert))
	case certFile != "" && keyFile == "":
		return nil, usage(fmt.Sprintf("%s names a certificate without its key: set %s too", EnvCredentialCert, EnvCredentialKey))
	case certFile == "" && chainFile != "":
		return nil, usage(fmt.Sprintf("%s names the intermediates of a certificate, and none is named: set %s and %s, "+
			"or drop it", EnvCredentialChain, EnvCredentialCert, EnvCredentialKey))
	case socket == "" && spiffeID != "":
		return nil, usage(fmt.Sprintf("%s names an SVID, and no Workload API is named: set %s, or drop it",
			EnvCredentialSPIFFEID, EnvCredentialSPIFFESocket))
	}
	var named []string
	if certFile != "" {
		named = append(named, EnvCredentialCert+" and "+EnvCredentialKey)
	}
	if socket != "" {
		named = append(named, EnvCredentialSPIFFESocket)
	}
	if jwtFile != "" {
		named = append(named, EnvCredentialJWTFile)
	}
	switch len(named) {
	case 0:
		return nil, usage(fmt.Sprintf("the environment names no credential: %s and %s, %s, or %s; %s alone is no credential",
			EnvCredentialCert, EnvCredentialKey, EnvCredentialSPIFFESocket, EnvCredentialJWTFile, EnvSPIFFEEndpointSocket))
	case 1:
	default:
		return nil, usage(fmt.Sprintf("the environment names more than one credential (%s): a client has one, "+
			"a certificate, an SVID or a JWT", strings.Join(named, ", ")))
	}
	switch {
	case certFile != "":
		return CredentialFromFiles(certFile, keyFile, chainFile)
	case socket != "":
		return CredentialFromSPIFFE(socket, spiffeID)
	default:
		return CredentialFromJWTFile(jwtFile)
	}
}

// CredentialFromFiles is the certificate in `certFile`, its private key in `keyFile`, and, when
// `chainFile` is not empty, the intermediates up to its Identity Source's CA. They are read again
// when they change, so a renewed certificate is the one the next connection shows and the next
// token is asked with.
func CredentialFromFiles(certFile, keyFile, chainFile string) (Credential, error) {
	if certFile == "" || keyFile == "" {
		return nil, usage(fmt.Sprintf("a certificate is named with its key: %s and %s", EnvCredentialCert, EnvCredentialKey))
	}
	credential := &certificateCredential{
		describe: "the certificate " + certFile,
		read: func(context.Context) ([]byte, []byte, error) {
			chainPEM, err := readPublicFile(certFile, "the certificate")
			if err != nil {
				return nil, nil, err
			}
			if chainFile != "" {
				intermediates, err := readPublicFile(chainFile, "the chain")
				if err != nil {
					return nil, nil, err
				}
				chainPEM = append(append(chainPEM, '\n'), intermediates...)
			}
			keyPEM, err := readPrivateFile(keyFile, "the private key")
			if err != nil {
				return nil, nil, err
			}
			return chainPEM, keyPEM, nil
		},
	}
	if _, err := credential.current(context.Background()); err != nil {
		return nil, err
	}
	return credential, nil
}

// CredentialFromSPIFFE is the X.509-SVID the SPIFFE Workload API at `socket` gives
// (`unix:///path` or `tcp://ip:port`), SPIFFE_ENDPOINT_SOCKET when `socket` is empty: the one of
// `spiffeID`, or the only one when `spiffeID` is empty. It is read again as the agent rotates it.
func CredentialFromSPIFFE(socket, spiffeID string) (Credential, error) {
	if socket == "" {
		socket = os.Getenv(EnvSPIFFEEndpointSocket)
	}
	if socket == "" {
		return nil, usage(fmt.Sprintf("an SVID is read at a Workload API: name its socket (%s), or set %s",
			EnvCredentialSPIFFESocket, EnvSPIFFEEndpointSocket))
	}
	api, err := newWorkloadAPI(socket, spiffeID)
	if err != nil {
		return nil, err
	}
	return &certificateCredential{
		describe: api.String(),
		read:     func(context.Context) ([]byte, []byte, error) { return api.fetch() },
	}, nil
}

// certificateCredential is a certificate kept in files or read from the Workload API: read again
// when it may have changed, a new Certificate only when what it reads changed.
type certificateCredential struct {
	describe string
	read     func(context.Context) (chainPEM, keyPEM []byte, err error)

	mu     sync.Mutex
	held   *Certificate
	readAt time.Time
}

func (c *certificateCredential) String() string { return c.describe }

func (c *certificateCredential) Certificate(ctx context.Context) (*Certificate, error) {
	return c.current(ctx)
}

func (c *certificateCredential) ProofKey(ctx context.Context) (*ProofKey, error) {
	certificate, err := c.current(ctx)
	if err != nil {
		return nil, err
	}
	return certificate.proof, nil
}

func (c *certificateCredential) Token(ctx context.Context, request TokenRequest) (Token, error) {
	return request.Endpoint.ExchangeCertificate(ctx)
}

// current is the certificate as its source holds it now.
func (c *certificateCredential) current(ctx context.Context) (*Certificate, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.held != nil && now.Sub(c.readAt) < rereadEvery {
		return c.held, nil
	}
	chainPEM, keyPEM, err := c.read(ctx)
	var read *Certificate
	if err == nil {
		if read, err = readCertificate(chainPEM, keyPEM); err != nil {
			err = usage(fmt.Sprintf("%s: %v", c.describe, err))
		} else if c.held != nil && c.held.digest == read.digest {
			read = c.held
		}
	}
	if err != nil {
		// Files halfway through their replacement, or a Workload API down for a moment: the
		// certificate held serves while it is valid, and is read again a second later.
		if c.held != nil && now.Before(c.held.notAfter) {
			c.readAt = now
			return c.held, nil
		}
		return nil, err
	}
	c.held, c.readAt = read, now
	return read, nil
}

// CredentialFromJWTFile is a JWT of an `oidc` Identity Source in the file at `path`, which the
// issuer's agent keeps fresh: read again for each token, since a JWT is spent at the token
// endpoint, and owner-only as the Permguard CLI reads it. Its tokens are bound by DPoP to an EC
// P-256 key made now and kept in memory, and reach listeners without mutual TLS only.
func CredentialFromJWTFile(path string) (Credential, error) {
	if path == "" {
		return nil, usage("a JWT is read from its file: " + EnvCredentialJWTFile)
	}
	read := func(context.Context) (string, error) {
		text, err := readPrivateFile(path, "the JWT file")
		if err != nil {
			return "", err
		}
		jwt := strings.TrimSpace(string(text))
		if !compactJWS(jwt) {
			return "", usage(fmt.Sprintf("the JWT file %s holds no JWT: one compact JWS, header.payload.signature, of base64url", path))
		}
		return jwt, nil
	}
	if _, err := read(context.Background()); err != nil {
		return nil, err
	}
	return newJWTCredential("the JWT file "+path, read)
}

// CredentialFromJWTProvider is a JWT of an `oidc` Identity Source that `provider`, a function of
// the application, gives each time a token is asked, since a JWT is spent at the token endpoint.
// Its tokens are bound by DPoP to an EC P-256 key made now and kept in memory, and reach listeners
// without mutual TLS only.
func CredentialFromJWTProvider(provider func(ctx context.Context) (string, error)) (Credential, error) {
	if provider == nil {
		return nil, usage("a JWT provider is a function that gives one JWT each time it is asked")
	}
	return newJWTCredential("a JWT provider", provider)
}

func newJWTCredential(describe string, read func(context.Context) (string, error)) (Credential, error) {
	key, err := GenerateProofKey()
	if err != nil {
		return nil, err
	}
	return &jwtCredential{describe: describe, read: read, key: key}, nil
}

// jwtCredential is a JWT of an `oidc` Identity Source, asked anew for each token, and the key its
// tokens are bound to.
type jwtCredential struct {
	describe string
	read     func(context.Context) (string, error)
	key      *ProofKey
}

func (j *jwtCredential) String() string { return j.describe }

func (j *jwtCredential) Certificate(context.Context) (*Certificate, error) { return nil, nil }

func (j *jwtCredential) ProofKey(context.Context) (*ProofKey, error) { return j.key, nil }

func (j *jwtCredential) Token(ctx context.Context, request TokenRequest) (Token, error) {
	jwt, err := j.read(ctx)
	if err != nil {
		return Token{}, err
	}
	return request.Endpoint.ExchangeAssertion(ctx, jwt)
}

// CredentialFromToken is a DPoP token obtained elsewhere, given with the private key of its
// `cnf.jkt`: sent with a proof of that key on every call, toward listeners without mutual TLS,
// until it expires, and never renewed.
func CredentialFromToken(token string, key *ProofKey) (Credential, error) {
	if key == nil {
		return nil, usage("a token given is given with the key it is bound to: the private key of its cnf.jkt")
	}
	given, err := readGivenToken(token, TokenTypeDPoP, key.jkt)
	if err != nil {
		return nil, err
	}
	given.key = key
	return given, nil
}

// CredentialFromTokenWithCertificate is a token obtained elsewhere bound to `certificate`, its
// `cnf.x5t#S256`, given with that certificate and its key: sent beside the certificate toward
// listeners with mutual TLS, until it expires, and never renewed.
func CredentialFromTokenWithCertificate(token string, certificate *Certificate) (Credential, error) {
	if certificate == nil {
		return nil, usage("a token bound to a certificate is given with that certificate and its key")
	}
	given, err := readGivenToken(token, TokenTypeBearer, certificate.x5t)
	if err != nil {
		return nil, err
	}
	given.certificate, given.key = certificate, certificate.proof
	return given, nil
}

// givenToken is a token given by the caller, and what it is bound to.
type givenToken struct {
	token       Token
	audience    string
	key         *ProofKey
	certificate *Certificate
}

// readGivenToken reads a token given: an access token, one printable word, bound by exactly one
// confirmation, of `kind`, to `bound`, for one audience, with its end.
func readGivenToken(token string, kind TokenType, bound string) (*givenToken, error) {
	token = strings.TrimSpace(token)
	header, claims, ok := jwtParts(token)
	if !printableWord(token) || !ok || !accessTokenType(header) {
		return nil, usage("the token given is not an access token, a JWT of `typ` at+jwt")
	}
	confirmation, of := confirmationOf(claims)
	if of != kind || confirmation != bound {
		return nil, usage(fmt.Sprintf("the token given is not bound to the %s it is given with: its cnf names another, or none",
			map[TokenType]string{TokenTypeDPoP: "key (cnf.jkt)", TokenTypeBearer: "certificate (cnf.x5t#S256)"}[kind]))
	}
	// RFC 7519: `aud` is a string, or an array of them; a token given is for one data plane.
	audience, _ := claims["aud"].(string)
	if listed, ok := claims["aud"].([]any); ok && len(listed) == 1 {
		audience, _ = listed[0].(string)
	}
	if audience == "" {
		return nil, usage("the token given names no audience, `aud`: the one data plane it is for")
	}
	expires, _ := claims["exp"].(float64)
	if expires <= 0 {
		return nil, usage("the token given names no end, `exp`")
	}
	return &givenToken{
		token:    Token{Value: token, Type: kind, ExpiresAt: time.Unix(int64(expires), 0), Bound: bound},
		audience: audience,
	}, nil
}

// String never shows the token.
func (g *givenToken) String() string { return "a token given for " + g.audience }

// GoString never shows the token.
func (g *givenToken) GoString() string { return g.String() }

func (g *givenToken) Certificate(context.Context) (*Certificate, error) { return g.certificate, nil }

func (g *givenToken) ProofKey(context.Context) (*ProofKey, error) { return g.key, nil }

// Token is the token given while it is valid, for its own audience and binding only: never
// renewed.
func (g *givenToken) Token(_ context.Context, request TokenRequest) (Token, error) {
	switch {
	case request.Resource != g.audience:
		return Token{}, usage(fmt.Sprintf("the token given is for %s, not for %s", g.audience, request.Resource))
	case request.Binding == BindingDPoP && g.token.Type != TokenTypeDPoP:
		return Token{}, usage("the token given is bound to a certificate and is sent beside it, to listeners with " +
			"mutual TLS only: this listener asks for none")
	case request.Binding == BindingCertificate && g.token.Type != TokenTypeBearer:
		return Token{}, certificateRequired("the listener")
	case !time.Now().Before(g.token.ExpiresAt):
		return Token{}, usage(fmt.Sprintf("the token given expired at %s: a token given is never renewed",
			g.token.ExpiresAt.UTC().Format(time.RFC3339)))
	}
	return g.token, nil
}
