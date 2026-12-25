// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"time"
)

const defaultTimeout = 5 * time.Second

type clientOptions struct {
	timeout          time.Duration
	tlsConfig        *tls.Config
	credential       Credential
	resource         string
	platformEndpoint string
	expectIdentifier bool
}

func defaultClientOptions() clientOptions {
	return clientOptions{timeout: defaultTimeout}
}

// Option configures a Client.
type Option func(*clientOptions) error

// WithTimeout sets the timeout of every call: a call ends at it, or at the context's deadline
// when that comes sooner.
func WithTimeout(timeout time.Duration) Option {
	return func(options *clientOptions) error {
		if timeout <= 0 {
			return errors.New("timeout must be greater than zero")
		}
		options.timeout = timeout
		return nil
	}
}

// WithCAFile names a PEM file of the authorities every server's certificate is checked against,
// over https:// and grpcs://: the data plane, the Platform Plane and the Authority Plane, each by
// its DNS name. The file is read when the client is built; without it, the system's authorities.
// Every certificate it holds must read, and an authority that constrains URI names is refused,
// naming the DNS form to use: a TLS client refuses every certificate with a URI SAN under a URI
// subtree, so no Plane showing its credential could be reached.
func WithCAFile(path string) Option {
	return func(options *clientOptions) error {
		text, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read the CA file: %w", err)
		}
		authorities := x509.NewCertPool()
		count := 0
		for rest := text; ; {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
				continue
			}
			certificate, err := x509.ParseCertificate(block.Bytes)
			if err != nil {
				return usage(fmt.Sprintf("the CA file %s holds a certificate that does not read: %v", path, err))
			}
			if err := checkNoURISubtree(certificate); err != nil {
				return usage(fmt.Sprintf("the CA file %s: %v", path, err))
			}
			authorities.AddCert(certificate)
			count++
		}
		if count == 0 {
			return fmt.Errorf("the CA file %s holds no PEM certificate", path)
		}
		options.tlsConfig = &tls.Config{RootCAs: authorities, MinVersion: tls.VersionTLS12}
		return nil
	}
}

// checkNoURISubtree refuses a certificate whose name constraints state a URI subtree, permitted
// or excluded (`req1-iam-community.md` Credentials, 1. Create the CA, as the server's own check):
// never stripped, never skipped.
func checkNoURISubtree(certificate *x509.Certificate) error {
	if len(certificate.PermittedURIDomains) == 0 && len(certificate.ExcludedURIDomains) == 0 {
		return nil
	}
	return fmt.Errorf("`%s` constrains URI names, which TLS clients cannot verify: every "+
		"certificate with a URI SAN under it is refused, so no Plane showing its credential could "+
		"be reached; limit the CA with a DNS subtree, `nameConstraints=critical,permitted;DNS:<domain>`",
		certificate.Subject)
}

// WithCredential sets what the client proves itself with: one of the SDK's built-ins
// (CredentialFromEnv, CredentialFromFiles, CredentialFromSPIFFE, CredentialFromJWTFile,
// CredentialFromJWTProvider, CredentialFromToken, CredentialFromTokenWithCertificate) or a
// Credential of a package of its own. The client asks it the tokens toward the resource
// (WithResource) and asks again before they expire. Without one, a call carries no credential.
func WithCredential(credential Credential) Option {
	return func(options *clientOptions) error {
		if credential == nil {
			return errors.New("the credential cannot be nil")
		}
		options.credential = credential
		return nil
	}
}

// WithResource names the data plane the client asks, by its identifier,
// `permguard://{org}/{partition}/{region}/{tenant}/data-plane/{name}`: the destination its tokens
// are asked for, given by the caller and never taken from what the server says.
func WithResource(identifier string) Option {
	return func(options *clientOptions) error {
		options.resource = identifier
		return nil
	}
}

// WithPlatformEndpoint names where the Platform Plane is reached, an https address: where the
// client reads the Authority Plane whose token endpoint its credential exchanges at
// (TokenRequest.Endpoint). PERMGUARD_PLATFORM_ENDPOINT when not given.
func WithPlatformEndpoint(endpoint string) Option {
	return func(options *clientOptions) error {
		options.platformEndpoint = endpoint
		return nil
	}
}

// WithExpectIdentifier requires the data plane's certificate to name the resource (WithResource)
// as its URI SAN: a decision then provably comes from that data plane, whatever its DNS name.
func WithExpectIdentifier() Option {
	return func(options *clientOptions) error {
		options.expectIdentifier = true
		return nil
	}
}
