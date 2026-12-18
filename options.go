// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"time"
)

const defaultTimeout = 5 * time.Second

type clientOptions struct {
	timeout          time.Duration
	tlsConfig        *tls.Config
	credentials      *Credentials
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
func WithCAFile(path string) Option {
	return func(options *clientOptions) error {
		pem, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read the CA file: %w", err)
		}
		authorities := x509.NewCertPool()
		if !authorities.AppendCertsFromPEM(pem) {
			return fmt.Errorf("the CA file %s holds no PEM certificate", path)
		}
		options.tlsConfig = &tls.Config{RootCAs: authorities, MinVersion: tls.VersionTLS12}
		return nil
	}
}

// WithCredentials sets the client's credential: an access key or an attestation, whose tokens the
// client gets toward the resource (WithResource) and renews before they expire, or a token
// obtained elsewhere, sent as it is. Without one, a call carries no credential.
func WithCredentials(credentials *Credentials) Option {
	return func(options *clientOptions) error {
		if credentials == nil {
			return errors.New("credentials cannot be nil")
		}
		options.credentials = credentials
		return nil
	}
}

// WithResource names the data plane the client asks, by its identifier,
// `permguard://{org}/{partition}/{region}/data-plane/{name}`: the destination its tokens are asked
// for, given by the caller and never taken from what the server says.
func WithResource(identifier string) Option {
	return func(options *clientOptions) error {
		options.resource = identifier
		return nil
	}
}

// WithPlatformEndpoint names where the Platform Plane is reached, an https address: where the
// client reads the Authority Plane its tokens come from. PERMGUARD_PLATFORM_ENDPOINT when not given.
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
