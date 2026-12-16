// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"crypto/tls"
	"errors"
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

// WithTLSConfig sets how servers are trusted, over https:// and grpcs://: the data plane, the
// Platform Plane and the Authority Plane, each by its DNS name. It names no client certificate:
// what the client shows is its credential's (WithCredentials).
func WithTLSConfig(config *tls.Config) Option {
	return func(options *clientOptions) error {
		if config == nil {
			return errors.New("TLS config cannot be nil")
		}
		if len(config.Certificates) > 0 || config.GetClientCertificate != nil {
			return errors.New("the TLS config names no client certificate: a client shows its credential's, " +
				"given with WithCredentials")
		}
		if config.VerifyConnection != nil {
			return errors.New("the TLS config sets no VerifyConnection: the client checks the server, " +
				"and WithExpectIdentifier proves its identifier")
		}
		options.tlsConfig = config.Clone()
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
