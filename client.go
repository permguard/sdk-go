// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"strings"
	"time"
)

const (
	evaluationPath    = "/access/v1/evaluation"
	evaluationsPath   = "/access/v1/evaluations"
	configurationPath = "/.well-known/permguard-pdp-v1-configuration"
)

type transport interface {
	evaluate(context.Context, *EvaluateRequest, bool) (*EvaluateResponse, error)
	configuration(context.Context) (*Configuration, error)
	close() error
}

// Client evaluates access requests against a Permguard PDP over HTTP or gRPC.
type Client struct {
	transport transport
	timeout   time.Duration
}

// NewClient connects to an http(s):// or grpc(s):// PDP endpoint. A client with a credential
// (WithCredential) reaches it over https:// or grpcs:// only, and asks it its tokens toward the
// data plane WithResource names.
func NewClient(endpoint string, supplied ...Option) (*Client, error) {
	options := defaultClientOptions()
	for _, apply := range supplied {
		if apply == nil {
			continue
		}
		if err := apply(&options); err != nil {
			return nil, fmt.Errorf("configure Permguard client: %w", err)
		}
	}

	parsed, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("parse Permguard endpoint: %w", err)
	}
	if parsed.Host == "" {
		return nil, fmt.Errorf("parse Permguard endpoint: host is required")
	}
	if parsed.User != nil {
		return nil, fmt.Errorf("parse Permguard endpoint: embedded credentials are not allowed")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, fmt.Errorf("parse Permguard endpoint: a query or a fragment is not allowed")
	}
	parsed.Scheme = strings.ToLower(parsed.Scheme)
	// An HTTP endpoint may name the path a gateway serves the data plane under; a gRPC service's
	// path is its own, so a gRPC endpoint names none.
	if (parsed.Scheme == "grpc" || parsed.Scheme == "grpcs") && strings.TrimRight(parsed.Path, "/") != "" {
		return nil, fmt.Errorf("parse Permguard endpoint: a gRPC endpoint names no path")
	}
	secure := parsed.Scheme == "https" || parsed.Scheme == "grpcs"

	base := tlsBase{config: options.tlsConfig}
	if options.resource != "" {
		resource, err := ParsePermguardID(options.resource)
		if err != nil {
			return nil, err
		}
		if resource.Kind() != KindDataPlane {
			return nil, usage(fmt.Sprintf("the resource `%s` is a `%s`: a client asks a `data-plane`", options.resource, resource.Kind()))
		}
	}
	if options.expectIdentifier {
		if options.resource == "" || !secure {
			return nil, usage("WithExpectIdentifier proves the resource (WithResource) over https:// or grpcs://")
		}
		base.expect = options.resource
	}
	auth, err := authorizerOf(options, secure, base)
	if err != nil {
		return nil, err
	}

	var selected transport
	switch parsed.Scheme {
	case "http", "https":
		selected = newHTTPTransport(parsed, base, auth)
	case "grpc", "grpcs":
		selected, err = newGRPCTransport(parsed, base, auth, options.timeout)
	default:
		return nil, fmt.Errorf("unsupported Permguard endpoint scheme %q", parsed.Scheme)
	}
	if err != nil {
		return nil, err
	}

	return &Client{transport: selected, timeout: options.timeout}, nil
}

// authorizerOf is what the client sends to authenticate with the credential given; nil without
// one.
func authorizerOf(options clientOptions, secure bool, base tlsBase) (authorizer, error) {
	if options.credential == nil {
		return nil, nil
	}
	if !secure {
		return nil, usage("a credential is presented only over TLS: the endpoint is https:// or grpcs://")
	}
	if options.resource == "" {
		return nil, usage("a credential's tokens are for the data plane WithResource names, never one a server says")
	}
	// The Platform Plane names the token endpoint a credential exchanges at: checked now when
	// given, and required at the first exchange, since a token given exchanges nothing.
	endpoint := options.platformEndpoint
	if endpoint == "" {
		endpoint = os.Getenv(EnvPlatformEndpoint)
	}
	var platform *platformSource
	if endpoint != "" {
		var err error
		if platform, err = newPlatformSource(endpoint, base); err != nil {
			return nil, err
		}
	}
	return newCredentialAuthorizer(options.credential, options.resource, platform, base), nil
}

// Evaluate asks the single-evaluation endpoint for a decision.
func (c *Client) Evaluate(ctx context.Context, request *EvaluateRequest) (*EvaluateResponse, error) {
	return c.evaluate(ctx, request, false)
}

// EvaluateMany asks the boxcarred endpoint for decisions.
func (c *Client) EvaluateMany(ctx context.Context, request *EvaluateRequest) (*EvaluateResponse, error) {
	return c.evaluate(ctx, request, true)
}

func (c *Client) evaluate(ctx context.Context, request *EvaluateRequest, many bool) (*EvaluateResponse, error) {
	if c == nil || c.transport == nil {
		return nil, fmt.Errorf("the Permguard client is not initialized")
	}
	if request == nil {
		return nil, fmt.Errorf("the Permguard evaluation request cannot be nil")
	}
	if err := checkValues(request); err != nil {
		return nil, err
	}
	ctx, cancel := withTimeout(ctx, c.timeout)
	defer cancel()
	return c.transport.evaluate(ctx, request, many)
}

// GetConfiguration returns the native PDP v1 discovery document.
func (c *Client) GetConfiguration(ctx context.Context) (*Configuration, error) {
	if c == nil || c.transport == nil {
		return nil, fmt.Errorf("the Permguard client is not initialized")
	}
	ctx, cancel := withTimeout(ctx, c.timeout)
	defer cancel()
	return c.transport.configuration(ctx)
}

// Close releases transport resources. It is safe to call more than once.
func (c *Client) Close() error {
	if c == nil || c.transport == nil {
		return nil
	}
	return c.transport.close()
}

// withTimeout bounds every call by the client's timeout; a context deadline that comes sooner
// still ends the call first (BUG-0310).
func withTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithTimeout(ctx, timeout)
}
