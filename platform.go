// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// The Platform Plane: where a client reads which Authority Plane its partition uses, its address
// and the issuer its tokens carry, at PERMGUARD_PLATFORM_ENDPOINT, once when it first needs a
// token and again every `platform.refresh`, 5 minutes. The client checks of the document what the
// specification asks a client, the same in every Permguard SDK: its version, 1, its org and
// partition, and the Authority Plane's `identifier`, of that org and partition, `url`, an https
// address, and `issuer`. Every other member, the Platform Plane's identifier, the Audit and
// Inventory Planes, the infrastructure's sources and the digest, is a Host's and is read past. A
// new address or issuer of the same Authority Plane applies at once; a document naming another
// Authority Plane is another installation and is never followed: the client keeps the one it
// holds and sends nothing toward the other. While the Platform Plane cannot be read, or answers a
// document refused, the one held serves.

// EnvPlatformEndpoint names the Platform Plane's address.
const EnvPlatformEndpoint = "PERMGUARD_PLATFORM_ENDPOINT"

const (
	platformPath      = "/.well-known/permguard-platform"
	platformRefresh   = 5 * time.Minute
	platformRetry     = 30 * time.Second
	platformMaxBytes  = 64 << 10
	platformVersion   = 1
	platformReadLimit = 10 * time.Second
)

// authorityPlane is the Authority Plane a document names: its identifier, of the document's org
// and partition, where tokens are asked, and the `iss` its tokens carry.
type authorityPlane struct {
	identifier PermguardID
	url        string
	issuer     string
}

type platformSource struct {
	endpoint *url.URL
	tls      tlsBase

	mu     sync.Mutex
	held   *authorityPlane
	readAt time.Time
	// reading serializes the reads, so a refresh never holds back a token held.
	reading sync.Mutex
}

// newPlatformSource is the Platform Plane at `endpoint`, an https address.
func newPlatformSource(endpoint string, tls tlsBase) (*platformSource, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, usage(fmt.Sprintf("the Platform Plane's endpoint is an https:// address with no path, query, "+
			"fragment or user: not %q", endpoint))
	}
	return &platformSource{endpoint: parsed, tls: tls.byDNSName()}, nil
}

// heldIssuer is the issuer of the document held, empty before the first.
func (p *platformSource) heldIssuer() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held == nil {
		return ""
	}
	return p.held.issuer
}

// authority is the Authority Plane the Platform Plane names: the document held while it is fresh,
// else read again, the one held serving while it cannot be.
func (p *platformSource) authority(ctx context.Context) (authorityPlane, error) {
	if held, fresh := p.fresh(); fresh {
		return held, nil
	}
	p.reading.Lock()
	defer p.reading.Unlock()
	if held, fresh := p.fresh(); fresh {
		return held, nil
	}
	read, err := p.read(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readAt = time.Now()
	switch {
	case err != nil && p.held == nil:
		return authorityPlane{}, err
	case err != nil:
		// The document held serves; the Platform Plane is read again sooner than a refresh.
		p.readAt = p.readAt.Add(platformRetry - platformRefresh)
	case p.held == nil || read.identifier.String() == p.held.identifier.String():
		p.held = read
	default:
		// Another Authority Plane is another installation: never followed, the one held stays.
	}
	return *p.held, nil
}

// fresh is the Authority Plane of the document held, and whether it is fresh.
func (p *platformSource) fresh() (authorityPlane, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.held == nil {
		return authorityPlane{}, false
	}
	return *p.held, time.Since(p.readAt) < platformRefresh
}

// read reads the document and checks it as a client does.
func (p *platformSource) read(ctx context.Context) (*authorityPlane, error) {
	ctx, cancel := context.WithTimeout(ctx, platformReadLimit)
	defer cancel()
	conn, err := dialWire(ctx, p.endpoint, p.tls, nil)
	if err != nil {
		return nil, clientFailure(ctx, platformPlaneNamed, err)
	}
	defer conn.close()
	request, err := newRequest(http.MethodGet, strings.TrimRight(p.endpoint.String(), "/")+platformPath, "", nil)
	if err != nil {
		return nil, usage(err.Error())
	}
	response, payload, err := conn.roundTrip(ctx, request)
	if err != nil {
		return nil, clientFailure(ctx, platformPlaneNamed, err)
	}
	unread := func(why string) error {
		return &Refusal{
			Class: ClassUnavailable, Code: CodeMalformedResponse,
			Message: fmt.Sprintf("the Platform Plane's document at %s could not be read: %s", p.endpoint, why),
		}
	}
	if response.StatusCode != http.StatusOK {
		return nil, unread(fmt.Sprintf("it answered %d", response.StatusCode))
	}
	authority, why := decodePlatform(payload)
	if why != "" {
		return nil, unread(why)
	}
	return authority, nil
}

// platformDocument is the document's members a client checks; every other is read past.
type platformDocument struct {
	Version   *int64  `json:"version"`
	Org       *string `json:"org"`
	Partition *string `json:"partition"`
	Authority *struct {
		Identifier *string `json:"identifier"`
		URL        *string `json:"url"`
		Issuer     *string `json:"issuer"`
	} `json:"authority"`
}

// decodePlatform reads a document as a client checks it: its version, 1, its org and partition,
// and the Authority Plane's `identifier`, an `authority-plane` of that org and partition, `url`,
// an https address, and `issuer`; a member it does not check is read past. It says why it is no
// document otherwise.
func decodePlatform(payload []byte) (*authorityPlane, string) {
	if len(payload) > platformMaxBytes {
		return nil, fmt.Sprintf("it takes more than %d bytes", platformMaxBytes)
	}
	// A member a reader does not know is ignored (`req1-iam-community.md` Version), as a later minor
	// version may add one.
	decoder := json.NewDecoder(bytes.NewReader(payload))
	var document platformDocument
	if err := decoder.Decode(&document); err != nil {
		return nil, fmt.Sprintf("it does not read: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, "it holds more than one JSON document"
	}
	if document.Version == nil || *document.Version != platformVersion {
		return nil, fmt.Sprintf("its version is not %d", platformVersion)
	}
	if document.Org == nil || *document.Org == "" || document.Partition == nil || *document.Partition == "" {
		return nil, "it names no org and partition"
	}
	if document.Authority == nil {
		return nil, "it names no Authority Plane"
	}
	named := ""
	if document.Authority.Identifier != nil {
		named = *document.Authority.Identifier
	}
	identifier, err := ParsePermguardID(named)
	if err != nil || identifier.Kind() != KindAuthorityPlane || !identifier.Name().IsZero() ||
		identifier.Org() != *document.Org || identifier.Partition() != *document.Partition {
		return nil, fmt.Sprintf("the Authority Plane's `identifier` `%s` is no `%s` of %s/%s", named,
			KindAuthorityPlane, *document.Org, *document.Partition)
	}
	address := ""
	if document.Authority.URL != nil {
		address = *document.Authority.URL
	}
	parsed, err := url.Parse(address)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
		return nil, fmt.Sprintf("the Authority Plane's `url` `%s` is no https address", address)
	}
	if document.Authority.Issuer == nil || *document.Authority.Issuer == "" {
		return nil, "it names no issuer of the Authority Plane"
	}
	return &authorityPlane{identifier: identifier, url: address, issuer: *document.Authority.Issuer}, ""
}
