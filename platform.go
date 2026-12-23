// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf16"
)

// The Platform Plane: where a client reads which Authority Plane its partition uses, its address
// and the issuer its tokens carry, at PERMGUARD_PLATFORM_ENDPOINT, once when it first needs a
// token and again every `platform.refresh`, 5 minutes. A new address or issuer of the same
// Authority Plane applies at once; a document naming another Authority Plane, or published by
// another Platform Plane, is another installation and is never followed: the client keeps the one
// it holds. While the Platform Plane cannot be read, the document held serves.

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

// authorityPlane is the Authority Plane a document names.
type authorityPlane struct {
	identifier Identifier
	url        string
	issuer     string
}

type platformSource struct {
	endpoint *url.URL
	tls      tlsBase

	mu       sync.Mutex
	platform Identifier
	held     *authorityPlane
	readAt   time.Time
	// reading serializes the reads, so a refresh never holds back a token held.
	reading sync.Mutex
}

// newPlatformSource is the Platform Plane at `endpoint`, an https address.
func newPlatformSource(endpoint string, tls tlsBase) (*platformSource, error) {
	parsed, err := url.Parse(endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil ||
		(parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
		return nil, usage(fmt.Sprintf("the Platform Plane is reached at an https address without a path, not `%s` (%s)",
			endpoint, EnvPlatformEndpoint))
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
	platform, read, err := p.read(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	p.readAt = time.Now()
	switch {
	case err != nil && p.held == nil:
		return authorityPlane{}, err
	case err != nil:
		// The document held serves; the Platform Plane is read again sooner than a refresh.
		p.readAt = p.readAt.Add(platformRetry - platformRefresh)
	case p.held == nil:
		p.platform, p.held = platform, read
	case platform.String() == p.platform.String() && read.identifier.String() == p.held.identifier.String():
		p.held = read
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

// read reads the document and checks it whole.
func (p *platformSource) read(ctx context.Context) (Identifier, *authorityPlane, error) {
	ctx, cancel := context.WithTimeout(ctx, platformReadLimit)
	defer cancel()
	conn, err := dialWire(ctx, p.endpoint, p.tls, nil)
	if err != nil {
		return Identifier{}, nil, clientFailure(ctx, platformPlaneNamed, err)
	}
	defer conn.close()
	request, err := newRequest(http.MethodGet, strings.TrimRight(p.endpoint.String(), "/")+platformPath, "", nil)
	if err != nil {
		return Identifier{}, nil, usage(err.Error())
	}
	response, payload, err := conn.roundTrip(ctx, request)
	if err != nil {
		return Identifier{}, nil, clientFailure(ctx, platformPlaneNamed, err)
	}
	unread := func(why string) error {
		return &Refusal{
			Class: ClassUnavailable, Code: CodeMalformedResponse,
			Message: fmt.Sprintf("the Platform Plane's document at %s could not be read: %s", p.endpoint, why),
		}
	}
	if response.StatusCode != http.StatusOK {
		return Identifier{}, nil, unread(fmt.Sprintf("it answered %d", response.StatusCode))
	}
	platform, authority, why := decodePlatform(payload)
	if why != "" {
		return Identifier{}, nil, unread(why)
	}
	return platform, authority, nil
}

// platformDocument is the document's members, exactly those of the contract.
type platformDocument struct {
	Version        int64                  `json:"version"`
	Platform       string                 `json:"platform"`
	Org            string                 `json:"org"`
	Partition      string                 `json:"partition"`
	Infrastructure platformInfrastructure `json:"infrastructure"`
	Authority      platformAuthority      `json:"authority"`
	Audit          platformSharedPlane    `json:"audit"`
	Inventory      platformSharedPlane    `json:"inventory"`
	Digest         string                 `json:"digest"`
}

// platformInfrastructure is the Identity Sources that prove the partition's Hosts and Planes
// (`platformPlane.infrastructure.sources`): checked as the contract says, read for nothing else.
type platformInfrastructure struct {
	Sources []platformInfrastructureSource `json:"sources"`
}

type platformInfrastructureSource struct {
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type platformAuthority struct {
	Identifier string `json:"identifier"`
	URL        string `json:"url"`
	Issuer     string `json:"issuer"`
}

type platformSharedPlane struct {
	Identifier string            `json:"identifier"`
	Peer       string            `json:"peer"`
	URL        string            `json:"url"`
	History    []platformHistory `json:"history"`
}

type platformHistory struct {
	Identifier string `json:"identifier"`
	URL        string `json:"url"`
}

// decodePlatform reads a document: its members exactly those of the contract, every identifier in
// its canonical form and of its kind, every Plane of the publisher's org and partition, every
// address https, and its digest the one its content gives. It says why it is no document otherwise.
func decodePlatform(payload []byte) (Identifier, *authorityPlane, string) {
	if len(payload) > platformMaxBytes {
		return Identifier{}, nil, fmt.Sprintf("it takes more than %d bytes", platformMaxBytes)
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var document platformDocument
	if err := decoder.Decode(&document); err != nil {
		return Identifier{}, nil, fmt.Sprintf("it does not read: %v", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return Identifier{}, nil, "it holds more than one JSON document"
	}
	if document.Version != platformVersion {
		return Identifier{}, nil, fmt.Sprintf("its version is %d, not %d", document.Version, platformVersion)
	}
	platform, err := ParseIdentifier(document.Platform)
	if err != nil || platform.Kind() != KindPlatformPlane {
		return Identifier{}, nil, fmt.Sprintf("`platform` is no `platform-plane`: `%s`", document.Platform)
	}
	if document.Org != platform.Org() || document.Partition != platform.Partition() {
		return Identifier{}, nil, "its org and partition are not those of the Platform Plane that publishes it"
	}
	if why := checkInfrastructure(document.Infrastructure); why != "" {
		return Identifier{}, nil, why
	}
	named := []struct {
		field, text string
		kind        Kind
	}{
		{"authority.identifier", document.Authority.Identifier, KindAuthorityPlane},
		{"audit.identifier", document.Audit.Identifier, KindAuditPlane},
		{"inventory.identifier", document.Inventory.Identifier, KindInventoryPlane},
	}
	for _, history := range document.Audit.History {
		named = append(named, struct {
			field, text string
			kind        Kind
		}{"audit.history", history.Identifier, KindAuditPlane})
	}
	for _, history := range document.Inventory.History {
		named = append(named, struct {
			field, text string
			kind        Kind
		}{"inventory.history", history.Identifier, KindInventoryPlane})
	}
	var authority Identifier
	for index, plane := range named {
		identifier, err := ParseIdentifier(plane.text)
		if err != nil || identifier.Kind() != plane.kind || identifier.Org() != platform.Org() ||
			identifier.Partition() != platform.Partition() {
			return Identifier{}, nil, fmt.Sprintf("`%s` is no `%s` of its partition: `%s`", plane.field, plane.kind, plane.text)
		}
		if index == 0 {
			authority = identifier
		}
	}
	addresses := []string{
		document.Authority.URL, document.Audit.Peer, document.Audit.URL,
		document.Inventory.Peer, document.Inventory.URL,
	}
	for _, history := range append(document.Audit.History, document.Inventory.History...) {
		addresses = append(addresses, history.URL)
	}
	for _, address := range addresses {
		parsed, err := url.Parse(address)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" {
			return Identifier{}, nil, fmt.Sprintf("`%s` is no https address", address)
		}
	}
	if document.Authority.Issuer == "" {
		return Identifier{}, nil, "it names no issuer of the Authority Plane"
	}
	digest, err := platformDigest(payload)
	if err != nil {
		return Identifier{}, nil, err.Error()
	}
	if digest != document.Digest {
		return Identifier{}, nil, fmt.Sprintf("its digest `%s` is not the one its content gives, `%s`", document.Digest, digest)
	}
	return platform, &authorityPlane{identifier: authority, url: document.Authority.URL, issuer: document.Authority.Issuer}, ""
}

// checkInfrastructure says why the infrastructure's sources are not the contract's: one or more,
// each named once, of kind `x509` or `spiffe`; nothing when they are.
func checkInfrastructure(infrastructure platformInfrastructure) string {
	if len(infrastructure.Sources) == 0 {
		return "`infrastructure.sources` names no Identity Source"
	}
	named := map[string]bool{}
	for _, source := range infrastructure.Sources {
		if source.Name == "" || named[source.Name] {
			return fmt.Sprintf("`infrastructure.sources` names `%s` empty or twice", source.Name)
		}
		named[source.Name] = true
		if source.Kind != "x509" && source.Kind != "spiffe" {
			return fmt.Sprintf("`infrastructure.sources` gives `%s` the kind `%s`: `x509` or `spiffe`", source.Name, source.Kind)
		}
	}
	return ""
}

// platformDigest is `sha256:` and the hex SHA-256 of the document without its digest, in its
// RFC 8785 form.
func platformDigest(payload []byte) (string, error) {
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.UseNumber()
	var document map[string]any
	if err := decoder.Decode(&document); err != nil {
		return "", err
	}
	delete(document, "digest")
	var canonical bytes.Buffer
	if err := writeCanonical(&canonical, document); err != nil {
		return "", err
	}
	sum := sha256.Sum256(canonical.Bytes())
	return "sha256:" + hex.EncodeToString(sum[:]), nil
}

// writeCanonical writes `value` in its RFC 8785 form: members sorted by their UTF-16 code units,
// no space, strings escaped as ECMAScript does. The document holds integers only.
func writeCanonical(out *bytes.Buffer, value any) error {
	switch held := value.(type) {
	case nil:
		out.WriteString("null")
	case bool:
		if held {
			out.WriteString("true")
		} else {
			out.WriteString("false")
		}
	case json.Number:
		integer, err := held.Int64()
		if err != nil || integer > 1<<53 || integer < -(1<<53) {
			return fmt.Errorf("`%s` is not an integer the document holds", held)
		}
		fmt.Fprintf(out, "%d", integer)
	case string:
		writeCanonicalString(out, held)
	case []any:
		out.WriteByte('[')
		for index, item := range held {
			if index > 0 {
				out.WriteByte(',')
			}
			if err := writeCanonical(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		names := make([]string, 0, len(held))
		for name := range held {
			names = append(names, name)
		}
		sort.Slice(names, func(left, right int) bool {
			return lessUTF16(names[left], names[right])
		})
		out.WriteByte('{')
		for index, name := range names {
			if index > 0 {
				out.WriteByte(',')
			}
			writeCanonicalString(out, name)
			out.WriteByte(':')
			if err := writeCanonical(out, held[name]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return fmt.Errorf("a value of type %T", value)
	}
	return nil
}

func writeCanonicalString(out *bytes.Buffer, text string) {
	out.WriteByte('"')
	for _, character := range text {
		switch character {
		case '"':
			out.WriteString(`\"`)
		case '\\':
			out.WriteString(`\\`)
		case '\b':
			out.WriteString(`\b`)
		case '\f':
			out.WriteString(`\f`)
		case '\n':
			out.WriteString(`\n`)
		case '\r':
			out.WriteString(`\r`)
		case '\t':
			out.WriteString(`\t`)
		default:
			if character < 0x20 {
				fmt.Fprintf(out, `\u%04x`, character)
			} else {
				out.WriteRune(character)
			}
		}
	}
	out.WriteByte('"')
}

func lessUTF16(left, right string) bool {
	a, b := utf16.Encode([]rune(left)), utf16.Encode([]rune(right))
	for index := 0; index < len(a) && index < len(b); index++ {
		if a[index] != b[index] {
			return a[index] < b[index]
		}
	}
	return len(a) < len(b)
}
