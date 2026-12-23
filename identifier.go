// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"fmt"
	"regexp"
	"strings"
)

// Workload identifiers, their prefixes and the references below a Plane, in their one canonical
// form: `permguard://{org}/{partition}/{region}/{kind}[/{name}]`. Any other spelling is refused,
// never normalised, with the code `invalid_argument`. The parsers read the shared vectors of the
// Permguard contracts (`contracts/vectors/identifiers.json`) as the server's do.

// Kind is what a workload is: always the fourth segment of its identifier.
type Kind string

// The kinds of workload, each named as its naming rule says.
const (
	KindPlatformPlane  Kind = "platform-plane"
	KindAuthorityPlane Kind = "authority-plane"
	KindAuditPlane     Kind = "audit-plane"
	KindInventoryPlane Kind = "inventory-plane"
	KindControlPlane   Kind = "control-plane"
	KindDataPlane      Kind = "data-plane"
	KindHost           Kind = "host"
	KindApplication    Kind = "application"
	KindTenantPlane    Kind = "tenant-plane"
	// KindInfrastructureHost is an unfederated Host: named by its host_id, as a Host is, and
	// admitted nowhere a Host is.
	KindInfrastructureHost Kind = "infrastructure-host"
)

// The tenants Community holds; any other is a UUID.
const (
	TenantAdministration = "administration"
	TenantApplication    = "application"
)

// The principals of a tenant, under the Authority Plane: a person, or a tenant's automation that no
// person runs.
const (
	PrincipalIdentity = "identity"
	PrincipalWorkload = "workload"
)

const (
	identifierScheme   = "permguard://"
	identifierMaxBytes = 2048
)

// naming says whether a kind takes a name: always, never, or only as a successor.
type naming int

const (
	namedAlways naming = iota
	namedNever
	namedSuccessor
)

var kinds = map[Kind]naming{
	KindPlatformPlane:  namedNever,
	KindAuthorityPlane: namedNever,
	KindAuditPlane:     namedSuccessor,
	KindInventoryPlane: namedSuccessor,
	KindControlPlane:   namedAlways,
	KindDataPlane:      namedAlways,
	KindHost:           namedAlways,
	KindApplication:    namedAlways,
	KindTenantPlane:    namedNever,
	// An unfederated Host.
	KindInfrastructureHost: namedAlways,
}

// isHostKind says whether a kind is a Host's, federated or not: its name is its host_id, a UUID.
func isHostKind(kind Kind) bool {
	return kind == KindHost || kind == KindInfrastructureHost
}

var (
	uuidPattern        = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	segmentPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	labelPattern       = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	catalogNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,61}[a-z0-9]$`)
	refSegmentPattern  = regexp.MustCompile(`^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$`)
	allDigits          = regexp.MustCompile(`^[0-9]+$`)
)

// Identifier names one workload: a Plane, a Host, an application or a principal.
type Identifier struct {
	org       string
	partition string
	region    string
	kind      Kind
	tenant    string
	principal string
	name      string
}

// Org is the trust domain.
func (i Identifier) Org() string { return i.org }

// Partition is `global`, or a UUID for a dedicated partition.
func (i Identifier) Partition() string { return i.partition }

// Region is where the workload was created.
func (i Identifier) Region() string { return i.region }

// Kind is what the workload is.
func (i Identifier) Kind() Kind { return i.kind }

// Tenant is the tenant of a principal or of a tenant's application; empty for any other workload.
func (i Identifier) Tenant() string { return i.tenant }

// Principal is `identity` or `workload` under the Authority Plane; empty otherwise.
func (i Identifier) Principal() string { return i.principal }

// Name is the workload's name; empty for a kind one per partition.
func (i Identifier) Name() string { return i.name }

// String writes the identifier in its canonical form.
func (i Identifier) String() string {
	if i.kind == "" {
		return ""
	}
	return identifierScheme + i.org + "/" + i.partition + "/" + strings.Join(i.path(), "/")
}

// path is the identifier's segments after its partition.
func (i Identifier) path() []string {
	path := []string{i.region, string(i.kind)}
	if i.tenant != "" {
		path = append(path, "tenants", i.tenant)
	}
	if i.principal != "" {
		path = append(path, i.principal)
	}
	if i.name != "" {
		path = append(path, i.name)
	}
	return path
}

// ParseIdentifier reads an identifier in its canonical form, refusing any other spelling.
func ParseIdentifier(text string) (Identifier, error) {
	org, path, err := identifierFront(text)
	if err != nil {
		return Identifier{}, err
	}
	if path == nil || strings.HasSuffix(*path, "/") {
		return Identifier{}, invalidIdentifier(text, "an identifier has a path and no trailing `/`")
	}
	return identifierOf(text, org, strings.Split(*path, "/"))
}

// Prefix covers identifiers segment by segment: `…/data-plane/` covers every Data Plane, never
// part of a name.
type Prefix struct {
	org       string
	partition string
	segments  []string
}

// Org is the trust domain.
func (p Prefix) Org() string { return p.org }

// Partition is the partition the prefix reaches.
func (p Prefix) Partition() string { return p.partition }

// Segments are the prefix's segments after its partition.
func (p Prefix) Segments() []string { return append([]string(nil), p.segments...) }

// String writes the prefix in its canonical form, ending with `/`.
func (p Prefix) String() string {
	if p.org == "" {
		return ""
	}
	text := identifierScheme + p.org + "/" + p.partition + "/"
	for _, segment := range p.segments {
		text += segment + "/"
	}
	return text
}

// Covers says whether the prefix covers the identifier, compared segment by segment.
func (p Prefix) Covers(identifier Identifier) bool {
	if p.org != identifier.org || p.partition != identifier.partition {
		return false
	}
	path := identifier.path()
	if len(path) <= len(p.segments) {
		return false
	}
	for index, segment := range p.segments {
		if path[index] != segment {
			return false
		}
	}
	return true
}

// ParsePrefix reads a prefix: whole segments ending with `/`, reaching at least the partition.
func ParsePrefix(text string) (Prefix, error) {
	org, path, err := identifierFront(text)
	if err != nil {
		return Prefix{}, err
	}
	if path == nil || !strings.HasSuffix(*path, "/") || *path == "/" {
		return Prefix{}, invalidIdentifier(text, "a prefix reaches at least the partition and ends with `/`")
	}
	segments := strings.Split(strings.TrimSuffix(*path, "/"), "/")
	for index, segment := range segments {
		if segment == "" {
			return Prefix{}, invalidIdentifier(text, "a prefix has no empty segment")
		}
		if index > 0 && !segmentPattern.MatchString(segment) {
			return Prefix{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a segment", segment))
		}
	}
	if !isPartition(segments[0]) {
		return Prefix{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a partition", segments[0]))
	}
	if len(segments) >= 3 {
		if err := checkPrefixTail(text, Kind(segments[2]), segments[3:]); err != nil {
			return Prefix{}, err
		}
	}
	return Prefix{org: org, partition: segments[0], segments: segments[1:]}, nil
}

// checkPrefixTail refuses a prefix that no identifier of its kind could extend.
func checkPrefixTail(text string, kind Kind, tail []string) error {
	if _, known := kinds[kind]; !known {
		return invalidIdentifier(text, fmt.Sprintf("`%s` is not a kind", kind))
	}
	if kind == KindPlatformPlane || kind == KindTenantPlane {
		return invalidIdentifier(text, fmt.Sprintf("a `%s` is one identifier, never a prefix of others", kind))
	}
	if len(tail) == 0 {
		return nil
	}
	if (kind != KindApplication && kind != KindAuthorityPlane) || tail[0] != "tenants" {
		return invalidIdentifier(text, "only a tenant's principals or applications are named below a kind")
	}
	if len(tail) == 1 {
		return nil
	}
	if !isTenant(tail[1]) {
		return invalidIdentifier(text, fmt.Sprintf("`%s` is not a tenant", tail[1]))
	}
	if kind == KindApplication {
		if len(tail) != 2 || tail[1] == TenantAdministration {
			return invalidIdentifier(text, "a tenant's applications are `application/tenants/{tenant}/`, never under `administration`")
		}
		return nil
	}
	if len(tail) == 2 || (len(tail) == 3 && (tail[2] == PrincipalIdentity || tail[2] == PrincipalWorkload)) {
		return nil
	}
	return invalidIdentifier(text, "a tenant's principals are `identity` or `workload`")
}

// Reference names what a Plane holds: its identifier, then a tenant, then, under a Control or
// Data Plane, the resource profile `native` and a zone, and under a Control Plane a ledger and
// an optional ref. A reference is no identifier, and is refused wherever one is expected.
type Reference struct {
	plane  Identifier
	tenant string
	zone   string
	ledger string
	ref    string
}

// Plane is the identifier of the Plane that holds what the reference names: a token's `resource`.
func (r Reference) Plane() Identifier { return r.plane }

// Tenant is the tenant the zone belongs to.
func (r Reference) Tenant() string { return r.tenant }

// Zone is the zone, by name or id; empty when the reference names only a tenant.
func (r Reference) Zone() string { return r.zone }

// Ledger is the ledger, by name or id, under a Control Plane's zone; empty when none.
func (r Reference) Ledger() string { return r.ledger }

// Ref is the ledger's ref; empty when none.
func (r Reference) Ref() string { return r.ref }

// String writes the reference in its canonical form, the resource profile `native` before a zone.
func (r Reference) String() string {
	if r.plane.kind == "" {
		return ""
	}
	text := r.plane.String() + "/tenants/" + r.tenant
	if r.zone != "" {
		text += "/profile/native/zones/" + r.zone
	}
	if r.ledger != "" {
		text += "/ledgers/" + r.ledger
	}
	if r.ref != "" {
		text += "@" + r.ref
	}
	return text
}

// NewReference writes the reference to a tenant of `plane`, its zone and the zone's ledger and
// ref when given, in the native form, refusing what the canonical form refuses.
func NewReference(plane Identifier, tenant, zone, ledger, ref string) (Reference, error) {
	return ParseReference(Reference{plane: plane, tenant: tenant, zone: zone, ledger: ledger, ref: ref}.String())
}

// ParseReference reads a reference in its canonical form: a profile other than `native`, or none
// where a zone follows, is refused, never read as `native`.
func ParseReference(text string) (Reference, error) {
	org, rest, err := identifierFront(text)
	if err != nil {
		return Reference{}, err
	}
	if rest == nil {
		return Reference{}, invalidIdentifier(text, "a reference names a Plane and a tenant")
	}
	path, ref, hasRef := strings.Cut(*rest, "@")
	if strings.HasSuffix(path, "/") {
		return Reference{}, invalidIdentifier(text, "a reference has no trailing `/`")
	}
	segments := strings.Split(path, "/")
	if len(segments) < 3 {
		return Reference{}, invalidIdentifier(text, "a reference names a Plane and a tenant")
	}
	kind := Kind(segments[2])
	named := 0
	switch kind {
	case KindControlPlane, KindDataPlane:
		named = 1
	case KindAuthorityPlane:
	case KindAuditPlane, KindInventoryPlane:
		if len(segments) > 3 && segments[3] != "tenants" {
			named = 1
		}
	default:
		return Reference{}, invalidIdentifier(text, fmt.Sprintf("a `%s` holds nothing a reference names", kind))
	}
	if len(segments) < 3+named {
		return Reference{}, invalidIdentifier(text, "a reference names its Plane")
	}
	plane, err := identifierOf(text, org, segments[:3+named])
	if err != nil {
		return Reference{}, err
	}
	below := segments[3+named:]
	if len(below) < 2 || below[0] != "tenants" || !isTenant(below[1]) {
		return Reference{}, invalidIdentifier(text, "a reference names a tenant after its Plane: `tenants/{tenant}`")
	}
	reference := Reference{plane: plane, tenant: below[1]}
	if after := below[2:]; len(after) > 0 {
		if (kind != KindControlPlane && kind != KindDataPlane) || len(after) < 2 ||
			after[0] != "profile" || after[1] != "native" || (len(after) != 4 && len(after) != 6) || after[2] != "zones" {
			return Reference{}, invalidIdentifier(text,
				"a zone is named only under a Control or Data Plane, after the resource profile: `profile/native/zones/{zone}`")
		}
		if !isCatalogName(after[3]) {
			return Reference{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a zone's name or id", after[3]))
		}
		reference.zone = after[3]
		if len(after) == 6 {
			if kind != KindControlPlane || after[4] != "ledgers" {
				return Reference{}, invalidIdentifier(text, "a ledger is named only under a Control Plane's zone: `ledgers/{ledger}`")
			}
			if !isCatalogName(after[5]) {
				return Reference{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a ledger's name or id", after[5]))
			}
			reference.ledger = after[5]
		}
	}
	if hasRef {
		if reference.ledger == "" || ref == "" || len(ref) > 255 {
			return Reference{}, invalidIdentifier(text, "a ref follows a ledger, 1 to 255 characters")
		}
		for _, segment := range strings.Split(ref, "/") {
			if !refSegmentPattern.MatchString(segment) {
				return Reference{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a ref", ref))
			}
		}
		reference.ref = ref
	}
	return reference, nil
}

// identifierFront reads what every form shares: the bound, the scheme, the org, and the path after
// it, nil when there is none.
func identifierFront(text string) (string, *string, error) {
	if len(text) > identifierMaxBytes {
		return "", nil, invalidIdentifier(text, fmt.Sprintf("an identifier takes at most %d bytes", identifierMaxBytes))
	}
	rest, ok := strings.CutPrefix(text, identifierScheme)
	if !ok {
		return "", nil, invalidIdentifier(text, "an identifier starts with `permguard://`, in lower case")
	}
	if strings.ContainsAny(rest, "%*?#") {
		return "", nil, invalidIdentifier(text, "an identifier holds no `%`, `*`, query or fragment")
	}
	org, path, slash := strings.Cut(rest, "/")
	if !isOrg(org) {
		return "", nil, invalidIdentifier(text, fmt.Sprintf("`%s` is not a DNS name in lower case, without a port", org))
	}
	if !slash {
		return org, nil, nil
	}
	return org, &path, nil
}

// identifierOf reads an identifier's segments after its org.
func identifierOf(text, org string, segments []string) (Identifier, error) {
	if len(segments) < 3 {
		return Identifier{}, invalidIdentifier(text, "an identifier names a partition, a region and a kind")
	}
	for _, segment := range segments {
		if segment == "" {
			return Identifier{}, invalidIdentifier(text, "an identifier has no empty segment")
		}
	}
	partition, region, kind, tail := segments[0], segments[1], Kind(segments[2]), segments[3:]
	if !isPartition(partition) {
		return Identifier{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a partition: `global` or a UUID", partition))
	}
	if !segmentPattern.MatchString(region) {
		return Identifier{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a region", region))
	}
	naming, known := kinds[kind]
	if !known {
		return Identifier{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a kind", kind))
	}
	identifier := Identifier{org: org, partition: partition, region: region, kind: kind}
	switch {
	case kind == KindAuthorityPlane && len(tail) == 4:
		if tail[0] != "tenants" || !isTenant(tail[1]) ||
			(tail[2] != PrincipalIdentity && tail[2] != PrincipalWorkload) || !isName(tail[3]) {
			return Identifier{}, invalidIdentifier(text,
				"a principal is `authority-plane/tenants/{tenant}/identity/{name}` or `…/workload/{name}`")
		}
		identifier.tenant, identifier.principal, identifier.name = tail[1], tail[2], tail[3]
	case kind == KindApplication && len(tail) == 3:
		if tail[0] != "tenants" || !isTenant(tail[1]) || tail[1] == TenantAdministration || !isName(tail[2]) {
			return Identifier{}, invalidIdentifier(text,
				"a tenant's application is `application/tenants/{tenant}/{name}`, never under `administration`")
		}
		identifier.tenant, identifier.name = tail[1], tail[2]
	case len(tail) == 0:
		if naming == namedAlways {
			return Identifier{}, invalidIdentifier(text, fmt.Sprintf("a `%s` always has a name", kind))
		}
	default:
		if len(tail) != 1 || naming == namedNever {
			return Identifier{}, invalidIdentifier(text, fmt.Sprintf("a `%s` takes no name", kind))
		}
		if !isName(tail[0]) || (isHostKind(kind) && !uuidPattern.MatchString(tail[0])) {
			return Identifier{}, invalidIdentifier(text, fmt.Sprintf("`%s` is not a name of a `%s`", tail[0], kind))
		}
		identifier.name = tail[0]
	}
	return identifier, nil
}

func isOrg(text string) bool {
	labels := strings.Split(text, ".")
	if len(text) > 253 || allDigits.MatchString(labels[len(labels)-1]) {
		return false
	}
	for _, label := range labels {
		if !labelPattern.MatchString(label) {
			return false
		}
	}
	return true
}

func isPartition(text string) bool { return text == "global" || uuidPattern.MatchString(text) }

func isTenant(text string) bool {
	return text == TenantAdministration || text == TenantApplication || uuidPattern.MatchString(text)
}

func isName(text string) bool { return text != "tenants" && segmentPattern.MatchString(text) }

// isCatalogName is a zone's or a ledger's name, as the catalog accepts it, or its id.
func isCatalogName(text string) bool {
	return uuidPattern.MatchString(text) || catalogNamePattern.MatchString(text)
}

func invalidIdentifier(text, why string) error {
	return &Refusal{Class: ClassValidation, Code: CodeInvalidArgument, Message: refused(text, why)}
}

// refused is why `text` is refused, the text cut to 256 bytes so a refusal never echoes a large
// input whole.
func refused(text, why string) string {
	if len(text) > 256 {
		text = text[:256] + "…"
	}
	return fmt.Sprintf("`%s` is refused: %s", text, why)
}
