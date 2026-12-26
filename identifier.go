// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import "strings"

// Permguard IDs, their prefixes and the references below a Plane, in their one canonical form, as
// Permguard's crate `permguard-id` reads them:
//
//	permguard://{org}/{partition}/{region}/{tenant}/{kind}                      a singleton
//	permguard://{org}/{partition}/{region}/{tenant}/{kind}/{name}               an instance
//	permguard://{org}/{partition}/{region}/{tenant}/identity-pool/{pool}/{object-kind}/{id}
//
// Every position is fixed: the tenant is always the fourth segment, `platform` or an Account ID,
// the kind the fifth, and an object kind the seventh, only under `identity-pool/{pool}`. Any other
// spelling is refused, never normalised, with a ParseError whose Reason is the token of the shared
// vectors (`contracts/vectors/identifiers.json`); every accepted text writes back unchanged. The
// whole grammar is read, Enterprise's kinds and object kinds included.

const (
	identifierScheme   = "permguard://"
	spiffeScheme       = "spiffe://"
	identifierMaxBytes = 2048
	// tenantsSegment opens what a Plane holds of a tenant: never a name.
	tenantsSegment = "tenants"
	// kindBefore is the kind of the form before Permguard IDs that is no kind any more.
	kindBefore = "application"
)

// PermguardID is a Permguard ID: a Plane, a Host, an identity pool, or an identity, a workload, an
// application, an Identity Source or another object of a pool. It is read by ParsePermguardID or
// made by a constructor that checks what the parser checks, and keeps its canonical text.
type PermguardID struct {
	text       string
	scope      Scope
	tenant     Tenant
	kind       Kind
	name       Name
	objectKind ObjectKind
	objectID   Name
}

// Scope is `{org}/{partition}/{region}`: where the resource was created.
func (i PermguardID) Scope() Scope { return i.scope }

// Org is the trust domain.
func (i PermguardID) Org() string { return i.scope.org }

// Partition is `global`, or a UUID for a dedicated partition.
func (i PermguardID) Partition() string { return i.scope.partition }

// Region is where the resource was created.
func (i PermguardID) Region() string { return i.scope.region }

// Tenant is who the resource is of: always present, the fourth segment.
func (i PermguardID) Tenant() Tenant { return i.tenant }

// Kind is what the resource is.
func (i PermguardID) Kind() Kind { return i.kind }

// Name is the sixth segment: an instance's name, or the pool of an `identity-pool`; empty for a
// singleton.
func (i PermguardID) Name() Name { return i.name }

// Pool is the pool, only under `identity-pool`; empty otherwise.
func (i PermguardID) Pool() Name {
	if i.kind != KindIdentityPool {
		return Name{}
	}
	return i.name
}

// ObjectKind is the object kind, only below `identity-pool/{pool}`; empty otherwise.
func (i PermguardID) ObjectKind() ObjectKind { return i.objectKind }

// ObjectID is the object's id, only below `identity-pool/{pool}`; empty otherwise.
func (i PermguardID) ObjectID() Name { return i.objectID }

// Parent is the identifier this one lies below: a pool object's pool. A Plane, a Host and a pool
// lie below none, and answer false.
func (i PermguardID) Parent() (PermguardID, bool) {
	if i.objectKind.IsZero() {
		return PermguardID{}, false
	}
	return writeIdentifier(i.scope, i.tenant, KindIdentityPool, i.name, ObjectKind{}, Name{}), true
}

// String writes the identifier in its canonical form.
func (i PermguardID) String() string { return i.text }

// SPIFFEID is the SPIFFE ID of the identifier: its path under the trust domain `{org}`.
func (i PermguardID) SPIFFEID() string {
	if i.text == "" {
		return ""
	}
	return spiffeScheme + strings.TrimPrefix(i.text, identifierScheme)
}

// ParsePermguardID reads a Permguard ID in its canonical form, refusing every other spelling.
func ParsePermguardID(text string) (PermguardID, error) {
	identifier, reason := readIdentifier(text)
	if reason != "" {
		return PermguardID{}, parseError(ExpectedIdentifier, text, reason)
	}
	return identifier, nil
}

// readIdentifier reads a Permguard ID, or says why `text` is none.
func readIdentifier(text string) (PermguardID, ParseReason) {
	org, path, reason := splitText(text)
	if reason != "" {
		return PermguardID{}, reason
	}
	if path == nil {
		return PermguardID{}, ReasonShape
	}
	if strings.HasSuffix(*path, "/") {
		return PermguardID{}, ReasonTrailingSlash
	}
	segments, reason := splitSegments(*path)
	if reason != "" {
		return PermguardID{}, reason
	}
	return identifierOf(org, segments)
}

// ParseSPIFFEID reads the SPIFFE ID of a Permguard ID, `spiffe://{org}/{partition}/{region}/{tenant}/…`.
// Any other SPIFFE ID is refused: it maps to a Permguard ID only through an Identity Source's rules.
func ParseSPIFFEID(text string) (PermguardID, error) {
	if len(text) > identifierMaxBytes {
		return PermguardID{}, parseError(ExpectedSPIFFEID, text, ReasonTooLong)
	}
	rest, ok := strings.CutPrefix(text, spiffeScheme)
	if !ok {
		return PermguardID{}, parseError(ExpectedSPIFFEID, text, ReasonSPIFFEScheme)
	}
	identifier, reason := readIdentifier(identifierScheme + rest)
	if reason != "" {
		return PermguardID{}, parseError(ExpectedSPIFFEID, text, reason)
	}
	return identifier, nil
}

// NewSingleton is the Platform, Authority or Tenant Plane of `scope`, the tenant `platform`'s,
// refused for a kind that is an instance.
func NewSingleton(scope Scope, kind Kind) (PermguardID, error) {
	return construct(scope, TenantPlatform, kind, Name{}, ObjectKind{}, Name{}, "")
}

// NewInstance is a Control, Data, Audit or Inventory Plane, a Host or an identity pool of `tenant`,
// named `name`; refused for a singleton, for a kind only `platform` has under an Account ID, and
// for a Host's name that is not a UUID v7.
func NewInstance(scope Scope, tenant Tenant, kind Kind, name Name) (PermguardID, error) {
	missing := ReasonNameRequired
	if kind == KindIdentityPool {
		missing = ReasonPoolRequired
	}
	return construct(scope, tenant, kind, name, ObjectKind{}, Name{}, missing)
}

// NewIdentityPool is the identity pool `pool` of `tenant`: every tenant has pools.
func NewIdentityPool(scope Scope, tenant Tenant, pool Name) (PermguardID, error) {
	return construct(scope, tenant, KindIdentityPool, pool, ObjectKind{}, Name{}, ReasonPoolRequired)
}

// NewPoolObject is the object `id` of kind `objectKind` in the pool `pool` of `tenant`. Every pool
// holds every object kind of the grammar; which kinds a product serves is the product's.
func NewPoolObject(scope Scope, tenant Tenant, pool Name, objectKind ObjectKind, id Name) (PermguardID, error) {
	if objectKind.IsZero() || id.IsZero() {
		reason := ReasonObjectKind
		if !objectKind.IsZero() {
			reason = ReasonObjectIDRequired
		}
		text := writeIdentifier(scope, tenant, KindIdentityPool, pool, objectKind, id).text
		return PermguardID{}, parseError(ExpectedIdentifier, text, reason)
	}
	return construct(scope, tenant, KindIdentityPool, pool, objectKind, id, ReasonPoolRequired)
}

// construct refuses a part left at its zero value, which every typed part can be, for the reason
// the parser gives the part's absence (`missing` for the name), then runs the parser on the text
// the parts write: every other part was read by its own parser, so the rules of the grammar over
// them are what is left to check.
func construct(scope Scope, tenant Tenant, kind Kind, name Name, objectKind ObjectKind, id Name, missing ParseReason) (PermguardID, error) {
	text := writeIdentifier(scope, tenant, kind, name, objectKind, id).text
	reason := ParseReason("")
	switch {
	case scope.org == "":
		reason = ReasonOrg
	case tenant.IsZero():
		reason = ReasonTenant
	case kind.IsZero():
		reason = ReasonKind
	case name.IsZero() && missing != "":
		reason = missing
	}
	if reason != "" {
		return PermguardID{}, parseError(ExpectedIdentifier, text, reason)
	}
	return ParsePermguardID(text)
}

// splitText runs the checks every form shares, the length, the scheme, and no `%`, `*`, query or
// fragment anywhere, and reads the org and the path after it, nil when there is none.
func splitText(text string) (string, *string, ParseReason) {
	if len(text) > identifierMaxBytes {
		return "", nil, ReasonTooLong
	}
	rest, ok := strings.CutPrefix(text, identifierScheme)
	switch {
	case !ok:
		return "", nil, ReasonScheme
	case strings.Contains(rest, "%"):
		return "", nil, ReasonEncoded
	case strings.Contains(rest, "*"):
		return "", nil, ReasonWildcard
	case strings.ContainsAny(rest, "?#"):
		return "", nil, ReasonQueryOrFragment
	}
	org, path, slash := strings.Cut(rest, "/")
	if !isOrg(org) {
		return "", nil, ReasonOrg
	}
	if !slash {
		return org, nil, ""
	}
	return org, &path, ""
}

// splitSegments is the `/`-separated segments of `path`, none empty.
func splitSegments(path string) ([]string, ParseReason) {
	segments := strings.Split(path, "/")
	for _, segment := range segments {
		if segment == "" {
			return nil, ReasonEmptySegment
		}
	}
	return segments, ""
}

// tenantOf reads the fourth segment. A kind there, or the kind `application` of before, is the form
// before Permguard IDs, refused for that.
func tenantOf(text string) (Tenant, ParseReason) {
	if tenant, ok := tenantNamed(text); ok {
		return tenant, ""
	}
	if _, isKind := kindNamed(text); isKind || text == kindBefore {
		return Tenant{}, ReasonNoTenant
	}
	return Tenant{}, ReasonTenant
}

// kindOf reads the fifth segment: a kind, of `tenant` when the kind is only ever `platform`'s.
func kindOf(text string, tenant Tenant) (Kind, ParseReason) {
	kind, ok := kindNamed(text)
	if !ok {
		return Kind{}, ReasonKind
	}
	if kind.PlatformOnly() && tenant != TenantPlatform {
		return Kind{}, ReasonPlatformKind
	}
	return kind, ""
}

// identifierOf reads the identifier `segments` spell after the org, or says why they spell none.
func identifierOf(org string, segments []string) (PermguardID, ParseReason) {
	if len(segments) < 3 {
		return PermguardID{}, ReasonShape
	}
	if !isPartition(segments[0]) {
		return PermguardID{}, ReasonPartition
	}
	if !segmentPattern.MatchString(segments[1]) {
		return PermguardID{}, ReasonSegment
	}
	scope := Scope{org: org, partition: segments[0], region: segments[1]}
	tenant, reason := tenantOf(segments[2])
	if reason != "" {
		return PermguardID{}, reason
	}
	if len(segments) < 4 {
		return PermguardID{}, ReasonShape
	}
	kind, reason := kindOf(segments[3], tenant)
	if reason != "" {
		return PermguardID{}, reason
	}
	tail := segments[4:]
	if kind == KindIdentityPool {
		return poolOf(scope, tenant, tail)
	}
	switch {
	case len(tail) == 0 && kind.Naming() == NamingAlways:
		return PermguardID{}, ReasonNameRequired
	case len(tail) > 0 && kind.Naming() == NamingNever:
		return PermguardID{}, ReasonNameRefused
	case len(tail) == 0:
		return writeIdentifier(scope, tenant, kind, Name{}, ObjectKind{}, Name{}), ""
	case len(tail) == 1 && kind.namedByHostID():
		// A Host's name is its host_id: refused as that, whatever else is wrong with it.
		if checkName(tail[0]) != "" || !uuidShaped(tail[0]) {
			return PermguardID{}, ReasonHostName
		}
		return writeIdentifier(scope, tenant, kind, Name{tail[0]}, ObjectKind{}, Name{}), ""
	case len(tail) == 1:
		if reason := checkName(tail[0]); reason != "" {
			return PermguardID{}, reason
		}
		return writeIdentifier(scope, tenant, kind, Name{tail[0]}, ObjectKind{}, Name{}), ""
	case isObjectKind(tail[1]):
		return PermguardID{}, ReasonObjectOutsidePool
	default:
		return PermguardID{}, ReasonShape
	}
}

// poolOf reads what follows `identity-pool`: its pool, then an object kind and its id.
func poolOf(scope Scope, tenant Tenant, tail []string) (PermguardID, ParseReason) {
	switch len(tail) {
	case 0:
		return PermguardID{}, ReasonPoolRequired
	case 1:
		if reason := checkName(tail[0]); reason != "" {
			return PermguardID{}, reason
		}
		return writeIdentifier(scope, tenant, KindIdentityPool, Name{tail[0]}, ObjectKind{}, Name{}), ""
	case 2:
		if isObjectKind(tail[1]) {
			return PermguardID{}, ReasonObjectIDRequired
		}
		return PermguardID{}, ReasonObjectKind
	case 3:
		if reason := checkName(tail[0]); reason != "" {
			return PermguardID{}, reason
		}
		objectKind, ok := objectKindNamed(tail[1])
		if !ok {
			return PermguardID{}, ReasonObjectKind
		}
		if reason := checkName(tail[2]); reason != "" {
			return PermguardID{}, reason
		}
		return writeIdentifier(scope, tenant, KindIdentityPool, Name{tail[0]}, objectKind, Name{tail[2]}), ""
	default:
		return PermguardID{}, ReasonShape
	}
}

// isObjectKind says whether `text` is an object kind of the grammar.
func isObjectKind(text string) bool {
	_, ok := objectKindNamed(text)
	return ok
}

// writeIdentifier is the identifier of parts that hold the rules of the grammar, with its
// canonical text; a part left at its zero value is left out of the text.
func writeIdentifier(scope Scope, tenant Tenant, kind Kind, name Name, objectKind ObjectKind, id Name) PermguardID {
	text := scope.String()
	for _, part := range []string{tenant.text, kind.text, name.text, objectKind.text, id.text} {
		if part != "" {
			text += "/" + part
		}
	}
	return PermguardID{text: text, scope: scope, tenant: tenant, kind: kind, name: name, objectKind: objectKind, objectID: id}
}

// parseLeading reads the Permguard ID `text` starts with, refused as `expected`, and returns what
// follows it: nothing, or `/` and more. The identifier ends where its kind says: after the kind for
// a singleton, after the name for an instance or a pool.
func parseLeading(text string, expected Expected) (PermguardID, string, error) {
	refused := func(reason ParseReason) (PermguardID, string, error) {
		return PermguardID{}, "", parseError(expected, text, reason)
	}
	org, path, reason := splitText(text)
	if reason != "" {
		return refused(reason)
	}
	if path == nil {
		return refused(ReasonShape)
	}
	all := strings.Split(*path, "/")
	if len(all) < 4 {
		return refused(ReasonShape)
	}
	// The tenant first, so that a text of the form before Permguard IDs is refused for its missing
	// tenant.
	if _, reason := tenantOf(all[2]); reason != "" {
		return refused(reason)
	}
	kind, ok := kindNamed(all[3])
	if !ok {
		return refused(ReasonKind)
	}
	length := 5
	if kind.Naming() == NamingNever {
		length = 4
	}
	own := all[:min(length, len(all))]
	for _, segment := range own {
		if segment == "" {
			return refused(ReasonEmptySegment)
		}
	}
	identifier, reason := identifierOf(org, own)
	if reason != "" {
		return refused(reason)
	}
	read := len(strings.Join(own, "/"))
	return identifier, (*path)[read:], nil
}
