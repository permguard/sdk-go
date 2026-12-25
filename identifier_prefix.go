// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import "strings"

// PermguardIDPrefix is whole segments ending with `/`, covering every Permguard ID strictly below them:
// `…/platform/data-plane/` covers every Data Plane of `platform`, and never part of a name. A prefix
// reaches at least the partition, its fourth segment, when present, is a tenant, its fifth a kind,
// and it covers at least one identifier: one that could cover none, such as
// `…/platform/platform-plane/`, is refused.
type PermguardIDPrefix struct {
	text      string
	org       string
	partition string
	segments  []string
}

// Org is the trust domain.
func (p PermguardIDPrefix) Org() string { return p.org }

// Partition is the partition the prefix reaches.
func (p PermguardIDPrefix) Partition() string { return p.partition }

// Segments are the prefix's segments after its partition.
func (p PermguardIDPrefix) Segments() []string { return append([]string(nil), p.segments...) }

// Depth is how many segments it names after the partition.
func (p PermguardIDPrefix) Depth() int { return len(p.segments) }

// Region is the region, when the prefix reaches it; empty otherwise.
func (p PermguardIDPrefix) Region() string { return p.segment(0) }

// Tenant is the tenant, when the prefix reaches it; empty for a prefix above it, which covers
// every tenant.
func (p PermguardIDPrefix) Tenant() Tenant { return Tenant(p.segment(1)) }

// Kind is the kind every identifier it covers is of, when the prefix reaches it; empty otherwise.
func (p PermguardIDPrefix) Kind() Kind { return Kind(p.segment(2)) }

// Pool is the pool every identifier it covers lies in, when the prefix reaches it below
// `identity-pool/`; empty otherwise.
func (p PermguardIDPrefix) Pool() Name {
	if p.Kind() != KindIdentityPool {
		return ""
	}
	return Name(p.segment(3))
}

// ObjectKind is the object kind every identifier it covers is of, when the prefix reaches it
// below `identity-pool/{pool}/`; empty otherwise.
func (p PermguardIDPrefix) ObjectKind() ObjectKind {
	if p.Kind() != KindIdentityPool {
		return ""
	}
	return ObjectKind(p.segment(4))
}

func (p PermguardIDPrefix) segment(at int) string {
	if at >= len(p.segments) {
		return ""
	}
	return p.segments[at]
}

// String writes the prefix in its canonical form, ending with `/`.
func (p PermguardIDPrefix) String() string { return p.text }

// Covers says whether the identifier lies below the prefix, segment by segment. Both texts are
// canonical and the prefix's ends with `/`, so this is the identifier's text starting with it.
func (p PermguardIDPrefix) Covers(identifier PermguardID) bool {
	return p.text != "" && strings.HasPrefix(identifier.text, p.text)
}

// ParsePermguardIDPrefix reads a prefix in its canonical form, refusing every other spelling.
func ParsePermguardIDPrefix(text string) (PermguardIDPrefix, error) {
	prefix, reason := readPrefix(text)
	if reason != "" {
		return PermguardIDPrefix{}, parseError(ExpectedPrefix, text, reason)
	}
	return prefix, nil
}

// NewPermguardIDPrefixForScope covers every identifier created in `scope`: `…/{region}/`.
func NewPermguardIDPrefixForScope(scope Scope) (PermguardIDPrefix, error) {
	return ParsePermguardIDPrefix(scope.String() + "/")
}

// NewPermguardIDPrefixForTenant covers every identifier of `tenant` in `scope`: `…/{region}/{tenant}/`.
func NewPermguardIDPrefixForTenant(scope Scope, tenant Tenant) (PermguardIDPrefix, error) {
	return newPrefix(scope, string(tenant))
}

// NewPermguardIDPrefixForInstances covers every instance of `kind` of `tenant`, such as every Control Plane:
// `…/{tenant}/{kind}/`. Refused for a singleton, below which nothing lies, and for a kind only
// `platform` has under an Account ID.
func NewPermguardIDPrefixForInstances(scope Scope, tenant Tenant, kind Kind) (PermguardIDPrefix, error) {
	return newPrefix(scope, string(tenant), string(kind))
}

// NewPermguardIDPrefixForPool covers every object of the pool `pool` of `tenant`:
// `…/identity-pool/{pool}/`.
func NewPermguardIDPrefixForPool(scope Scope, tenant Tenant, pool Name) (PermguardIDPrefix, error) {
	return newPrefix(scope, string(tenant), string(KindIdentityPool), string(pool))
}

// NewPermguardIDPrefixForPoolObjects covers every object of kind `objectKind` of the pool `pool`:
// `…/identity-pool/{pool}/{object-kind}/`.
func NewPermguardIDPrefixForPoolObjects(scope Scope, tenant Tenant, pool Name, objectKind ObjectKind) (PermguardIDPrefix, error) {
	return newPrefix(scope, string(tenant), string(KindIdentityPool), string(pool), string(objectKind))
}

// newPrefix is the prefix of `scope` and `segments`, each a whole segment, read as the parser
// reads it.
func newPrefix(scope Scope, segments ...string) (PermguardIDPrefix, error) {
	text := scope.String() + "/"
	for _, segment := range segments {
		if strings.Contains(segment, "/") {
			return PermguardIDPrefix{}, parseError(ExpectedPrefix, text+segment+"/", ReasonSegment)
		}
		text += segment + "/"
	}
	return ParsePermguardIDPrefix(text)
}

func readPrefix(text string) (PermguardIDPrefix, ParseReason) {
	org, path, reason := splitText(text)
	if reason != "" {
		return PermguardIDPrefix{}, reason
	}
	if !strings.HasSuffix(text, "/") {
		return PermguardIDPrefix{}, ReasonMissingSlash
	}
	if path == nil || *path == "/" || *path == "" {
		// `permguard://{org}/` names the trust domain: a prefix reaches at least the partition.
		return PermguardIDPrefix{}, ReasonShape
	}
	segments, reason := splitSegments(strings.TrimSuffix(*path, "/"))
	if reason != "" {
		return PermguardIDPrefix{}, reason
	}
	if !isPartition(segments[0]) {
		return PermguardIDPrefix{}, ReasonPartition
	}
	if reason := coversSome(segments[1:]); reason != "" {
		return PermguardIDPrefix{}, reason
	}
	return PermguardIDPrefix{text: text, org: org, partition: segments[0], segments: segments[1:]}, ""
}

// coversSome says why the segments after a prefix's partition cannot be followed by more of any
// identifier, or nothing when they can.
func coversSome(below []string) ParseReason {
	if len(below) == 0 {
		return ""
	}
	if !segmentPattern.MatchString(below[0]) {
		return ReasonSegment
	}
	if len(below) == 1 {
		return ""
	}
	tenant, reason := tenantOf(below[1])
	if reason != "" || len(below) == 2 {
		return reason
	}
	kind, reason := kindOf(below[2], tenant)
	if reason != "" {
		return reason
	}
	tail := below[3:]
	switch {
	case len(tail) == 0 && kind.Naming() == NamingNever:
		return ReasonCoversNothing
	case len(tail) == 0:
		return ""
	case kind == KindIdentityPool && len(tail) == 1:
		return checkName(tail[0])
	case kind == KindIdentityPool && len(tail) == 2:
		if reason := checkName(tail[0]); reason != "" {
			return reason
		}
		if !ObjectKind(tail[1]).IsKnown() {
			return ReasonObjectKind
		}
		return ""
	default:
		return ReasonCoversNothing
	}
}
