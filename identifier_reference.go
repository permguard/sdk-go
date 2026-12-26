// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"regexp"
	"strings"
)

// Reference names what a Plane holds, below its identifier:
//
//	{plane identifier}/tenants/{tenant}
//	{control or data plane}/tenants/{tenant}/profile/native/zones/{zone}
//	{control plane}/tenants/{tenant}/profile/native/zones/{zone}/ledgers/{ledger}[@{ref}]
//
// A reference is no identifier, and is refused wherever one is expected: a token's `resource` is
// its Plane alone.
type Reference struct {
	plane  PermguardID
	tenant Tenant
	zone   string
	ledger string
	ref    string
}

var (
	catalogNamePattern = regexp.MustCompile(`^[a-z][a-z0-9_-]{1,61}[a-z0-9]$`)
	refSegmentPattern  = regexp.MustCompile(`^[a-z]([a-z0-9_-]{0,61}[a-z0-9])?$`)
)

// Plane is the identifier of the Plane that holds what the reference names: a token's `resource`.
func (r Reference) Plane() PermguardID { return r.plane }

// Tenant is the tenant the reference names.
func (r Reference) Tenant() Tenant { return r.tenant }

// Zone is the zone, by name or id; empty when the reference names only a tenant.
func (r Reference) Zone() string { return r.zone }

// Ledger is the ledger, by name or id, under a Control Plane's zone; empty when none.
func (r Reference) Ledger() string { return r.ledger }

// Ref is the ledger's ref; empty when none.
func (r Reference) Ref() string { return r.ref }

// String writes the reference in its canonical form, the resource profile `native` before a zone.
func (r Reference) String() string {
	if r.plane.text == "" {
		return ""
	}
	text := r.plane.text + "/" + tenantsSegment + "/" + r.tenant.text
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

// NewReference writes the reference to `tenant` of `plane`, its zone and the zone's ledger and ref
// when given, in the native form, refusing what the canonical form refuses: a zone on a Plane that
// holds none, a ledger on a Data Plane, a zone or a ledger that is no catalog name or id. Each part
// reads back as given: a part that would be read as another, such as a zone `delivery/ledgers/main`
// or a ledger `main@v1`, is refused, `catalog_name` for a zone or a ledger and `ref_name` for a ref,
// the reasons ParseReference gives a part that is not one.
func NewReference(plane PermguardID, tenant Tenant, zone, ledger, ref string) (Reference, error) {
	text := Reference{plane: plane, tenant: tenant, zone: zone, ledger: ledger, ref: ref}.String()
	if tenant.IsZero() && plane.text != "" {
		return Reference{}, parseError(ExpectedReference, text, ReasonTenant)
	}
	reference, err := ParseReference(text)
	if err != nil {
		return Reference{}, err
	}
	// A part holding `/` or `@` could be read as another part: each part is read back as given.
	switch {
	case reference.zone != zone || reference.ledger != ledger:
		return Reference{}, parseError(ExpectedReference, text, ReasonCatalogName)
	case reference.ref != ref:
		return Reference{}, parseError(ExpectedReference, text, ReasonRefName)
	}
	return reference, nil
}

// ParseReference reads a reference in its canonical form: a profile other than `native`, or none
// where a zone follows, is refused, never read as `native`.
func ParseReference(text string) (Reference, error) {
	plane, below, err := parseLeading(text, ExpectedReference)
	if err != nil {
		return Reference{}, err
	}
	reference, reason := referenceBelow(plane, below)
	if reason != "" {
		return Reference{}, parseError(ExpectedReference, text, reason)
	}
	return reference, nil
}

// referenceBelow reads the reference whose Plane is `plane` and whose text after it is `below`,
// `/` first.
func referenceBelow(plane PermguardID, below string) (Reference, ParseReason) {
	path, ref, hasRef := strings.Cut(below, "@")
	if strings.HasSuffix(path, "/") {
		return Reference{}, ReasonTrailingSlash
	}
	switch plane.kind {
	case KindAuthorityPlane, KindAuditPlane, KindInventoryPlane, KindControlPlane, KindDataPlane:
	default:
		return Reference{}, ReasonNotAPlane
	}
	path, slash := strings.CutPrefix(path, "/")
	if !slash {
		return Reference{}, ReasonShape
	}
	parts, reason := splitSegments(path)
	if reason != "" {
		return Reference{}, reason
	}
	if len(parts) < 2 || parts[0] != tenantsSegment {
		return Reference{}, ReasonShape
	}
	tenant, ok := tenantNamed(parts[1])
	if !ok {
		return Reference{}, ReasonTenant
	}
	reference := Reference{plane: plane, tenant: tenant}
	holdsZones := plane.kind == KindControlPlane || plane.kind == KindDataPlane
	holdsLedgers := plane.kind == KindControlPlane
	after := parts[2:]
	switch {
	case len(after) == 0:
	case !holdsZones && after[0] == "profile":
		return Reference{}, ReasonProfileNotHere
	case holdsZones && after[0] == "zones":
		return Reference{}, ReasonProfileRequired
	case after[0] == "profile" && len(after) > 1 && after[1] != "native":
		return Reference{}, ReasonProfileOther
	case holdsZones && len(after) == 4 && after[0] == "profile" && after[2] == "zones":
		reference.zone = after[3]
	case holdsLedgers && len(after) == 6 && after[0] == "profile" && after[2] == "zones" && after[4] == "ledgers":
		reference.zone, reference.ledger = after[3], after[5]
	default:
		return Reference{}, ReasonShape
	}
	for _, part := range []string{reference.zone, reference.ledger} {
		if part != "" && !uuidPattern.MatchString(part) && !catalogNamePattern.MatchString(part) {
			return Reference{}, ReasonCatalogName
		}
	}
	if hasRef {
		if reference.ledger == "" {
			return Reference{}, ReasonShape
		}
		if !isRefName(ref) {
			return Reference{}, ReasonRefName
		}
		reference.ref = ref
	}
	return reference, ""
}

// isRefName says whether `text` is a ref: `/`-separated segments of `a-z 0-9 - _`, each starting
// with a letter and ending with a letter or a digit, 255 bytes at most.
func isRefName(text string) bool {
	if text == "" || len(text) > 255 {
		return false
	}
	for _, segment := range strings.Split(text, "/") {
		if !refSegmentPattern.MatchString(segment) {
			return false
		}
	}
	return true
}
