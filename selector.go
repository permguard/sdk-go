// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"fmt"
	"regexp"
	"strings"
)

// Resources and selectors of the Planes, in the native form: below the tenant, every resource of
// a Control or Data Plane sits in the resource profile `native`, the only one, written between
// the tenant and the zone. A resource or a selector with another profile, with none where a zone
// follows, or with `profile/*` is refused, never read as native: a resource with
// `invalid_argument`, a selector with `invalid_selector`. The parsers read the shared vectors of
// the Permguard contracts (`contracts/vectors/selectors.json`) as the server's do.

// The Planes a resource or a selector names.
const (
	PlaneAuthority = "authority"
	PlaneControl   = "control"
	PlaneData      = "data"
	PlaneAudit     = "audit"
	PlaneInventory = "inventory"
)

// componentPattern is a part of a resource: a Plane, a tenant, a zone's or a ledger's id.
var componentPattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Resource is what an operation acts on: the Host, a Plane, a tenant on a Plane, or a zone or a
// ledger of a tenant on a Control or Data Plane.
type Resource struct {
	host   bool
	plane  string
	tenant Tenant
	zone   string
	ledger string
}

// IsHost says whether the resource is the Host.
func (r Resource) IsHost() bool { return r.host }

// Plane is the Plane the resource is on; empty for the Host.
func (r Resource) Plane() string { return r.plane }

// Tenant is the resource's tenant; the zero value above it.
func (r Resource) Tenant() Tenant { return r.tenant }

// Zone is the zone's id; empty above it.
func (r Resource) Zone() string { return r.zone }

// Ledger is the ledger's id; empty above it.
func (r Resource) Ledger() string { return r.ledger }

// String writes the resource in the native form.
func (r Resource) String() string {
	if r.host {
		return "host"
	}
	if r.plane == "" {
		return ""
	}
	text := "plane/" + r.plane
	if !r.tenant.IsZero() {
		text += "/tenant/" + r.tenant.text
	}
	if r.zone != "" {
		text += "/profile/native/zone/" + r.zone
	}
	if r.ledger != "" {
		text += "/ledger/" + r.ledger
	}
	return text
}

// parts are the resource's components, the Plane first: what containment compares.
func (r Resource) parts() []string {
	if r.host {
		return []string{"host"}
	}
	parts := []string{r.plane}
	for _, part := range []string{r.tenant.text, r.zone, r.ledger} {
		if part == "" {
			break
		}
		parts = append(parts, part)
	}
	return parts
}

// NewResource writes the resource of `plane`, and of its tenant, zone and ledger when given, in
// the native form, refusing what the native form refuses.
func NewResource(plane string, tenant Tenant, zone, ledger string) (Resource, error) {
	return ParseResource(Resource{plane: plane, tenant: tenant, zone: zone, ledger: ledger}.String())
}

// ParseResource reads a resource in the native form, refused `invalid_argument` otherwise.
func ParseResource(text string) (Resource, error) {
	resource, why := readResource(text)
	if why != "" {
		return Resource{}, &Refusal{Class: ClassValidation, Code: CodeInvalidArgument, Message: refused(text, why)}
	}
	return resource, nil
}

// readResource reads `text`, or says why it is no resource.
func readResource(text string) (Resource, string) {
	parts := strings.Split(text, "/")
	for _, part := range parts {
		if !componentPattern.MatchString(part) {
			return Resource{}, "every part is 1 to 128 characters of `A-Z a-z 0-9 - _ . :`"
		}
	}
	if text == "host" {
		return Resource{host: true}, ""
	}
	if len(parts) < 2 || parts[0] != "plane" {
		return Resource{}, "a resource is `host` or starts with `plane/{plane}`"
	}
	resource := Resource{plane: parts[1]}
	rest := parts[2:]
	if len(rest) == 0 {
		return resource, ""
	}
	tenant, ok := Tenant{}, false
	if len(rest) >= 2 && rest[0] == "tenant" {
		tenant, ok = tenantNamed(rest[1])
	}
	if !ok {
		return Resource{}, "below a Plane comes its tenant: `tenant/{tenant}`, `platform` or an Account ID, 16 decimal digits"
	}
	resource.tenant = tenant
	below := rest[2:]
	if len(below) == 0 {
		return resource, ""
	}
	if resource.plane != PlaneControl && resource.plane != PlaneData {
		return Resource{}, "only a Control or Data Plane holds zones"
	}
	if below[0] != "profile" || (len(below) != 4 && len(below) != 6) {
		return Resource{}, "below the tenant comes the resource profile, then a zone: `profile/native/zone/{zone}`"
	}
	if below[1] != "native" {
		return Resource{}, fmt.Sprintf("the resource profile is `native`, never `%s`", below[1])
	}
	if below[2] != "zone" {
		return Resource{}, "after the resource profile comes a zone: `zone/{zone}`"
	}
	resource.zone = below[3]
	if len(below) == 6 {
		if below[4] != "ledger" {
			return Resource{}, "after a zone comes a ledger: `ledger/{ledger}`"
		}
		resource.ledger = below[5]
	}
	return resource, ""
}

// SelectorForm is how a selector covers resources.
type SelectorForm string

// The forms of a selector.
const (
	// SelectorExactly covers one resource; `plane/authority` covers its tenants too.
	SelectorExactly SelectorForm = "exactly"
	// SelectorUnder covers a resource and everything below it: `…/*`.
	SelectorUnder SelectorForm = "under"
	// SelectorNative covers a tenant's native resources: `…/tenant/{tenant}/profile/native/*`.
	SelectorNative SelectorForm = "native"
	// SelectorEveryTenant covers every tenant of a Plane, `platform` included: `…/tenant/*`.
	SelectorEveryTenant SelectorForm = "every_tenant"
)

// Selector names the resources an assignment reaches.
type Selector struct {
	form SelectorForm
	at   Resource
}

// Form is how the selector covers resources.
func (s Selector) Form() SelectorForm { return s.form }

// Resource is the resource the selector starts at: for the native form, its Plane and tenant;
// for every tenant, its Plane.
func (s Selector) Resource() Resource { return s.at }

// String writes the selector in the native form.
func (s Selector) String() string {
	switch s.form {
	case SelectorExactly:
		return s.at.String()
	case SelectorUnder:
		return s.at.String() + "/*"
	case SelectorNative:
		return s.at.String() + "/profile/native/*"
	case SelectorEveryTenant:
		return "plane/" + s.at.plane + "/tenant/*"
	default:
		return ""
	}
}

// Covers says whether the selector covers the resource, compared segment by segment: a selector
// of zone `app` never covers zone `application2`.
func (s Selector) Covers(resource Resource) bool {
	at, parts := s.at.parts(), resource.parts()
	switch s.form {
	case SelectorExactly:
		// `plane/authority` alone is the whole Authority Plane, its tenants included.
		if !s.at.host && s.at.plane == PlaneAuthority && s.at.tenant.IsZero() {
			return atOrAbove(at, parts)
		}
		return equalParts(at, parts)
	case SelectorUnder:
		return atOrAbove(at, parts)
	case SelectorNative:
		return len(parts) >= 3 && equalParts(at, parts[:2])
	case SelectorEveryTenant:
		return !resource.host && resource.plane == s.at.plane && !resource.tenant.IsZero()
	default:
		return false
	}
}

// NewSelector writes the selector of `form` at `resource`, refusing what the native form refuses:
// for SelectorNative `resource` is a tenant on a Control or Data Plane, for SelectorEveryTenant a
// Plane.
func NewSelector(form SelectorForm, resource Resource) (Selector, error) {
	text := Selector{form: form, at: resource}.String()
	if text == "" {
		return Selector{}, &Refusal{
			Class:   ClassValidation,
			Code:    CodeInvalidSelector,
			Message: fmt.Sprintf("`%s` is not a form of selector", form),
		}
	}
	return ParseSelector(text)
}

// ParseSelector reads a selector in the native form, refused `invalid_selector` otherwise.
func ParseSelector(text string) (Selector, error) {
	selector, why := readSelector(text)
	if why != "" {
		return Selector{}, &Refusal{Class: ClassValidation, Code: CodeInvalidSelector, Message: refused(text, why)}
	}
	return selector, nil
}

func readSelector(text string) (Selector, string) {
	above, wildcard := strings.CutSuffix(text, "/*")
	if !wildcard {
		resource, why := readResource(text)
		return Selector{form: SelectorExactly, at: resource}, why
	}
	parts := strings.Split(above, "/")
	for _, part := range parts {
		if !componentPattern.MatchString(part) {
			return Selector{}, "a selector holds `*` only at its end, after a whole part"
		}
	}
	if len(parts) == 3 && parts[0] == "plane" && parts[2] == "tenant" {
		return Selector{form: SelectorEveryTenant, at: Resource{plane: parts[1]}}, ""
	}
	if len(parts) == 6 && parts[0] == "plane" && parts[2] == "tenant" && parts[4] == "profile" {
		if parts[1] != PlaneControl && parts[1] != PlaneData {
			return Selector{}, "only a Control or Data Plane takes a resource profile"
		}
		if parts[5] != "native" {
			return Selector{}, fmt.Sprintf("the resource profile is `native`, never `%s`", parts[5])
		}
		tenant, ok := tenantNamed(parts[3])
		if !ok {
			return Selector{}, fmt.Sprintf("`%s` is not a tenant", parts[3])
		}
		return Selector{form: SelectorNative, at: Resource{plane: parts[1], tenant: tenant}}, ""
	}
	resource, why := readResource(above)
	if why != "" {
		return Selector{}, why
	}
	if resource.plane == PlaneAuthority && !resource.tenant.IsZero() && resource.zone == "" {
		return Selector{}, "`plane/authority/tenant/{tenant}` takes no `/*`: `plane/authority` covers it"
	}
	return Selector{form: SelectorUnder, at: resource}, ""
}

// atOrAbove says whether `upper` is `lower` or lies above it; the Host only matches itself.
func atOrAbove(upper, lower []string) bool {
	if upper[0] == "host" || lower[0] == "host" {
		return equalParts(upper, lower)
	}
	return len(upper) <= len(lower) && equalParts(upper, lower[:len(upper)])
}

func equalParts(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

// refused is why `text` is refused, the text cut to 256 bytes so a refusal never echoes a large
// input whole.
func refused(text, why string) string {
	if len(text) > 256 {
		text = text[:256] + "…"
	}
	return fmt.Sprintf("`%s` is refused: %s", text, why)
}
