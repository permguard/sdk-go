// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"regexp"
	"strings"
)

// The parts of a Permguard ID, each read in its one canonical spelling and never normalised.

// Kind is what a resource is: always the fifth segment of its identifier, after the tenant. A Kind
// is one of the kinds below, or read by ParseKind, and holds no other value; its zero value is no
// kind, refused by every constructor.
type Kind struct{ text string }

// The kinds of the grammar: a singleton, never named, or an instance, always named.
var (
	KindPlatformPlane  = Kind{"platform-plane"}
	KindAuthorityPlane = Kind{"authority-plane"}
	KindAuditPlane     = Kind{"audit-plane"}
	KindInventoryPlane = Kind{"inventory-plane"}
	KindControlPlane   = Kind{"control-plane"}
	KindDataPlane      = Kind{"data-plane"}
	KindHost           = Kind{"host"}
	// KindIdentityPool is a tenant's identity pool: its name is the pool, and below it its
	// objects, each an ObjectKind with its id. A namespace, never a caller.
	KindIdentityPool = Kind{"identity-pool"}
	// KindTenantPlane is Enterprise's Tenant Plane: Community runs none.
	KindTenantPlane = Kind{"tenant-plane"}
	// KindInfrastructureHost is an unfederated Host: named by its host_id, as a Host is, and
	// admitted nowhere a Host is.
	KindInfrastructureHost = Kind{"infrastructure-host"}
)

// kinds are the kinds of the grammar, in the order of the vectors.
var kinds = []Kind{
	KindPlatformPlane, KindAuthorityPlane, KindAuditPlane, KindInventoryPlane, KindControlPlane,
	KindDataPlane, KindHost, KindIdentityPool, KindTenantPlane, KindInfrastructureHost,
}

// ParseKind reads a kind of the grammar, Enterprise's included, refused `invalid_argument`
// otherwise.
func ParseKind(text string) (Kind, error) {
	kind, ok := kindNamed(text)
	if !ok {
		return Kind{}, parseError(ExpectedKind, text, ReasonKind)
	}
	return kind, nil
}

// kindNamed is the kind `text` spells, if any.
func kindNamed(text string) (Kind, bool) {
	for _, kind := range kinds {
		if kind.text == text {
			return kind, true
		}
	}
	return Kind{}, false
}

// String writes the kind; empty for the zero value.
func (k Kind) String() string { return k.text }

// IsZero says whether the kind is the zero value, no kind.
func (k Kind) IsZero() bool { return k.text == "" }

// MarshalText writes the kind.
func (k Kind) MarshalText() ([]byte, error) { return []byte(k.text), nil }

// UnmarshalText reads a kind as ParseKind does.
func (k *Kind) UnmarshalText(text []byte) error {
	kind, err := ParseKind(string(text))
	if err != nil {
		return err
	}
	*k = kind
	return nil
}

// Naming says whether the identifier of a kind takes a name: there is no third rule.
type Naming int

const (
	// NamingAlways is an instance: any number in each region, each named.
	NamingAlways Naming = iota
	// NamingNever is a singleton: one per partition, never named.
	NamingNever
)

// Naming says whether the kind's identifier takes a name.
func (k Kind) Naming() Naming {
	switch k {
	case KindPlatformPlane, KindAuthorityPlane, KindTenantPlane:
		return NamingNever
	default:
		return NamingAlways
	}
}

// PlatformOnly says whether the kind is only ever the tenant `platform`'s: a Control Plane, a Data
// Plane and an identity pool are of their tenant, every other kind is `platform`'s.
func (k Kind) PlatformOnly() bool {
	return k != KindControlPlane && k != KindDataPlane && k != KindIdentityPool
}

// Port is the port a Plane of the kind owns when an address names none; 0 for the kinds a client
// never reaches by resolution.
func (k Kind) Port() int {
	switch k {
	case KindAuthorityPlane:
		return 8443
	case KindControlPlane:
		return 6443
	case KindDataPlane:
		return 7443
	case KindAuditPlane:
		return 9443
	case KindInventoryPlane:
		return 10443
	case KindPlatformPlane:
		return 11443
	default:
		return 0
	}
}

// namedByHostID says whether the kind's name is its host_id, a UUID v7: a Host's, federated or not.
func (k Kind) namedByHostID() bool { return k == KindHost || k == KindInfrastructureHost }

// ObjectKind is what an identity pool holds, the seventh segment, only after
// `identity-pool/{pool}/`. Every object kind of the grammar is read, Enterprise's included;
// Community serves `identity`, `workload`, `application` and `identity-source`. An ObjectKind is
// one of the object kinds below, or read by ParseObjectKind, and holds no other value; its zero
// value is no object kind, refused by every constructor.
type ObjectKind struct{ text string }

// The object kinds of the grammar, Community's first.
var (
	// ObjectKindIdentity is a person.
	ObjectKindIdentity = ObjectKind{"identity"}
	// ObjectKindWorkload is automation that no person runs: a script, a pipeline, an SDK unattended.
	ObjectKindWorkload = ObjectKind{"workload"}
	// ObjectKindApplication is an application calling Planes through an SDK.
	ObjectKindApplication = ObjectKind{"application"}
	// ObjectKindIdentitySource is an Identity Source: what authenticates, never a caller.
	ObjectKindIdentitySource = ObjectKind{"identity-source"}
	ObjectKindGroup          = ObjectKind{"group"}
	ObjectKindRole           = ObjectKind{"role"}
	ObjectKindPermission     = ObjectKind{"permission"}
	ObjectKindServiceCatalog = ObjectKind{"service-catalog"}
	ObjectKindAIGateway      = ObjectKind{"ai-gateway"}
	ObjectKindModel          = ObjectKind{"model"}
	ObjectKindMCPGateway     = ObjectKind{"mcp-gateway"}
	ObjectKindMCPServer      = ObjectKind{"mcp-server"}
	ObjectKindTool           = ObjectKind{"tool"}
)

// objectKinds are the object kinds of the grammar, in the order of the vectors.
var objectKinds = []ObjectKind{
	ObjectKindIdentity, ObjectKindWorkload, ObjectKindApplication, ObjectKindIdentitySource,
	ObjectKindGroup, ObjectKindRole, ObjectKindPermission, ObjectKindServiceCatalog, ObjectKindAIGateway,
	ObjectKindModel, ObjectKindMCPGateway, ObjectKindMCPServer, ObjectKindTool,
}

// ParseObjectKind reads an object kind of the grammar, Enterprise's included, refused
// `invalid_argument` otherwise.
func ParseObjectKind(text string) (ObjectKind, error) {
	kind, ok := objectKindNamed(text)
	if !ok {
		return ObjectKind{}, parseError(ExpectedObjectKind, text, ReasonObjectKind)
	}
	return kind, nil
}

// objectKindNamed is the object kind `text` spells, if any.
func objectKindNamed(text string) (ObjectKind, bool) {
	for _, kind := range objectKinds {
		if kind.text == text {
			return kind, true
		}
	}
	return ObjectKind{}, false
}

// String writes the object kind; empty for the zero value.
func (k ObjectKind) String() string { return k.text }

// IsZero says whether the object kind is the zero value, no object kind.
func (k ObjectKind) IsZero() bool { return k.text == "" }

// MarshalText writes the object kind.
func (k ObjectKind) MarshalText() ([]byte, error) { return []byte(k.text), nil }

// UnmarshalText reads an object kind as ParseObjectKind does.
func (k *ObjectKind) UnmarshalText(text []byte) error {
	kind, err := ParseObjectKind(string(text))
	if err != nil {
		return err
	}
	*k = kind
	return nil
}

// IsServedByCommunity says whether Community serves objects of this kind.
func (k ObjectKind) IsServedByCommunity() bool {
	return k == ObjectKindIdentity || k == ObjectKindWorkload || k == ObjectKindApplication ||
		k == ObjectKindIdentitySource
}

// IsPrincipal says whether an object of this kind is a principal: a person or a workload. An
// application calls Planes too, but is never one; an Identity Source never calls.
func (k ObjectKind) IsPrincipal() bool { return k == ObjectKindIdentity || k == ObjectKindWorkload }

// Tenant is who a resource is of: always the fourth segment of a Permguard ID, the value after
// `tenants/` in a reference and after `tenant/` in a selector. `platform` is the installation's own
// tenant; any other is an Account ID, exactly 16 decimal digits, the first not `0`. A Tenant is
// TenantPlatform or read by ParseTenant, and holds no other value; its zero value is no tenant,
// refused by every constructor.
type Tenant struct{ text string }

// TenantPlatform is the installation's own tenant, and Community's only one.
var TenantPlatform = Tenant{"platform"}

var accountIDPattern = regexp.MustCompile(`^[1-9][0-9]{15}$`)

// ParseTenant reads a tenant in its canonical form, `platform` or an Account ID, refused
// `invalid_argument` otherwise. Whether it exists is the Authority Plane's tenant directory's.
func ParseTenant(text string) (Tenant, error) {
	tenant, ok := tenantNamed(text)
	if !ok {
		return Tenant{}, parseError(ExpectedTenant, text, ReasonTenant)
	}
	return tenant, nil
}

// tenantNamed is the tenant `text` spells, if any.
func tenantNamed(text string) (Tenant, bool) {
	if text != TenantPlatform.text && !accountIDPattern.MatchString(text) {
		return Tenant{}, false
	}
	return Tenant{text}, true
}

// IsAccountID says whether the tenant is an Account ID.
func (t Tenant) IsAccountID() bool { return accountIDPattern.MatchString(t.text) }

// String writes the tenant; empty for the zero value.
func (t Tenant) String() string { return t.text }

// IsZero says whether the tenant is the zero value, no tenant.
func (t Tenant) IsZero() bool { return t.text == "" }

// MarshalText writes the tenant.
func (t Tenant) MarshalText() ([]byte, error) { return []byte(t.text), nil }

// UnmarshalText reads a tenant as ParseTenant does.
func (t *Tenant) UnmarshalText(text []byte) error {
	tenant, err := ParseTenant(string(text))
	if err != nil {
		return err
	}
	*t = tenant
	return nil
}

// Name is a `{name}`, a `{pool}` or an `{id}`: a UUID v7 in its one spelling, lower-case, version
// 7, the RFC variant, what a server generates when nobody names the resource; or a chosen name,
// `[a-z0-9]`, then `[a-z0-9-]`, 1 to 63 characters, ending with a letter or a digit, never shaped
// as a UUID. `tenants` is never a name. A client never makes one: the server that creates the
// resource does. A Name is read by ParseName and holds no other value; its zero value is no name,
// refused by every constructor.
type Name struct{ text string }

// ParseName reads a name in its one spelling, refused `invalid_argument` otherwise.
func ParseName(text string) (Name, error) {
	if reason := checkName(text); reason != "" {
		return Name{}, parseError(ExpectedName, text, reason)
	}
	return Name{text}, nil
}

// IsUUID says whether the name is a UUID v7, rather than a chosen name.
func (n Name) IsUUID() bool { return uuidShaped(n.text) }

// String writes the name; empty for the zero value.
func (n Name) String() string { return n.text }

// IsZero says whether the name is the zero value, no name.
func (n Name) IsZero() bool { return n.text == "" }

// MarshalText writes the name.
func (n Name) MarshalText() ([]byte, error) { return []byte(n.text), nil }

// UnmarshalText reads a name as ParseName does.
func (n *Name) UnmarshalText(text []byte) error {
	name, err := ParseName(string(text))
	if err != nil {
		return err
	}
	*n = name
	return nil
}

// checkName says why `text` is no name, or nothing when it is one.
func checkName(text string) ParseReason {
	switch {
	case len(text) > identifierMaxBytes:
		return ReasonTooLong
	case text == tenantsSegment:
		return ReasonTenantsName
	case uuidShaped(text):
		if !uuidV7Pattern.MatchString(text) {
			return ReasonNameUUID
		}
		return ""
	case !chosenNamePattern.MatchString(text):
		return ReasonName
	default:
		return ""
	}
}

var (
	uuidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	uuidV7Pattern     = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	chosenNamePattern = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	segmentPattern    = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)
	labelPattern      = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	allDigits         = regexp.MustCompile(`^[0-9]+$`)
)

// uuidShaped says whether `text` has a UUID's shape: 36 characters with hyphens at 8, 13, 18 and 23.
func uuidShaped(text string) bool {
	return len(text) == 36 && text[8] == '-' && text[13] == '-' && text[18] == '-' && text[23] == '-'
}

// isOrg says whether `text` is a DNS name in lower-case ASCII, with no port, no user and no
// trailing dot, whose last label is not all digits, an IPv4 address.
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

// Scope is `{org}/{partition}/{region}`: the trust domain, the partition the Planes cooperate
// within, and the region a resource was created in. A scope alone names nothing.
type Scope struct {
	org       string
	partition string
	region    string
}

// NewScope reads a scope's three parts, each in its one spelling, refused `invalid_argument`
// otherwise.
func NewScope(org, partition, region string) (Scope, error) {
	text := identifierScheme + org + "/" + partition + "/" + region
	switch {
	case !isOrg(org):
		return Scope{}, parseError(ExpectedIdentifier, text, ReasonOrg)
	case !isPartition(partition):
		return Scope{}, parseError(ExpectedIdentifier, text, ReasonPartition)
	case !segmentPattern.MatchString(region):
		return Scope{}, parseError(ExpectedIdentifier, text, ReasonSegment)
	}
	return Scope{org: org, partition: partition, region: region}, nil
}

// Org is the trust domain.
func (s Scope) Org() string { return s.org }

// Partition is `global`, or a UUID for a partition dedicated to one customer.
func (s Scope) Partition() string { return s.partition }

// Region is where the resource was created.
func (s Scope) Region() string { return s.region }

func (s Scope) String() string {
	if s.org == "" {
		return ""
	}
	return identifierScheme + s.org + "/" + s.partition + "/" + s.region
}
