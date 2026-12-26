// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// The shared contracts of the Permguard build PERMGUARD_CONTRACT pins, copied in `testdata/contracts`
// and checked against it by `scripts/check-vectors.sh`: the identifier and selector vectors every
// SDK reads as the server's parsers do, and the registry of stable codes.

func readContract(t *testing.T, name string, into any) {
	t.Helper()
	held, err := os.ReadFile(filepath.Join("testdata", "contracts", name))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(held, into); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

type refusedVector struct {
	Text   string `json:"text"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
	Why    string `json:"why"`
}

type identifierVectors struct {
	MaxBytes int `json:"max_bytes"`
	Kinds    []struct {
		Kind         string `json:"kind"`
		Naming       string `json:"naming"`
		Port         *int   `json:"port"`
		PlatformOnly bool   `json:"platform_only"`
	} `json:"kinds"`
	ObjectKinds          []string `json:"object_kinds"`
	CommunityObjectKinds []string `json:"community_object_kinds"`
	Names                struct {
		Accepted []struct {
			Text string `json:"text"`
			UUID bool   `json:"uuid"`
		} `json:"accepted"`
		Refused []refusedVector `json:"refused"`
	} `json:"names"`
	Identifiers struct {
		Accepted []struct {
			Text       string  `json:"text"`
			Org        string  `json:"org"`
			Partition  string  `json:"partition"`
			Region     string  `json:"region"`
			Tenant     string  `json:"tenant"`
			Kind       string  `json:"kind"`
			Name       *string `json:"name"`
			Pool       *string `json:"pool"`
			ObjectKind *string `json:"object_kind"`
			ObjectID   *string `json:"object_id"`
			Parent     *string `json:"parent"`
			SPIFFE     string  `json:"spiffe"`
		} `json:"accepted"`
		Refused []refusedVector `json:"refused"`
	} `json:"identifiers"`
	Prefixes struct {
		Accepted []struct {
			Text      string   `json:"text"`
			Org       string   `json:"org"`
			Partition string   `json:"partition"`
			Segments  []string `json:"segments"`
			Covers    []string `json:"covers"`
			CoversNot []string `json:"covers_not"`
		} `json:"accepted"`
		Refused []refusedVector `json:"refused"`
	} `json:"prefixes"`
	References struct {
		Accepted []struct {
			Text       string  `json:"text"`
			Identifier string  `json:"identifier"`
			Tenant     string  `json:"tenant"`
			Zone       *string `json:"zone"`
			Ledger     *string `json:"ledger"`
			Ref        *string `json:"ref"`
		} `json:"accepted"`
		Refused []refusedVector `json:"refused"`
	} `json:"references"`
	SPIFFE struct {
		Refused []refusedVector `json:"refused"`
	} `json:"spiffe"`
	Construction struct {
		Scope struct {
			Org       string `json:"org"`
			Partition string `json:"partition"`
			Region    string `json:"region"`
		} `json:"scope"`
		Accepted []constructionVector `json:"accepted"`
		Refused  []constructionVector `json:"refused"`
	} `json:"construction"`
	PrefixConstruction struct {
		Scope struct {
			Org       string `json:"org"`
			Partition string `json:"partition"`
			Region    string `json:"region"`
		} `json:"scope"`
		Accepted []constructionVector `json:"accepted"`
		Refused  []constructionVector `json:"refused"`
	} `json:"prefix_construction"`
	UUIDv7 []struct {
		UnixMillis uint64 `json:"unix_millis"`
		Random     string `json:"random"`
		Text       string `json:"text"`
	} `json:"uuid_v7"`
}

type constructionVector struct {
	Constructor string `json:"constructor"`
	Tenant      string `json:"tenant"`
	Kind        string `json:"kind"`
	Name        string `json:"name"`
	Pool        string `json:"pool"`
	ObjectKind  string `json:"object_kind"`
	ID          string `json:"id"`
	Text        string `json:"text"`
	Code        string `json:"code"`
	Reason      string `json:"reason"`
}

func orEmpty(text *string) string {
	if text == nil {
		return ""
	}
	return *text
}

// refusedWith asserts `err` is a Refusal of `code`.
func refusedWith(t *testing.T, text string, err error, code string) {
	t.Helper()
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Code != code || refusal.Class != ClassValidation {
		t.Errorf("%q: want a refusal %s, got %v", text, code, err)
	}
}

// refusedFor asserts `err` is a ParseError of `expected`, for the reason and with the code the
// vector names.
func refusedFor(t *testing.T, vector refusedVector, err error, expected Expected) {
	t.Helper()
	refusedWith(t, vector.Text, err, vector.Code)
	var refused *ParseError
	if !errors.As(err, &refused) || string(refused.Reason) != vector.Reason || refused.Expected != expected {
		t.Errorf("%q (%s): want %s as %s, got %v", vector.Text, vector.Why, vector.Reason, expected, err)
	}
}

// Every kind with its naming, port and tenants, and every object kind, are the vectors'.
func TestKindsAndObjectKindsAreTheVectors(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	if vectors.MaxBytes != identifierMaxBytes {
		t.Fatalf("the bound is %d, the vectors' %d", identifierMaxBytes, vectors.MaxBytes)
	}
	if len(vectors.Kinds) != len(kinds) {
		t.Errorf("the vectors name %d kinds, the SDK %d", len(vectors.Kinds), len(kinds))
	}
	for _, vector := range vectors.Kinds {
		kind, err := ParseKind(vector.Kind)
		if err != nil {
			t.Errorf("%s: %v", vector.Kind, err)
			continue
		}
		naming := map[string]Naming{"always": NamingAlways, "never": NamingNever}[vector.Naming]
		port := 0
		if vector.Port != nil {
			port = *vector.Port
		}
		if kind.String() != vector.Kind || kind.Naming() != naming || kind.Port() != port || kind.PlatformOnly() != vector.PlatformOnly {
			t.Errorf("the kind %s reads as %+v", kind, vector)
		}
	}
	all, community := []string{}, []string{}
	for _, name := range vectors.ObjectKinds {
		kind, err := ParseObjectKind(name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		all = append(all, kind.String())
		if kind.IsServedByCommunity() {
			community = append(community, kind.String())
		}
	}
	if len(objectKinds) != len(vectors.ObjectKinds) {
		t.Errorf("the vectors name %d object kinds, the SDK %d", len(vectors.ObjectKinds), len(objectKinds))
	}
	if !reflect.DeepEqual(all, vectors.ObjectKinds) || !reflect.DeepEqual(community, vectors.CommunityObjectKinds) {
		t.Errorf("the object kinds are %v, Community's %v", all, community)
	}
}

// A name is a UUID v7 or a chosen name, in its one spelling.
func TestNamesAreReadInTheirTwoForms(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	for _, vector := range vectors.Names.Accepted {
		name, err := ParseName(vector.Text)
		if err != nil || name.String() != vector.Text || name.IsUUID() != vector.UUID {
			t.Errorf("%q reads as %q, a UUID %t (%v)", vector.Text, name, name.IsUUID(), err)
		}
	}
	for _, vector := range vectors.Names.Refused {
		_, err := ParseName(vector.Text)
		refusedFor(t, vector, err, ExpectedName)
	}
}

// Canonical form: every identifier, prefix and reference of the shared vectors reads as the server
// reads it, writes back unchanged, and each form is refused by the parsers of the other two; every
// other spelling is refused `invalid_argument` for the reason the vectors name, never normalised.
func TestIdentifierVectorsAreReadAsTheServerReadsThem(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	accepted := []string{}
	for _, vector := range vectors.Identifiers.Accepted {
		identifier, err := ParsePermguardID(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		parent, _ := identifier.Parent()
		got := []string{
			identifier.Org(), identifier.Partition(), identifier.Region(), identifier.Tenant().String(),
			identifier.Kind().String(), identifier.Name().String(), identifier.Pool().String(),
			identifier.ObjectKind().String(), identifier.ObjectID().String(), parent.String(),
			identifier.String(), identifier.SPIFFEID(),
		}
		want := []string{
			vector.Org, vector.Partition, vector.Region, vector.Tenant, vector.Kind, orEmpty(vector.Name),
			orEmpty(vector.Pool), orEmpty(vector.ObjectKind), orEmpty(vector.ObjectID), orEmpty(vector.Parent),
			vector.Text, vector.SPIFFE,
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q reads as %v, not %v", vector.Text, got, want)
		}
		if mapped, err := ParseSPIFFEID(vector.SPIFFE); err != nil || mapped != identifier {
			t.Errorf("%q maps back to %q (%v)", vector.SPIFFE, mapped, err)
		}
		accepted = append(accepted, vector.Text)
	}
	for _, vector := range vectors.Identifiers.Refused {
		_, err := ParsePermguardID(vector.Text)
		refusedFor(t, vector, err, ExpectedIdentifier)
	}
	for _, vector := range vectors.SPIFFE.Refused {
		_, err := ParseSPIFFEID(vector.Text)
		refusedFor(t, vector, err, ExpectedSPIFFEID)
	}
	for _, vector := range vectors.Prefixes.Accepted {
		prefix, err := ParsePermguardIDPrefix(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		// Its parts, read through the typed accessors, are the segments the vector splits.
		parts := []string{}
		for _, part := range []string{prefix.Region(), prefix.Tenant().String(), prefix.Kind().String(), prefix.Pool().String(), prefix.ObjectKind().String()} {
			if part != "" {
				parts = append(parts, part)
			}
		}
		if prefix.Org() != vector.Org || prefix.Partition() != vector.Partition || prefix.String() != vector.Text ||
			strings.Join(parts, "/") != strings.Join(vector.Segments, "/") || prefix.Depth() != len(vector.Segments) {
			t.Errorf("%q reads as %+v", vector.Text, prefix)
		}
		for _, text := range append(vector.Covers, vector.CoversNot...) {
			identifier, err := ParsePermguardID(text)
			if err != nil {
				t.Fatalf("%q: %v", text, err)
			}
			want := contains(vector.Covers, text)
			if prefix.Covers(identifier) != want {
				t.Errorf("%q covers %q: %t, want %t", vector.Text, text, !want, want)
			}
		}
		accepted = append(accepted, vector.Text)
	}
	for _, vector := range vectors.Prefixes.Refused {
		_, err := ParsePermguardIDPrefix(vector.Text)
		refusedFor(t, vector, err, ExpectedPrefix)
	}
	for _, vector := range vectors.References.Accepted {
		reference, err := ParseReference(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		got := []string{reference.Plane().String(), reference.Tenant().String(), reference.Zone(), reference.Ledger(), reference.Ref(), reference.String()}
		want := []string{vector.Identifier, vector.Tenant, orEmpty(vector.Zone), orEmpty(vector.Ledger), orEmpty(vector.Ref), vector.Text}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q reads as %v, not %v", vector.Text, got, want)
		}
		written, err := NewReference(reference.Plane(), reference.Tenant(), reference.Zone(), reference.Ledger(), reference.Ref())
		if err != nil || written.String() != vector.Text {
			t.Errorf("%q is written %q (%v)", vector.Text, written, err)
		}
		accepted = append(accepted, vector.Text)
	}
	for _, vector := range vectors.References.Refused {
		_, err := ParseReference(vector.Text)
		refusedFor(t, vector, err, ExpectedReference)
	}
	// Each form is its own: a text accepted as one is accepted by its parser alone.
	for _, text := range accepted {
		read := 0
		if _, err := ParsePermguardID(text); err == nil {
			read++
		}
		if _, err := ParsePermguardIDPrefix(text); err == nil {
			read++
		}
		if _, err := ParseReference(text); err == nil {
			read++
		}
		if read != 1 {
			t.Errorf("%q reads as %d forms", text, read)
		}
	}
}

// constructed is what the constructor a construction vector names makes of its parts.
func constructed(t *testing.T, scope Scope, vector constructionVector) (PermguardID, error) {
	t.Helper()
	parts := typedParts(t, vector)
	switch vector.Constructor {
	case "singleton":
		return NewSingleton(scope, parts.kind)
	case "instance":
		return NewInstance(scope, parts.tenant, parts.kind, parts.name)
	case "identity_pool":
		return NewIdentityPool(scope, parts.tenant, parts.pool)
	case "pool_object":
		return NewPoolObject(scope, parts.tenant, parts.pool, parts.objectKind, parts.id)
	default:
		return PermguardID{}, fmt.Errorf("%s is no constructor", vector.Constructor)
	}
}

// typed are a construction vector's parts, each read by its own parser: a part the vector leaves
// out is its zero value, and the tenant `platform` when the vector names none.
type typed struct {
	tenant     Tenant
	kind       Kind
	name       Name
	pool       Name
	objectKind ObjectKind
	id         Name
}

func typedParts(t *testing.T, vector constructionVector) typed {
	t.Helper()
	must := func(err error) {
		if err != nil {
			t.Fatalf("%+v: %v", vector, err)
		}
	}
	parts := typed{tenant: TenantPlatform}
	var err error
	if vector.Tenant != "" {
		parts.tenant, err = ParseTenant(vector.Tenant)
		must(err)
	}
	if vector.Kind != "" {
		parts.kind, err = ParseKind(vector.Kind)
		must(err)
	}
	if vector.ObjectKind != "" {
		parts.objectKind, err = ParseObjectKind(vector.ObjectKind)
		must(err)
	}
	for _, name := range []struct {
		text string
		into *Name
	}{{vector.Name, &parts.name}, {vector.Pool, &parts.pool}, {vector.ID, &parts.id}} {
		if name.text != "" {
			*name.into, err = ParseName(name.text)
			must(err)
		}
	}
	return parts
}

// constructedPrefix is what the prefix constructor a prefix construction vector names makes of its
// parts.
func constructedPrefix(t *testing.T, scope Scope, vector constructionVector) (PermguardIDPrefix, error) {
	t.Helper()
	parts := typedParts(t, vector)
	switch vector.Constructor {
	case "for_scope":
		return NewPermguardIDPrefixForScope(scope)
	case "for_tenant":
		return NewPermguardIDPrefixForTenant(scope, parts.tenant)
	case "for_instances":
		return NewPermguardIDPrefixForInstances(scope, parts.tenant, parts.kind)
	case "for_pool":
		return NewPermguardIDPrefixForPool(scope, parts.tenant, parts.pool)
	case "for_pool_objects":
		return NewPermguardIDPrefixForPoolObjects(scope, parts.tenant, parts.pool, parts.objectKind)
	default:
		return PermguardIDPrefix{}, fmt.Errorf("%s is no prefix constructor", vector.Constructor)
	}
}

// A constructor makes what the parser reads, and refuses what it refuses for the same reason.
func TestConstructorsMakeWhatTheParserReads(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	at := vectors.Construction.Scope
	scope, err := NewScope(at.Org, at.Partition, at.Region)
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range vectors.Construction.Accepted {
		made, err := constructed(t, scope, vector)
		if err != nil || made.String() != vector.Text {
			t.Errorf("%+v makes %q (%v)", vector, made, err)
			continue
		}
		if read, err := ParsePermguardID(vector.Text); err != nil || read != made {
			t.Errorf("%q reads as %q (%v)", vector.Text, read, err)
		}
	}
	for _, vector := range vectors.Construction.Refused {
		_, err := constructed(t, scope, vector)
		refusedFor(t, refusedVector{Text: vector.Constructor + " " + vector.Kind, Code: vector.Code, Reason: vector.Reason}, err, ExpectedIdentifier)
	}
}

// A prefix is built from typed parts as the parser reads it; nothing lies below a singleton.
func TestPrefixesAreBuiltFromTypedParts(t *testing.T) {
	scope, err := NewScope("acme.com", "global", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	pool, err := ParseName("default")
	if err != nil {
		t.Fatal(err)
	}
	people, err := NewPermguardIDPrefixForPoolObjects(scope, TenantPlatform, pool, ObjectKindIdentity)
	if err != nil || people.String() != "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/" {
		t.Fatalf("people: %q (%v)", people, err)
	}
	if people.Tenant() != TenantPlatform || people.Kind() != KindIdentityPool || people.Pool() != pool ||
		people.ObjectKind() != ObjectKindIdentity {
		t.Fatalf("people's parts: %v %v %v %v", people.Tenant(), people.Kind(), people.Pool(), people.ObjectKind())
	}
	mario, err := ParseName("mario")
	if err != nil {
		t.Fatal(err)
	}
	identity, err := NewPoolObject(scope, TenantPlatform, pool, ObjectKindIdentity, mario)
	if err != nil || !people.Covers(identity) {
		t.Fatalf("mario: %q (%v)", identity, err)
	}
	everyTenant, err := NewPermguardIDPrefixForScope(scope)
	if err != nil || !everyTenant.Tenant().IsZero() || !everyTenant.Kind().IsZero() || !everyTenant.Pool().IsZero() ||
		!everyTenant.ObjectKind().IsZero() || everyTenant.Region() != "eu-west-1" {
		t.Fatalf("a prefix stops before its tenant: %q (%v)", everyTenant, err)
	}
	var refused *ParseError
	if _, err := NewPermguardIDPrefixForInstances(scope, TenantPlatform, KindAuthorityPlane); !errors.As(err, &refused) ||
		refused.Reason != ReasonCoversNothing {
		t.Fatalf("below a singleton: %v", err)
	}
	// A part that is not one is never made: ParseName refuses it as itself, never read as more
	// segments, and a part left at its zero value is refused by every constructor.
	if _, err := ParseName("default/identity/mario"); err == nil {
		t.Fatal("a pool of three segments is a name")
	}
	for name, err := range map[string]error{
		"no tenant":      second(NewPermguardIDPrefixForTenant(scope, Tenant{})),
		"no kind":        second(NewPermguardIDPrefixForInstances(scope, TenantPlatform, Kind{})),
		"no pool":        second(NewPermguardIDPrefixForPool(scope, TenantPlatform, Name{})),
		"no object kind": second(NewPermguardIDPrefixForPoolObjects(scope, TenantPlatform, pool, ObjectKind{})),
		"no scope":       second(NewPermguardIDPrefixForScope(Scope{})),
		"no name":        second(NewInstance(scope, TenantPlatform, KindControlPlane, Name{})),
		"no pool's name": second(NewIdentityPool(scope, TenantPlatform, Name{})),
		"no object id":   second(NewPoolObject(scope, TenantPlatform, pool, ObjectKindIdentity, Name{})),
		"no tenant's id": second(NewInstance(scope, Tenant{}, KindControlPlane, mario)),
		"no reference's": second(NewReference(identity, Tenant{}, "", "", "")),
	} {
		if !errors.As(err, &refused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := NewScope("acme.com:443", "global", "eu-west-1"); err == nil {
		t.Fatal("an org with a port is a scope")
	}
}

// second is the error of a constructor's answer.
func second[T any](_ T, err error) error { return err }

// WP-11: a prefix constructor makes exactly the text of its vector, a prefix the parser reads as
// the same, and NewPermguardIDPrefixForInstances refuses a singleton's kind and a kind only
// `platform` has under an Account ID, `invalid_argument`, for the reason the vector names.
func TestPrefixConstructorsMakeWhatTheParserReads(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	at := vectors.PrefixConstruction.Scope
	scope, err := NewScope(at.Org, at.Partition, at.Region)
	if err != nil {
		t.Fatal(err)
	}
	if len(vectors.PrefixConstruction.Accepted) == 0 || len(vectors.PrefixConstruction.Refused) == 0 {
		t.Fatal("prefix_construction holds no vectors")
	}
	for _, vector := range vectors.PrefixConstruction.Accepted {
		made, err := constructedPrefix(t, scope, vector)
		if err != nil || made.String() != vector.Text {
			t.Errorf("%+v makes %q (%v)", vector, made, err)
			continue
		}
		read, err := ParsePermguardIDPrefix(vector.Text)
		if err != nil || !reflect.DeepEqual(read, made) {
			t.Errorf("%q reads as %+v, not %+v (%v)", vector.Text, read, made, err)
		}
	}
	for _, vector := range vectors.PrefixConstruction.Refused {
		_, err := constructedPrefix(t, scope, vector)
		refusedFor(t, refusedVector{Text: vector.Constructor + " " + vector.Tenant + " " + vector.Kind, Code: vector.Code, Reason: vector.Reason}, err, ExpectedPrefix)
	}
}

// WP-11: a client never generates a name, the server that creates the resource does (D-020); every
// UUID v7 the vectors lay out is a name this SDK reads as a UUID and keeps as written.
func TestEveryGeneratedUUIDv7IsANameKeptAsWritten(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	if len(vectors.UUIDv7) == 0 {
		t.Fatal("uuid_v7 holds no vectors")
	}
	for _, vector := range vectors.UUIDv7 {
		name, err := ParseName(vector.Text)
		if err != nil || !name.IsUUID() || name.String() != vector.Text {
			t.Errorf("%q reads as %q, a UUID %t (%v)", vector.Text, name, name.IsUUID(), err)
		}
	}
}

// WP-11: every accepted reference is built again from its vector's parts, so no valid reference is
// refused; a part that would read back as another part is refused `invalid_argument`,
// `catalog_name` for a zone or a ledger and `ref_name` for a ref, never read as the part it names.
func TestAReferenceIsBuiltFromItsPartsAndNoPartCarriesAnother(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	if len(vectors.References.Accepted) == 0 {
		t.Fatal("references.accepted holds no vectors")
	}
	for _, vector := range vectors.References.Accepted {
		plane, err := ParsePermguardID(vector.Identifier)
		if err != nil {
			t.Fatalf("%q: %v", vector.Identifier, err)
		}
		tenant, err := ParseTenant(vector.Tenant)
		if err != nil {
			t.Fatalf("%q: %v", vector.Tenant, err)
		}
		built, err := NewReference(plane, tenant, orEmpty(vector.Zone), orEmpty(vector.Ledger), orEmpty(vector.Ref))
		if err != nil || built.String() != vector.Text {
			t.Errorf("%q is built %q (%v)", vector.Text, built, err)
		}
	}
	billing, err := ParsePermguardID("permguard://acme.com/global/eu-west-1/platform/control-plane/billing")
	if err != nil {
		t.Fatal(err)
	}
	for _, refusal := range []struct {
		why               string
		zone, ledger, ref string
		reason            ParseReason
	}{
		{"a zone that names a ledger", "delivery/ledgers/x", "", "", ReasonCatalogName},
		{"a zone that names a ledger of a valid name", "delivery/ledgers/release-pipeline", "", "", ReasonCatalogName},
		{"a ledger that names a ref", "delivery", "x@main", "", ReasonCatalogName},
		{"a ledger of a valid name that names a ref", "delivery", "release-pipeline@main", "", ReasonCatalogName},
		{"a ref carrying a trailing `/`", "delivery", "release-pipeline", "main/", ReasonRefName},
	} {
		built, err := NewReference(billing, TenantPlatform, refusal.zone, refusal.ledger, refusal.ref)
		refusedWith(t, refusal.why, err, CodeInvalidArgument)
		var refused *ParseError
		if !errors.As(err, &refused) || refused.Reason != refusal.reason || refused.Expected != ExpectedReference {
			t.Errorf("%s: want %s as %s, got %q (%v)", refusal.why, refusal.reason, ExpectedReference, built, err)
		}
	}
}

type selectorVectors struct {
	Resources struct {
		Accepted []struct {
			Text   string  `json:"text"`
			Type   string  `json:"type"`
			Plane  *string `json:"plane"`
			Tenant *string `json:"tenant"`
			Zone   *string `json:"zone"`
			Ledger *string `json:"ledger"`
		} `json:"accepted"`
		Refused []refusedVector `json:"refused"`
	} `json:"resources"`
	Selectors struct {
		Accepted []struct {
			Text      string   `json:"text"`
			Form      string   `json:"form"`
			Plane     *string  `json:"plane"`
			Tenant    *string  `json:"tenant"`
			Zone      *string  `json:"zone"`
			Ledger    *string  `json:"ledger"`
			Covers    []string `json:"covers"`
			CoversNot []string `json:"covers_not"`
		} `json:"accepted"`
		Refused []refusedVector `json:"refused"`
	} `json:"selectors"`
}

// SEC-048, the SDK's part: a Control or Data Plane resource and a selector have one canonical
// native form, read and written as the shared vectors say; another profile, none where a zone
// follows, or `profile/*` is refused, `invalid_argument` for a resource and `invalid_selector` for
// a selector, never read as native; and a selector covers exactly what the vectors say, segment by
// segment.
func TestSec048ResourcesAndSelectorsHaveOneNativeForm(t *testing.T) {
	var vectors selectorVectors
	readContract(t, "selectors.json", &vectors)
	for _, vector := range vectors.Resources.Accepted {
		resource, err := ParseResource(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		got := []string{resource.Plane(), resource.Tenant().String(), resource.Zone(), resource.Ledger(), resource.String()}
		want := []string{orEmpty(vector.Plane), orEmpty(vector.Tenant), orEmpty(vector.Zone), orEmpty(vector.Ledger), vector.Text}
		if !reflect.DeepEqual(got, want) || resource.IsHost() != (vector.Type == "host") {
			t.Errorf("%q reads as %v, not %v", vector.Text, got, want)
		}
		if !resource.IsHost() {
			written, err := NewResource(resource.Plane(), resource.Tenant(), resource.Zone(), resource.Ledger())
			if err != nil || written.String() != vector.Text {
				t.Errorf("%q is written %q (%v)", vector.Text, written, err)
			}
		}
	}
	for _, vector := range vectors.Resources.Refused {
		_, err := ParseResource(vector.Text)
		refusedWith(t, vector.Text, err, vector.Code)
	}
	for _, vector := range vectors.Selectors.Accepted {
		selector, err := ParseSelector(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		at := selector.Resource()
		got := []string{string(selector.Form()), at.Plane(), at.Tenant().String(), at.Zone(), at.Ledger(), selector.String()}
		want := []string{vector.Form, orEmpty(vector.Plane), orEmpty(vector.Tenant), orEmpty(vector.Zone), orEmpty(vector.Ledger), vector.Text}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q reads as %v, not %v", vector.Text, got, want)
		}
		written, err := NewSelector(selector.Form(), at)
		if err != nil || written.String() != vector.Text {
			t.Errorf("%q is written %q (%v)", vector.Text, written, err)
		}
		for _, text := range append(vector.Covers, vector.CoversNot...) {
			resource, err := ParseResource(text)
			if err != nil {
				t.Fatalf("%q: %v", text, err)
			}
			want := contains(vector.Covers, text)
			if selector.Covers(resource) != want {
				t.Errorf("%q covers %q: %t, want %t", vector.Text, text, !want, want)
			}
		}
	}
	for _, vector := range vectors.Selectors.Refused {
		_, err := ParseSelector(vector.Text)
		refusedWith(t, vector.Text, err, vector.Code)
	}
}

// SEC-048: a profile other than `native`, or none, is never read as native, in a reference as in
// a resource and a selector, and writing one names `profile/native` before every zone.
func TestSec048ProfileOtherThanNativeIsRefused(t *testing.T) {
	const plane = "permguard://acme.com/global/eu-west-1/platform/control-plane/billing"
	for _, text := range []string{
		plane + "/tenants/platform/profile/iam/zones/invoices",
		plane + "/tenants/platform/zones/invoices",
		plane + "/tenants/platform/profile/*/zones/invoices",
	} {
		_, err := ParseReference(text)
		refusedWith(t, text, err, CodeInvalidArgument)
	}
	for _, text := range []string{
		"plane/data/tenant/platform/profile/iam/zone/z",
		"plane/data/tenant/platform/zone/z",
		"plane/data/zone/z",
	} {
		_, err := ParseResource(text)
		refusedWith(t, text, err, CodeInvalidArgument)
	}
	for _, text := range []string{
		"plane/data/tenant/platform/profile/*",
		"plane/data/tenant/platform/profile/iam/*",
		"plane/data/tenant/platform/zone/z/*",
	} {
		_, err := ParseSelector(text)
		refusedWith(t, text, err, CodeInvalidSelector)
	}
	identifier, err := ParsePermguardID(plane)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := NewReference(identifier, TenantPlatform, "invoices", "main", "")
	if err != nil || reference.String() != plane+"/tenants/platform/profile/native/zones/invoices/ledgers/main" {
		t.Fatalf("written %q (%v)", reference, err)
	}
	resource, err := NewResource(PlaneData, TenantPlatform, "z", "")
	if err != nil || resource.String() != "plane/data/tenant/platform/profile/native/zone/z" {
		t.Fatalf("written %q (%v)", resource, err)
	}
	if _, err := NewResource(PlaneAudit, TenantPlatform, "z", ""); err == nil {
		t.Fatal("a zone is written below the Audit Plane")
	}
}

// The codes this SDK answers with are those of the registry.
func TestTheSDKsCodesAreTheRegistrys(t *testing.T) {
	var registry struct {
		Codes map[string]struct {
			Code string `json:"code"`
		} `json:"codes"`
	}
	readContract(t, "codes.json", &registry)
	held := map[string]bool{}
	for _, entry := range registry.Codes {
		held[entry.Code] = true
	}
	for _, code := range []string{
		CodeUsage, CodeTimeout, CodeConnectFailed, CodeTLSClientCertificateRequired, CodeIdentityMismatch, CodeMalformedResponse,
		CodeHTTPStatus,
		CodeUnauthenticated, CodeForbidden, CodeInvalidArgument, CodeInvalidSelector, CodeUseDPoPNonce,
		CodeInvalidDPoPProof, CodeInvalidTarget, CodeTenantForbidden, CodeTenantFenced, CodeLedgerExpired,
		CodePayloadMalformed, CodeValueUnrepresentable,
	} {
		if !held[code] {
			t.Errorf("%s is not a code of the registry", code)
		}
	}
}

func contains(list []string, text string) bool {
	for _, held := range list {
		if held == text {
			return true
		}
	}
	return false
}
