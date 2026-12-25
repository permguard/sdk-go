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
		kind := Kind(vector.Kind)
		naming := map[string]Naming{"always": NamingAlways, "never": NamingNever}[vector.Naming]
		port := 0
		if vector.Port != nil {
			port = *vector.Port
		}
		if !kind.IsKnown() || kind.Naming() != naming || kind.Port() != port || kind.PlatformOnly() != vector.PlatformOnly {
			t.Errorf("the kind %s reads as %+v", kind, vector)
		}
	}
	all, community := []string{}, []string{}
	for _, kind := range objectKinds {
		all = append(all, string(kind))
		if kind.IsServedByCommunity() {
			community = append(community, string(kind))
		}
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
		if err != nil || string(name) != vector.Text || name.IsUUID() != vector.UUID {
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
			identifier.Org(), identifier.Partition(), identifier.Region(), string(identifier.Tenant()),
			string(identifier.Kind()), string(identifier.Name()), string(identifier.Pool()),
			string(identifier.ObjectKind()), string(identifier.ObjectID()), parent.String(),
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
		for _, part := range []string{prefix.Region(), string(prefix.Tenant()), string(prefix.Kind()), string(prefix.Pool()), string(prefix.ObjectKind())} {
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
		got := []string{reference.Plane().String(), string(reference.Tenant()), reference.Zone(), reference.Ledger(), reference.Ref(), reference.String()}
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
func constructed(scope Scope, vector constructionVector) (PermguardID, error) {
	tenant := TenantPlatform
	if vector.Tenant != "" {
		tenant = Tenant(vector.Tenant)
	}
	switch vector.Constructor {
	case "singleton":
		return NewSingleton(scope, Kind(vector.Kind))
	case "instance":
		return NewInstance(scope, tenant, Kind(vector.Kind), Name(vector.Name))
	case "identity_pool":
		return NewIdentityPool(scope, tenant, Name(vector.Pool))
	case "pool_object":
		return NewPoolObject(scope, tenant, Name(vector.Pool), ObjectKind(vector.ObjectKind), Name(vector.ID))
	default:
		return PermguardID{}, fmt.Errorf("%s is no constructor", vector.Constructor)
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
		made, err := constructed(scope, vector)
		if err != nil || made.String() != vector.Text {
			t.Errorf("%+v makes %q (%v)", vector, made, err)
			continue
		}
		if read, err := ParsePermguardID(vector.Text); err != nil || read != made {
			t.Errorf("%q reads as %q (%v)", vector.Text, read, err)
		}
	}
	for _, vector := range vectors.Construction.Refused {
		_, err := constructed(scope, vector)
		refusedFor(t, refusedVector{Text: vector.Constructor + " " + vector.Kind, Code: vector.Code, Reason: vector.Reason}, err, ExpectedIdentifier)
	}
}

// A prefix is built from typed parts as the parser reads it; nothing lies below a singleton.
func TestPrefixesAreBuiltFromTypedParts(t *testing.T) {
	scope, err := NewScope("acme.com", "global", "eu-west-1")
	if err != nil {
		t.Fatal(err)
	}
	people, err := NewPermguardIDPrefixForPoolObjects(scope, TenantPlatform, "default", ObjectKindIdentity)
	if err != nil || people.String() != "permguard://acme.com/global/eu-west-1/platform/identity-pool/default/identity/" {
		t.Fatalf("people: %q (%v)", people, err)
	}
	mario, err := NewPoolObject(scope, TenantPlatform, "default", ObjectKindIdentity, "mario")
	if err != nil || !people.Covers(mario) {
		t.Fatalf("mario: %q (%v)", mario, err)
	}
	var refused *ParseError
	if _, err := NewPermguardIDPrefixForInstances(scope, TenantPlatform, KindAuthorityPlane); !errors.As(err, &refused) ||
		refused.Reason != ReasonCoversNothing {
		t.Fatalf("below a singleton: %v", err)
	}
	// A part that is not one is refused as itself, never read as more segments.
	if _, err := NewIdentityPool(scope, TenantPlatform, "default/identity/mario"); err == nil {
		t.Fatal("a pool of three segments is made")
	}
	if _, err := NewScope("acme.com:443", "global", "eu-west-1"); err == nil {
		t.Fatal("an org with a port is a scope")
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
		got := []string{resource.Plane(), string(resource.Tenant()), resource.Zone(), resource.Ledger(), resource.String()}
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
		got := []string{string(selector.Form()), at.Plane(), string(at.Tenant()), at.Zone(), at.Ledger(), selector.String()}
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
