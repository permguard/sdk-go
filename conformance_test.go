// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"encoding/json"
	"errors"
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
	Text string `json:"text"`
	Code string `json:"code"`
	Why  string `json:"why"`
}

type identifierVectors struct {
	MaxBytes int `json:"max_bytes"`
	Kinds    []struct {
		Kind   string `json:"kind"`
		Naming string `json:"naming"`
	} `json:"kinds"`
	Identifiers struct {
		Accepted []struct {
			Text      string  `json:"text"`
			Org       string  `json:"org"`
			Partition string  `json:"partition"`
			Region    string  `json:"region"`
			Kind      string  `json:"kind"`
			Tenant    *string `json:"tenant"`
			Principal *string `json:"principal"`
			Name      *string `json:"name"`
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

// Canonical form: every identifier, prefix and reference of the shared vectors reads as the server
// reads it, writes back unchanged, and each form is refused by the parsers of the other two; every
// other spelling is refused `invalid_argument`, never normalised.
func TestIdentifierVectorsAreReadAsTheServerReadsThem(t *testing.T) {
	var vectors identifierVectors
	readContract(t, "identifiers.json", &vectors)
	if vectors.MaxBytes != identifierMaxBytes {
		t.Fatalf("the bound is %d, the vectors' %d", identifierMaxBytes, vectors.MaxBytes)
	}
	for _, kind := range vectors.Kinds {
		held, known := kinds[Kind(kind.Kind)]
		want := map[string]naming{"always": namedAlways, "never": namedNever, "successor": namedSuccessor}[kind.Naming]
		if !known || held != want {
			t.Errorf("the kind %s is named %s", kind.Kind, kind.Naming)
		}
	}
	if len(vectors.Kinds) != len(kinds) {
		t.Errorf("the vectors name %d kinds, the SDK %d", len(vectors.Kinds), len(kinds))
	}
	accepted := []string{}
	for _, vector := range vectors.Identifiers.Accepted {
		identifier, err := ParseIdentifier(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		got := []string{identifier.Org(), identifier.Partition(), identifier.Region(), string(identifier.Kind()),
			identifier.Tenant(), identifier.Principal(), identifier.Name(), identifier.String()}
		want := []string{vector.Org, vector.Partition, vector.Region, vector.Kind,
			orEmpty(vector.Tenant), orEmpty(vector.Principal), orEmpty(vector.Name), vector.Text}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%q reads as %v, not %v", vector.Text, got, want)
		}
		accepted = append(accepted, vector.Text)
	}
	for _, vector := range vectors.Identifiers.Refused {
		_, err := ParseIdentifier(vector.Text)
		refusedWith(t, vector.Text, err, vector.Code)
	}
	for _, vector := range vectors.Prefixes.Accepted {
		prefix, err := ParsePrefix(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		if prefix.Org() != vector.Org || prefix.Partition() != vector.Partition ||
			strings.Join(prefix.Segments(), "/") != strings.Join(vector.Segments, "/") || prefix.String() != vector.Text {
			t.Errorf("%q reads as %+v", vector.Text, prefix)
		}
		for _, text := range append(vector.Covers, vector.CoversNot...) {
			identifier, err := ParseIdentifier(text)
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
		_, err := ParsePrefix(vector.Text)
		refusedWith(t, vector.Text, err, vector.Code)
	}
	for _, vector := range vectors.References.Accepted {
		reference, err := ParseReference(vector.Text)
		if err != nil {
			t.Errorf("%q: %v", vector.Text, err)
			continue
		}
		got := []string{reference.Plane().String(), reference.Tenant(), reference.Zone(), reference.Ledger(), reference.Ref(), reference.String()}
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
		refusedWith(t, vector.Text, err, vector.Code)
	}
	// Each form is its own: a text accepted as one is accepted by its parser alone.
	for _, text := range accepted {
		read := 0
		if _, err := ParseIdentifier(text); err == nil {
			read++
		}
		if _, err := ParsePrefix(text); err == nil {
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
		got := []string{resource.Plane(), resource.Tenant(), resource.Zone(), resource.Ledger(), resource.String()}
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
		got := []string{string(selector.Form()), at.Plane(), at.Tenant(), at.Zone(), at.Ledger(), selector.String()}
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
	const plane = "permguard://acme.com/global/eu-west-1/control-plane/billing"
	for _, text := range []string{
		plane + "/tenants/application/profile/iam/zones/invoices",
		plane + "/tenants/application/zones/invoices",
		plane + "/tenants/application/profile/*/zones/invoices",
	} {
		_, err := ParseReference(text)
		refusedWith(t, text, err, CodeInvalidArgument)
	}
	for _, text := range []string{
		"plane/data/tenant/application/profile/iam/zone/z",
		"plane/data/tenant/application/zone/z",
		"plane/data/zone/z",
	} {
		_, err := ParseResource(text)
		refusedWith(t, text, err, CodeInvalidArgument)
	}
	for _, text := range []string{
		"plane/data/tenant/application/profile/*",
		"plane/data/tenant/application/profile/iam/*",
		"plane/data/tenant/application/zone/z/*",
	} {
		_, err := ParseSelector(text)
		refusedWith(t, text, err, CodeInvalidSelector)
	}
	identifier, err := ParseIdentifier(plane)
	if err != nil {
		t.Fatal(err)
	}
	reference, err := NewReference(identifier, TenantApplication, "invoices", "main", "")
	if err != nil || reference.String() != plane+"/tenants/application/profile/native/zones/invoices/ledgers/main" {
		t.Fatalf("written %q (%v)", reference, err)
	}
	resource, err := NewResource(PlaneData, TenantApplication, "z", "")
	if err != nil || resource.String() != "plane/data/tenant/application/profile/native/zone/z" {
		t.Fatalf("written %q (%v)", resource, err)
	}
	if _, err := NewResource(PlaneAudit, TenantApplication, "z", ""); err == nil {
		t.Fatal("a zone is written below the Audit Plane")
	}
}

// The codes this SDK answers with are those of the registry, but the BUG-0284 code every SDK gives
// a Plane it cannot reach, which the registry does not hold.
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
		CodeUsage, CodeTimeout, CodeTLSClientCertificateRequired, CodeDecodeFailed, CodeHTTPStatus,
		CodeUnauthenticated, CodeForbidden, CodeInvalidArgument, CodeInvalidSelector, CodeUseDPoPNonce,
		CodeInvalidDPoPProof, CodeInvalidTarget, CodeTenantForbidden, CodeTenantFenced, CodeLedgerExpired,
		CodePayloadMalformed, CodeValueUnrepresentable,
	} {
		if !held[code] {
			t.Errorf("%s is not a code of the registry", code)
		}
	}
	if held[CodeUnreachable] {
		t.Errorf("%s is now in the registry: read it from there", CodeUnreachable)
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
