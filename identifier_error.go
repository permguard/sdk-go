// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import "fmt"

// Expected is what a refused text was read as.
type Expected string

// What a text is read as.
const (
	ExpectedIdentifier Expected = "an identifier"
	ExpectedPrefix     Expected = "a prefix"
	ExpectedReference  Expected = "a reference"
	ExpectedName       Expected = "a name"
	ExpectedTenant     Expected = "a tenant"
	ExpectedKind       Expected = "a kind"
	ExpectedObjectKind Expected = "an object kind"
	ExpectedSPIFFEID   Expected = "the SPIFFE ID of a Permguard ID"
)

// ParseReason is why a text is not the canonical form it was read as: the stable token
// `contracts/vectors/identifiers.json` writes beside each refusal, as Permguard's crate
// `permguard-id` names it.
type ParseReason string

// The reasons a text is refused.
const (
	ReasonTooLong           ParseReason = "too_long"
	ReasonScheme            ParseReason = "scheme"
	ReasonSPIFFEScheme      ParseReason = "spiffe_scheme"
	ReasonEncoded           ParseReason = "encoded"
	ReasonWildcard          ParseReason = "wildcard"
	ReasonQueryOrFragment   ParseReason = "query_or_fragment"
	ReasonOrg               ParseReason = "org"
	ReasonEmptySegment      ParseReason = "empty_segment"
	ReasonTrailingSlash     ParseReason = "trailing_slash"
	ReasonMissingSlash      ParseReason = "missing_slash"
	ReasonSegment           ParseReason = "segment"
	ReasonPartition         ParseReason = "partition"
	ReasonTenant            ParseReason = "tenant"
	ReasonNoTenant          ParseReason = "no_tenant"
	ReasonKind              ParseReason = "kind"
	ReasonPlatformKind      ParseReason = "platform_kind"
	ReasonPoolRequired      ParseReason = "pool_required"
	ReasonObjectKind        ParseReason = "object_kind"
	ReasonObjectIDRequired  ParseReason = "object_id_required"
	ReasonObjectOutsidePool ParseReason = "object_outside_pool"
	ReasonHostName          ParseReason = "host_name"
	ReasonNameRequired      ParseReason = "name_required"
	ReasonNameRefused       ParseReason = "name_refused"
	ReasonName              ParseReason = "name"
	ReasonNameUUID          ParseReason = "name_uuid"
	ReasonTenantsName       ParseReason = "tenants_name"
	ReasonCoversNothing     ParseReason = "covers_nothing"
	ReasonNotAPlane         ParseReason = "not_a_plane"
	ReasonProfileRequired   ParseReason = "profile_required"
	ReasonProfileOther      ParseReason = "profile_other"
	ReasonProfileNotHere    ParseReason = "profile_not_here"
	ReasonCatalogName       ParseReason = "catalog_name"
	ReasonRefName           ParseReason = "ref_name"
	ReasonShape             ParseReason = "shape"
)

// sentences say each reason in words.
var sentences = map[ParseReason]string{
	ReasonTooLong:         "it is longer than 2048 bytes",
	ReasonScheme:          "it starts with `permguard://`, in lower case",
	ReasonSPIFFEScheme:    "it starts with `spiffe://`, in lower case",
	ReasonEncoded:         "percent-encoding is refused, never decoded",
	ReasonWildcard:        "`*` is refused everywhere: nothing holds a wildcard",
	ReasonQueryOrFragment: "a query or a fragment is refused",
	ReasonOrg:             "the org is a DNS name in lower-case ASCII, with no port, no user and no trailing dot",
	ReasonEmptySegment:    "an empty segment is refused",
	ReasonTrailingSlash:   "it never ends with `/`: a prefix does",
	ReasonMissingSlash:    "a prefix ends with `/`: without it an entry is one identifier",
	ReasonSegment:         "a region is `[a-z0-9-]`, 1 to 63 characters, not starting with `-`",
	ReasonPartition:       "the partition is `global` or a UUID in lower case with hyphens",
	ReasonTenant: "a tenant, the fourth segment and the one after `tenants/`, is `platform` or an " +
		"Account ID, exactly 16 decimal digits, the first not `0`",
	ReasonNoTenant: "the fourth segment is the tenant, `platform` or an Account ID, and the kind the " +
		"fifth: `…/{region}/{kind}` is the form before Permguard IDs, now `…/{region}/platform/{kind}`, " +
		"and an application or a principal is an object of an identity pool, " +
		"`…/{region}/platform/identity-pool/default/{object-kind}/{id}`",
	ReasonKind: "the fifth segment is a kind: platform-plane, authority-plane, audit-plane, " +
		"inventory-plane, control-plane, data-plane, host, infrastructure-host, identity-pool or tenant-plane",
	ReasonPlatformKind: "the Platform, Authority, Audit, Inventory and Tenant Plane and the Hosts are the " +
		"tenant `platform`'s: only a Control Plane, a Data Plane and an identity pool are of an Account ID",
	ReasonPoolRequired: "an identity pool always has its pool, `default` in Community",
	ReasonObjectKind: "an object kind is identity, workload, application, identity-source, group, role, " +
		"permission, service-catalog, ai-gateway, model, mcp-gateway, mcp-server or tool",
	ReasonObjectIDRequired:  "an object kind is always followed by its id",
	ReasonObjectOutsidePool: "an object kind follows only `identity-pool/{pool}`",
	ReasonHostName:          "a Host's name is its host_id, a UUID v7 in lower case",
	ReasonNameRequired:      "a Control, Data, Audit or Inventory Plane and a Host, federated or not, always have a name",
	ReasonNameRefused:       "the Platform, Authority and Tenant Plane are one per partition and take no name",
	ReasonName: "a name, a pool or an id is a UUID v7, or a chosen name: `[a-z0-9]`, then `[a-z0-9-]`, " +
		"1 to 63 characters, ending with a letter or a digit",
	ReasonNameUUID:        "a name shaped as a UUID is a UUID v7 in lower case: version 7, the RFC variant",
	ReasonTenantsName:     "`tenants` is never a name: it opens what a Plane holds of a tenant",
	ReasonCoversNothing:   "no identifier lies below it",
	ReasonNotAPlane:       "a reference starts with the identifier of an Authority, Audit, Inventory, Control or Data Plane",
	ReasonProfileRequired: "a zone follows the resource profile, `profile/native`",
	ReasonProfileOther:    "the resource profile is `native`, and nothing else",
	ReasonProfileNotHere:  "only a Control or Data Plane takes a resource profile",
	ReasonCatalogName:     "a zone or a ledger is a catalog name or an id, a UUID in lower case with hyphens",
	ReasonRefName: "a ref is `/`-separated segments of `a-z 0-9 - _`, each starting with a letter and " +
		"ending with a letter or a digit",
	ReasonShape: "its segments are not one of the forms it takes",
}

// ParseError is a text refused as a Permguard ID, a prefix, a reference, a name, a tenant, a kind,
// an object kind or a SPIFFE ID: always `invalid_argument`, with the reason. errors.As finds the Refusal it is, of
// class `validation`.
type ParseError struct {
	Expected Expected
	Text     string
	Reason   ParseReason
}

func parseError(expected Expected, text string, reason ParseReason) *ParseError {
	return &ParseError{Expected: expected, Text: text, Reason: reason}
}

func (e *ParseError) Error() string {
	if e.Reason == ReasonTooLong {
		// Never quoted back whole: the bound is what keeps a log line short.
		return fmt.Sprintf("%s of %d bytes is refused: %s", e.Expected, len(e.Text), sentences[e.Reason])
	}
	return fmt.Sprintf("`%s` is not %s: %s", e.Text, e.Expected, sentences[e.Reason])
}

// Unwrap is the Refusal the error is: class `validation`, `invalid_argument`.
func (e *ParseError) Unwrap() error {
	return &Refusal{Class: ClassValidation, Code: CodeInvalidArgument, Message: e.Error()}
}
