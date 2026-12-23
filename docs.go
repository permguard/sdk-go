// Copyright (c) 2022 Nitro Agility S.r.l.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0

// Package permguard implements the Permguard PDP native v1 client.
//
// A client proves itself with one Credential, an interface it asks three questions: the
// certificate a connection shows, the key DPoP proofs are signed with, and a token for the data
// plane it names, bound as the listener's profile asks. The SDK builds in a certificate with its
// key (CredentialFromFiles), an SVID of the SPIFFE Workload API (CredentialFromSPIFFE), a JWT of an
// `oidc` Identity Source (CredentialFromJWTFile, CredentialFromJWTProvider) and a token given with
// the key it is bound to (CredentialFromToken, CredentialFromTokenWithCertificate);
// CredentialFromEnv takes the one PERMGUARD_CREDENTIAL_* names. A package of its own implements
// Credential for any other, and exchanges it at the Authority Plane through TokenRequest.Endpoint.
package permguard
