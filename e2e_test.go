// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//go:build e2e

package permguard

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

// The two servers `scripts/e2e-server.sh` started, from the Permguard build PERMGUARD_CONTRACT
// pins, each serving a ledger `e2e/policies` that permits `User:alice` to `read`: one whose Planes
// listen over TLS, one over mutual TLS. In each, an application
// `…/platform/identity-pool/default/application/e2e`, an identity of the tenant `platform` of type
// `application` proved by the development CA's Identity Source `local`, holds
// `evaluator` on the zone toward every Data Plane; its certificate and key are the credential the
// environment names.
type e2eServer struct {
	endpoint, platform, trust, cert, key string
}

func e2eEnvironment(t *testing.T) (resource string, tls, mtls e2eServer) {
	t.Helper()
	of := func(prefix string) e2eServer {
		server := e2eServer{
			endpoint: os.Getenv("E2E_" + prefix + "_ENDPOINT"),
			platform: os.Getenv("E2E_" + prefix + "_PLATFORM"),
			trust:    os.Getenv("E2E_" + prefix + "_CA_FILE"),
			cert:     os.Getenv("E2E_" + prefix + "_CERT"),
			key:      os.Getenv("E2E_" + prefix + "_KEY"),
		}
		if server.endpoint == "" || server.platform == "" || server.trust == "" || server.cert == "" || server.key == "" {
			t.Fatalf("E2E_%[1]s_ENDPOINT, E2E_%[1]s_PLATFORM, E2E_%[1]s_CA_FILE, E2E_%[1]s_CERT and E2E_%[1]s_KEY "+
				"name what scripts/e2e-server.sh started", prefix)
		}
		return server
	}
	resource = os.Getenv("E2E_RESOURCE")
	if resource == "" {
		t.Fatal("E2E_RESOURCE names the Data Plane scripts/e2e-server.sh started")
	}
	return resource, of("TLS"), of("MTLS")
}

// The credential the environment names, as an application reads it, and the Platform Plane where
// the SDK finds the Authority Plane: the server's.
func credentialOf(t *testing.T, server e2eServer) Credential {
	t.Helper()
	t.Setenv(EnvPlatformEndpoint, server.platform)
	t.Setenv(EnvCredentialCert, server.cert)
	t.Setenv(EnvCredentialKey, server.key)
	credential, err := CredentialFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	return credential
}

func ask(id string) *EvaluateRequest {
	return &EvaluateRequest{
		Zone:     "e2e",
		Ledger:   "policies",
		Subject:  &Entity{Type: "User", ID: id},
		Resource: &Entity{Type: "Document", ID: "d"},
		Action:   &Action{Name: "read"},
	}
}

// Against a real data plane, with the certificate the environment names: a token got from the
// Authority Plane the Platform Plane names, bound to the key with a DPoP proof over TLS and to the
// certificate over mutual TLS, and the server proved to be the resource. A permit with its
// evidence, a deny, a batch, a refusal, a signed response, and the discovery document; a call
// without a credential is refused.
func TestAgainstARealDataPlane(t *testing.T) {
	resource, tls, mtls := e2eEnvironment(t)
	for name, server := range map[string]e2eServer{"HTTP, TLS and DPoP": tls, "gRPC, mutual TLS": mtls} {
		t.Run(name, func(t *testing.T) {
			client, err := NewClient(server.endpoint, WithCAFile(server.trust), WithResource(resource),
				WithCredential(credentialOf(t, server)), WithExpectIdentifier())
			if err != nil {
				t.Fatal(err)
			}
			defer client.Close()
			ctx := context.Background()

			// The Data Plane serves the ledger once it mirrored it.
			permit, err := client.Evaluate(ctx, ask("alice"))
			for wait := 0; wait < 90 && (err != nil || !permit.Decision); wait++ {
				time.Sleep(time.Second)
				permit, err = client.Evaluate(ctx, ask("alice"))
			}
			if err != nil || !permit.Decision {
				t.Fatalf("alice reads: %+v %v", permit, err)
			}
			if permit.Context == nil || permit.Context.Evidence == nil || permit.Context.Evidence.Status == "" {
				t.Fatalf("the decision's evidence: %+v", permit.Context)
			}
			deny, err := client.Evaluate(ctx, ask("bob"))
			if err != nil || deny.Decision {
				t.Fatalf("bob reads: %+v %v", deny, err)
			}

			batch := ask("alice")
			batch.Evaluations = []Evaluation{
				{Subject: &Entity{Type: "User", ID: "alice"}},
				{Subject: &Entity{Type: "User", ID: "bob"}},
			}
			many, err := client.EvaluateMany(ctx, batch)
			if err != nil || len(many.Evaluations) != 2 || !many.Evaluations[0].Decision || many.Evaluations[1].Decision {
				t.Fatalf("the batch: %+v %v", many, err)
			}

			// A ledger the token's scope does not reach is refused for it, never decided.
			missing := ask("alice")
			missing.Ledger = "nope"
			_, err = client.Evaluate(ctx, missing)
			var refusal *Refusal
			if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization || refusal.Code != CodeForbidden {
				t.Fatalf("an unknown ledger: %v", err)
			}

			// The tenant beside the zone: `platform`, the zone's own, decides as when left out;
			// another tenant, an Account ID, holds no such zone, so the request is refused, never
			// decided.
			named := ask("alice")
			named.Tenant = TenantPlatform.String()
			permit, err = client.Evaluate(ctx, named)
			if err != nil || !permit.Decision {
				t.Fatalf("alice reads, the tenant named: %+v %v", permit, err)
			}
			elsewhere := ask("alice")
			elsewhere.Tenant = "1048293746102938"
			_, err = client.Evaluate(ctx, elsewhere)
			if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization || refusal.Code != CodeForbidden {
				t.Fatalf("a zone of another tenant: %v", err)
			}

			// An authenticated caller asks for a signed response: the plane signs it.
			signed := ask("alice")
			signed.RequestNonce = "ZTJlLW5vbmNlLTE2LWJ5dGVz"
			answer, err := client.Evaluate(ctx, signed)
			if err != nil || answer.Attestation == nil || answer.Attestation.Signature == "" {
				t.Fatalf("a signed response: %+v %v", answer, err)
			}

			configuration, err := client.GetConfiguration(ctx)
			if err != nil || configuration.Version == "" || configuration.Stage == "" ||
				configuration.Limits["max_evaluations"] == 0 || configuration.ResponseSigning.State == "" {
				t.Fatalf("the discovery document: %+v %v", configuration, err)
			}
		})
	}

	// Without a credential, the TLS listener refuses the decision; the mutual TLS listener refuses
	// the connection, which shows no certificate.
	anonymous, err := NewClient(tls.endpoint, WithCAFile(tls.trust))
	if err != nil {
		t.Fatal(err)
	}
	defer anonymous.Close()
	_, err = anonymous.Evaluate(context.Background(), ask("alice"))
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization {
		t.Fatalf("a call without a credential: %v", err)
	}

	// A data plane is proved by its identifier: another resource is refused at the handshake.
	other, err := NewClient(tls.endpoint, WithCAFile(tls.trust),
		WithResource("permguard://cluster.local/global/local-region/platform/data-plane/other"), WithCredential(credentialOf(t, tls)),
		WithExpectIdentifier())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Evaluate(context.Background(), ask("alice")); !errors.As(err, &refusal) || refusal.Code != CodeIdentityMismatch {
		t.Fatalf("another data plane's identifier: %v", err)
	}
}
