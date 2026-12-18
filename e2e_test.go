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

// The data plane `scripts/e2e-server.sh` started, from the Permguard build PERMGUARD_CONTRACT pins,
// serving a ledger `e2e/policies` that permits `User:alice` to `read`. Its HTTP listener runs TLS,
// its gRPC listener mutual TLS; an application `…/application/e2e`, attested by the development
// authority, and a service account of the tenant `application`, whose key file E2E_SECRET_KEY_FILE
// names, hold `evaluator` on the zone, toward every Data Plane.
type e2eServer struct {
	https, grpcs, resource string
	trust                  string
}

func e2eEnvironment(t *testing.T) e2eServer {
	t.Helper()
	server := e2eServer{
		https:    os.Getenv("E2E_HTTPS"),
		grpcs:    os.Getenv("E2E_GRPCS"),
		resource: os.Getenv("E2E_RESOURCE"),
	}
	authority := os.Getenv("E2E_CA_FILE")
	if server.https == "" || server.grpcs == "" || server.resource == "" || authority == "" ||
		os.Getenv(EnvPlatformEndpoint) == "" || os.Getenv(EnvTLSCertFile) == "" {
		t.Fatal("E2E_HTTPS, E2E_GRPCS, E2E_RESOURCE, E2E_CA_FILE, PERMGUARD_PLATFORM_ENDPOINT and " +
			"PERMGUARD_TLS_CERT_FILE name what scripts/e2e-server.sh started")
	}
	server.trust = authority
	return server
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

// Against a real data plane, with the attestation the environment names: a token got from the
// Authority Plane the Platform Plane names, bound to the key with a DPoP proof over TLS and to the
// certificate over mutual TLS, and the server proved to be the resource. A permit with its
// evidence, a deny, a batch, a refusal, a signed response, and the discovery document; a call
// without a credential is refused.
func TestAgainstARealDataPlane(t *testing.T) {
	server := e2eEnvironment(t)
	for name, endpoint := range map[string]string{"HTTP, TLS and DPoP": server.https, "gRPC, mutual TLS": server.grpcs} {
		t.Run(name, func(t *testing.T) {
			credentials, err := CredentialsFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			client, err := NewClient(endpoint, WithCAFile(server.trust), WithResource(server.resource),
				WithCredentials(credentials), WithExpectIdentifier())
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

			// The tenant beside the zone: `application`, the zone's own, decides as when left out;
			// another tenant holds no such zone, so the request is refused, never decided.
			named := ask("alice")
			named.Tenant = "application"
			permit, err = client.Evaluate(ctx, named)
			if err != nil || !permit.Decision {
				t.Fatalf("alice reads, the tenant named: %+v %v", permit, err)
			}
			elsewhere := ask("alice")
			elsewhere.Tenant = "0198f2aa-0000-7000-8000-000000000077"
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
	anonymous, err := NewClient(server.https, WithCAFile(server.trust))
	if err != nil {
		t.Fatal(err)
	}
	defer anonymous.Close()
	_, err = anonymous.Evaluate(context.Background(), ask("alice"))
	var refusal *Refusal
	if !errors.As(err, &refusal) || refusal.Class != ClassAuthorization {
		t.Fatalf("a call without a credential: %v", err)
	}

	// An access key gets a bearer token toward the TLS listener; the mutual TLS listener asks for a
	// certificate it does not have, and is refused before anything is sent.
	if keyFile := os.Getenv("E2E_SECRET_KEY_FILE"); keyFile != "" {
		accessKey, err := CredentialsFromSecretKeyFile(keyFile)
		if err != nil {
			t.Fatal(err)
		}
		for endpoint, refused := range map[string]bool{server.https: false, server.grpcs: true} {
			client, err := NewClient(endpoint, WithCAFile(server.trust), WithResource(server.resource),
				WithCredentials(accessKey))
			if err != nil {
				t.Fatal(err)
			}
			permit, err := client.Evaluate(context.Background(), ask("alice"))
			switch {
			case refused && (!errors.As(err, &refusal) || refusal.Code != CodeTLSClientCertificateRequired):
				t.Fatalf("an access key toward mutual TLS: %v", err)
			case !refused && (err != nil || !permit.Decision):
				t.Fatalf("an access key toward TLS: %+v %v", permit, err)
			}
			_ = client.Close()
		}
	}

	// A data plane is proved by its identifier: another resource is refused at the handshake.
	credentials, err := CredentialsFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewClient(server.https, WithCAFile(server.trust),
		WithResource("permguard://localhost/global/local/data-plane/other"), WithCredentials(credentials), WithExpectIdentifier())
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	if _, err := other.Evaluate(context.Background(), ask("alice")); !errors.As(err, &refusal) || refusal.Code != CodeIdentityMismatch {
		t.Fatalf("another data plane's identifier: %v", err)
	}
}
