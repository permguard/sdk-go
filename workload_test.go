// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package permguard

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

// testWorkloadAPI serves `FetchX509SVID` on a unix socket, answering the SVIDs given, each a
// SPIFFE ID with its certificate and key, and refusing a request without `workload.spiffe.io`.
func testWorkloadAPI(t *testing.T, svids map[string][2][]byte) string {
	t.Helper()
	directory, err := os.MkdirTemp("", "spire")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(directory) })
	socket := filepath.Join(directory, "agent.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	server := grpc.NewServer(grpc.ForceServerCodec(rawCodec{}),
		grpc.UnknownServiceHandler(func(_ any, stream grpc.ServerStream) error {
			method, _ := grpc.MethodFromServerStream(stream)
			held, _ := metadata.FromIncomingContext(stream.Context())
			if method != workloadMethod || len(held.Get(workloadHeader)) != 1 || held.Get(workloadHeader)[0] != "true" {
				return errors.New("not a Workload API request")
			}
			if err := stream.RecvMsg(&rawMessage{}); err != nil {
				return err
			}
			var answer []byte
			for id, svid := range svids {
				var entry []byte
				entry = protowire.AppendTag(entry, 1, protowire.BytesType)
				entry = protowire.AppendString(entry, id)
				entry = protowire.AppendTag(entry, 2, protowire.BytesType)
				entry = protowire.AppendBytes(entry, svid[0])
				entry = protowire.AppendTag(entry, 3, protowire.BytesType)
				entry = protowire.AppendBytes(entry, svid[1])
				answer = protowire.AppendTag(answer, 1, protowire.BytesType)
				answer = protowire.AppendBytes(answer, entry)
			}
			return stream.SendMsg(&rawMessage{bytes: answer})
		}))
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(server.Stop)
	return "unix://" + socket
}

func testSVID(t *testing.T, ca *testCA, id string) [2][]byte {
	t.Helper()
	key := newECKey(t)
	der := ca.issue(t, key.Public(), id, time.Now().Add(time.Hour))
	pkcs8, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return [2][]byte{der, pkcs8}
}

// SDKs, SPIFFE: the X.509-SVID of the Workload API is a credential as a certificate's files are:
// its SPIFFE ID the `client_id` at the token endpoint, the one SVID of the socket or the one named.
// The socket is the one named, PERMGUARD_CREDENTIAL_SPIFFE_SOCKET in the environment, or
// SPIFFE_ENDPOINT_SOCKET when CredentialFromSPIFFE names none; SPIFFE_ENDPOINT_SOCKET alone is no
// credential of the environment.
func TestAnSVIDOfTheWorkloadAPIIsTheClientsCredential(t *testing.T) {
	ca := newTestCA(t)
	const checkout, other = "spiffe://acme.com/ns/checkout/sa/checkout", "spiffe://acme.com/ns/checkout/sa/other"
	one := testWorkloadAPI(t, map[string][2][]byte{checkout: testSVID(t, ca, checkout)})
	credential, err := CredentialFromSPIFFE(one, "")
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := credential.Certificate(context.Background())
	if err != nil || certificate.Identifier() != checkout {
		t.Fatalf("the SVID: %v", err)
	}
	key, err := credential.ProofKey(context.Background())
	if err != nil || key.JKT() != certificate.proof.JKT() {
		t.Fatalf("the SVID's proof key is its own key: %v", err)
	}

	// Through a client: the SVID shown at the token endpoint, its SPIFFE ID the client_id, and its
	// token bound to it beside it on mutual TLS.
	authority := newTestAuthority(t, ca)
	endpoint, check := testHTTPPlane(t, ca, true, "")
	permitted(t, clientOf(t, ca, authority, endpoint, credential))
	if ask := authority.lastAsk(); ask.form.Get("client_id") != checkout || !ask.certificate || ask.proved {
		t.Fatalf("the token was asked as %+v", ask)
	}
	if calls := check.calls(); len(calls) != 1 || calls[0] != "certificate:"+certificate.X5t() {
		t.Fatalf("the plane saw %v", calls)
	}

	for _, name := range []string{EnvCredentialCert, EnvCredentialKey, EnvCredentialChain, EnvCredentialSPIFFESocket, EnvCredentialSPIFFEID, EnvCredentialJWTFile} {
		t.Setenv(name, "")
	}
	t.Setenv(EnvSPIFFEEndpointSocket, one)
	if _, err := CredentialFromEnv(); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "SPIFFE_ENDPOINT_SOCKET alone is no credential") {
		t.Fatalf("SPIFFE_ENDPOINT_SOCKET alone: %v", err)
	}
	if credential, err := CredentialFromSPIFFE("", ""); err != nil {
		t.Fatalf("the socket of SPIFFE_ENDPOINT_SOCKET: %v", err)
	} else if certificate, err := credential.Certificate(context.Background()); err != nil || certificate.Identifier() != checkout {
		t.Fatalf("the SVID of SPIFFE_ENDPOINT_SOCKET: %v", err)
	}
	t.Setenv(EnvCredentialSPIFFESocket, one)
	if credential, err := CredentialFromEnv(); err != nil {
		t.Fatalf("PERMGUARD_CREDENTIAL_SPIFFE_SOCKET: %v", err)
	} else if certificate, err := credential.Certificate(context.Background()); err != nil || certificate.Identifier() != checkout {
		t.Fatalf("the SVID of PERMGUARD_CREDENTIAL_SPIFFE_SOCKET: %v", err)
	}
	t.Setenv(EnvSPIFFEEndpointSocket, "")
	t.Setenv(EnvCredentialSPIFFESocket, "")
	if _, err := CredentialFromSPIFFE("", ""); refusalCode(err) != CodeUsage ||
		!strings.Contains(err.Error(), EnvCredentialSPIFFESocket) || !strings.Contains(err.Error(), EnvSPIFFEEndpointSocket) {
		t.Fatalf("no socket: %v", err)
	}

	two := testWorkloadAPI(t, map[string][2][]byte{checkout: testSVID(t, ca, checkout), other: testSVID(t, ca, other)})
	credential, _ = CredentialFromSPIFFE(two, "")
	if _, err := credential.Certificate(context.Background()); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "2 SVIDs") {
		t.Fatalf("two SVIDs, none named: %v", err)
	}
	credential, _ = CredentialFromSPIFFE(two, other)
	if certificate, err := credential.Certificate(context.Background()); err != nil || certificate.Identifier() != other {
		t.Fatalf("the SVID named: %v", err)
	}
	for _, socket := range []string{"/run/spire/agent.sock", "unix://relative/agent.sock", "tcp://spire.acme.com:8081", "http://127.0.0.1:8081"} {
		if _, err := CredentialFromSPIFFE(socket, ""); refusalCode(err) != CodeUsage {
			t.Errorf("%s: %v", socket, err)
		}
	}
	if _, err := CredentialFromSPIFFE(one, "checkout"); refusalCode(err) != CodeUsage {
		t.Errorf("an SVID named without its SPIFFE ID: %v", err)
	}
}
