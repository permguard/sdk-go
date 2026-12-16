// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

//go:build unix

package permguard

import (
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

// SDKs, SPIFFE: the X.509-SVID of the Workload API is an attestation as a certificate's files are:
// its SPIFFE ID the `client_id` at the token endpoint, the one SVID of the socket or the one named.
func TestAnSVIDOfTheWorkloadAPIIsTheClientsAttestation(t *testing.T) {
	ca := newTestCA(t)
	const checkout, other = "spiffe://acme.com/ns/checkout/sa/checkout", "spiffe://acme.com/ns/checkout/sa/other"
	one := testWorkloadAPI(t, map[string][2][]byte{checkout: testSVID(t, ca, checkout)})
	credentials, err := CredentialsFromWorkloadAPI(one, "")
	if err != nil {
		t.Fatal(err)
	}
	attested, err := credentials.attestation.current()
	if err != nil || attested.identifier != checkout {
		t.Fatalf("the SVID: %v", err)
	}
	t.Setenv(EnvSecretKeyFile, "")
	t.Setenv(EnvTLSCertFile, "")
	t.Setenv(EnvTLSKeyFile, "")
	t.Setenv(EnvSPIFFESocket, one)
	if credentials, err := CredentialsFromEnv(); err != nil || credentials.attestation == nil {
		t.Fatalf("SPIFFE_ENDPOINT_SOCKET: %v", err)
	}

	two := testWorkloadAPI(t, map[string][2][]byte{checkout: testSVID(t, ca, checkout), other: testSVID(t, ca, other)})
	credentials, _ = CredentialsFromWorkloadAPI(two, "")
	if _, err := credentials.attestation.current(); refusalCode(err) != CodeUsage || !strings.Contains(err.Error(), "2 SVIDs") {
		t.Fatalf("two SVIDs, none named: %v", err)
	}
	credentials, _ = CredentialsFromWorkloadAPI(two, other)
	if attested, err := credentials.attestation.current(); err != nil || attested.identifier != other {
		t.Fatalf("the SVID named: %v", err)
	}
	for _, socket := range []string{"/run/spire/agent.sock", "unix://relative/agent.sock", "tcp://spire.acme.com:8081", "http://127.0.0.1:8081"} {
		if _, err := CredentialsFromWorkloadAPI(socket, ""); refusalCode(err) != CodeUsage {
			t.Errorf("%s: %v", socket, err)
		}
	}
	if _, err := CredentialsFromWorkloadAPI(one, "checkout"); refusalCode(err) != CodeUsage {
		t.Errorf("an SVID named without its SPIFFE ID: %v", err)
	}
}
