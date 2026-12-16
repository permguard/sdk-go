// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package permguard

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protowire"
)

// The SPIFFE Workload API, read for an X.509-SVID: the local socket a workload reads its SVIDs
// from, `unix://` and an absolute path, or `tcp://` and an IP address with its port.
//
// | Step   | Here                                                                                  |
// | ------ | ------------------------------------------------------------------------------------- |
// | ask    | `SpiffeWorkloadAPI/FetchX509SVID`, with the `workload.spiffe.io: true` metadata        |
// | answer | the first message of the stream: every SVID the workload is entitled to              |
// | choose | the one of the SPIFFE ID named; without one, the only one, and several are refused   |
// | read   | the SVID's certificates, DER one after the other, and its key, PKCS#8 DER            |
// | again  | an SVID is held until half its validity has passed, as SPIRE rotates it, then read anew |
//
// Only the X.509-SVID is read: a JWT-SVID is a bearer, refused for workloads.

const (
	workloadMethod  = "/SpiffeWorkloadAPI/FetchX509SVID"
	workloadHeader  = "workload.spiffe.io"
	workloadTimeout = 10 * time.Second
	workloadRetry   = 30 * time.Second
)

type workloadAPI struct {
	socket string
	target string
	id     string

	mu      sync.Mutex
	chain   []byte
	key     []byte
	renewAt time.Time
}

// newWorkloadAPI is the Workload API at `socket`, taking the SVID of `id`, or the only one.
func newWorkloadAPI(socket, id string) (*workloadAPI, error) {
	parsed, err := url.Parse(socket)
	if err != nil {
		return nil, usage(fmt.Sprintf("the Workload API socket `%s` does not read: %v", socket, err))
	}
	var target string
	switch parsed.Scheme {
	case "unix":
		if parsed.Host != "" || !strings.HasPrefix(parsed.Path, "/") || parsed.RawQuery != "" || parsed.Fragment != "" {
			return nil, usage(fmt.Sprintf("the Workload API socket `%s` is `unix://` and an absolute path", socket))
		}
		target = "unix://" + parsed.Path
	case "tcp":
		host, port, splitErr := net.SplitHostPort(parsed.Host)
		if splitErr != nil || net.ParseIP(host) == nil || port == "" || (parsed.Path != "" && parsed.Path != "/") {
			return nil, usage(fmt.Sprintf("the Workload API socket `%s` is `tcp://` and an IP address with its port", socket))
		}
		target = "passthrough:///" + parsed.Host
	default:
		return nil, usage(fmt.Sprintf("the Workload API socket `%s` is `unix://` or `tcp://`", socket))
	}
	if id != "" && (!strings.HasPrefix(id, "spiffe://") || strings.Count(id, "/") < 3) {
		return nil, usage(fmt.Sprintf("`%s` is not a SPIFFE ID with a path", id))
	}
	return &workloadAPI{socket: socket, target: target, id: id}, nil
}

func (w *workloadAPI) String() string {
	if w.id != "" {
		return fmt.Sprintf("the SVID %s of the Workload API at %s", w.id, w.socket)
	}
	return "the SVID of the Workload API at " + w.socket
}

// fetch is the SVID's chain and key, as PEM: the one held until half its validity has passed,
// else read from the socket now.
func (w *workloadAPI) fetch() ([]byte, []byte, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.chain != nil && time.Now().Before(w.renewAt) {
		return w.chain, w.key, nil
	}
	svids, err := w.ask()
	if err != nil && w.chain != nil {
		// The agent down for a moment: the SVID held serves, and the socket is asked again later,
		// never at every call.
		w.renewAt = time.Now().Add(workloadRetry)
		return w.chain, w.key, nil
	}
	if err != nil {
		return nil, nil, usage(fmt.Sprintf("%s: %v", w, err))
	}
	chosen, err := w.choose(svids)
	if err != nil {
		return nil, nil, usage(err.Error())
	}
	certificates, err := x509.ParseCertificates(chosen.certificates)
	if err != nil || len(certificates) == 0 {
		return nil, nil, usage(fmt.Sprintf("%s: its certificates do not read", w))
	}
	var chain []byte
	for _, certificate := range certificates {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Raw})...)
	}
	leaf := certificates[0]
	w.chain = chain
	w.key = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: chosen.key})
	w.renewAt = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2)
	return w.chain, w.key, nil
}

// svid is one X.509-SVID of the answer.
type svid struct {
	id           string
	certificates []byte
	key          []byte
}

func (w *workloadAPI) choose(svids []svid) (svid, error) {
	if w.id != "" {
		for _, held := range svids {
			if held.id == w.id {
				return held, nil
			}
		}
		return svid{}, fmt.Errorf("the Workload API at %s gives no SVID %s", w.socket, w.id)
	}
	switch len(svids) {
	case 0:
		return svid{}, fmt.Errorf("the Workload API at %s gives no SVID", w.socket)
	case 1:
		return svids[0], nil
	default:
		return svid{}, fmt.Errorf("the Workload API at %s gives %d SVIDs: name the one to take "+
			"(CredentialsFromWorkloadAPI)", w.socket, len(svids))
	}
}

// ask is every SVID the socket gives now: the first message of `FetchX509SVID`.
func (w *workloadAPI) ask() ([]svid, error) {
	connection, err := grpc.NewClient(w.target, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return nil, err
	}
	defer connection.Close()
	ctx, cancel := context.WithTimeout(context.Background(), workloadTimeout)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, workloadHeader, "true")
	stream, err := connection.NewStream(ctx, &grpc.StreamDesc{ServerStreams: true}, workloadMethod,
		grpc.ForceCodec(rawCodec{}))
	if err != nil {
		return nil, err
	}
	// X509SVIDRequest is empty.
	if err := stream.SendMsg(&rawMessage{}); err != nil {
		return nil, err
	}
	if err := stream.CloseSend(); err != nil {
		return nil, err
	}
	var answer rawMessage
	if err := stream.RecvMsg(&answer); err != nil {
		return nil, err
	}
	return readSVIDs(answer.bytes)
}

// readSVIDs reads X509SVIDResponse: its SVIDs, field 1; the CRLs and federated bundles it also
// carries are the Authority Plane's to read, never a client's.
func readSVIDs(message []byte) ([]svid, error) {
	var svids []svid
	err := eachField(message, func(number protowire.Number, value []byte) error {
		if number != 1 {
			return nil
		}
		var read svid
		err := eachField(value, func(number protowire.Number, value []byte) error {
			switch number {
			case 1:
				read.id = string(value)
			case 2:
				read.certificates = append([]byte(nil), value...)
			case 3:
				read.key = append([]byte(nil), value...)
			}
			return nil
		})
		svids = append(svids, read)
		return err
	})
	return svids, err
}

// eachField calls `each` with the bytes of every length-delimited field of `message`, skipping the
// others.
func eachField(message []byte, each func(protowire.Number, []byte) error) error {
	for len(message) > 0 {
		number, kind, length := protowire.ConsumeTag(message)
		if length < 0 {
			return errors.New("the answer is no protobuf message")
		}
		message = message[length:]
		if kind != protowire.BytesType {
			length = protowire.ConsumeFieldValue(number, kind, message)
			if length < 0 {
				return errors.New("the answer is no protobuf message")
			}
			message = message[length:]
			continue
		}
		value, length := protowire.ConsumeBytes(message)
		if length < 0 {
			return errors.New("the answer is no protobuf message")
		}
		message = message[length:]
		if err := each(number, value); err != nil {
			return err
		}
	}
	return nil
}

// rawMessage is a message whose bytes are read and written as they are.
type rawMessage struct{ bytes []byte }

type rawCodec struct{}

func (rawCodec) Marshal(message any) ([]byte, error) { return message.(*rawMessage).bytes, nil }

func (rawCodec) Unmarshal(data []byte, message any) error {
	message.(*rawMessage).bytes = append([]byte(nil), data...)
	return nil
}

func (rawCodec) Name() string { return "proto" }
