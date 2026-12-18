// Copyright (c) 2022 Nitro Agility S.r.l.
// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"

	permguard "github.com/permguard/sdk-go"
)

func main() {
	// A development data plane answers in the clear and without a credential; any other is named by
	// its identifier, PERMGUARD_RESOURCE, and asked with the credential the environment names.
	endpoint := os.Getenv("PERMGUARD_PDP_URL")
	if endpoint == "" {
		endpoint = "grpc://localhost:7443"
	}
	var options []permguard.Option
	if resource := os.Getenv("PERMGUARD_RESOURCE"); resource != "" {
		credentials, err := permguard.CredentialsFromEnv()
		if err != nil {
			log.Fatal(err)
		}
		options = append(options, permguard.WithResource(resource), permguard.WithCredentials(credentials))
	}

	client, err := permguard.NewClient(endpoint, options...)
	if err != nil {
		log.Fatal(err)
	}
	defer client.Close()

	response, err := client.Evaluate(context.Background(), &permguard.EvaluateRequest{
		Zone:    "acme",
		Ledger:  "main-ledger",
		Subject: &permguard.Entity{Type: "User", ID: "alice"},
		Resource: &permguard.Entity{
			Type: "Document",
			ID:   "budget-2026",
		},
		Action:    &permguard.Action{Name: "read"},
		RequestID: "example-1",
	})
	if err != nil {
		var refusal *permguard.Refusal
		if errors.As(err, &refusal) {
			log.Fatalf("PDP refused the request: class=%s code=%s message=%s", refusal.Class, refusal.Code, refusal.Message)
		}
		log.Fatal(err)
	}

	fmt.Printf("permitted: %t\n", response.Decision)
}
