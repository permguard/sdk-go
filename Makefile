# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0

.DEFAULT_GOAL := build

# The golangci-lint the repository is checked with, built by the Go that builds the SDK, so it
# reads that Go's export data (v1.64.8 cannot read Go 1.27's).
GOLANGCI_LINT := go run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.16.0

brew:
	brew install staticcheck
	brew install gofumpt
	brew install protobuf

install:
	go install google.golang.org/protobuf/cmd/protoc-gen-go@v1.36.5
	go install google.golang.org/grpc/cmd/protoc-gen-go-grpc@v1.5.1
	go install github.com/google/addlicense@latest

clean:
	rm -rf dist/
	rm -rf tmp/
	rm -f coverage.out
	rm -f result.json

init-dependency:
	go get -u google.golang.org/grpc v1.69.4
	go get -u google.golang.org/protobuf v1.36.3

mod:
	go mod download
	go mod tidy

protoc:
	protoc proto/v1/*.proto \
		--go_out=internal/grpc/v1 --go_opt=paths=source_relative \
		--go-grpc_out=internal/grpc/v1 --go-grpc_opt=require_unimplemented_servers=false,paths=source_relative \
		--proto_path=proto/v1
	bash scripts/header-generated.sh internal/grpc/v1/pdp.pb.go internal/grpc/v1/pdp_grpc.pb.go

check:
	staticcheck  ./...

lint:
	go vet ./...
	gofmt -s -w .
	gofumpt -l -w .
	$(GOLANGCI_LINT) run --default=none --enable staticcheck ./...

lint-fix:
	gofmt -s -w .
	go vet ./...
	gofumpt -l -w .
	$(GOLANGCI_LINT) run ./... --fix

test:
	go test ./...

coverage:
	go test -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out
	go tool cover -html=coverage.out
	rm coverage.out

coverage-plugin:
	go test -coverprofile=coverage.out ./plugin/...
	go tool cover -func=coverage.out
	go tool cover -html=coverage.out
	rm coverage.out

converage-%:
	go test -coverprofile=coverage.out ./...

converage-json:
	go test -json -coverprofile=coverage.out ./... > result.json

# disallow any parallelism (-j) for Make. This is necessary since some
# commands during the build process create temporary files that collide
# under parallel conditions.
.NOTPARALLEL:

.PHONY: clean mod lint lint-fix
