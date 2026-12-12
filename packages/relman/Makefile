VERSION ?= 0.1.0-dev
LDFLAGS := -s -w -X main.Version=$(VERSION)

.PHONY: check-english check-doc-sync vet test build verify

check-english:
	go run ./scripts/check-english

check-doc-sync:
	go run ./scripts/check-doc-sync

vet:
	go vet ./...

test:
	CGO_ENABLED=0 go test -v -count=1 ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o bin/relman ./cmd/relman

verify: check-english check-doc-sync vet test build
