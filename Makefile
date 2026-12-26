.PHONY: build test race bench vet fmt install clean

BINARY := unphone
LDFLAGS := -s -w -X main.version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev) -X main.commit=$(shell git rev-parse --short HEAD 2>/dev/null || echo none)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="$(LDFLAGS)" -o $(BINARY) ./cmd/unphone

test:
	go test -v ./...

race:
	go test -race ./...

bench:
	go test -bench=. -benchmem ./internal/intel

vet:
	go vet ./...

fmt:
	gofmt -w .

install:
	CGO_ENABLED=0 go install -trimpath -ldflags="$(LDFLAGS)" ./cmd/unphone

clean:
	rm -f $(BINARY)
	rm -rf dist/
