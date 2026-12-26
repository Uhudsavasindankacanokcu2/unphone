# Contributing

`unphone` uses the Go standard library only.

```sh
gofmt -w .
go vet ./...
go test -race ./...
go build -o unphone ./cmd/unphone && ./unphone test
```

When adding telemetry domains in `internal/intel/intel.go`, keep entries label-boundary accurate (avoid overly broad parent domains) and add a matching unit test in `internal/intel/intel_test.go`.
