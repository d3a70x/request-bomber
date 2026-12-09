.PHONY: fmt tidy vet test race bench run testserver verify

fmt:
	go fmt ./...

tidy:
	go mod tidy

vet:
	go vet ./...

test:
	go test ./...

race:
	go test -race ./...

bench:
	go test -bench=. -benchmem ./...
	go run ./cmd/bench

run:
	go run ./cmd/server

testserver:
	go run ./cmd/testserver

verify: tidy fmt vet test race bench
