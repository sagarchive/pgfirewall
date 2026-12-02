.PHONY: fmt test race vet build selftest verify integration

fmt:
	gofmt -w $$(find . -name '*.go' -type f)

test:
	go test ./...

race:
	go test -race ./...

vet:
	go vet ./...

build:
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/pgfirewall ./cmd/pgfirewall

selftest:
	go run ./cmd/pgfirewall selftest

verify: fmt test race vet
	mkdir -p dist
	CGO_ENABLED=0 go build -trimpath -ldflags='-s -w' -o dist/pgfirewall ./cmd/pgfirewall
	./dist/pgfirewall selftest

integration:
	./integration/run.sh
