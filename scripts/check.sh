#!/bin/sh
# Local / CI checks. Requires Go >= 1.26; PHP >= 8.2 (ext-curl) when available.
set -eu
go mod verify
test -z "$(gofmt -l .)" || { gofmt -l .; echo "gofmt needed"; exit 1; }
go vet ./...
go test -race ./... 2>/dev/null || go test ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./...
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /dev/null ./cmd/fediprobe
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /dev/null ./cmd/fediprobe-discover
PHP=${PHP:-php}
if command -v "$PHP" >/dev/null 2>&1; then
	for f in php/src/*.php php/tests/*.php; do "$PHP" -l "$f" >/dev/null; done
	"$PHP" php/tests/run.php
else
	echo "php not found: skipping the PHP implementation (set PHP=/path/to/php)"
fi
