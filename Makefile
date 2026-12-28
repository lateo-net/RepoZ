.PHONY: build test run

build:
	go build -o repoz ./cmd/repoz

test:
	go test ./...

run:
	REPOZ_CONFIG=$${REPOZ_CONFIG:-./config.example.json} go run ./cmd/repoz
