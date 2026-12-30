.PHONY: build test run rpm

build:
	go build -o repoz ./cmd/repoz

test:
	go test ./...

run:
	REPOZ_CONFIG=$${REPOZ_CONFIG:-./config.example.json} go run ./cmd/repoz

rpm:
	mkdir -p rpmbuild/SOURCES rpmbuild/SPECS
	tar --exclude=rpmbuild --exclude=data --exclude=.git -czf rpmbuild/SOURCES/repoz-0.7.0.tar.gz --transform 's,^,repoz-0.7.0/,' .
	rpmbuild --define "_topdir $(CURDIR)/rpmbuild" -ba deploy/repoz.spec
