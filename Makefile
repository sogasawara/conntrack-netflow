.PHONY: build build-arm64 deploy package clean

BINARY_NAME=conntrack-dashboard
ROUTER_HOST ?= root@router.local
VERSION ?= $(shell git describe --tags --exact-match 2>/dev/null | sed 's/^v//' || echo 0.1.0)
NFPM ?= $(shell command -v nfpm 2>/dev/null || echo "go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.49.0")
PKG_ARCHES ?= amd64 arm64

build:
	go build -o $(BINARY_NAME) .

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o $(BINARY_NAME)-arm64 .

deploy: build-arm64
	ssh $(ROUTER_HOST) "systemctl stop conntrack-dashboard || true"
	scp $(BINARY_NAME)-arm64 $(ROUTER_HOST):/usr/local/bin/$(BINARY_NAME)
	scp conntrack-dashboard.service $(ROUTER_HOST):/etc/systemd/system/
	ssh $(ROUTER_HOST) "systemctl daemon-reload && systemctl enable --now conntrack-dashboard && systemctl restart conntrack-dashboard"

package:
	mkdir -p dist
	chmod +x packaging/scripts/*.sh
	sed 's|/usr/local/bin/|/usr/bin/|g' conntrack-dashboard.service > dist/conntrack-dashboard.service
	@set -e; for arch in $(PKG_ARCHES); do \
		echo "==> Building binary and packages for $$arch (version $(VERSION))"; \
		CGO_ENABLED=0 GOOS=linux GOARCH=$$arch go build -ldflags="-s -w" -o dist/$(BINARY_NAME)-$$arch . ; \
		sed -e "s|\$${ARCH}|$$arch|g" -e "s|\$${VERSION}|$(VERSION)|g" packaging/nfpm.yaml > dist/nfpm-$$arch.yaml ; \
		$(NFPM) package --config dist/nfpm-$$arch.yaml --packager deb --target dist/ ; \
		$(NFPM) package --config dist/nfpm-$$arch.yaml --packager rpm --target dist/ ; \
	done

clean:
	rm -rf $(BINARY_NAME) $(BINARY_NAME)-arm64 dist/
