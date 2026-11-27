.PHONY: build build-arm64 deploy clean

BINARY_NAME=conntrack-dashboard
ROUTER_HOST ?= root@router.local

build:
	go build -o $(BINARY_NAME) main.go conntrack.go ipfix.go

build-arm64:
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="-s -w" -o $(BINARY_NAME)-arm64 main.go conntrack.go ipfix.go

deploy: build-arm64
	ssh $(ROUTER_HOST) "systemctl stop conntrack-dashboard || true"
	scp $(BINARY_NAME)-arm64 $(ROUTER_HOST):/usr/local/bin/$(BINARY_NAME)
	scp conntrack-dashboard.service $(ROUTER_HOST):/etc/systemd/system/
	ssh $(ROUTER_HOST) "systemctl daemon-reload && systemctl enable --now conntrack-dashboard && systemctl restart conntrack-dashboard"

clean:
	rm -f $(BINARY_NAME) $(BINARY_NAME)-arm64
