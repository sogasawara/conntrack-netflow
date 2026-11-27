# Conntrack Dashboard & IPFIX Exporter

A lightweight, zero-dependency Go daemon that reads Linux Netfilter connection tracking state directly from `/proc/net/nf_conntrack` and provides:

1. **Live Web Dashboard** — embedded single-page UI with 60s auto-refresh, SNAT/DNAT flow correlation, hardware offload (`[HW_OFFLOAD]` / `[OFFLOAD]`) visibility, RFC 5952 compressed IPv6 rendering, interface badge mapping, and clickable IP/port drill-down modals.
2. **IPFIX (NetFlow v10) UDP Exporter** — streams IPv4 (Template 256) and IPv6 (Template 257) connection deltas with pre/post-NAT translation tuples (`postNATSourceIPv4Address`, `postNATDestinationIPv4Address`, `postNAPTSourceTransportPort`, `postNAPTDestinationTransportPort`, and IPv6 equivalents) and millisecond timestamps to collectors such as `nfcapd`.

## Building

Requires Go 1.24+ (standard library only, `CGO_ENABLED=0`).

```bash
# Local build
make build

# Cross-compile static ARM64 binary
make build-arm64
```

## Usage

```bash
# Run web dashboard + IPFIX exporter
./conntrack-dashboard -listen 192.168.1.1:8080 -netflow-target 192.168.1.10:9995

# Run headless IPFIX exporter only (no HTTP server)
./conntrack-dashboard -no-http -netflow-target 192.168.1.10:9995
```

### Flags

| Flag | Default | Description |
| --- | --- | --- |
| `-listen` | `:8080` | `address:port` for the HTTP server (empty disables HTTP) |
| `-no-http` | `false` | Run headless IPFIX exporter only |
| `-interval` | `5s` | Polling and IPFIX export interval |
| `-proc` | `/proc/net/nf_conntrack` | Path to Netfilter conntrack proc entry |
| `-netflow-target` | `""` | Optional IPFIX/NetFlow UDP collector (`host:port`) |

## Systemd Deployment

Edit [`conntrack-dashboard.service`](conntrack-dashboard.service) with your desired `-listen` address and optional `-netflow-target`, then deploy via SSH:

```bash
make deploy ROUTER_HOST=root@your-router
```

## Testing

```bash
go test -v ./...
```
