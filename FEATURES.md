# Feature Record

## 2026-06-24 - mDNS Asset Mapping CLI

Implemented the first public version of `mdnsmap`, a Golang CLI for discovering mDNS assets and filtering them by CIDR and SRV port.

### Delivered

- CLI flags:
  - `--cidr`: filters discovered A/AAAA/source IP addresses.
  - `--ports`: filters discovered SRV ports.
  - `--timeout`: controls mDNS listen/query window.
  - `--format`: supports `text` and `json`.
  - `--ipv6`: enables AAAA follow-up queries for discovered SRV targets.
- mDNS discovery:
  - Queries `_services._dns-sd._udp.local`.
  - Queries common service types such as `_http._tcp.local`, `_smb._tcp.local`, `_qdiscover._tcp.local`, `_device-info._tcp.local`, and `_afpovertcp._tcp.local`.
  - Parses PTR, SRV, TXT, A, AAAA, TTL, source IP, service instance, and target host.
- Asset model:
  - Aggregates observations by service instance, target host, service, and port.
  - Preserves portless informational records such as `device-info` when CIDR matches.
  - Generates deep mDNS banners from Name, IPv4, IPv6, Hostname, TTL, and TXT fields.
- Output:
  - Human-readable text output similar to the task sample.
  - JSON output for automation.
- Verification:
  - Unit tests for port parsing, service parsing, mDNS record parsing, asset filtering, and banner generation.
  - `go test ./...` and `go build ./cmd/mdnsmap` pass.

### Known Limits

- mDNS discovery works best on the same L2 network segment.
- CIDR and ports are filters over mDNS results, not active per-IP/per-port mDNS scans.
- IPv6 support is limited to AAAA follow-up queries; full IPv6 multicast interface handling is future work.
- Protocol-level HTTP/SMB/AFP banner grabbing is intentionally out of scope for this version.
