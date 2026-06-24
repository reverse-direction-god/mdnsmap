# mdnsmap

`mdnsmap` is a Golang CLI for discovering mDNS assets on a local network and filtering the discovered records by CIDR and SRV port range.

It treats mDNS as multicast service discovery, not as per-IP/per-port scanning. `--cidr` filters response IPs, and `--ports` filters SRV record ports.

## Features

- Discovers mDNS/DNS-SD services through multicast queries.
- Parses PTR, SRV, TXT, A, AAAA, TTL, service instance, source IP, target host, and service type records.
- Filters assets by CIDR and SRV port range.
- Generates deep mDNS banners containing `Name`, `IPv4`, `IPv6`, `Hostname`, `TTL`, and TXT metadata.
- Supports text output shaped like the task sample and structured JSON output for automation.

## Technical Design

The scanner uses `github.com/miekg/dns` for DNS message construction and parsing. It first asks for available DNS-SD service types, then queries discovered and common service types, then resolves service instances and hosts into normalized asset records.

CIDR filtering is implemented with Go's `net/netip`. Port filtering is applied after SRV records are parsed, because mDNS discovers services by DNS-SD names instead of by arbitrary port numbers.

The current implementation focuses on mDNS-derived asset fingerprinting. It does not perform active HTTP, SMB, AFP, or QNAP protocol banner grabbing.

## Data Flow

```mermaid
flowchart TD
    A["CLI flags: cidr, ports, timeout, format"] --> B["Validate CIDR and parse port ranges"]
    B --> C["Send mDNS query: _services._dns-sd._udp.local"]
    C --> D["Collect service types from PTR answers"]
    D --> E["Query discovered and common service types"]
    E --> F["Parse PTR service instances"]
    F --> G["Query SRV and TXT for each instance"]
    G --> H["Query A and AAAA for SRV targets"]
    H --> I["Aggregate observations into assets"]
    I --> J["Apply CIDR and SRV port filters"]
    J --> K["Build mDNS banner"]
    K --> L["Write text or JSON output"]
```

## Project Layout

- `cmd/mdnsmap`: CLI entrypoint.
- `internal/mdns`: mDNS query, response parsing, DNS-SD normalization.
- `internal/asset`: asset aggregation, filtering, and banner generation.
- `internal/ports`: port range parser.
- `internal/output`: text and JSON rendering.
- `docs/skills/mdnsmap`: reusable project skill notes for future AI-assisted maintenance.

## Build

```powershell
go build ./cmd/mdnsmap
```

## Usage

```powershell
.\mdnsmap.exe --cidr 192.168.1.0/24 --ports 9,445,548,5000
.\mdnsmap.exe --cidr 192.168.1.0/24 --ports 1-65535 --format json
.\mdnsmap.exe --cidr 192.168.1.0/24 --ports 5000-5100 --timeout 8s
```

## Options

- `--cidr`: target network used to filter A/AAAA records or the UDP response source IP.
- `--ports`: port expression used to filter SRV record ports, such as `9,445,548,5000-5100`.
- `--timeout`: mDNS query and listen timeout. Default: `5s`.
- `--format`: `text` or `json`. Default: `text`.
- `--ipv6`: enables AAAA follow-up queries for discovered SRV targets.

## Output

Text output follows the sample task shape:

```text
services:
5000/tcp qdiscover:
Name=slw-nas
IPv4=192.168.1.10
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
answers:
PTR:
_http._tcp.local
_qdiscover._tcp.local
```

The banner is generated from mDNS PTR/SRV/TXT/A/AAAA records. It does not claim active HTTP/SMB/AFP protocol banner grabbing.

## Verification

```powershell
go test ./...
go build ./cmd/mdnsmap
```
