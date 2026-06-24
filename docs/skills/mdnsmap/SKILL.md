# mDNS Asset Mapping Skill

Use this skill when building, testing, or extending a Golang CLI that discovers local-network assets through mDNS/DNS-SD.

## Core Model

- Treat mDNS as multicast discovery, not per-IP scanning.
- Send discovery queries to `224.0.0.251:5353`.
- Use CIDR and port ranges as filters over discovered records:
  - CIDR filters A/AAAA records or UDP response source IPs.
  - Port ranges filter SRV record ports.
- Build banners from DNS-SD records:
  - PTR identifies service types and instances.
  - SRV identifies target hostname and port.
  - TXT carries device/service metadata.
  - A/AAAA provides IPv4/IPv6 addresses.
  - TTL is kept as asset metadata.

## Implementation Pattern

1. Query `_services._dns-sd._udp.local.` for available service types.
2. Query discovered and common service types for PTR records.
3. Query service instances for SRV and TXT records.
4. Query SRV targets for A and AAAA records.
5. Aggregate observations by service instance, target host, service, and port.
6. Generate output in both text and JSON formats.

## Testing Pattern

- Prefer mock `dns.Msg` fixtures for deterministic tests.
- Test parsing of PTR/SRV/TXT/A/AAAA independently from network discovery.
- Verify banner depth includes `Name`, `IPv4`, `IPv6`, `Hostname`, `TTL`, and TXT fields.
- Keep live-network tests optional because mDNS availability depends on the local network.

## Common Pitfalls

- Do not iterate through every IP and send unicast mDNS probes as the primary discovery path.
- Do not use user-supplied port ranges to decide which mDNS questions to ask; use ports after SRV parsing.
- Do not drop mDNS assets just because TCP connect checks fail.
- Be careful with trailing DNS dots and case normalization.
- Link-local IPv6 usually needs interface scope handling.
