# Fortinet FortiOS in the Firewall tab: design

Status: approved by the owner · 2026-12-01 · branch `fortios`

## Intent and why

Fortinet is the third firewall vendor. Its order differs from both the ASA and PAN-OS, and the difference is the lesson: a **VIP translates the destination before the route lookup and before the policy**, so the route is looked up on the real server address, and the firewall policy must name the **VIP object**, not the real server address. Source NAT is a property of the policy (policy NAT, the outgoing interface address) or of the central SNAT table (central NAT mode). Every new session also passes a reverse path check. Engineers who come from the ASA or PAN-OS get each of these wrong.

## Goals

- Dialect `["fortios","Fortinet FortiOS","Fortinet"]` in the Firewall pack (`forDialect`); vendor **Fortinet** appears in the header. ASA and PAN-OS output stay byte-identical (baselines `asa-baseline.json`, `panos-baseline.json`).
- One lab: the shared topology plus an optional `fortios` section: `interfaces` (inside → port1, dmz → port2, outside → port3), address objects, a VIP `WEB1-VIP` 203.0.113.10 → 172.16.1.10 (extintf port3), firewall policies by ID in sequence order (srcintf, dstintf, srcaddr, dstaddr, service, action, nat = outgoing interface address), `centralNat` (mode flag) with a `centralSnat` table, and `mistakes` (the real-IP rewrite one preset applies). Own trace in `tech/firewall/fortios.js`.
- Steps, in `diagnose debug flow` order: `ingress` (interface) → `session` (existing → fast path) → `dnat` (VIP: "find DNAT: IP-172.16.1.10, port-443") → `route` (on the translated address: "find a route: flag=… gw-… via port2", plus the reverse path check) → `policy` (srcintf/dstintf, srcaddr, dstaddr = the VIP for DNAT'd traffic, service; first match in sequence; implicit deny = policy 0) → `setup` (session committed) → `snat` (policy NAT "SNAT … → 203.0.113.1:port", or central SNAT) → `egress` → `deliver`. Reply: `ingress, session, nat, egress, deliver` (reverse NAT). Drops: policy 0 ("Denied by forward policy check (policy 0)"), an explicit deny policy, the reverse path check ("reverse path check fail, drop"), no route, a TCP non-SYN without a session ("no session matched").
- Commands on FG-1: `diagnose debug flow filter addr` / `diagnose debug flow trace start 10` (with the trace line), `diagnose sys session filter dst` / `diagnose sys session list`, `get router info routing-table details`, `diagnose firewall iprope lookup … ` (≈), `show firewall vip`, `show firewall policy <id>`.
- Use cases: inside → Internet (policy NAT), Internet → DMZ web via VIP, a policy written on the real server IP (policy 0; `match-vip` explained), no policy (policy 0), replies (session) and asymmetric return (no session; RPF fail), central NAT mode.

## Validation

ASA and PAN-OS baselines byte-identical; FortiOS goldens (`tech/firewall/fortios.test.js`, the README's FortiOS table); leak test (no `packet-tracer`, `access-group`, `xlate`, `security-level`, `test security-policy-match`, `zone untrust`, `PAN-OS`, `ASA` in FortiOS text); contract test over all three dialects; NSE 7 review; owner's go before push.
