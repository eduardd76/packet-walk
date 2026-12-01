# Palo Alto PAN-OS in the Firewall tab: design

Status: approved by the owner · 2026-12-01 · branch `panos`

## Intent and why

Palo Alto is the next vendor. Its packet flow differs from the ASA, and the difference is the lesson: a security rule matches the **pre-NAT IP addresses** but the **post-NAT destination zone**, the NAT policy is looked up before the security policy but applied at egress, and App-ID decides the application after the session starts. Engineers get this wrong constantly. The Firewall tab becomes vendor-aware: the same network, each vendor's own order.

## Goals

- The Firewall pack gains dialects `[["asa","Cisco ASA / FTD","Cisco"],["panos","Palo Alto PAN-OS","Palo Alto"]]` (`forDialect`); vendor **Palo Alto** appears in the header with Firewall. ASA output stays byte-identical (baseline test).
- One lab: the shared topology (interfaces, hosts, routes) plus a `panos` section (zones trust/dmz/untrust mapped to the interfaces, address objects, NAT policies — source DIPP for trust → untrust, destination NAT 203.0.113.10 → 172.16.1.10 for untrust → untrust, a no-NAT rule for the VPN partner — security rules by zone, address, application and service). PAN-OS has its own trace (e.g. `tech/firewall/panos.js`).
- Stages as steps (PAN-OS packet flow): ingress (interface, zone) → session lookup (existing → fast path) → forwarding lookup (route → egress zone) → NAT policy lookup (match on pre-NAT; for destination NAT the post-NAT zone comes from a route lookup of the translated address) → security policy lookup (**pre-NAT IPs, post-NAT zone**; intrazone default allow, interzone default deny) → session setup → App-ID / content inspection (application, `application-default` service) → NAT applied (egress) → forward → deliver. Reply: session hit, reverse NAT.
- Use cases: trust → Internet (DIPP), Internet → DMZ web (destination NAT; the rule names untrust → dmz and destination 203.0.113.10), the same with the rule written on the post-NAT IP 172.16.1.10 (denied, explained), the same with destination zone untrust (denied, explained), reply (session), asymmetric return (no session: dropped, TCP non-SYN), VPN no-NAT, App-ID (`ssl` allowed on 443, an application not allowed by the rule).
- Commands: `test security-policy-match …`, `test nat-policy-match …`, `show session all filter …`, `show session id <n>`, `show counter global filter delta yes packet-filter yes`, `show routing route`, `debug dataplane packet-diag …` (≈ where unsure).

## Validation

ASA baseline byte-identical; PAN-OS goldens; leak test (no ASA words such as `packet-tracer`, `access-group`, `security-level`, `xlate`, `nat (inside,outside)` in PAN-OS text); contract test over both dialects; browser; PCNSE/Palo Alto expert review; owner's go before push.
