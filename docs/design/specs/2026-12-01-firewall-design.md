# Firewall pack (Cisco ASA / FTD order of operations): design

Status: approved by the owner (own tab "Firewall", option A) · 2026-12-01 · branch `firewall`

## Intent and why

"Why is the firewall dropping this?" is one of the most common tickets, and the answer is almost always the order of operations: un-NAT before the route lookup, the ACL matching the real (untranslated) address since ASA 8.3, NAT rule sections, and state. Packet Walk shows each phase exactly as `packet-tracer` reports it, so engineers learn the tool they already use. A Firewall tab also prepares Palo Alto and Fortinet as later vendors (each its own order).

## Goals

- New technology **Firewall** (vendor Cisco; ASA 9.x, FTD shares the Lina data path), own pack `tech/firewall/` (config, model, packs, pack, tests).
- Sample ASA-1: interfaces inside (10.1.1.1/24, security-level 100), dmz (172.16.1.1/24, 50), outside (203.0.113.1/24, 0), default route via 203.0.113.254; hosts PC-1 10.1.1.10, Web-1 172.16.1.10, Internet host 198.51.100.20, VPN partner 192.168.50.0/24 reached via outside; objects; NAT: Section 1 twice NAT identity (inside 10.1.1.0/24 ↔ 192.168.50.0/24, no-proxy-arp route-lookup) for the VPN; Section 2 auto NAT: Web-1 static to 203.0.113.10, inside dynamic PAT to interface; ACL `outside_in` permit tcp any host 172.16.1.10 eq 443 (real IP) applied in on outside; an alternative mistaken ACL (mapped IP) as a learner option/preset.
- Walk phases = steps (each with the matching `packet-tracer` phase as its check): ingress (interface, security level), connection lookup (existing flow → fast path), UN-NAT (destination translation found by NAT; NAT divert picks the egress interface), ROUTE-LOOKUP, ACCESS-LIST (real IPs), inspection/CONN-SETTINGS (brief), NAT (source translation; rule section and order: Section 1 → Section 2 static before dynamic, longest prefix → Section 3), FLOW-CREATION, egress + ARP/next hop, deliver. Reply: connection hit → un-NAT reverse → egress (no ACL). Drops: ACL deny (implicit deny), no connection for a non-SYN TCP ("TCP packet without SYN"), no route, NAT miss for lower→higher with nat-control-like expectation is NOT modelled (8.3+ no nat-control).
- Use cases: inside → Internet (PAT), Internet → DMZ web (static NAT, ACL on real IP), the same with an ACL written on the mapped IP (denied, explained), reply to the web session (stateful, un-NAT), asymmetric return (no SYN, dropped), VPN traffic exempt (twice NAT beats PAT), NAT divert (un-NAT decides the interface before routing).
- X-ray: IP/L4 with addresses and ports changing at UN-NAT and NAT (mapped vs real), Ethernet rewrite at egress.
- Scene: the ASA as one open chassis (pipeline steps), zones/interfaces as the sides, hosts (`web`, `app`) left/right; legs optional.

## Non-goals (v1)

Multiple contexts, transparent mode, failover, VPN crypto processing, identity/user firewall, Snort rules (FTD: one sentence on where Snort sits), NAT64, policy NAT beyond twice NAT, object-group expansion beyond a few objects.

## Validation

Goldens per preset + README table; contract test; browser 1440/1024/390; CCIE Security review; merge and push (owner's go).
