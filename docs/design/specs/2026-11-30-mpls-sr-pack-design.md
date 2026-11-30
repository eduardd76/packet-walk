# MPLS L3VPN + Segment Routing pack: design

Status: approved by the owner (technology list and order) · 2026-11-30 · branch `mpls-pack`

## Intent and why

Service-provider and enterprise-core engineers (and CCIE SP candidates) struggle to see what labels do to a packet: which label is pushed where, who swaps, who pops, and why a VPN route is or is not imported. A new technology pack (`tech/mpls/`, its own tab "MPLS L3VPN + SR") walks one packet CE → PE → P → P → PE → CE with a command and a packet x-ray at every step.

## Goals

- VRF chosen by the incoming interface; VPNv4 route with RD, RT, next hop (egress PE /32 loopback) and VPN label (MP-BGP).
- Transport: SR-MPLS by default (label = SRGB base + prefix-SID index, the same on every router with a uniform SRGB), with an LDP comparison (labels local per router, change hop by hop).
- Ingress PE pushes two labels; P routers swap; PHP at the penultimate hop (or explicit-null: label 0 for IPv4); egress PE looks up the VPN label (per-prefix: no IP lookup; per-VRF: an IP lookup).
- IGP SPF reroute when a node is unavailable (`flow.unavailableSpine` names any router).

## Non-goals (v1)

TI-LFA, SRv6, SR-TE policies, inter-AS options, RR clusters, the PE-CE protocol (only "learned from CE"), multicast VPN, IPv6/6VPE. Named in Model scope; v2 decides between TI-LFA, SRv6 and inter-AS.

## Anti-goals (what a CCIE SP would call wrong)

RD controlling import; P routers holding VRFs or customer routes; PHP removing the VPN label; SR labels changing hop by hop with a uniform SRGB, or LDP labels being global; explicit-null meaning "no label"; a VPNv4 next hop other than the egress PE loopback; P routers decrementing the IP TTL; the egress PE always doing an IP lookup.

## Decided design (the builder follows this; the planner's full plan is reproduced below)

- **Dialect:** Cisco IOS XR for `checkFor`; IOS XE and Junos equivalents in `why`.
- **Config** `{version:1,name,asn,srgb:{base:16000,size:8000},routers,links,vrfs,sites,hosts}`; routers 2–16 `{id,name,role:"PE"|"P",loopback,sidIndex?,ldp?}`; links `{a,b,metric}`; vrfs (one VRF on one PE) `{id,name,pe,rd,import,export,labelMode}`; sites `{id,name,vrf,interface,prefix}` (no overlap inside a VRF, overlap across VRFs allowed); hosts `{id,name,site,ip}`.
- **Demo:** PE1, P1, P2, PE2 (loopbacks 10.0.0.1–.4, SID 1–4); PE3 10.0.0.5 without SID and `ldp:false`; links PE1–P1, P1–P2, P2–PE2, P2–PE3 metric 10, PE1–P2 metric 30. CUST-A on PE1/PE2/PE3 (RT 65000:100, RD `<loopback>:100`, sites 172.16.1/2/3.0/24); CUST-B on PE1/PE2 (RT 65000:200, the same prefixes and host IPs); CUST-C PE2 exports 65000:300, PE1 imports 65000:30 (a deliberate typo).
- **Trace:** host → site → VRF → source PE; VPNv4 table from every VRF's sites; import when export RTs ∩ local import RTs; longest-prefix match (keep RT-rejected routes for the explanation); local route → `ingress, lookup, deliver`; else Dijkstra from the source PE skipping the unavailable router (ties by config order); transport label SR (needs the egress `sidIndex`) or LDP (`flow.ldp`: every router on the path needs `ldp`; labels 24000+n deterministic, marked approx); P hops swap; the last P does PHP or swaps to 0 with `flow.explicitNull`; no P on the path → only the VPN label.
- **Steps (main walk):** `ingress`@PE1 → `lookup`@PE1 → `resolve`@PE1 → `impose`@PE1 → `swap-1`@P1 → `penultimate`@P2 → `vpn-label`@PE2 → `deliver`@PE2 (`egress-lookup` only for per-VRF). Failures end in `stop` on the deciding node. Badges: impose "push 16004 | 24005", swap "swap 16004→16004", penultimate "pop (PHP)" or "swap→0 exp-null", vpn-label "24005 → CUST-A".
- **Layout:** `PacketWalk.layout.fabric([pe…],[p…],focus)` (PEs in the front row, Ps raised behind); P nodes `size:"slim"`; P steps `hop:true`. No core change.
- **X-ray:** layers `lsp`, `vpn` (group "MPLS label stack": label, TC, S, TTL), `ip`, `l4`; no Ethernet. SR labels, S bit, push/swap/pop and IPs exact; VPN/LDP labels, TTLs and TC approx.
- **Use cases:** (1) A1→A2 SR deliver + reply; (2) the same with LDP; (3) explicit-null; (4) CUST-B overlapping prefixes (RD role) and A1→C2 no route; (5) C1→C2 RT typo, unreachable at lookup; (6) A1→A3 no label for 10.0.0.5, unreachable at resolve; (7) P1 down, reroute via PE1→P2→PE2.

## Validation

`node --test` green (pack tests + core contract test), README section and golden table, browser 1366/1024/390 with 0 console errors, CCIE SP review before merge, tab header fits with five technologies.

## Full planner plan

See the planner's report reproduced in the build brief (config schema, trace algorithm, x-ray table, verify commands per step, use cases, risks). Risk to resolve during build: with no transport label for the next hop, model a drop at the ingress PE and name the other behaviour (VPN label only, black-holed at the first P) in the text.
