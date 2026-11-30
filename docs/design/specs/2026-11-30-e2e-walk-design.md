# End-to-end walk (ACI → L3Out → SD-WAN → branch): design

Status: approved by the owner (decision 2A: no firewall between the L3Out and the DC-Edge in v1; own config copy; one VRF↔VPN hand-off) · 2026-11-30 · branch `e2e-walk`

## Intent and why

Engineers lack an end-to-end view of how one packet crosses domains. This is the view a team would buy (vExpertAI): one packet from a host in the ACI data centre, through the fabric and the L3Out, into Cisco SD-WAN at the DC-Edge, across the overlay to a branch edge and the branch host, and back.

## Goals

One run per flow with each pack's own semantics, its per-step commands and one continuous packet x-ray; a combined scene (data centre left, WAN transports and vSmart in the middle, the branch right); the config mapped once and validated across both domains; its own tab "End to end".

## Non-goals (v1)

A firewall on the DC↔branch path (2A), route leaking between VRFs/VPNs, more than one hand-off, OSPF on the hand-off, GRE, changing the ACI or SD-WAN demos (their goldens and README tables stay), the Switches dialog for this view, reading the learner's saved ACI/SD-WAN labs live (later).

## Approach (chosen)

A composite pack `tech/e2e/` that calls `AciLab.trace` and `SdwanLab.trace` unchanged and stitches the runs (rejected: a generic composer in core — premature with one composition; folding SD-WAN into ACI — forks semantics).

## Decided design

- **Pack changes needed:** ACI: inbound L3Out chosen by `flow.l3out` (done on main); optional `l3outs[].advertise:[bdId]` (routed BDs in the same VRF); optional `flow.arrival` (stack of a packet arriving from outside). SD-WAN: optional service-side `neighbors:[{id,name,edge,vpn,interface,vlan,ip,peer,protocol,routes}]` redistributed into OMP; `routeLookup` LPM over lans and neighbor routes (on the neighbor's edge "BGP via peer", elsewhere OMP); `trace` accepts `source|destination:"ext"` with `externalIp`, `neighbor`, `arrival`; new `checkFor` cases (`show bgp vrf <vpn> ipv4 unicast summary`, `show sdwan omp routes vpn <n> <prefix>`); x-ray: Eth + 802.1Q on the neighbor sub-interface, stripped at ingress.
- **Config** (`tech/e2e/config.js`): built from `TwinConfig.demo` and `SdwanConfig.demo` plus patches (no third copy): ACI gets `L3Out-SDWAN` on the border leaf read from the config (Eth1/47, VLAN 2047, 198.19.254.1/30, peer .2, eBGP, `advertise:["web","api"]`), external EPG `branches` with the VPN-10 branch prefixes, contracts branches→web TCP 443 and web→branches; the SD-WAN `dc1-inet` TLOC moves off 203.0.113.100 (inside ACI's BD-API); `handoffs:[{id,l3out:"sdwan",edge:"dc1",vpn:"corp",interface:"Gi0/0/4"}]`; `expand(cfg)` derives the SD-WAN neighbor (IPs swapped, sub-interface .2047, routes = advertised BD subnets) and the L3Out routes (the VPN's lans on other edges). `validate`: both sub-validators, references, one-to-one VRF↔VPN, no ACI BD subnet overlapping an SD-WAN lan in the mapped VPN, the /30 overlaps nothing, `advertise` not empty, the L3Out peer is not a firewall ("not modelled yet").
- **Outbound steps** (Web-01 → PC-1 TCP 443; B = the L3Out's leaf from the config): `ingress, source-epg, source-bd, lookup, classify, policy, encap, transit, decap@B, egress-lookup@B, handoff@B (ACI deliver, badge "→ DC-Edge-1 · VPN 10"), wan-ingress@dc1 (hop), wan-policy, wan-lookup, wan-encap, wan-transit (via transport), wan-decap@br1, wan-egress-lookup@br1, deliver@br1`.
- **Reply** (PC-1 → Web-01): `ingress@br1, wan-policy, wan-lookup, wan-encap, wan-transit, wan-decap@dc1, wan-egress-lookup@dc1, handoff@dc1, l3out-in@B (ACI ingress, hop), source-epg, lookup, encap, transit, decap@l101, egress-lookup, policy, destination-epg, deliver@l101`.
- **Renaming rule:** SD-WAN steps get `wan-` except the run's first and last; the step where a segment leaves its domain becomes `handoff`; renaming after the sub-traces, so their checks and x-ray are unaffected; an SD-WAN drop sets `drop:true`. If the ACI segment leaves by another L3Out (e.g. 0/0 via FW-Edge), the run stops there with stopText "Left via L3Out-WAN, not the SD-WAN hand-off".
- **Scene:** ACI placement on the left; dc1 at the fabric's right edge + ~5 with a peer link "Eth1/47.2047 ↔ Gi0/0/4.2047 · eBGP"; transports ~7 further right, raised, vSmart above; the destination branch edge ~7 further with its host in front; legs "Data centre · ACI" (cyan) and "WAN · SD-WAN overlay" (violet). Node IDs namespaced only where they collide.
- **X-ray:** host link → fabric (iVXLAN) → L3Out (Eth + 802.1Q 2047) → DC-Edge ingress (L2 stripped) → overlay (outer IP TLOC→TLOC, UDP 12346, ESP, VPN label) → branch; the hand-off stack is passed as `flow.arrival`.
- **Use cases:** branch user → DC web (permit) + reply; DC → Branch-3 (Internet only, biz-internet tunnel); PC-1 → Orders-01 TCP 22 dropped on the compute leaf after both domains; MPLS down → failover to Internet (failable = ACI spines + SD-WAN transports/edges, namespaced); Web-01 → POS-1 (VPN 20 not handed off → leaves via FW-Edge, stop).

## Validation

Goldens per preset and the README table; continuity (IP/L4 at `handoff` equal the next segment's arrival; inner IP unchanged end to end without NAT); segment fidelity (e2e steps match the standalone packs' facts/checks for the same flow); ACI test for two L3Outs inbound; SD-WAN goldens for ext/neighbors on a copy; contract test; browser 1366/1024/390; CCIE DC + CCIE Enterprise (SD-WAN) review; UI/UX review.
