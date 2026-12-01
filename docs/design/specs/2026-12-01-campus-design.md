# Campus pack (Switching · Routing): design

Status: approved by the owner (option C, tab name "Campus") · 2026-12-01 · branches `campus-switching`, `campus-routing`

## Intent and why

Everything in Packet Walk so far is advanced (fabrics, overlays, provider cores). Most engineers — every CCNA/CCNP, most daily outages — live in the campus: VLANs, trunks, spanning tree, first-hop redundancy, and the routing decisions above them. The hidden state (why a port blocks, which gateway is active, why a router chose that path) is exactly what a packet walk explains.

## Goals

- New technology **Campus** (vendor Cisco, IOS XE on Catalyst / ISR), a flavor menu like MPLS: **Switching (VLAN · STP · HSRP)** (default) and **Routing (OSPF · BGP)**. One lab: one enterprise network; each flavor owns its keys and draws the part it walks.
- Skeleton (done): `tech/campus/flavors.js` registry, `config.js` (demo = merge of flavor samples; validate runs each flavor), `model.js` (dispatch), `packs.js` (`forFlavor`), `pack.js` (variants). Each flavor is one file: `switching.js`, `routing.js`.
- **Switching:** access Acc-1, Acc-2 each uplinked (802.1Q trunks) to Dist-1 and Dist-2, Dist-1–Dist-2 trunk; VLAN 10 (Users), 20 (Voice/Printers), 30; Rapid PVST+ (per-VLAN root/priority, port cost, roles: root/designated/alternate), HSRP v2 per VLAN (virtual IP/MAC 0000.0c9f.f00a, priority, preempt). Use cases: same-VLAN host to host across access (path via the root, one uplink alternate/blocked), inter-VLAN routing via the HSRP active, STP root ≠ HSRP active (traffic crosses the Dist interlink), uplink failure (RSTP sync, sub-second; legacy 802.1D 30–50 s as option), Dist-1 down (HSRP failover after hold time), VLAN not allowed on a trunk (drop), native VLAN mismatch (optional).
- **Routing:** Dist-1/Dist-2 route into an OSPF core (area 1 at distribution, area 0 core, an ABR), a WAN edge with eBGP to two ISPs, redistribution at an ASBR. Use cases: intra-area by cost, inter-area via the ABR (Type-3), external E2 vs E1, longest match beats administrative distance, static vs OSPF by AD, BGP best path (local-pref, then AS-path length, then MED; eBGP over iBGP), unreachable BGP next hop, ECMP.
- Every step: one IOS XE command (`show spanning-tree vlan 10`, `show spanning-tree root`, `show interfaces trunk`, `show standby brief`, `show mac address-table`, `show ip route`, `show ip ospf database`, `show ip ospf border-routers`, `show ip bgp`, `show ip bgp <prefix>`, `show ip cef`…) and an x-ray (802.1Q tag on trunks, MAC rewrite and TTL decrement at each routed hop).
- Scene: a new generic link style `{kind:"blocked", label}` (amber dashed with ⊘) for an STP alternate/blocking port, distinct from `{kind:"down"}`.

## Non-goals (v1)

MST, PVST+ (non-rapid) beyond the timing option, VTP, EtherChannel/LACP details, GLBP/VRRP, EIGRP, IS-IS, OSPF NSSA/stub variants beyond one mention, route maps beyond local-pref/MED, multicast, QoS, other vendors (later dialects).

## Validation

Goldens per preset and README tables; contract test over both flavors; browser 1440/1024/390; CCIE Enterprise review per flavor; merge and push (owner's go).
