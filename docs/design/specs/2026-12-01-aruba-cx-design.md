# HPE Aruba AOS-CX for VXLAN EVPN and Campus: design

Status: approved · 2026-12-01 · branches `evpn-aoscx`, `campus-dialects`, `campus-aoscx-switching`, `campus-aoscx-routing`

## Intent and why

The header lists Cisco, Arista, Juniper, Palo Alto and Fortinet. HPE Aruba is the campus vendor most likely to be on the other side of the table from Cisco, and AOS-CX (CX 6300/6400 access, 8325/8360/10000 aggregation and data centre) runs both of the designs Packet Walk already walks: a VXLAN EVPN fabric and an access/aggregation campus block. A fourth EVPN dialect is cheap (the mechanism is proven three times). Campus has no dialect layer yet, so this adds one the way MPLS did, which also opens Campus to Arista and Juniper later.

## Goals

1. **Vendor "HPE Aruba", dialect `aoscx`, label "HPE Aruba AOS-CX"** on two technologies: VXLAN EVPN and Campus (both flavors). `?vendor=aoscx` (and `?vendor=hpearuba`) opens it.
2. **EVPN in AOS-CX words and commands.** `interface vxlan 1` with `source ip` (the VTEP, on a loopback); `vni 10010` / `vlan 10` for an L2VNI and `vni 10000` / `routing` / `vrf TENANT1` for the L3VNI (symmetric IRB); the `evpn` block with `vlan 10` / `rd auto` / `route-target export auto` / `route-target import auto` / `redistribute host-route`; the distributed gateway as `active-gateway ip mac <mac>` and `active-gateway ip <gw>` on `interface vlan 10`, the same on every leaf; ports `1/1/5` and `lag10`; MACs in colon form. One AOS-CX command per step: `show interface vxlan 1`, `show interface vxlan vni`, `show interface vxlan vteps`, `show evpn mac-ip`, `show evpn evi`, `show bgp l2vpn evpn`, `show mac-address-table address <mac>`, `show arp vrf <vrf>`, `show ip route vrf <vrf> <ip>`, `show ip route <vtep>` (spine), `show vsx status`, `show lacp interfaces multi-chassis`, `show running-config interface vlan10`. Importer: `show interface vxlan vteps`.
   - **Call 1, vPC/MLAG → VSX.** The lab's `vpcPairs` are read as VSX pairs and the vPC use case stays available, retitled "VSX with a logical VTEP": both members source `interface vxlan 1` from the same loopback address (the logical VTEP, kept in sync with `vsx-sync`), each keeps its own `loopback0` for BGP; every EVPN route from the pair carries the logical VTEP as next hop; the peer-link is the ISL (`inter-switch-link lag 256`), a dual-attached host is on a multi-chassis LAG (`interface lag 10 multi-chassis`), a single-attached host crosses the ISL; one member down = the surviving VSX member. The VSX `system-mac` (both members advertise one router MAC) is explained as a note, like EOS's `mlag-system-id`: the twin keeps per-leaf router MACs. Keepalive is named, not modelled. Same packets as NX-OS.
   - **Call 2, ESI → unavailable.** Aruba's EVPN-VXLAN designs dual-home with VSX, not EVPN all-active multihoming (Ethernet segments). In AOS-CX mode the ESI presets are unavailable (`unavailableReason`: "AOS-CX dual-homes hosts with VSX (a multi-chassis LAG on two switches that share a logical VTEP), not with EVPN Ethernet segments. See the VSX card."), and a guarded model term `noSegments` treats a host with `es` as single-homed on its `leaf` (the Junos `noPairs` precedent). The segment stays in the lab file. The expert review must confirm the release status; if a current AOS-CX release supports ESI on the target platforms, the reason text changes, not the design.
   - **Call 3, BUM is head-end replication.** AOS-CX floods BUM to the flood list built from Type-3 routes; it does not use an underlay multicast group for VXLAN. A guarded term `irOnly` makes every VNI use ingress replication in AOS-CX mode (the lab's group is named once as "kept for comparison"). Only the multicast-VNI preset's packets differ from NX-OS.
3. **Campus dialect layer** (generic, like MPLS): `tech/campus/dialects.js` (`list`, `cxPort`, `labFor`), the pack registers `dialects` + `forDialect`, each variant keeps `flavors` + `forFlavor`, `flow.dialect` reaches each flavor, `CampusPacks.forFlavor(id, dialect)`, and a flavor declares its AOS-CX texts in an `aoscx` block (`label, title, tagline, notes, packs overrides, unavailable, options`). Flavor labels per dialect: the core reads them from the active variant (`PacketWalk.flavors(id, dialect)`), so Aruba shows "Switching (VLAN · STP · VRRP)".
4. **Campus Switching in AOS-CX.** `vlan access 10`, `vlan trunk native 999`, `vlan trunk allowed 10,20,30`, ports `1/1/5`, uplinks `1/1/49`, `interface vlan 10`, MACs in colon form; the "distribution" switch is called aggregation in prose.
   - **Call 4, spanning tree = RPVST+ configured.** AOS-CX defaults to MSTP (all VLANs in the CIST). The lab needs per-VLAN roots, so AOS-CX mode walks `spanning-tree mode rpvst` with `spanning-tree vlan 20 priority 6` (the priority is a 0–15 multiplier of 4096; 24576 is shown as 6). The notes say MSTP is the default and that with one MST instance the root/gateway mismatch case does not exist. Same trees, same packets.
   - **Call 5, HSRP → VRRP.** AOS-CX has no HSRP. The lab's `hsrp` groups are read as VRRP (`vrrp 10 address-family ipv4`, `address 10.1.10.1 primary`, `priority 110`, `preempt`, `enable`): VRID = group, virtual MAC `00:00:5e:00:01:XX`, master = highest priority then highest primary address (as today), backup bridges toward the master. Failover = master down interval (3 × advertisement interval + skew time), with the lab's `hello` as the advertisement interval and `hold` ignored. A guarded branch in `gatewayFor` and the failover fact; the virtual MAC changes the gateway frames' destination MAC, so those packets differ from Cisco by that one field. `show vrrp`, `show vrrp detail`.
   - The 802.1D legacy-timers preset and option are unavailable on AOS-CX (it runs MSTP or RPVST+, falling back per port only toward a legacy neighbour).
5. **Campus Routing in AOS-CX.** `router ospf 1` / `area 0.0.0.1` / `ip ospf 1 area 0.0.0.1` / `ip ospf cost 10`, `router bgp`, `nullroute` for a discard static, `loopback0`, `vlan10`; commands `show ip route`, `show ip route <prefix>`, `show ip ospf neighbors`, `show ip ospf lsdb`, `show ip ospf border-routers`, `show ip ospf interface`, `show bgp ipv4 unicast`, `show bgp ipv4 unicast <prefix>`, `show bgp ipv4 unicast summary`, `show arp`. AOS-CX default distances (connected 0, static 1, eBGP 20, OSPF 110, iBGP 200) equal the model's, so the walks are identical; only words, codes and commands change.

## Non-goals

VSX in the campus block (aggregation pair with multi-chassis LAG uplinks and active-gateway, no blocked uplink; a model change, phase 2 if the owner wants it), MSTP instances, AOS-CX EVPN on the CX 10000 with Pensando policy, EVPN multi-fabric, Aruba Central / NetEdit, AOS-Switch (ArubaOS-Switch) syntax, Dynamic Segmentation / user-based tunnelling, per-release syntax.

## Anti-goals (what an Aruba expert would call wrong)

- Any Cisco, Arista or Juniper word in AOS-CX text: HSRP, `standby`, vPC, VIP/PIP, `nve`, `anycast-gateway`, MLAG, `Vxlan1`, `ip address virtual`, `irb.10`, `lo0.0`, `Gi1/0/5`, `Te1/1/1`, `Vlan10`, `Port-Channel`, `Null0`, `show ip bgp`, `show ip cef`, `show mac address-table` (spaced), `show ip arp`, `show interfaces trunk`, `O IA`.
- Calling VRRP the Aruba campus default (the validated design is VSX + active-gateway at aggregation; the notes say so and say why the twin shows VRRP on this lab).
- Calling MSTP-only behaviour RPVST+ or the reverse; showing a bridge priority 24576 in `spanning-tree vlan … priority`.
- A multicast outer destination for VXLAN BUM; an "ESI" or "Ethernet segment" sentence in AOS-CX step text.
- A shared router MAC claimed as modelled; keepalive or split-brain behaviour claimed as modelled.
- VSX described as a stack or a single control plane (two control planes, synchronised config and tables).

## Approach

- **EVPN (chosen): a fourth entry in `tech/evpn/dialects.js`** (`AOSCX` terms, `aoscxCheck`, `aoscxExternal`, `util.cxPort`), two new guarded terms in `model.js` (`noSegments`, `irOnly`, each a one-line check beside `noPairs`), an `aoscx` override block in `packs.js` (titles, verify lines, schema labels, `unavailableReason` for ESI), `pack.js` variant, `topology.js` `parseVxlanVteps`. NX-OS baseline unchanged; EOS and Junos tests unchanged except the dialect list assertions.
- **Campus (chosen): dialects over flavors, as MPLS.** Option A (chosen): `CampusDialects.labFor` renames ports on a copy of the lab (cached, revalidated, falls back to the lab's names on a collision), and each flavor picks words with `dx(iosxe, aoscx)` plus a small `T` table for repeated words (FHRP name, roles, virtual MAC). Option B (rejected): a separate Aruba campus pack (duplicates two 650-line models). Option C (rejected): post-processing text replacement (commands differ in structure).
- A Campus baseline (`tech/campus/iosxe-baseline.json`, `baseline.js` as in `tech/firewall/`) is written first, before any Campus change.

## Validation

`node --test` green; NX-OS, EOS, Junos and new Campus IOS XE baselines unchanged; AOS-CX leak tests (EVPN and Campus); AOS-CX runs equal NX-OS / IOS XE step for step (IDs, `at`, outcome) and packet for packet except where a guarded branch applies (multicast VNI, ES hosts, VRRP virtual MAC); contract test over every dialect × flavor; browser 1440/1024/390 with 0 console errors; HPE Aruba ACEX review (EVPN/VSX and campus) of every command and note; owner's go before merge.

## Left to the builder

The exact command per step case and its output wording (mark `approx` where not verified on a box); the `cxPort` rule for Cisco uplink-module ports (proposed: `m/0/p → m/1/p`, `m/1/p → m/1/(48+p)`, `PoN → lagN`, `VlanN → vlanN`, `Loopback0 → loopback0`, keep the lab name on a collision); VRRP version (2 or 3) and the skew formula that goes with it; the `show interface vxlan vteps` parser's tolerance; whether `?vendor=aruba` is also accepted.

## Owner decisions (2026-12-01)

- Vendor label: "HPE Aruba".
- ESI unavailable and ingress-replication-only flooding must be confirmed by the AOS-CX expert review before merge; if AOS-CX supports either, change the design instead of shipping a wrong claim.
- Campus VSX + active-gateway at aggregation: a later phase 2.

## Build finding (2026-12-01)

Current AOS-CX documentation (10.14–10.16) contradicts two calls above, confirmed by the AOS-CX review: EVPN ESI multihoming is supported (`evpn-ethernet-segment esi type-0 …` on a LAG, 8325/10000, exclusive with VSX), and BUM can use underlay multicast (`replication-mode underlay-multicast pim-bidir`, per-VNI `mcast-group flood`). The ESI presets stay available in AOS-CX wording and the group-flooding VNI keeps its group.
