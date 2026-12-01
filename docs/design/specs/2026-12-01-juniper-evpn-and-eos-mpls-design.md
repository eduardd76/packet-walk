# Juniper Junos for VXLAN EVPN, Arista EOS for MPLS: design

Status: approved by the owner (both, with the two calls below) · 2026-12-01 · branches `evpn-junos`, `mpls-eos`

## Intent and why

The vendor-first header shows Cisco with six technologies and Arista with one. Adding Juniper (the third vendor, strongest in service providers and common in EVPN data centres) and giving Arista a second technology (MPLS, run on 7280R in SP networks) reaches engineers who never touch Cisco, using the dialect mechanism already proven on EVPN (same model and packet, vendor words and commands).

## Goals

1. **Junos dialect for VXLAN EVPN** (`junos`, label "Juniper Junos", vendor "Juniper"): step text and facts in Junos terms (IRB `irb.10`, VTEP source `lo0.0`, anycast gateway as an IRB with the same address and MAC on every leaf, `vni`, `vrf-target`, `route-distinguisher`, EVPN `extended-vni-list`), one Junos command per step (`show evpn database`, `show ethernet-switching table`, `show ethernet-switching vxlan-tunnel-end-point remote`, `show route table bgp.evpn.0`, `show route table <vrf>.inet.0`, `show evpn instance extensive`, `show interfaces irb.10`, `show lacp interfaces`, `show evpn arp-table`…), Junos port names (`xe-0/0/5`, `ae20`), and an importer for `show ethernet-switching vxlan-tunnel-end-point remote`.
   - **Call 1:** Junos fabrics dual-home with EVPN multihoming (ESI-LAG), not vPC/MLAG. In Junos mode the vPC/MLAG use case is unavailable with the reason "Junos uses EVPN multihoming (ESI-LAG) instead of MC-LAG in EVPN-VXLAN fabrics: see the ESI card", via the new kit hook `unavailableReason`. The vPC pair's hosts stay in the lab.
2. **EOS dialect for MPLS** (`eos`, "Arista EOS", vendor "Arista") across every MPLS flavor: EOS words and commands (`show mpls lfib route`, `show isis segment-routing prefix-segments`, `show isis ti-lfa path`, `show traffic-engineering segment-routing policy`, `show mpls rsvp session`, `show bgp vpn-ipv4`, `show ip route vrf`, `show patch panel`, `show mpls ldp bindings`…), EOS port names.
   - **Call 2:** EOS has LDP-signalled VPWS (patch panel with an LDP pseudowire) but not LDP-signalled VPLS (Arista uses EVPN); in EOS mode the VPLS cases are unavailable with that reason.
3. Header: vendor Juniper appears with VXLAN EVPN; Arista lists VXLAN EVPN and MPLS. MPLS keeps its flavor menu in both vendors.

## Non-goals

Junos MC-LAG, Junos MPLS (later), EOS EVPN-VPLS / EVPN-VPWS, per-release syntax.

## Approach

Reuse the dialect mechanism: `tech/evpn/dialects.js` gains `junos` (terms, check, externalCheck); MPLS gains a dialect layer (`tech/mpls/dialects.js` or per-flavor `checks.eos`) with `dialects` + `forDialect` on the pack, combined with flavors (`PacketWalk.tech(id, dialect, flavor)` already composes both). Leak tests: no Cisco/Arista words in Junos text; no IOS XR words (`show mpls forwarding`, `show cef`, `GigabitEthernet`/`Gi0/0/0/`, `IOS XR`) in EOS MPLS text. IOS XR and NX-OS outputs byte-identical (baselines).

## Validation

`node --test` green; baselines unchanged; leak tests; contract test over every dialect × flavor; browser 1440/1024/390; Juniper JNCIE-DC review (Junos) and Arista SP review (EOS MPLS); merge and push (owner's go).
