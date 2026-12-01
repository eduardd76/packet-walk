# VXLAN EVPN: ESI multihoming (all-active): design

Status: proposed · 2026-12-01 · branch `evpn-esi`

## Intent and why

vPC / MLAG dual-homes a host with a shared (anycast) VTEP and a peer-link. The standards-based alternative, EVPN multihoming with an Ethernet Segment (RFC 7432, RFC 8365), is Arista's preferred design and is supported on NX-OS too; engineers moving to it struggle with what is new: Type-1 and Type-4 routes, aliasing, mass withdrawal, designated-forwarder election and local bias. The owner chose to show it as new use-case cards next to vPC/MLAG in the EVPN tab (option A), so the old and new way sit side by side, in both vendor dialects.

## Goals

- Config (optional, validated): `ethernetSegments: [{id, name, esi, leaves: [a, b], port, df: "modulo"}]`; an endpoint with `es: "<id>"` is dual-homed (its `leaf` is either member). A leaf in an ES may not be in a vPC pair; ESI unique, 10 bytes (type 0, e.g. `00:00:00:00:00:00:00:00:01:01`); exactly two leaves in v1.
- Sample: ES-1 on Leaf-1 + Leaf-2 (port Po20), new host Web-6 in VNI 10010 (VLAN 10). Existing hosts, leaves and goldens unchanged.
- Model:
  - Each ES leaf keeps its own VTEP (no anycast VTEP, no peer-link). The host's MAC/IP Type-2 route comes from the leaf that learned it; both leaves advertise Type-1 per-ES and per-EVI Ethernet A-D routes; the remote leaf installs **aliasing**: ECMP to both VTEPs (the twin shows the first, says the hash picks).
  - **Mass withdrawal:** an ES link down on one leaf (failable choice) withdraws its per-ES Type-1 route; remote leaves drop that VTEP for every MAC on the ES at once.
  - **DF election** (Type-4 ES routes, default modulo: VLAN mod number of ES leaves, ordered by VTEP IP): for BUM arriving from the fabric only the DF sends it to the ES; the non-DF drops it for that port.
  - **Local bias** (RFC 8365, VXLAN split horizon): BUM from the ES host reaching the other ES leaf, from a VTEP that shares the ES, is never sent back to the ES (even if that leaf is the DF).
- Use cases (group "Multihoming", next to vPC/MLAG): ESI all-active (remote → Web-6 bridged, and routed), one ES link down (mass withdrawal), flooding toward the ES (DF election), flooding from the ES host (local bias).
- Both dialects: NX-OS (`show nve ethernet-segment`, `show bgp l2vpn evpn route-type 1|4`, `show l2route evpn mac all`, `evpn esi multihoming`) and EOS (`show bgp evpn route-type auto-discovery`, `route-type ethernet-segment`, `show bgp evpn instance` for the DF, `evpn ethernet-segment` under the Port-Channel); EOS text never leaks NX-OS words (existing dialect leak test).
- Scene: the host drawn between both leaves with a link to each, labelled "ES-1 · Po20"; failed ES link drawn `{kind:"down"}`.

## Non-goals

Single-active, ESI auto-derivation (type 1/3 from LACP), preference-based DF, MAC mobility, ES on more than two leaves, an ES on a border leaf, mixing ES and vPC on one leaf.

## Anti-goals

Showing a shared VTEP or a peer-link for ESI; the non-DF forwarding BUM to the ES; BUM looping back to the ES host; claiming the ESI label is used for split horizon with VXLAN (it is local bias).

## Validation

Existing EVPN goldens and the NX-OS baseline unchanged (only new runs); goldens per new preset in both dialects; leak test passes; contract test; README table; browser 1440/1024/390; CCIE Data Center + Arista expert review before merge.

## Left to the builder

Exact step IDs (e.g. `alias`, `df`, `local-bias`), text, label of the aliasing fact, the DF tie order details, x-ray (no new header: VXLAN is unchanged; the outer destination shows the chosen VTEP).
