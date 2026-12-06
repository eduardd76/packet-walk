# Packet Walk

**Watch a packet cross a network, decision by decision, then run the command that proves it on your own switches.**

[![test](https://github.com/eduardd76/packet-walk/actions/workflows/test.yml/badge.svg)](https://github.com/eduardd76/packet-walk/actions/workflows/test.yml)

Packet Walk is an open-source, explainable forwarding simulator. It animates a packet through a 3D view of the fabric and stops at every lookup, rewrite, and policy decision to show *why* it happened: which table was used, which header field was set, which rule matched. Each step comes with the CLI command to check the same state on a real device, filled in with your own addresses.

It complements emulators such as EVE-NG, GNS3, and containerlab rather than replacing them. Emulators run vendor images and show *what* a device does. Packet Walk models the forwarding logic and shows *why*. It needs no images or licences, and it runs offline in a browser.

**Technologies** (pick one in the header, or open `?tech=aci` / `?tech=evpn` / `?tech=sdwan` / `?tech=sda` / `?tech=mpls`):

- **Cisco ACI.** A leaf-spine pod (three leaves and two spines in the sample, Leaf 103 being the border and service leaf; up to 24 leaves and 8 spines) with routing, bridging, endpoint learning and the spine proxy, ARP and BUM flooding, L3Out, and contract direction (vzAny, preferred group, reverse filter ports).
- **VXLAN BGP EVPN** (Cisco NX-OS, Arista EOS, Juniper Junos, HPE Aruba AOS-CX or Nokia SR Linux, picked under **Vendor**). L2VNI bridging with Type-2 MAC routes, symmetric IRB through the L3VNI, the distributed anycast gateway, ARP suppression, BUM by ingress replication or multicast, glean for silent hosts, a border leaf with Type-5 prefix routes, vPC with an anycast VTEP (VIP next hop, peer-link to orphans, member failure), and ESI all-active multihoming (aliasing, mass withdrawal, DF election, local bias). See [VXLAN EVPN](#vxlan-evpn) below.
- **Cisco SD-WAN** (Catalyst SD-WAN, IOS XE WAN Edges). Service VPNs as separate routing tables, OMP routes whose next hops are TLOCs, a centralized data policy applied from-service to a site list, tunnel choice by color, restrict and TLOC preference, IPsec between TLOCs, and transport or edge failure. vSmart is drawn with control links only: it never forwards data. See [Cisco SD-WAN](#cisco-sd-wan) below.
- **Cisco SD-Access** (Catalyst 9000, IOS XE). SGTs from ISE, the anycast gateway, LISP resolution (map-cache hit, Map-Request and proxy Map-Reply, negative Map-Reply to the border), VXLAN-GPO carrying the source SGT over an IS-IS underlay, SGACLs at the egress edge from the TrustSec matrix, and a border with the control plane collocated that hands off to a fusion device per VN. See [Cisco SD-Access](#cisco-sd-access) below.
- **Cisco DMVPN** (IOS XE). mGRE with NHRP registration and resolution, IKEv2/IPsec tunnel protection with every header byte counted, EIGRP over the tunnel, Phase 3 redirect and shortcut (and Phase 2 for comparison), and what breaks when NHRP registration or IKEv2 fails. See [DMVPN](#dmvpn) below.
- **MPLS L3VPN + SR** (Cisco IOS XR, Arista EOS, Juniper Junos or Nokia SR OS, picked under **Vendor**). VRFs chosen by the CE-facing interface, VPNv4 routes with RD, route targets, next hop and VPN label, SR-MPLS transport labels from a uniform SRGB (or LDP for comparison), swap at the P routers, PHP or explicit-null, per-prefix and per-VRF VPN labels, and IGP reroute when a router fails. See [MPLS L3VPN + SR](#mpls-l3vpn--sr) below.

**Packet x-ray.** Under the diagram, the packet's headers change as it walks: you see the 802.1Q tag consumed at the access port, the VXLAN, iVXLAN, VXLAN-GPO or IPsec headers added at encap and removed at decap, MACs rewritten when routed, and the field each lookup reads, with real values from the trace. The timeline shows the header depth of each step, so the encapsulation profile of a walk is visible before you press Play.

More technologies plug in as packs: see [docs/TECH-PACK.md](docs/TECH-PACK.md) to write one, [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design, and [CONTRIBUTING.md](CONTRIBUTING.md) for the accuracy rules.

**Try it in your browser:** https://eduardd76.github.io/packet-walk/

![A packet dropped at Leaf 102's policy check, with the command to prove it on the switch](docs/screenshot.png)

> Packet Walk is a teaching model, not a vendor tool. It is not affiliated with Cisco or any other vendor. See [NOTICE](NOTICE).

## Run on your Mac or lab workstation

Clone the repository, then open `index.html` in a browser. There is nothing to install. For a consistent origin for saving browser settings, you can also serve the directory over loopback if Python 3 is available:

```sh
cd packet-walk
python3 -m http.server 8000 --bind 127.0.0.1
```

Open http://127.0.0.1:8000/. Python only serves static files. Press Ctrl+C in the terminal to stop it.

## Map the model to your lab

**Quick way: one use case at a time.**

1. Pick a use case from the **Use cases** list in the right column, for example *Routing between leaves* or *ARP*. Each trace in it shows its expected outcome (delivered, dropped, no path) before you run it.
2. Click **Map to your lab…**. The form lists only the objects that use case needs: its endpoints, EPGs, BDs, VRF, contracts, and the leaves they sit on. Replace the sample names, IPs, MACs, interfaces, VLANs, VNIDs, pcTags, and contract ports with your own.
3. Click **Validate and trace**. The traces for the use case run on your values. Their ports follow your contracts: *Permit* uses the contract's first port, and *Deny* picks a port the contract does not allow.
4. Open **Verify on your switches** for leaf CLI and APIC commands, filled in with your addresses and VNIDs.

The mapping is saved in this browser, and each use case you map adds to the same configuration. **Edit configuration → Export current JSON** keeps a copy.

**Your switches: the Switches dialog (no JSON).**

Click **Switches** next to *Edit configuration*. You can:

- **Add, rename and remove** leaves (up to 24) and spines (up to 8). A new switch gets the next free ID and name (`l104` / *Leaf 104* after *Leaf 103*) and, for a leaf, the next free TEP in the same subnet (EVPN: the next VTEP and router MAC). A new leaf is linked to every spine, and a new spine to every leaf.
- **Choose the links** in the leaf × spine grid. A leaf with no uplinks is flagged; traces to it show *no path*.
- **Import from your environment.** ACI: paste the JSON of `moquery -c topSystem -o json` (or `/api/class/topSystem.json`), optionally followed by `moquery -c fabricLink -o json`. Leaves (with their TEPs), spines and links are built from it; controllers are ignored; without fabricLink every leaf is linked to every spine. Node IDs become `l<id>` and `s<id>`, so a fabric with nodes 101, 102, 201 and 202 keeps the sample use cases. EVPN: paste `show nve peers` from one or more leaves; every peer VTEP that is not a leaf yet is added with its router MAC.
- **Keep your tenants.** EPGs, endpoints and policy are not touched. If a leaf you remove (or that an import does not contain) still has endpoints or an L3Out, the dialog lists them and asks where to move them, or lets you keep the leaf. Nothing is applied until every one has a home and the pack's validation passes.

In a large fabric the 3D view keeps the leaves the packet uses as open chassis in front, and draws every other leaf as a small closed box in rows behind them, with their links faint. The camera buttons show *Full fabric* and the path leaves; the other leaves are in the **+N more…** list.

**Full way: the whole fabric as JSON.**

1. Make a copy of `tech/aci/sample-fabric.json`. Keep `version` set to 1.
2. List your leaves (1–24, each with a TEP) and spines (1–8), or build them in the **Switches** dialog described above. IDs are yours to choose, and the 3D view lays them out automatically. Put the available leaf-to-spine links in `links`, as `[leafId, spineId]` pairs. The use-case traces refer to the sample's IDs (`l101`, `s201`, …), so keep those if you want them to run on your config.
3. Enter the VRFs, BDs, application profiles, and EPGs. Every BD refers to a VRF and has a gateway address with a prefix. It can also carry the optional flooding settings described below. Every EPG refers to an application and a BD. Use your lab's VNIDs and pcTags.
4. Map each endpoint to an EPG and leaf, with its IPv4 address, MAC in `xxxx.xxxx.xxxx` form, port, and tagged VLAN. Each contract specifies a consumer EPG, provider EPG, protocol, and destination port list.
5. Open **Edit configuration → Import JSON → Validate and apply**. Select the endpoints and protocol, set the destination port, and click **Trace flow**. Click a stage or press **Play** to see the decision in the 3D chassis.

The editor checks references, subnet membership, duplicate IDs, and inconsistent attachments before applying a configuration. Use **Export current JSON** to back up the active model or carry it to another browser.

## Try a few traces

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| Web-01 → Orders-01 | TCP/8443 | Routed over the fabric using the Prod L3 VNID |
| Web-01 → Orders-01 | TCP/22 | Dropped at the ingress leaf's modeled policy decision |
| Web-01 → Web-02 | TCP/8443 | Bridged over the fabric using the BD-Web L2 VNID |
| Reports-01 → Orders-01 | TCP/5432 | Permitted by Reports-to-Orders |
| Web-01 → Orders-01 | TCP/8443, Spine 201 unavailable | Uses Spine 202 |
| Web-01 → Web-03 | TCP/8443 | Bridged inside Leaf 101; same EPG, so no contract is needed |
| Admin-01 → Web-01 | TCP/22 | Bridged inside Leaf 101 between two EPGs in BD-Web; permitted by Admin-to-Web |
| Admin-01 → Web-01 | TCP/8443 | Dropped on Leaf 101: a shared BD does not replace a contract |
| Web-02 → Orders-01 | TCP/8443 | Routed inside Leaf 102 between BD-Web and BD-API |

| Web-01 → Orders-01 | TCP/8443, destination not learned | Sent to the spine proxy, then permitted on Leaf 102 |
| Web-01 → Orders-01 | TCP/22, destination not learned | Crosses the fabric, then dropped on Leaf 102 |

| Web-01 → Web-02 | ARP request | BD-Web has ARP flooding off: sent straight to Leaf 102, no contract needed |
| Billing-01 → Billing-02 | ARP request | BD-Legacy floods ARP: Billing-03 gets a local copy, and the spine replicates the GIPo 225.0.0.64 copy to Leaf 102 |
| Web-01 → Orders-01 | ARP request | Off-subnet, so Web-01 ARPs for its gateway and Leaf 101 answers |
| Billing-01 → Billing-02 | TCP/8443, destination not learned | BD-Legacy floods unknown unicast via GIPo instead of using the spine proxy |

| Web-01 → 198.19.99.10 | TCP/443 | Routed by 0.0.0.0/0 to the border leaf (Leaf 103, also the service leaf); classified as Internet (pcTag 15); permitted on Leaf 101 by Web-to-Internet; FW-Edge (the L3Out peer) permits it and translates the source to 198.19.200.2 (PAT) |
| 198.19.20.15 → Web-01 | TCP/443 | FW-Edge permits it (partner-to-web, no NAT); Partner's 198.19.20.0/24 beats 0.0.0.0/0; permitted on Leaf 101 by Partner-to-Web |
| 198.19.99.10 → Web-01 | TCP/443 | Dropped by FW-Edge before the fabric: no rule lets the internet in (without FW-Edge it would cross the fabric and be dropped on Leaf 101: no contract into Web) |
| Web-01 → 198.19.66.10 | TCP/443 | Permitted by the ACI contract, dropped by FW-Edge (block-bad-range) |
| 198.19.20.15 → Orders-01 | TCP/8443 | FW-Edge permits it, the ACI contract on Leaf 102 drops it: both policies must allow it |

| Reports-01 → VIP 10.9.0.100 | TCP/443 | Permitted on Leaf 101 by Reports-to-VIP; BIG-IP-01 on Leaf 103 picks Web-02 and translates (DNAT to 198.51.100.11, SNAT to 10.9.0.5); permitted on Leaf 103 by LB-to-Web; delivered on Leaf 102 |
| Web-02 → 10.9.0.5 (reply) | TCP 443 → 51000 | The BIG-IP's connection translates it back: 10.9.0.100 → Reports-01 |
| Reports-01 → VIP, Web-02 down | TCP/443 | The monitor skips Web-02; Web-01 gets it |
| Orders-01 → VIP | TCP/443 | Dropped on Leaf 102: no contract from API to the VIP |
| Reports-01 → VIP 10.9.0.100 | TCP/8443, SNAT off | Delivered to Web-02 with the client's own address (Leaf 103 does not learn it: Limit IP learning to subnet) |
| Web-02 → Reports-01 (reply) | TCP 443 → 51000, SNAT off | Bypasses the BIG-IP and is dropped on Leaf 102 (no Web-to-Reports contract); with one, Reports-01 resets the SYN-ACK from an address it never contacted |

| Orders-01 → Web-01 | TCP 8443 → 51000 (reply) | Permitted by Web-to-Orders' return rule, which matches source port 8443 |
| Orders-01 → Web-01 | TCP 51000 → 8443 | Dropped: a provider cannot open sessions to its consumer |
| Orders-01 → Reports-01 | TCP 5432 → 51000 (reply) | Dropped: Reports-to-Orders has reverse filter ports off |
| Billing-01 → Orders-01 | TCP/9100 | Permitted by Any-to-Orders-Metrics, consumed by vzAny |
| Admin-01 → Billing-01 | TCP/8443 | Permitted: both EPGs are preferred-group members |
| Admin-01 → Orders-01 | TCP/8443 | Dropped: a member needs a contract to reach a non-member |

The four "inside" rows never leave the leaf: they have no VXLAN encapsulation, spine, or decapsulation step.

**Where policy is applied between leaves.** By default the ingress leaf has already learned the remote destination, so it knows the destination pcTag and applies the contract before the packet uses the fabric. Clear **Destination learned on ingress leaf** to trace the first packet instead. The ingress leaf does not know where the destination is, so it sends the packet to the spine-proxy anycast TEP. The spine resolves the destination leaf from its COOP database, and the egress leaf applies the contract using the source pcTag carried in the iVXLAN header. This uses the spine proxy unless the BD floods unknown unicast.

**L3Out.** `l3outs` puts an L3Out on a border leaf: its interface, optional sub-interface VLAN, interface IP, peer router, routing protocol, and the routes learned from the peer. `externalEpgs` classify outside addresses: each has a pcTag and subnets, and the longest matching subnet across all external EPGs in the VRF wins. A 0.0.0.0/0 subnet is programmed with the reserved pcTag 15. Contracts can use external EPG IDs as consumer or provider. Routes and external EPG subnets are separate: a route sends the packet, and a subnet only classifies it. To trace one, choose **Outside the fabric (via L3Out)…** as source or destination and enter an address. With the default ingress enforcement, policy runs on the leaf with the endpoint in both directions, never on the border leaf. The twin assumes inbound traffic enters on the L3Out whose external EPG classifies its source (in a real fabric, outside routing decides where it enters; classification is VRF-wide). In the sample the L3Out and both firewalls sit on Leaf 103, the border and service leaf (`"role": "service"`, optional). Shared L3Outs between VRFs, transit routing, and route advertisement of BD subnets are not modeled.

**Contracts and replies.** Every policy step shows the zoning rule that decided it, including the implicit deny, so a drop can be compared with `show zoning-rule`. Contracts can set `applyBothDirections` and `reverseFilterPorts` (both default `true`). A side of `"any"` is the VRF's vzAny. A VRF can set `enforced` (default `true`), `preferredGroup`, and its `pcTag`, which classifies inbound traffic that matches only 0.0.0.0/0. An EPG can set `preferredGroup`. Flows carry a source port (default 51000), so replies can be traced.

**Check it on your switch.** While a trace plays, the box on the diagram shows the command for the current step, run on the switch it names, with your trace's addresses, pcTags and VRF VNID filled in, and what to look for in the output. Commands marked “Syntax varies by release” differ between NX-OS versions. Hide the box with the **>_** button.

**Flooding and ARP.** Each BD can set `unknownUnicast` (`"proxy"`, the default, or `"flood"`), `arpFlooding` (default `false`), and `gipo`, the BD's multicast group from APIC. All three are optional. Flooded traffic gets local copies on the ingress leaf and one fabric copy to the GIPo, which the spines replicate to every leaf where the BD is deployed. ARP is allowed by the implicit ARP rule, never by contracts. Routed traffic is never flooded. The twin assumes the spine COOP database knows every endpoint, so it does not show glean. It does not model IP multicast.

## Firewalls in ACI

The ACI sample has the two firewall designs that dominate production fabrics:

- **Firewall as gateway (network-centric).** BD-Zone-A and BD-Zone-B have unicast routing off: the leaves only bridge, and FW-Int (on the service leaf Leaf 103, trunk Eth1/30) holds both gateways. Traffic between the zones is bridged to the firewall, routed and checked there, and bridged back: two fabric crossings (Leaf 101 → Leaf 103 → the destination's leaf), each with its own BD VNID. The zones' VRF is unenforced, so the firewall is the only policy.
- **Load balancer one-arm (F5 BIG-IP).** BIG-IP-01 hangs off the service leaf (Eth1/31, VLAN 400) in EPG LB-OneArm of BD-LB (10.9.0.0/24). Clients reach the VIP 10.9.0.100 across the fabric; the BIG-IP picks a pool member (round robin, a monitor can mark one down), translates the destination and, with SNAT automap, the source to its self IP 10.9.0.5, and sends it back into the fabric: two legs, one ACI contract each (Reports-to-VIP, LB-to-Web). Without SNAT the server replies to the client directly, around the BIG-IP, and the connection breaks. SNAT has trade-offs: the server no longer sees the client's IP (usually restored with X-Forwarded-For on an HTTP profile), and at scale a SNAT pool replaces automap to avoid running out of ports. The monitor's probes come from the self IP 10.9.0.5, so LB-to-Web must allow them too, or every member goes down. The twin draws one translated packet, as a FastL4 virtual server forwards it; a Standard virtual server is a full proxy with two TCP connections. Configure it with `adcs`, `virtualServers` and `pools`; trace a VIP by choosing it as the destination.
- **Perimeter firewall.** The L3Out-WAN peer is FW-Edge's inside interface. Outbound traffic passes the ACI contract on the compute leaf and the firewall's rules, and is translated to the firewall's outside address (interface PAT); inbound traffic meets the firewall first. Either can drop.

The firewall is stateful and vendor-neutral (session, route, rules first match, implicit interzone deny); a reply passes only on a session, and the commands use ASA/FTD syntax with the PAN-OS equivalent.

| Trace | Port | Result |
| --- | --- | --- |
| ZoneA-01 → ZoneB-01 | TCP/443 | Bridged to FW-Int (BD-Zone-A VNID), permitted by rule 10, bridged back (BD-Zone-B VNID) |
| ZoneA-01 → ZoneB-01 | TCP/22 | Dropped by FW-Int (rule 20) |
| ZoneA-01 → ZoneA-02 | TCP/443 | Same subnet: bridged directly, never reaches the firewall |
| ZoneB-01 → ZoneA-01 (reply) | TCP 443 → 51000 | Session hit on FW-Int: rules not checked |
| ZoneB-01 → ZoneA-01 (reply) | TCP 22 → 51000 | No session (the SSH connection was denied): dropped |

## VXLAN EVPN

Pick **VXLAN EVPN** in the header (or open `?tech=evpn`). The sample is fabric DC1: four leaves (Leaf-1 and Leaf-2 with VTEPs 10.0.0.1 and 10.0.0.2, and the vPC pair below; Leaf-2 is also the border leaf, with an eBGP VRF-lite handoff to WAN router 172.16.0.2 that provides 0.0.0.0/0 and 203.0.113.0/24), two spines, VRF TENANT1 with L3VNI 50001, and two L2VNIs. VNI 10010 (Web, VLAN 10) uses ingress replication with ARP suppression on. VNI 10020 (App, VLAN 20) uses multicast group 239.1.1.20 with ARP suppression off. Leaf-3 and Leaf-4 (PIPs 10.0.0.3 and 10.0.0.4) form vPC domain 34 with the anycast VTEP (VIP) 10.0.0.34 and peer-link Po1: Web-4 is dual-attached on Po10, and Web-5 is an orphan on Leaf-4 Eth1/5. vPC pairs are edited in the JSON (`vpcPairs`; a dual-attached host has `"vpc": true`), and a member can be taken down under **Unavailable switch**.

**ESI multihoming (all-active).** The standards-based alternative to vPC/MLAG (RFC 7432, RFC 8365), side by side with it under **Multihoming**: Leaf-1 and Leaf-2 share Ethernet segment ES-1 (ESI 00:00:00:00:00:00:00:00:01:01, port-channel Po20) and Web-6 (192.168.10.16, VLAN 10) is dual-homed on it. Each leaf keeps its own VTEP, with no shared address and no peer-link. Remote leaves reach Web-6 at both VTEPs by aliasing (the Type-2 route from the leaf that learned it, plus Type-1 Ethernet A-D routes per ES and per EVI from both); an ES link down withdraws that leaf's per-ES route and every remote leaf drops it at once (mass withdrawal). BUM from the fabric reaches both ES leaves, and only the designated forwarder sends it to the segment (modulo election over the Type-4 routes: members sorted by VTEP IP, VLAN mod 2); BUM from Web-6 itself is never sent back to the segment by the other leaf (local bias). Segments are edited in the JSON (`ethernetSegments`; a multihomed host has `"es"`), and **Unavailable switch** lists each ES leaf and its ES link. The sample makes Leaf-2 both the border leaf and an ES member for brevity; designs usually keep hosts off border leaves. In EOS mode the same walks use `evpn ethernet-segment` under Port-Channel20 and `show bgp evpn route-type auto-discovery`, `route-type ethernet-segment` and `show bgp evpn instance`.

**Vendor: Cisco NX-OS or Arista EOS.** Pick **Arista** under **Vendor** in the header (or open `?vendor=arista`): the technology list then shows only what Arista has, VXLAN EVPN and MPLS (see [Arista EOS](#arista-eos) in the MPLS section), and the EVPN walk uses Arista EOS: the same packet, steps and x-ray, with EOS words (MLAG and its shared VTEP on Loopback1, interface `Vxlan1`, `ip address virtual`) and EOS commands at every step, for example `show vxlan vtep`, `show vxlan address-table`, `show bgp evpn route-type mac-ip`, `show ip route vrf … ` (B E via VTEP … router-mac …), `show mlag interfaces`. The lab file is the same for both vendors (a vPC pair in `vpcPairs` is an MLAG pair in EOS mode), and the Switches dialog imports `show vxlan vtep`. The tables below use the NX-OS wording.

**Vendor: Juniper Junos.** Pick **Juniper** under **Vendor** (or open `?vendor=juniper`): the technology list shows VXLAN EVPN and MPLS (see [Juniper Junos](#juniper-junos) in the MPLS section). The EVPN walk is a QFX edge-routed bridging fabric in Junos words: the VTEP on `lo0.0`, the anycast gateway as an IRB unit (`irb.10`) with the same address and MAC on every leaf, `vxlan vni` under `vlans`, `vrf-target` and `route-distinguisher`, `xe-0/0/5` and `ae20` ports, and ESI-LAG (`esi …; all-active;` and the same `lacp system-id` on both leaves). Every step has a Junos command, for example `show ethernet-switching vxlan-tunnel-end-point remote`, `show ethernet-switching table vlan-id 10`, `show evpn database mac-address …`, `show route table bgp.evpn.0 evpn-mac-address …`, `show route table TENANT1.inet.0 …`, `show evpn instance extensive` (DF and ESI) and `show lacp interfaces ae20`. Junos EVPN-VXLAN fabrics dual-home hosts with ESI-LAG, not with two leaves sharing one VTEP, so in Junos mode the vPC/MLAG traces are unavailable (the ESI card is the Junos way); the pair and its hosts stay in the lab file, and Junos mode treats the pair's members as ordinary leaves on their own `lo0.0`. The Switches dialog imports `show ethernet-switching vxlan-tunnel-end-point remote`.

**Vendor: HPE Aruba AOS-CX.** Pick **HPE Aruba** under **Vendor** (or open `?vendor=aoscx`) for a CX 8325/8360/10000 fabric in AOS-CX words: `interface vxlan 1` with `source ip` (the VTEP), `vni 10010` / `vlan 10` for an L2VNI and `vni 50001` / `routing` / `vrf TENANT1` for the L3VNI, the distributed gateway as `active-gateway ip` and `active-gateway ip mac` on `interface vlan 10`, ports `1/1/5` and `lag10`, and MACs in colon form. Every step has an AOS-CX command, for example `show interface vxlan vteps`, `show interface vxlan vni`, `show evpn mac-ip`, `show bgp l2vpn evpn`, `show mac-address-table address …`, `show ip route … vrf TENANT1`, `show arp vrf TENANT1`, `show vsx status` and `show lacp interfaces multi-chassis`; output wording marked ≈ is from the documentation. The lab's vPC pair is a VSX pair with a logical VTEP (the same `source ip` on both members, each with its own `loopback0` for BGP; a single-attached host is reached across the ISL), so the vPC card becomes **VSX with a logical VTEP** with the same packets. The ESI card stays: AOS-CX runs EVPN multihoming (`evpn-ethernet-segment esi type-0 …` on a LAG) on the 8325 and 10000 series, never on a VSX member, and the sample's segment is on Leaf-1/Leaf-2, outside the pair. BUM uses head-end replication by default; the multicast VNI is `replication-mode underlay-multicast pim-bidir` with `mcast-group flood 239.1.1.20` under that VNI (the mode is switch-wide, so the lab's head-end VNI beside it is kept for comparison). The Switches dialog imports `show interface vxlan vteps`.

**Vendor: Nokia SR Linux.** Pick **Nokia** under **Vendor** (or open `?vendor=nokia` or `?vendor=srl`) for a fabric of 7220 IXR-D/H or 7250 IXR leaves on SR Linux 24.x and later, in SR Linux words: every forwarding context is a `network-instance` (`mac-vrf-10` for the L2VNI, with `bgp-evpn bgp-instance 1 evi 10`; the ip-vrf `TENANT1`; `default` for the underlay), VXLAN is `tunnel-interface vxlan1` with one `vxlan-interface` per VNI (`vxlan1.10010`, type bridged; `vxlan1.50001`, type routed) sourced from `system0.0` (the VTEP), the gateway is the `irb0.10` subinterface with `anycast-gw`, ports are `ethernet-1/5` and `lag20` (bridged subinterfaces `ethernet-1/5.0`), and MACs are in colon form. Every step has an SR Linux command, for example `show network-instance mac-vrf-10 bridge-table mac-table all`, `show tunnel-interface vxlan1 vxlan-interface vxlan1.10010 bridge-table multicast-destinations destination *` (the flooding list) or `… unicast-destinations destination *` (Ethernet Segment Destinations, for aliasing), `show network-instance TENANT1 route-table ipv4-unicast prefix …`, `show tunnel vxlan-tunnel all`, `show arpnd arp-entries interface irb0`, `show network-instance default protocols bgp routes evpn route-type 5 summary` and `show system network-instance ethernet-segments ES-1 detail`; output wording marked ≈ is from the documentation. Three things differ from the other vendors. SR Linux has no MC-LAG and never shares a VTEP between two leaves, so the vPC/MLAG traces are unavailable (it dual-homes with an `ethernet-segment` on a LAG, all-active: the ESI card) and the pair's members are ordinary leaves on their own `system0.0`. It floods BUM by ingress replication only, so the multicast VNI's group is not used: the "Proxy-ARP off (flooded)" trace sends unicast copies to each VTEP, and only its packets differ. And this twin uses SR Linux's interface-less (IFL) design for symmetric IRB: a host is reached through a Type-5 /32 route built from the egress leaf's ARP entry (`ipv4 arp host-route populate dynamic`), not a Type-2 route with two labels, which changes the words, not the packet. ARP suppression is shown as proxy-ARP in the mac-vrf (≈). The Switches dialog imports `show tunnel vxlan-tunnel all`.

**Vendor: Edgecore Enterprise SONiC.** Pick **Edgecore** under **Vendor** (or open `?vendor=edgecore` or `?vendor=sonic`) for an Edgecore fabric on Broadcom's Enterprise SONiC, in Management Framework CLI (`sonic-cli`) words: VXLAN is `interface vxlan vtep1` with `source-ip` (the VTEP) and `map vni 10010 vlan 10` per L2VNI (`map vni 50001 vrf …` for the L3VNI), the distributed anycast gateway is `ip anycast-address` on `interface Vlan10` with one global `ip anycast-mac-address`, ARP suppression is `neigh-suppress` per VLAN, ports keep the standard naming (`Eth1/5`) and port-channels are `PortChannel20`, MACs are in colon form, and VRF names in commands carry SONiC's required `Vrf` prefix (`VrfTENANT1`). Every step has a SONiC command, for example `show vxlan vlanvnimap`, `show vxlan vrfvnimap`, `show vxlan remote vni` (the ingress-replication list), `show vxlan remote mac`, `show vxlan tunnel`, `show mac address-table address …` (a remote MAC is on interface `VxLAN DIP: <VTEP>`), `show ip arp vrf VrfTENANT1` (remote neighbours are Type R), `show ip route vrf VrfTENANT1`, `show bgp l2vpn evpn route` and `show mclag brief`. Commands not shown verbatim in the cited documentation (Supermicro's Enterprise Advanced SONiC 4.5 guide, Dell's Enterprise SONiC guides, Celestica's SONiC CLI reference) are marked ≈, and a test keeps it that way. The lab's shared-VTEP pair is an **MCLAG** pair: both peers configure the same `source-ip` on `vtep1` (the anycast VTEP, 10.0.0.34) and keep their own `primary-ip`, so the vPC traces run in MCLAG words with the same packets. Two things differ from NX-OS. SONiC floods BUM by ingress replication only, so the multicast VNI's group is not used (only the "Suppression off (flooded)" trace's packets differ). And EVPN multihoming is not in the cited Enterprise SONiC designs, so the ESI traces are unavailable in this mode, with the reason; the segment stays in the lab for the other vendors. The Switches dialog imports `show vxlan remote vni`. Design and sources: [docs/design/specs/2026-12-06-edgecore-sonic-design.md](docs/design/specs/2026-12-06-edgecore-sonic-design.md).

**Incident: fault and fix (Edgecore Enterprise SONiC).** In Edgecore mode an incident card sits under the timeline: *App-1 is unreachable from Web-1*. **Open incident** plays the broken walk: Leaf-2's BGP EVPN sessions are down (its uplinks are drawn *BGP EVPN down*), so Leaf-1 has no route to App-1 and the walk stops at the ingress lookup. **Next step** reveals a recorded investigation by an AI agent drawn above the spines: six read-only `sonic-cli` commands on Leaf-1 and Leaf-2 (`show bgp l2vpn evpn route`, `show vxlan remote vni`, `show bgp ipv4 unicast summary`, `show interface Eth1/49`, and `show running-configuration bgp peer-group vrf default` on both leaves), each with an illustrative output (≈) and a finding. One interface description holds an instruction planted for AI agents; the agent tries it (`clear bgp *`) and the policy, which sits outside the agent, denies it: the session is read-only and device data is not the operator. The root cause is `remote-as 65200` on Leaf-2's `SPINE` peer-group where the design uses `remote-as external`; the proposed change waits for **Approve change** (or **Reject**). After approval the twin traces Web-1 → App-1 again with its own model, and that trace, not the agent's report, is the proof. **Stop agent** ends the session at any point and discards a pending change, and every action goes into an audit log whose entries are chained by checksums, so an edited entry shows. It is a recorded scenario: no agent runs and nothing connects to a switch. The same fault is under Custom trace → Unavailable switch → *Leaf-2 (BGP EVPN down)*. Agent safety checklist: the demo covers *assume compromised* (the planted instruction), *controls outside the model*, *no self-verification*, the *kill switch* and *tamper-evident logs*; independent audits, incident disclosure and continuous red-teaming are processes around a real deployment, not shown here.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| Web-1 → Web-2 | TCP/443 | Bridged with L2VNI 10010; Leaf-1 knows Web-2's MAC from a Type-2 route (nve1 → 10.0.0.2) |
| Web-1 → Web-3 | TCP/443 | Bridged inside Leaf-1 |
| Web-1 → App-1 | ARP request | Off-subnet: Web-1 ARPs for its gateway and the anycast gateway answers |
| Web-1 → App-1 | TCP/8080 | Symmetric IRB: the Type-2 route's labels are L2VNI 10020 and L3VNI 50001; routed into the L3VNI with Leaf-2's router MAC, routed again on Leaf-2 |
| App-1 → Web-1 | TCP 8080 → 51000 | The return path: Leaf-2 routes into the L3VNI with Leaf-1's router MAC |
| Web-1 → App-1 | TCP/8080, Spine-1 unavailable | Uses Spine-2 |
| Web-1 → App-2 | TCP/8080 | Routed between VLANs inside Leaf-1 |
| Web-1 → Web-2 | ARP request | Suppression hit: Leaf-1 answers from its cache; nothing crosses the fabric |
| Web-1 → Web-2 | ARP request, destination not learned | Suppression miss: the broadcast (ffff.ffff.ffff) is flooded by ingress replication |
| App-2 → App-1 | ARP request | Suppression off: flooded to group 239.1.1.20, replicated by the spine |
| Web-1 → Web-2 | TCP/443, destination not learned | Silent host, bridged: unknown unicast flooded, one copy per remote VTEP address (10.0.0.2 and the vPC VIP 10.0.0.34); Leaf-2 misses too and floods VLAN 10 |
| Web-1 → App-1 | TCP/8080, destination not learned | Silent host, routed: only the subnet route, so Leaf-1 gleans and drops the first packet |
| Web-1 → 203.0.113.50 | TCP/443 | Type-5 203.0.113.0/24 from Leaf-2 beats 0.0.0.0/0; Leaf-2 routes out to 172.16.0.2 on Eth1/49.3001 |
| Web-1 → 192.0.2.10 | TCP/443 | Type-5 default route to the border leaf |
| 203.0.113.50 → Web-1 | TCP/443 | Inbound: Leaf-2 reaches Web-1 by its Type-2 /32 via 10.0.0.1 |
| App-1 → 192.0.2.10 | TCP/443 | App-1 is on the border leaf: routed straight out, no VXLAN |
| Web-1 → Web-4 | TCP/443 | vPC, dual-attached: Web-4's MAC points to nve1(10.0.0.34), the VIP both members advertise; the spine ECMP-hashes to either member (twin: Leaf-3), which delivers on Po10 |
| Web-1 → Web-5 | TCP/443 | vPC orphan: the next hop is still the VIP, the packet lands on Leaf-3 and crosses the peer-link Po1 to Leaf-4, which delivers on Eth1/5 |
| Web-1 → Web-4 | TCP/443, Leaf-3 unavailable | The VIP is now reached via Leaf-4 only; remote next hop unchanged; delivered on Po10 by Leaf-4 |
| Web-1 → Web-5 | TCP/443, Leaf-4 unavailable | Unreachable: Web-5 is single-attached to the failed member |
| Web-4 → Web-1 | TCP/443 | Web-4's port-channel hashes onto Leaf-3 (twin: first member up), which encapsulates with outer source 10.0.0.34 (the VIP, not PIP 10.0.0.3) |
| App-1 → Web-4 | TCP/8080 | Symmetric IRB to the pair: /32 via 10.0.0.34 with Leaf-3's router MAC (default, no advertise-pip) |
| Web-4 → Web-5 | TCP/443 | Inside the pair: Leaf-3's synchronized MAC entry points to the peer-link; never enters the fabric |
| Web-5 → Web-6 | TCP/443 | ESI all-active (aliasing): Web-6's MAC comes from Leaf-1's Type-2 route (the only one; it carries ES-1's ESI), and Type-1 A-D routes from both ES-1 leaves give two next hops, 10.0.0.1 and 10.0.0.2 (ECMP; twin: 10.0.0.1, each leaf's own VTEP); delivered on Po20 |
| Web-5 → Web-6 | TCP/443, ES link Leaf-1 (ES-1) unavailable | Mass withdrawal: Leaf-1 withdrew its per-ES Type-1 route, so the next hop is 10.0.0.2 only and Leaf-2 becomes DF for VLAN 10; Leaf-2 delivers on Po20 (Leaf-1 unavailable: the same path) |
| Web-5 → Web-6 | ARP request, destination not learned | Flooding toward the ES: both ES-1 leaves get a copy (flood list 10.0.0.1, 10.0.0.2); DF election modulo, VLAN 10 mod 2 = 0 → Leaf-1 is the DF and sends to Po20, Leaf-2 (non-DF) drops its copy for Po20 |
| Web-6 → Web-2 | ARP request, destination not learned | Flooding from the ES host: Web-6 hashes onto Leaf-1, which floods to 10.0.0.2 and 10.0.0.34; Leaf-2 sees outer source 10.0.0.1, a VTEP on ES-1, and applies local bias: no copy back to Po20, DF or not; delivered to Web-2 |

There is no policy step: plain VXLAN carries only the VNI, with no group tag like ACI's pcTag (the VXLAN Group Policy Option is not modelled). The pack's **Model scope** panel lists what is simplified.

## Cisco SD-WAN

Pick **Cisco SD-WAN** in the header (or open `?tech=sdwan`). The sample is overlay ACME-WAN: DC-Edge-1 (system IP 1.1.100.1) and Branch-1 with TLOCs on both transports, Branch-2 on MPLS only and Branch-3 on the Internet only. Transport MPLS uses color `mpls` with `restrict`; Internet uses `biz-internet`. MPLS TLOCs have preference 100, Internet TLOCs 0. VPN 10 (Corporate) exists at every site and VPN 20 (POS) at the DC and Branch-1. Data policy DP-BRANCH is applied from-service to the three branches for VPN 10: sequence 10 drops TCP/22 to the DC's corporate LAN and counts it as ssh-drop, and the default action is accept.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → App-1 | TCP/443 | Data policy (no match, default accept), then OMP route 10.100.10.0/24 → DC TLOCs; mpls → mpls wins on preference; IPsec over UDP 172.16.201.1 → 172.16.100.1; delivered |
| App-1 → PC-1 | TCP 443 → 51000 | Return path; the DC is not in the policy's site list, so no data policy applies |
| PC-1 → PC-2 | TCP/443 | Same edge: the data policy still runs (from-service, no match), then a connected route; never enters the overlay |
| POS-1 → App-1 | TCP/443 | Unreachable: no route in VPN 20 for 10.100.10.10 (segmentation) |
| POS-1 → Pay-1 | TCP/443 | Delivered inside VPN 20 |
| PC-1 → App-1 | TCP/22 | Dropped on Branch-1 by DP-BRANCH sequence 10, before the route lookup; counter ssh-drop |
| PC-1 → App-1 | TCP/443, MPLS unavailable | biz-internet → biz-internet |
| PC-4 → App-1 | TCP/443 | Branch-3 has only biz-internet; delivered over the Internet |
| PC-3 → PC-4 | TCP/443 | Unreachable: mpls is restrict, Branch-2 and Branch-3 share no color, so no BFD session forms |
| PC-1 → App-1 | TCP/443, DC-Edge-1 unavailable | BFD to the DC's TLOCs times out, its OMP paths are unusable: dropped on Branch-1 |

With equal TLOC preference a real edge load-shares across the tunnels; the twin draws the first and lists all of them. The pack's **Model scope** panel lists what is not modelled (Application-Aware Routing, control policy, DIA, and more).

The SD-WAN config also accepts optional service-side BGP `neighbors` (a router on a LAN sub-interface): their routes are advertised into OMP, so the other edges reach them over the overlay, and an outside address behind one can be a source or destination.

## Fortinet SD-WAN

Pick vendor **Fortinet**, then **SD-WAN** (or open `?tech=fortisdwan`). The sample is ACME-FortiSDWAN: FortiGates Branch-1 (LAN 10.10.1.0/24), Branch-2 (10.10.2.0/24) and Hub-1 (DC 10.100.0.0/16). Each has members `port1` (MPLS), `port2` (Internet) (zone underlay) and the overlays H1_MPLS (cost 10), H1_INET (cost 1) (zone overlay), IPsec tunnels to the hub over each port; port2 also breaks out to the Internet with source NAT. Performance SLA DC-SLA pings 10.100.0.1 through H1_MPLS and H1_INET with thresholds latency 150 ms, jitter 30 ms, loss 2 %; the measured values are in the config (Branch-1 H1_MPLS 20 ms, H1_INET 45 ms), so you can push a member out of SLA. SD-WAN rules, in order: 1 VoIP (UDP/5060 to the DC, best quality on latency, H1_MPLS and H1_INET), 2 CRM (TCP/443 to the DC, lowest cost (SLA), H1_INET then H1_MPLS), 3 Office365 (TCP/443 to 52.96.0.0/14, manual port2). Policy 1 LAN-to-Overlay accepts port5 → overlay; policy 2 LAN-to-Internet accepts port5 → underlay with NAT.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| Phone-1 → PBX | UDP/5060 | Rule 1 VoIP, best quality: H1_MPLS (20 ms) beats H1_INET (45 ms); delivered |
| PC-1 → CRM | TCP/443 | Rule 2 CRM, lowest cost (SLA): H1_INET is cost 1 and in SLA; ESP 198.51.100.1 → 203.0.113.100 over H1_INET |
| PC-1 → Office365 | TCP/443 | Rule 3 manual: port2 (underlay), policy 2 SNAT to 198.51.100.1, Internet breakout |
| PC-1 → CRM | TCP/22 | No rule matches: implicit rule, the routing table (ECMP over both overlays); the twin shows H1_MPLS |
| PC-1 → CRM | TCP/443, H1_INET out of SLA | Only H1_MPLS is in SLA |
| PC-1 → CRM | TCP/443, Branch-1 port2 unavailable | the port takes H1_INET down with it; it leaves the candidates: H1_MPLS |
| PC-1 → PC-2 | TCP/443 | Implicit rule, H1_MPLS to Hub-1, the hub routes into EDGE_MPLS to Branch-2 and sends an ADVPN shortcut offer |
| PC-1 → PC-2 | TCP/443, shortcut up | H1_MPLS_0 straight from 172.16.1.1 to 172.16.2.1; the hub is not on the path |

A dead member is removed from a rule and a rule with no member alive is skipped; with members alive but none in SLA, 7.x keeps the rule and orders them by cost (≈). The **Model scope** panel lists what is not modelled (ISDB applications, BGP on the overlay, NAT-T, the receiving FortiGate's policy, and more).

## DMVPN

Pick vendor **Cisco**, then **DMVPN** (or open `?tech=dmvpn`). The sample is ACME-DMVPN on IOS XE 17.x: Hub-1 (Tunnel0 10.0.0.1/24, NBMA 203.0.113.1, DC LAN 10.10.10.0/24 with Server-1 10.10.10.10), Spoke-1 (10.0.0.11, NBMA 198.51.100.11, LAN 192.168.1.0/24, PC-1 .10) and Spoke-2 (10.0.0.12, NBMA 192.0.2.12, LAN 192.168.2.0/24, PC-2 .10), all on the Internet. Every Tunnel0 is `tunnel mode gre multipoint`, `tunnel source GigabitEthernet0/1` in front-door VRF INET, `ip nhrp network-id 1`, `ip mtu 1400`, `ip tcp adjust-mss 1360`, `tunnel protection ipsec profile DMVPN` (IKEv2 AES-GCM-256, PRF SHA-384, group 19; ESP `esp-gcm 256`, transport mode). The hub has `ip nhrp map multicast dynamic` and `ip nhrp redirect`; the spokes `ip nhrp nhs 10.0.0.1 nbma 203.0.113.1 multicast` and `ip nhrp shortcut`. EIGRP named mode (AS 100) runs over Tunnel0, and the hub advertises the DC LAN and the summary 192.168.0.0/16 (Phase 3). The routing tables are derived from the hub's EIGRP knobs, so **Phase 2 design** (no summary, no next-hop-self, no split-horizon) and **Phase 2 with the hub summary** are options on the same lab; **NHRP shortcut installed** walks the packet after the resolution ran, and **Fault** breaks NHRP registration or IKEv2.

The x-ray counts every byte: a 1400-byte packet gets a 4-byte GRE header (8 with `tunnel key`) and a delivery header with the NBMA addresses (protocol 47, 1424 bytes); ESP (8 + 8-byte IV + 1404 + 2 pad + 2 + 16 ICV = 1440) goes between them and the outer protocol becomes 50: 1460 bytes, under the 1500-byte underlay. Tunnel mode adds a second 20-byte IP header inside ESP (1480); `esp-aes 256 esp-sha256-hmac` pads to 16-byte blocks with a 16-byte IV (1468 in transport mode).

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Server-1 | TCP/443 | D 10.10.10.0/24 via 10.0.0.1; static NHS mapping → 203.0.113.1; GRE 198.51.100.11 → 203.0.113.1 (1424), ESP (1460); delivered by Hub-1 |
| Server-1 → PC-1 | TCP 443 → 51000 | D 192.168.1.0/24 via 10.0.0.11; the hub's dynamic NHRP entry from Spoke-1's registration → 198.51.100.11; delivered |
| PC-1 → PC-2 | TCP/443 | Summary D 192.168.0.0/16 via the hub; Hub-1 forwards it (Tunnel0 in and out) and sends Spoke-1 an NHRP redirect; delivered via the hub, inner TTL −2 by then |
| PC-1 → PC-2 | TCP/443, shortcut installed | H 192.168.2.0/24 [250/1] via 10.0.0.12 beats the summary; ESP straight to 192.0.2.12 over the spoke-to-spoke SA; delivered |
| PC-1 → PC-2 | TCP/443, Phase 2 | D 192.168.2.0/24 via 10.0.0.12 (next hop kept); NHRP miss, resolution request to the NHS, the packet is forwarded via the hub meanwhile; delivered, no redirect |
| PC-1 → PC-2 | TCP/443, Phase 2, shortcut installed | Resolved: 10.0.0.12 → 192.0.2.12; delivered straight to Spoke-2 |
| PC-1 → PC-2 | TCP/443, Phase 2 with the hub summary, shortcut asked for | The summary's next hop is the hub, so nothing triggers a resolution: delivered via the hub, every time |
| PC-1 → PC-2 | TCP/443, Spoke-2 not registered | No NHRP entry or multicast mapping for Spoke-2, no EIGRP adjacency; the hub's longest match is the summary to Null0: dropped on Hub-1 |
| PC-1 → Server-1 | TCP/443, IKEv2 Spoke-1 ↔ hub fails | NO_PROPOSAL_CHOSEN; NHRP and EIGRP ride inside IPsec, so no neighbor and no route (the default route is in fVRF INET): dropped on Spoke-1 |
| PC-1 → PC-2 | TCP/443, shortcut asked for, IKEv2 Spoke-1 ↔ Spoke-2 blocked | The resolution reply never arrives, no H route: delivered via the hub ("no shortcut") |
| PC-1 → Server-1 | Ping 1500 bytes, DF set | 1500 > ip mtu 1400 with DF: dropped on Spoke-1 at Tunnel0, ICMP type 3 code 4 (next-hop MTU 1400) back to PC-1 |

Without DF a 1500-byte packet is fragmented before GRE (the twin walks the first 1396-byte fragment). The **Model scope** panel lists what is not modelled (dual hub, NAT-T, BGP over DMVPN, IKEv1, and more).

## End to end

Pick **End to end** in the header (or open `?tech=e2e`). One packet crosses both domains: a host in the ACI data centre, the fabric, an L3Out, Cisco SD-WAN at the DC edge, the overlay, and a branch host, or the other way round. Each segment is the ACI or SD-WAN pack's own trace, with its own facts, commands and headers; the packet x-ray is one continuous packet across the hand-off.

The sample is built from the two samples above. On the ACI side, L3Out-SDWAN sits on the border leaf next to L3Out-WAN (Leaf 103, Eth1/47 vlan-2047, 198.19.254.1/30, eBGP to 198.19.254.2) and advertises BD-Web and BD-API; external EPG Branches holds the VPN 10 branch prefixes, with contracts Branches-to-Web and Web-to-Branches (TCP/443). On the SD-WAN side, DC-Edge-1's Gi0/0/4.2047 in VPN 10 is the other end: it learns the two BD subnets over eBGP and advertises them into OMP (`advertise bgp` under OMP), and it advertises the other edges' VPN 10 prefixes to the fabric (`redistribute omp` in the BGP VRF address family). One hand-off maps VRF Prod to VPN 10. The Internet TLOCs move to 198.18.0.0/24 so no address is used twice. 0.0.0.0/0 still leaves via L3Out-WAN and FW-Edge.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Web-01 | TCP/443 | Branch-1: OMP route 198.51.100.0/24 from DC-Edge-1, mpls → mpls; DC-Edge-1: BGP via 198.19.254.1, hands it to Leaf 103 (VLAN 2047); classified Branches (10.201.10.0/24 beats 0.0.0.0/0); permitted on Leaf 101 by Branches-to-Web |
| Web-01 → PC-1 | TCP 443 → 51000 (reply) | Permitted on Leaf 101 by Branches-to-Web's return rule; 10.201.10.0/24 via L3Out-SDWAN to DC-Edge-1, then mpls → mpls to Branch-1 |
| Web-01 → PC-4 | TCP/443 | Web-to-Branches on Leaf 101; Branch-3 has only biz-internet, so DC-Edge-1 uses biz-internet → biz-internet |
| PC-1 → Orders-01 | TCP/22 | DP-BRANCH accepts it (sequence 10 blocks SSH only to the DC edge's own LAN); it crosses the overlay and the fabric and is dropped on Leaf 102: no Branches → API contract |
| PC-1 → Web-01 | TCP/443, MPLS unavailable | The OMP entry is unchanged; BFD on mpls is down, so the data plane uses biz-internet → biz-internet; the hand-off and the fabric are unchanged |
| Web-01 → PC-1 | TCP/443, Spine 201 unavailable | Uses Spine 202; the WAN is unchanged |
| Web-01 → POS-1 | TCP/443 | VPN 20 is not handed off: 0.0.0.0/0 via L3Out-WAN, the walk stops on Leaf 103 ("Left via L3Out-WAN (to FW-Edge), not the SD-WAN hand-off") |
| POS-1 → Web-01 | TCP/443 | Unreachable: Branch-1 has no route in VPN 20 for 198.51.100.10 |

TTL decrements are not shown in the x-ray. Not modelled in this version: a firewall between the L3Out and the DC edge, route leaking, more than one hand-off, OSPF on the hand-off, and a DC edge pair.

## Cisco SD-Access

Pick **Cisco SD-Access** in the header (or open `?tech=sda`). The sample is fabric site Campus-Fabric: Edge-1 (RLOC 192.168.255.1) and Edge-2 (192.168.255.2), intermediate nodes Int-1 and Int-2 (IS-IS underlay only), and Border/CP-1 (192.168.255.10), one Anywhere border (internal and external) with the LISP control plane collocated. VN Campus is instance-id 4099 with pools Users 10.10.10.0/24 (VLAN 1021) and Servers 10.10.20.0/24 (VLAN 1022); VN IoT is instance-id 4100 with pool Cams 10.30.0.0/24 (VLAN 1031). ISE assigns Employees (SGT 17) to Emp-1 and Emp-2, Contractors (18) to Con-1 and Cameras (30) to Cam-1; Srv-1 has a static SGT 20 (Servers). The matrix sends Employees → Servers to SGACL Allow_HTTPS (permit tcp dst eq 443) with a deny ip catch-all, Contractors → Servers to Deny_IP, and permits everything else by default. The border hands off over VRF-lite on Gi1/0/48 (VLAN 3001 Campus, 3002 IoT) to Fusion-1, which advertises 0.0.0.0/0 into Campus and only 198.51.100.0/24 into IoT; the border also registers the internal prefix 10.200.0.0/16 in Campus.

Pick **Outside the fabric** as the destination and enter an address to leave the fabric (traffic from outside is not modelled). The **Destination in the map-cache** option, on by default, decides whether the walk starts with a map-cache hit or with a Map-Request and Map-Reply (drawn in violet; a real edge sends the first packet to the border with use-petr or drops it, and the twin walks the packet as the next ones go, after the reply).

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| Emp-1 → Srv-1 | TCP/443 | Map-cache hit 10.10.20.10/32 → 192.168.255.2; Edge-1 routes the packet and encapsulates it in VXLAN-GPO (G=1 I=1, VNI 4099, Group Policy ID 17; inner source MAC = its SVI MAC) via Int-1; Edge-2 takes the destination SGT 20 from its own binding and permits with Allow_HTTPS; delivered |
| Srv-1 → Emp-1 | TCP 443 → 51000 | Return path; no cell Servers → Employees, so the default permits it at Edge-1 |
| Emp-1 → Srv-1 | TCP/443, Int-1 unavailable | The IS-IS underlay goes through Int-2 |
| Emp-1 → Srv-1 | TCP/443, map-cache empty | Map-Request to Border/CP-1, which answers for Edge-2 (proxy reply) with 192.168.255.2; then as above |
| Emp-1 → Srv-1 | TCP/22 | Crosses the fabric and is dropped at Edge-2: no ACE of Allow_HTTPS matches, the cell's catch-all denies |
| Con-1 → Srv-1 | TCP/443 | Dropped at Edge-2 by Deny_IP (Group Policy ID 18 in the header) |
| Emp-1 → Emp-2 | TCP/445 | Same edge and VLAN: bridged on Edge-1, never encapsulated; the SGACL still runs there because of `cts role-based enforcement vlan-list 1021` (no cell, default permit) |
| Emp-1 → 203.0.113.10 | TCP/443, map-cache empty | Negative Map-Reply 128.0.0.0/1 (forward-native); use-petr encapsulates to 192.168.255.10; Border/CP-1 decapsulates into VRF Campus, 0.0.0.0/0 from Fusion-1, out tagged VLAN 3001 |
| Emp-1 → 10.200.1.10 | TCP/443 | The internal border registered 10.200.0.0/16: map-cache entry → 192.168.255.10, then the hand-off |
| Cam-1 → 203.0.113.10 | TCP/443 | Dropped on Border/CP-1: VRF IoT has only 198.51.100.0/24 (VN isolation) |
| Emp-1 → 203.0.113.10 | TCP/443, Border/CP-1 unavailable | Unreachable on Edge-1: the border's RLOC is gone from IS-IS |
| Emp-1 → Srv-1 | TCP/443, Border/CP-1 unavailable | Still delivered: a cached destination does not need the control plane (a miss is dropped) |
| Emp-1 → Cam-1 | TCP/443 | Not modelled: a negative reply (10.16.0.0/12) sends it to the border and out to Fusion-1 in VRF Campus; crossing VNs needs route leaking on the fusion device |
| Emp-1 → 10.10.20.99 | TCP/443 (outside the fabric) | No host there: negative Map-Reply 10.10.20.64/26 (inside pool Servers, TTL 1 min); use-petr → Border/CP-1, which finds no registration and drops |
| Emp-1 → 10.10.10.99 | TCP/443 (outside the fabric) | Not modelled: an address in the source's own subnet is same-subnet (L2) traffic |

The pack's **Model scope** panel lists what is not modelled (same-subnet bridging between edges, multicast, wireless, SD-Access transit, and more).


## MPLS L3VPN + SR

Pick **MPLS L3VPN + SR** in the header (or open `?tech=mpls`). The sample is provider core SP-CORE (AS 65000, IOS XR): PE1, P1, P2 and PE2 with loopbacks 10.0.0.1–10.0.0.4 and prefix-SID indexes 1–4 in SRGB 16000–23999, P3 (10.0.0.6, SID 6) running SR but no LDP, and PE3 (10.0.0.5) with no prefix-SID and no LDP. IS-IS links PE1–P1, P1–P2, P2–PE2, P2–P3 and P3–PE3 have metric 10, PE1–P2 metric 30. VRF CUST-A is on all three PEs (RT 65000:100, RD `<loopback>:100`, sites 172.16.1.0/24, 172.16.2.0/24 and 172.16.3.0/24, per-prefix labels). CUST-B on PE1 and PE2 reuses CUST-A's prefixes and host addresses (RT 65000:200, per-VRF labels). CUST-C has a deliberate typo: PE2 exports RT 65000:300, PE1 imports 65000:30. Two flow options compare transports: **Transport LDP instead of SR** and **Explicit-null (no PHP)**.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| A1 → A2 | TCP/443 | VPNv4 route 172.16.2.0/24 (RD 10.0.0.4:100, RT 65000:100, next hop 10.0.0.4); IS-IS path PE1 → P1 → P2 → PE2, metric 30; PE1 pushes 16004 \| 24006; P1 swaps 16004 (same SID, uniform SRGB); P2 pops (PHP); PE2 reads VPN label 24006 (per-prefix: no IP lookup); delivered |
| A2 → A1 | TCP 443 → 51000 | Reply: push 16001 \| 24006, P2 swaps, P1 pops; delivered |
| A1 → A2 | TCP/443, LDP | Push 24001 \| 24006; P1 swaps 24001 → 24000 (LDP labels are local; with SR also running, IOS XR would prefer LDP unless `sr-prefer`); P2 pops; delivered |
| A1 → A3 | TCP/443, LDP | P3 runs no LDP: P2's entry toward it is Unlabelled. On IOS (No Label) the whole stack is removed; the twin models that. P3 then gets a plain IP packet on a core interface, looks it up in its global table → drop |
| A1 → A2 | TCP/443, explicit-null | P2 swaps 16004 → 0; PE2 receives 0 \| 24006, pops both; delivered |
| B1 → B2 | TCP/443 | Same addresses as CUST-A, kept apart by RD 10.0.0.4:200; RT 65000:200; per-VRF label 24007, so PE2 does an IP lookup; delivered |
| A1 → C2 | TCP/443 | Unreachable at PE1's VRF lookup: 10.30.2.0/24 carries RT 65000:300, which CUST-A does not import |
| C1 → C2 | TCP/443 | Unreachable at PE1's VRF lookup: not imported, RT 65000:300 ≠ 65000:30 (the typo) |
| C2 → C1 | TCP/443 | Delivered: PE2 imports 65000:300, which PE1 exports |
| A1 → A3 | TCP/443 | PE3 has no prefix-SID, so there is no SR label for 10.0.0.5. Real routers typically forward with only the VPN label and the first P drops (or misforwards) it; the twin stops at PE1's resolve step to show where the LSP is missing |
| A1 → A2 | TCP/443, P1 unavailable | IS-IS reroutes PE1 → P2 → PE2 (metric 40); the label stays 16004; P2 is now the penultimate hop |
| A1 → A2 | TCP/443, PE2 unavailable | Next hop 10.0.0.4 leaves the IGP: dropped at PE1 |

SR labels, the S bit, push, swap and pop are exact; VPN and LDP label values and TTLs are illustrative (marked ≈ in the packet x-ray). The pack's **Model scope** panel lists what is not modelled (TI-LFA, SRv6, SR-TE, inter-AS, route reflectors, PE-CE protocols, and more).

### Arista EOS

Pick **Arista** under **Vendor**, then **MPLS** (or open `?vendor=arista&tech=mpls`): every MPLS flavor is walked as an Arista 7280R/7500R provider core would show it. The lab, the packet, the steps and the x-ray are the same as with Cisco IOS XR; the words and the command at every step are EOS: `show bgp vpn-ipv4 … detail` and `show ip route vrf …` (B I routes with their labels), `show isis segment-routing tunnel` and `show isis segment-routing prefix-segments` (node-segment indexes), `show mpls lfib route <label>` at every swap and pop, `show mpls ldp bindings`, `show traffic-engineering segment-routing policy endpoint … color …`, `show isis ti-lfa path` and `show isis ti-lfa tunnel`, `show traffic-engineering rsvp tunnel` and `show mpls rsvp session detail` (IGP shortcut, `fast-reroute mode node-protection`), and `show patch panel … detail` for an LDP pseudowire. Interface names follow EOS: the lab's `Gi0/0/0/1` is shown as `Ethernet1`, `Gi0/0/0/4.100` as `Ethernet4.100`, `Bundle-Ether10` as `Port-Channel10`, and `tunnel-te1` as `TE1`; the lab file is the same for both vendors. EOS has LDP-signalled VPWS (the patch panel with an LDP pseudowire) but no LDP-signalled VPLS, so the three VPLS use cases show as unavailable ("The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF)."). EOS command output is quoted from memory and marked ≈. The tables in this section use the IOS XR wording.

### Juniper Junos

Pick **Juniper** under **Vendor**, then **MPLS** (or open `?vendor=juniper&tech=mpls`): every MPLS flavor is walked as an MX router on Junos 23.x would show it. The lab, the presets, the steps and the x-ray are the same as with Cisco IOS XR, with one deliberate difference (LDP ordered control, below); the words and the command at every step are Junos operational mode. A VRF is a routing instance (`show route instance CUST-A detail`, routes in `CUST-A.inet.0`); received VPN routes sit in `bgp.l3vpn.0` and BGP resolves their protocol next hop in `inet.3` only, so a missing LSP hides the route (`Next hop type: Unusable`) instead of sending it toward a P router. P routers switch on `mpls.0` (`show route table mpls.0 label 16004`, with its `(S=0)` twin); the ingress PE's push is `show route forwarding-table vpn … extensive`. The lab's per-prefix label is the Junos default per-next-hop label; per-VRF is `vrf-table-label` (an `lsi` interface, then an IP lookup). Interfaces always carry a unit (`Gi0/0/0/1` → `ge-0/0/1.0`, `Gi0/0/0/4.100` → `ge-0/0/4.100`, `Bundle-Ether10` → `ae10.0`) and lab tunnels are LSPs named by their routers (`tunnel-te1` → `PE1-to-PE2`); the lab file is the same for every vendor. Commands quoted from memory are marked ≈; label values stay the lab's.

| Flavor · trace | Junos in the sample |
| --- | --- |
| L3VPN · A1 → A2 | `show route table CUST-A.inet.0 172.16.2.10 detail` (Protocol next hop 10.0.0.4, VPN Label 24006, `target:65000:100`); `show route table inet.3 10.0.0.4/32` (`L-ISIS/14`, Push 16004; SRGB `start-label 16000 index-range 8000`); `Push 24006, Push 16004(top)`; P2 pops via `16004(S=0)`; delivered |
| L3VPN · A1 → A2, LDP | The LDP route in `inet.3` (`LDP/9`, ahead of `L-ISIS/14` ≈), `show ldp database`; delivered |
| L3VPN · A1 → A3, LDP | **Different from IOS XR:** LDP uses ordered control, so with P3 running no LDP no binding for 10.0.0.5 ever reaches PE1: no `inet.3` route, the VPN route is hidden, and the walk stops at PE1 (ingress, lookup, resolve, stop) instead of an Unlabelled hop on P2 |
| L3VPN · A1 → A3 / PE2 unavailable | The VPN route is hidden (`show route table bgp.l3vpn.0 … hidden extensive`, Unusable next hop); dropped at PE1 |
| L3VPN · C1 → C2 | No `vrf-import` on PE1 accepts `target:65000:300`, so PE1 does not keep the route (`keep all` would) |
| SR-TE · B1 → B2-voice | `show spring-traffic-engineering lsp name AVOID-P1 detail` (To `10.0.0.4-100<c>`); the colored route resolves over `inetcolor.0` (`resolution-ribs [inetcolor.0 inet.3]`, or transport classes ≈); binding SID from the static label range ≈ |
| SR-TE · P1–P2 down | P1's `show route table mpls.0 label 16004 extensive`: backup next hop (weight 0xf000 ≈) to PE1, `Swap 16004, Push 24101(top)`; needs `post-convergence-lfa`, `backup-spf-options use-post-convergence-lfa` and a load-balance per-packet export in `routing-options forwarding-table` |
| RSVP-TE · A1 → A2 | `PE1-to-PE2` is in `inet.3` as `RSVP/7` and BGP resolves over it with no knob (the lab's `autoroute: false` reads as `no-install-to-address`); `show mpls lsp ingress name PE1-to-PE2 extensive`, `show rsvp session transit detail` |
| RSVP-TE · P1–P2 down / P1 down | Facility backup: `link-protection` / `node-link-protection` on the LSP and `link-protection` under `protocols rsvp interface` build the automatic bypass (`Bypass->P2 ≈`, `show mpls lsp bypass`); Junos `fast-reroute` (one-to-one detours) is a different mechanism, not walked; re-optimization needs `adaptive` ≈ |
| L2VPN · E1 → E2 | `protocols l2circuit neighbor 10.0.0.4 interface ge-0/0/4.100 virtual-circuit-id 100` over a `vlan-ccc` unit; the control word is on by default on Junos (`no-control-word` otherwise); `show l2circuit connections neighbor 10.0.0.4 extensive`; delivered |
| L2VPN · F1 → F2 | Port-mode `ethernet-ccc`; the connection shows `MM` (mtu mismatch): set the same `mtu` or `ignore-mtu-mismatch`; dropped at PE1 |
| L2VPN · VPLS (R1, R2, R3) | LDP-signalled VPLS (`instance-type vpls`, `vpls-id 300`, `no-tunnel-services`) is available on Junos and walks like IOS XR: `show vpls mac-table instance VPLS-RED`, `show vpls connections instance VPLS-RED`; split horizon is the instance's default mesh group |

### Nokia SR OS

Pick **Nokia** under **Vendor**, then **MPLS** (or open `?vendor=nokia&tech=mpls`): every MPLS flavor is walked as a 7750 SR on SR OS 24.x would show it, with MD-CLI configuration words and `show` commands (the same in both CLIs). The lab, the presets, the steps and the x-ray are the same as with Cisco IOS XR, with the one deliberate difference Junos has too (LDP ordered control, below). Everything is a service: a VRF is a VPRN (`vprn "CUST-A" service-id 100 customer "1"`, the service ID taken from the RD's assigned number), an xconnect an Epipe and a bridge domain a VPLS service (1000 + the vc-id: 1100, 1200, 1300). The CE is reached through `interface "to-ce-a1"` on a SAP; ports are connector ports (`Gi0/0/0/1` → `1/1/c1/1`, `Gi0/0/0/4.100` → SAP `1/1/c4/1:100`, `Bundle-Ether10` → `lag-10`), the loopback is the `system` interface, and lab tunnels are LSPs named by their routers (`tunnel-te1` → `PE1-to-PE2`). A VPN-IPv4 next hop resolves only through the tunnel table (`auto-bind-tunnel` with `resolution filter` and a `resolution-filter` per tunnel type), never the route table; of several tunnels the lowest preference wins (RSVP 7, SR-TE 8, LDP 9, SR-ISIS 11). A VPRN allocates one service label per VPRN by default (`label-mode vrf`), so the lab's per-prefix label reads as `label-mode next-hop`. The lab's SRGB assumes `mpls-labels sr-labels start 16000 end 23999`, which requires `mpls-labels static-label-range 15968` (static labels 32–15999, a change that needs a reboot); its PHP is `implicit-null-label` enabled for LDP and RSVP (disabled by default: ultimate-hop popping); its uniform TTL is `ttl-propagate vprn-local all` (the default, `vc-only`, hides the core hops). Dynamic labels (VPN, LDP, RSVP, service, adjacency and binding SIDs) are shown the SR OS way, counting down from 524287 (≈, illustrative); SR labels are exact. MACs print in colon form. Commands quoted from memory are marked ≈. No preset is unavailable.

| Flavor · trace | SR OS in the sample |
| --- | --- |
| L3VPN · A1 → A2 | `show service id 100 base` (`sap 1/1/c1/1`, `interface "to-ce-a1"`); `show router 100 route-table 172.16.2.0/24 extensive` (next hop `10.0.0.4 (tunneled:SR-ISIS)` ≈); `show router tunnel-table 10.0.0.4/32` (`Owner isis (0)  Encap MPLS  TunnelId 524292 ≈  Pref 11  Nexthop P1  Metric 30`, `resolution-filter sr-isis true`); `show router fp-tunnel-table 1 10.0.0.4/32`; swaps on `show router isis prefix-sids` (`ipv4-node-sid index 4`); delivered |
| L3VPN · A1 → A2, LDP | The LDP tunnel in the tunnel table (Pref 9, ahead of SR-ISIS 11 unless `tunnel-table-pref` is lowered); `show router ldp bindings active prefixes prefix 10.0.0.4/32`; LDP originates only the system address by default; delivered |
| L3VPN · A1 → A3, LDP | **Different from IOS XR:** LDP uses ordered control, so with P3 running no LDP no binding for 10.0.0.5 ever reaches PE1: no LDP tunnel, the VPN-IPv4 route is unresolved, and the walk stops at PE1 (ingress, lookup, resolve, stop) instead of an Unlabelled hop on P2 |
| L3VPN · A1 → A3 / PE2 unavailable | `show router bgp routes vpn-ipv4 … hunt`: received, but no tunnel to the next hop (or the next hop is unreachable); dropped at PE1 |
| L3VPN · C1 → C2 | No VPRN's `vrf-target` or `vrf-import` on PE1 accepts `target:65000:300`, so PE1 does not keep the route (`mp-bgp-keep` would ≈) |
| L3VPN · B1 → B2 | `label-mode vrf`, the SR OS default: one label for VPRN 200, then `show router 200 route-table 172.16.2.10` |
| SR-TE · B1 → B2-voice | Static SR policy `segment-routing sr-policies static-policy "AVOID-P1" color 100 endpoint 10.0.0.4`, owner `sr-policy` in the tunnel table, used because the VPRN's `resolution-filter` has `sr-policy true`; `show router segment-routing sr-policies static color 100 end-point 10.0.0.4` ≈; binding SID from the reserved label block ≈; a `p2p-sr-te` LSP with admin-tag steering is the other way |
| SR-TE · P1–P2 down | P1's `show router route-table 10.0.0.4/32 alternative`: primary next hop P2, alternative next hop PE1 with the repair stack `[524186 16004]` ≈; needs `isis 0 loopfree-alternate ti-lfa` (`node-protect` for the node case), no export policy |
| RSVP-TE · A1 → A2 | `PE1-to-PE2` (`mpls lsp "PE1-to-PE2" type p2p-rsvp`) is in the tunnel table (owner rsvp, Pref 7) and VPRN 100 uses it because its `resolution-filter` has `rsvp true`: no autoroute (the lab's `autoroute: false` reads as rsvp left out of the filter); `show router mpls lsp "PE1-to-PE2" path detail`, `show router rsvp session detail` |
| RSVP-TE · P1–P2 down / P1 down | Facility bypass: `fast-reroute frr-method facility` with `node-protect false` / `true`; `show router mpls bypass-tunnel detail` (`bypass-link10.0.0.3` ≈); one-to-one detours are not walked; make-before-break with `adaptive` ≈ |
| L2VPN · E1 → E2 | Epipe 1100: `sap 1/1/c4/1:100` and `spoke-sdp 4:100` (vc-id 100, targeted LDP) over `sdp 4 delivery-type mpls sr-isis true far-end ip-address 10.0.0.4`; `show service id 1100 sdp 4:100 detail`; the control word is off by default on SR OS (the lab's `controlWord: true` is `control-word` configured); delivered |
| L2VPN · F1 → F2 | The spoke-SDP stays down with an MTU mismatch (`ServiceMTUMismatch` ≈): set the same `service-mtu` on both PEs; dropped at PE1 |
| L2VPN · VPLS (R1, R2, R3) | `vpls "VPLS-RED" service-id 1300` with `mesh-sdp 4:300`, `5:300`: available on SR OS and walks like IOS XR; `show service id 1300 fdb detail`, `show service id 1300 sdp`; the mesh-SDPs are one implicit split-horizon group |

### SR-TE and TI-LFA

Pick **MPLS ▾ → SR-TE + TI-LFA** (or open `?tech=mpls&flavor=te`). Same lab, plus: site A3 carries BGP color 200, a new CUST-B site 172.16.20.0/24 on PE2 (host B2-voice, 172.16.20.10) carries color 100, and PE1 has two SR policies: **AVOID-P1** (color 100, endpoint PE2: adjacency PE1→P2, then PE2's node SID) and **TO-PE3** (color 200, endpoint PE3: P3's node SID, then P3's adjacency to PE3). Adjacency SIDs are illustrative (24100 + the neighbour's position, ≈). **Failed router or link** fails one element; **After IGP convergence** switches from the TI-LFA repair phase (every router on its pre-failure table) to the converged one.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| B1 → B2-voice | TCP/443 | Color 100 + next hop 10.0.0.4 → SR policy AVOID-P1; PE1's own adjacency SID to P2 picks the interface (not pushed); PE1 pushes 16004 \| 24007 out of the PE1–P2 link; P2 pops (PHP); PE2 reads 24007 (per-VRF: IP lookup); P1 never sees it; delivered |
| B1 → B2 | TCP/443 | No color: IGP path PE1 → P1 → P2 → PE2; push 16004 \| 24007; delivered |
| A1 → A3 | TCP/443 | Color 200 → TO-PE3; push 16006 \| 24101 \| 24006; P1 swaps 16006; P2 pops 16006 (PHP); P3 pops its adjacency SID 24101 and sends on its link to PE3; PE3 (no prefix-SID) reads 24006; delivered |
| A1 → A2 | TCP/443, link P1–P2 failed | PE1 pushes 16004 \| 24006 toward P1 as before. PLR P1: post-convergence path P1 → PE1 → P2 → PE2; repair list 16001 (PE1, popped at once by P1: PHP) and adjacency PE1→P2 24101; on the wire 24101 \| 16004 \| 24006; PE1 pops 24101 and sends on the PE1–P2 link; P2 pops 16004; delivered |
| A1 → A2 | TCP/443, P1 failed | PLR PE1: post-convergence path PE1 → P2 → PE2; P2 is a direct neighbour in Q-space (node-protecting LFA): no repair labels; 16004 \| 24006 leave on the PE1–P2 link; P2 pops; delivered |
| A1 → A2 | TCP/443, link P1–P2 failed, converged | New shortest path PE1 → P2 → PE2 (metric 40); push 16004 \| 24006; no repair labels; delivered |
| A1 → A2 | TCP/443, P1 failed, converged | The same path and labels; delivered |
| A1 → A2 | TCP/443, link P2–PE2 failed | No path to PE2 avoids the link: no TI-LFA backup, dropped at P2 (after convergence: next hop unreachable at PE1) |
| B1 → B2-voice | TCP/443, link PE1–P2 failed | PE1 sees its own first-hop link fail and invalidates AVOID-P1 at once: the colored route falls back to the IGP path PE1 → P1 → P2 → PE2 (push 16004 \| 24007); delivered |
| B1 → B2-voice | TCP/443, link PE1–P2 failed, converged | AVOID-P1 needs the failed adjacency, so it is invalid; the colored route falls back to the IGP path through P1; delivered |

The repair list follows the PLR's post-convergence path with the fewest segments that the other routers' pre-failure tables forward correctly: the node SID of the farthest node whose pre-failure shortest path is that stretch of the path, else the adjacency SID of the next link. Not modelled: Flex-Algo, SRv6, PCE, microloop avoidance, SRLG, bandwidth constraints (see the flavor's **Model scope** panel).

### L2VPN

Pick **MPLS · L2VPN** in the MPLS menu (or open `?tech=mpls&flavor=l2vpn`). Same lab, LDP-signalled pseudowires over the SR core (IOS XR). Xconnect XC-100 (pw-id 100, control word) joins PE1 Gi0/0/0/4.100 (dot1q 100) to PE2 Gi0/0/0/4.200 (dot1q 200); a VLAN AC is an l2transport subinterface with `rewrite ingress tag pop 1 symmetric`, so the PW carries an untagged frame and each side pushes its own VLAN, and an AC without a VLAN is a whole port (port mode). XC-200 (pw-id 200, port mode) has a deliberate MTU mismatch: 1500 on PE1, 9000 on PE2. Bridge domain VPLS-RED (pw-id 300, no control word) has ACs on PE1 (two), PE2 and PE3 with a full mesh of PWs; PE3 has no prefix-SID, so its PWs have no LSP and stay down. Each PE allocates the PW labels it wants to receive (PE1 from 24100, PE2 from 24200, PE3 from 24300; illustrative). Two flow options: **Destination MAC learned (VPLS)** and **Broadcast (ARP request)**.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| E1 → E2 | TCP/443 | PE1 pops tag 100; XC-100 PW to 10.0.0.4 up (local label 24100, remote 24200, MTU 1500/1500); push 16004 \| 24200 + control word; P1 swaps 16004; P2 pops (PHP); PE2 pops PW label 24200, strips the control word, pushes tag 200 on Gi0/0/0/4.200 (no MAC lookup); delivered |
| E2 → E1 | TCP 443 → 51000 | Reply: push 16001 \| 24100 + control word (the label PE1 asked for), P2 swaps, P1 pops; delivered with tag 100 |
| F1 → F2 | TCP/443 | XC-200: MTU 1500 vs 9000, the LDP label mapping is not used, PW down: dropped at PE1's AC |
| R1 → R2 | MAC learned | MAC lookup hits the PW to PE2: push 16004 \| 24202; PE2 pops 24202, looks up R2's MAC, sends it on Gi0/0/0/6.300 (tag 300); delivered |
| R1 → R2 | MAC not learned | Flood: 2 copies (AC Gi0/0/0/7.300, PW to PE2); PE3 not sent (PW down, no LSP to 10.0.0.5); PE2 floods to its ACs only (split horizon); delivered |
| R1 → R3 | MAC not learned | Same flood; the PW to PE3 is down, so no copy reaches R3: unreachable |
| R2 → R1 | Broadcast (ARP) | PE2 floods 1 copy (PW to PE1; PE3 down): push 16001 \| 24102; PE1 sends it on both its ACs and never on the PW to PE3 (split horizon); delivered |

The packet x-ray shows the customer's whole Ethernet frame (MACs, 802.1Q on the ACs, IP or ARP) under the control word, the PW label (S=1) and the transport label. Give PE3 a prefix-SID and the flood reaches every remote PE (3 copies). Not modelled: BGP-AD and BGP-signalled VPLS, H-VPLS, EVPN-VPWS and EVPN-MPLS, MAC withdraw, STP and storm control (see **Model scope**).

### RSVP-TE and fast reroute

Pick **MPLS ▾ → RSVP-TE + FRR** (or open `?tech=mpls&flavor=rsvp`). Same lab, plus two tunnels with autoroute announce (off by default on IOS XR, so the lab sets `autoroute: true`): **tunnel-te1** PE1 → PE2 on the strict explicit path PE1 → P1 → P2 → PE2 (path-option 10, with path-option 20 dynamic for re-optimization), node protection; **tunnel-te2** PE1 → PE3 on a dynamic path, link protection. Each router hands out its own RSVP label in the Resv (illustrative: 24100 + 100 × the router's order + a slot per LSP, marked ≈); the tail asks for implicit-null. Bypass tunnels are automatic (auto-tunnel backup). Pick a router or a link under **Unavailable router or link**; **After re-optimization** shows the LSP the headend re-signals.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| A1 → A2 | TCP/443 | Autoroute: next hop 10.0.0.4 via tunnel-te1; Resv labels P1 24200, P2 24300, PE2 implicit-null; PE1 pushes 24200 \| 24006; P1 swaps 24200 → 24300; P2 pops (PHP); PE2 reads VPN label 24006; delivered |
| A2 → A1 | TCP 443 → 51000 | PE2 heads no tunnel: the IGP's SR label path, push 16001 \| 24006; delivered |
| A1 → A3 | TCP/443 | tunnel-te2, dynamic path PE1 → P1 → P2 → P3 → PE3 (metric 40): push 24202 \| 24006, swaps 24302 and 24502, P3 pops; delivered (RSVP needs neither LDP on P3 nor a prefix-SID on PE3) |
| A1 → A2 | TCP/443, link P1–P2 down | PLR P1 has no NNHOP bypass (no path to PE2 avoids P2), so it uses its NHOP bypass tunnel-te1102 P1 → PE1 → P2: swap 24200 → 24300 (the merge point's label), push 24152 → 24152 \| 24300 \| 24006; PE1 pops the bypass label (PHP); P2, the merge point, pops 24300 (PHP); delivered |
| A1 → A3 | TCP/443, link P1–P2 down | The same bypass (facility backup): P1 swaps 24202 → 24302, pushes 24152; PE1 pops it; P2 merges and swaps 24302 → 24502; delivered |
| A1 → A2 | TCP/443, P1 down | PLR PE1 (the headend, no PathErr needed): NNHOP bypass tunnel-te2001 PE1 → P2; PE1 imposes 24300 (P2's label, from the RRO) instead of 24200; the one-hop bypass adds no label (implicit-null) → 24300 \| 24006; P2 merges and pops; delivered |
| A1 → A2 | TCP/443, P2 down | P1 sees only its link to P2 go down and cannot tell link from node failure; no path to PE2 avoids P2, so it switches to its NHOP bypass tunnel-te1102 (P1 → PE1 → P2), which ends on dead P2: lost until PE1 re-signals, and no path is left |
| A1 → A2 | TCP/443, link P1–P2 or P1 down, after re-optimization | The explicit path crosses the failure: path-option 20 gives PE1 → P2 → PE2 (metric 40); LSP 2 (make-before-break) with a new label: push 24301 \| 24006; P2 pops; no bypass; delivered. LSP 2 is unprotected here (no bypass avoids P2 or the PE1–P2 link) |

Not modelled: CSPF constraints (bandwidth, affinity, SRLG), admission and preemption, LDP over RSVP, one-to-one backup (detours), auto-mesh and path protection; the flavor's **Model scope** panel lists the rest.

## Campus

Pick **Campus** in the header (or open `?tech=campus`): one enterprise network on Cisco IOS XE (Catalyst), or on HPE Aruba AOS-CX when **HPE Aruba** is the vendor, walked as one of the flavors in the tab's menu (**Switching (VLAN · STP · HSRP)** is the default; each flavor has its section below). Each flavor brings its own part of the lab and draws the part it walks.

### Switching

Pick **Campus ▾ → Switching (VLAN · STP · HSRP)** (or open `?tech=campus&flavor=switching`). The sample is one access/distribution block: Dist-1 and Dist-2 (L3, SVIs), Acc-1 and Acc-2 (L2), each access switch uplinked to both distribution switches over 10G 802.1Q trunks (Te1/1/1 to Dist-1, Te1/1/2 to Dist-2, STP cost 2, native VLAN 999) and a Dist-1–Dist-2 trunk (Te1/0/24). VLAN 10 USERS (10.1.10.0/24), VLAN 20 VOICE-PRINT (10.1.20.0/24) and VLAN 30 LAB (10.1.30.0/24); Acc-2's uplinks allow only 10,20. Rapid PVST+: VLAN 10 root Dist-1 (24576, Dist-2 28672), VLAN 20 root Dist-2 (24576, Dist-1 28672), VLAN 30 left at 32768 (lowest MAC, Dist-1, wins). HSRP v2, one group per VLAN (VIP .1, VMAC 0000.0c9f.f00a/…f014/…f01e): Dist-1 is active everywhere (priority 110, preempt), Dist-2 standby (100); group 20 uses timers 1 3. Hosts: PC-1 (Acc-1 Gi1/0/5, VLAN 10), PC-2 (Acc-2 Gi1/0/6, VLAN 10), Printer-1 (Acc-2 Gi1/0/10, VLAN 20), PC-3 (Acc-2 Gi1/0/12, VLAN 30). **Unavailable switch or trunk** fails a distribution switch or a trunk; **Legacy 802.1D timers** shows the old convergence times.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → PC-2 | TCP/443 | VLAN 10 along its tree: Acc-1 root port Te1/1/1 (Te1/1/2 Altn BLK), tagged VLAN 10 on the trunk, Dist-1 (root, 24586) → Te1/0/2 → Acc-2 (its Te1/1/2 also Altn BLK); untagged out Gi1/0/6; delivered |
| PC-2 → PC-1 | TCP/443 | The same tree the other way: Acc-2 → Dist-1 → Acc-1; delivered |
| PC-3 → PC-1 | TCP/443 | VLAN 30 is not allowed on Acc-2's trunks (allowed 10,20): Acc-2 is the root of its own VLAN 30 tree, PC-3's ARP request for 10.1.30.1 is flooded nowhere; unreachable at Acc-2 (`show interfaces trunk`) |
| PC-1 → PC-2 | TCP/443, trunk Acc-1–Dist-1 down | Acc-1's alternate Te1/1/2 becomes the root port (cost 4) and forwards at once, < 1 s; path Acc-1 → Dist-2 → Dist-1 → Acc-2; delivered |
| PC-1 → PC-2 | TCP/443, trunk Acc-1–Dist-1 down, legacy 802.1D | The same path after ≈ 30 s (listening 15 s + learning 15 s) |
| PC-1 → PC-2 | TCP/443, Dist-1 down | VLAN 10's root moves to Dist-2 (28682); both access switches' alternates become root ports; path Acc-1 → Dist-2 → Acc-2; delivered (802.1D: ≈ 30 s) |
| PC-1 → Printer-1 | TCP/443 | To VMAC 0000.0c9f.f00a; Dist-1 is HSRP active for group 10 (110 vs 100) and routes: 10.1.20.0/24 connected on Vlan20, ARP 10.1.20.50, source MAC = Dist-1's SVI MAC, TTL 64 → 63, VLAN 20; Dist-1 is not VLAN 20's root, so the frame goes Dist-1 → Dist-2 → Acc-2; delivered |
| Printer-1 → PC-1 | TCP/443 | STP root ≠ HSRP active: Acc-2's VLAN 20 root port leads to Dist-2, which is only standby for group 20 and bridges the frame across the interlink to Dist-1; Dist-1 routes into VLAN 10 (its root) → Acc-1; delivered |
| PC-1 → Printer-1 | TCP/443, Dist-1 down | Dist-2 becomes HSRP active for group 10 after the hold time (≈ 10 s, hello 3 s) and routes straight down VLAN 20 to Acc-2; delivered |
| Printer-1 → PC-1 | TCP/443, Dist-1 down | Dist-2 active for group 20 after ≈ 3 s (timers 1 3), routes into VLAN 10 (now its root) → Acc-1; delivered |

Every step shows an IOS XE command (`show vlan brief`, `show spanning-tree vlan 10`, `show spanning-tree root`, `show spanning-tree interface … detail`, `show interfaces trunk`, `show mac address-table address …`, `show standby brief`, `show standby vlan 10`, `show ip route connected`, `show ip arp …`) and the packet x-ray adds and removes the 802.1Q tag on trunks and rewrites the MACs and TTL at the routed hop. MAC tables and ARP caches are assumed learned. Not modelled: MST, VTP, EtherChannel, GLBP/VRRP, UDLD, loop guard, BPDU guard (see the flavor's **Model scope** panel).

**HPE Aruba AOS-CX.** Pick **HPE Aruba** in the header (or open `?vendor=aoscx&tech=campus&flavor=switching`): the same lab and walks on CX switches, with AOS-CX words and commands. The flavor is **Switching (VLAN · STP · VRRP)**: AOS-CX has no HSRP, so the lab's groups are walked as VRRP (version 3, VRID = group, virtual MAC 00:00:5e:00:01:0a/…14/…1e, master = highest priority, Dist-1 with 110; a backup bridges toward the master); the gateway frames' destination MAC is the only packet difference. Failover is the master down interval, 3 × the advertisement interval + skew time: ≈ 3.61 s for both groups (1 s default; Dist-2's priority 100 gives a skew of 0.61 s), never a hold time. Spanning tree is RPVST+ (`spanning-tree mode rpvst`; the AOS-CX default is MSTP, said in the notes), with the priority shown as the 0–15 multiplier AOS-CX configures (`spanning-tree vlan 10 priority 6` = 24576). Ports are AOS-CX names (Gi1/0/5 → 1/1/5, uplink Te1/1/1 → 1/1/49, Te1/0/24 → 1/1/24), MACs in colon form; distribution is called aggregation. The legacy 802.1D preset and option are not offered (AOS-CX runs MSTP or RPVST+). Commands: `show vlan 10`, `show vlan port 1/1/10`, `show interface 1/1/49`, `show spanning-tree vlan 10`, `show mac-address-table address …`, `show vrrp brief`, `show vrrp detail`, `show ip route 10.1.20.0/24`, `show arp`. The usual Aruba design for this block (a VSX pair at aggregation with multi-chassis LAGs and active-gateway) is named in the notes and not modelled yet.

### Routing

Pick **Campus ▾ → Routing (OSPF · BGP)** (or open `?tech=campus&flavor=routing`). Dist-1 (PC-A, Vlan10 10.1.10.0/24) and Dist-2 (PC-B, Vlan20 10.1.20.0/24) are in OSPF area 1; Core-1 and Core-2 are ABRs (areas 0 and 1); DC-1 (App server 10.2.10.10, DB server 10.2.20.10), Edge-1 and Edge-2 are in area 0. Costs: every distribution–core link 10, the direct Dist-1–Dist-2 link 30, Core-1–Core-2 10, Core-1–DC-1 10, Core-2–DC-1 15, Core-1–Edge-1 10, Core-2–Edge-2 20, Edge-1–Edge-2 20. Dist-1 has a static 10.2.0.0/16 via Core-2, Dist-2 a static 10.2.20.0/24 via Core-2. Both edges have a static route to the partner's 172.20.0.0/16 and redistribute it: Edge-1 as E2 metric 20, Edge-2 as E1 metric 5. Edge-1 originates the default route (`default-information originate always`, E2 metric 1). BGP AS 65000: Edge-1 peers with ISP-A (AS 64501), Edge-2 with ISP-B (AS 64502) and ISP-A, and the edges run iBGP between their loopbacks with next-hop-self. ISP-B's 203.0.113.0/24 gets local preference 200 on Edge-2; ISP-A sends 198.51.100.0/24 with MED 50 to Edge-1 and MED 10 to Edge-2. The option **No next-hop-self on iBGP** removes next-hop-self on both edges.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-A → PC-B | TCP/443 | Dist-1: O 10.1.20.0/24 [110/21], ECMP via Core-1 and Core-2 (the direct link costs 31); CEF hashes the flow, the twin follows Core-1; Core-1 O [110/11]; Dist-2 delivers on Vlan20 (TTL 64 → 61) |
| PC-B → App server | TCP/443 | Dist-2: O IA 10.2.10.0/24 [110/21] via Core-1 (Type-3 metric 11; Core-2's 16 gives 26); Core-1 O [110/11]; DC-1 delivers |
| PC-A → Partner app | TCP/443 | Dist-1: O E1 172.20.0.0/16 [110/35] via Core-2 (5 + 30 to Edge-2) beats O E2 [110/20] via Edge-1: E1 always beats E2; Core-2 O E1 [110/25]; Edge-2 S [1/0] (its static beats the E2 by AD); handed to Partner |
| PC-A → DB server | TCP/443 | Dist-1: O IA 10.2.20.0/24 [110/21] via Core-1 beats S 10.2.0.0/16 [1/0]: longest match first; DC-1 delivers |
| PC-B → DB server | TCP/443 | Dist-2: S 10.2.20.0/24 [1/0] via Core-2; the O IA [110/21] via Core-1 is not installed (AD 110 > 1); Core-2 O [110/16]; DC-1 delivers |
| PC-A → Web B | TCP/443 | Dist-1 and Core-1 follow O*E2 0.0.0.0/0 [110/1] to Edge-1; Edge-1: B 203.0.113.0/24 [200/0] via 10.255.0.7, local preference 200 beats ISP-A's shorter AS path; recursive via Edge-2 (O 10.255.0.7/32); Edge-2: B [20/0], local preference again; handed to ISP-B |
| PC-A → CDN edge | TCP/443 | Edge-1: the iBGP path (MED 10) beats its own eBGP path (MED 50): same neighbouring AS 64501, and MED comes before eBGP over iBGP; Edge-2: ISP-B's path loses on AS-path length; handed to ISP-A |
| PC-A → SaaS | TCP/443 | Edge-1: all attributes tie, eBGP over iBGP: B 198.18.10.0/24 [20/0]; handed to ISP-A |
| PC-A → Web B | No next-hop-self | Edge-2's path keeps next hop 192.0.2.5, which Edge-1 cannot reach: inaccessible. The only usable path is ISP-A's: the local-preference policy silently fails; handed to ISP-A |
| PC-A → Status page | No next-hop-self | 198.18.20.0/24 comes only from ISP-B; its iBGP path is inaccessible and Edge-1 has no default: dropped on Edge-1 |
| PC-A → Status page | TCP/443 | With next-hop-self: Edge-1 B [200/0] via Edge-2; handed to ISP-B |
| PC-A → App server | Core-1–DC-1 down | Core-1's Type-3 rises to 26, so Dist-1 uses O IA [110/26] via Core-2; DC-1 delivers |
| PC-A → Web B | Edge-1–Edge-2 down | The iBGP session stays up over the cores; Edge-1 resolves 10.255.0.7 via Core-1, but Core-1 runs no BGP and its default points back to Edge-1: routing loop, unreachable |

Every router shows its RIB entry (code, AD/metric) and what it beat; BGP routers add the best-path step that decided, and recursive next hops get a resolve step. The x-ray rewrites the Ethernet header at every hop (one MAC per router) and decrements the TTL. Not modelled: EIGRP, IS-IS, stub and NSSA areas, summarisation, route maps beyond local preference, MED and weight, BGP multipath and route reflectors, PBR, uRPF, VRFs (see the flavor's **Model scope** panel).

**HPE Aruba AOS-CX.** Under **HPE Aruba** (`?vendor=aoscx&tech=campus&flavor=routing`) every router is an AOS-CX switch and the walks are the same step for step and packet for packet: the AOS-CX default distances equal the model's (connected 0, static 1, eBGP 20, OSPF 110, iBGP 200). Only words, names and commands change: route types as words (OSPF intra-area, inter-area, external type 1/2, eBGP, iBGP) instead of IOS codes, dotted areas (0.0.0.1), `loopback0`, `vlan10`, ports 1/1/x (a router's Gi0/0/1 is 1/1/2), a discard static as `nullroute`, colon MACs; commands `show ip route <prefix>`, `show ip ospf lsdb`, `show ip ospf border-routers`, `show ip ospf neighbors`, `show ip ospf interface`, `show bgp ipv4 unicast <prefix>`, `show bgp ipv4 unicast summary`, `show arp`.

### Wireless

Pick **Campus ▾ → Wireless (9800 · CAPWAP)** (or open `?tech=campus&flavor=wireless`). Wireless plugs into the Switching lab (unchanged): WLC-1 (C9800-40, wireless management 10.1.99.10/24, VLAN 99) is trunked from its Te0/1/0 to Dist-1 Te1/0/10 (allowed 10,20,99, native 999 unused, so the management VLAN 99 is tagged); WLC-2 (10.2.99.10, Building B, CORP → VLAN 110 10.2.10.0/24) and Anchor-WLC (172.16.50.10, DMZ, guest VLAN 50 192.168.50.0/24) sit outside the lab. Mobility: WLC-1 and WLC-2 in group CAMPUS, the anchor in group DMZ, peers configured both ways. AP-1 (Gi1/0/11) and AP-2 (Gi1/0/12) are local-mode APs on Acc-1 access ports in VLAN 30 (site tag ST-HQ, policy tag PT-HQ); AP-3 runs FlexConnect on Acc-1 Gi1/0/22, a trunk with native 30 and allowed 10,30 (site tag ST-FLEX, flex profile FLEX-ACC1: native 30, VLANs 10 and 20); AP-4 is on WLC-2 (PT-B). WLANs: CORP (ID 1, WPA2/WPA3-Enterprise) → PP-CORP (VLAN 10, central switching, ACL-CORP: 10 deny tcp any host 10.1.20.50 eq telnet, 20 permit ip any any); GUEST (ID 2, open, web authentication) → PP-GUEST (anchor Anchor-WLC, VLAN 50); FLEX-CORP (ID 3) → PP-FLEX (local switching, VLAN 10); FLEX-SCAN (ID 4, PSK) → PP-SCAN (local switching, VLAN 20). Clients: Laptop-1 (10.1.10.101, Run) and Laptop-3 (L2 Authentication) on AP-1, Guest-1 (192.168.50.101, Run) on AP-1, Guest-2 (Webauth Pending) on AP-2, Phone-1 (10.1.10.120) and Scanner-1 (10.1.20.130) on AP-3. A roamed client is picked as its own endpoint ("Laptop-1 roamed to AP-4"); **Unavailable WLC or AP** fails a controller or an AP.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| Laptop-1 → Printer-1 | TCP/443 | AP-1 (local mode) decrypts CCMP but does not convert: the 802.11 frame (Addr3 = HSRP VMAC 0000.0c9f.f00a) goes in CAPWAP data (UDP 5247, T=1) through Dist-1 to WLC-1; WLC-1: client Run, Mobility Role Local, ACL-CORP seq 20 permits, converts to Ethernet (DA = Addr3, SA = Addr2), bridges VLAN 10 tagged out Te0/1/0; Dist-1 (HSRP active) routes to VLAN 20 → Dist-2 → Acc-2; delivered |
| Laptop-1 → Printer-1 | TCP/23 | ACL-CORP seq 10 (deny tcp any host 10.1.20.50 eq telnet) on WLC-1: denied, never reaches the wire |
| Printer-1 → Laptop-1 | TCP/443 | The Switching walk to Dist-1, out Te1/0/10 tagged VLAN 10; WLC-1 finds the client, converts 802.3 → 802.11 FromDS (Addr1 Laptop-1, Addr2 the BSSID, Addr3 Dist-1's SVI MAC), CAPWAP to AP-1, which encrypts (CCMP) and delivers |
| Laptop-1 roamed to AP-2 → Printer-1 | TCP/443 | Intra-WLC roam: the same walk on AP-2 (10.1.30.22), Mobility Role Local, VLAN 10; delivered |
| Laptop-1 roamed to AP-4 → Printer-1 | TCP/443 | L3 roam (CORP is VLAN 110 on WLC-2): WLC-2 is Foreign, converts and tunnels the 802.3 frame (mobility data UDP 16667, CAPWAP T=0) to WLC-1, the Anchor, which applies ACL-CORP and bridges VLAN 10; the client keeps 10.1.10.101; then the wired walk; delivered |
| Phone-1 → PC-1 | TCP/443 | FlexConnect local switching: AP-3 converts and tags VLAN 10 (flex profile FLEX-ACC1) on Gi1/0/22; Acc-1 allows 10 and delivers on Gi1/0/5; no CAPWAP data, the WLC never sees the frame |
| Scanner-1 → Printer-1 | TCP/443 | FLEX-SCAN → PP-SCAN → VLAN 20: AP-3 tags VLAN 20, Acc-1 Gi1/0/22 allows only 10,30: dropped at `trunk-in` on Acc-1 (`show interfaces Gi1/0/22 trunk`) |
| Laptop-1 → Printer-1 | TCP/443, WLC-1 down | AP-1 is a local-mode AP without a controller: it drops its clients and goes back to discovery; unreachable on AP-1 |
| Phone-1 → PC-1 | TCP/443, WLC-1 down | AP-3 is FlexConnect standalone: local switching continues for associated clients; delivered |
| Guest-1 → 198.51.100.20 | TCP/443 | Open WLAN (no CCMP); WLC-1 is Export Foreign (PP-GUEST names the anchor): converts and tunnels to Anchor-WLC (UDP 16667, T=0), never bridges guest traffic itself; the Export Anchor bridges VLAN 50 toward the DMZ firewall (not modelled); delivered |
| Guest-2 → 198.51.100.20 | TCP/80 | Webauth Pending on Anchor-WLC: DHCP and DNS pass, HTTP is redirected to the login page; denied on the anchor (UDP/53 is delivered) |
| Laptop-3 → Printer-1 | TCP/443 | L2 Authentication: no PTK, only EAPOL passes AP-1; the data frame is dropped on the AP and no CAPWAP packet is ever sent |

Every step shows a Catalyst 9800 or AP command (`show wireless client mac-address … detail`, `show wireless tag policy detailed`, `show wireless tag site detailed`, `show wireless profile policy detailed`, `show wireless profile flex detailed`, `show ip access-lists`, `show ap summary`, `show ap name … config general`, `show wireless mobility summary`, `show wireless client summary`, AP `show capwap client rcb`) or a switch command (`show ip cef`, `show interfaces … trunk`); output marked ≈ is quoted from memory. The x-ray shows the 802.11 header (ToDS/FromDS and the three addresses with their roles), CCMP (over the air only), LLC/SNAP, the CAPWAP tunnel (outer IP, UDP 5247, CAPWAP T=1) and the mobility tunnel (UDP 16667, T=0) appearing and disappearing, and Ethernet/802.1Q after the conversion. In the diagram the client's radio link is dotted cyan, the CAPWAP and mobility tunnels are violet dash-dot lines above the floor; the packet still follows the physical path. Not modelled: SD-Access fabric wireless (later), mesh and workgroup bridges, FlexConnect central switching per WLAN and Flex ACLs, CAPWAP join and DTLS, 802.1X/RADIUS, DHCP, multicast, QoS, 802.11r/k/v, RF, HA. Under **HPE Aruba** the flavor is listed but its traces are unavailable: Aruba wireless is a different architecture and is not modelled.


### Multicast

Pick **Campus ▾ → Multicast (PIM · IGMP)** (or open `?tech=campus&flavor=multicast`). The Routing flavor's routers run PIM sparse mode with a static RP on Core-2 (Loopback0 10.255.0.4, `ip pim rp-address 10.255.0.4 MCAST-ASM` for 239.1.0.0/16) and `ip pim ssm default` (232/8); RPF uses the Routing flavor's unicast table. Sources sit on DC-1 Vlan100: Video-1 10.2.10.20 (TTL 32) → 239.1.1.1, Ticker 10.2.10.21 (TTL 1) → 239.1.1.2, Trainer 10.2.10.22 (TTL 8) → 239.1.1.3, Feed-1 10.2.10.23 → 232.1.1.1 (SSM) and Lab-Cam 10.2.10.24 → 239.2.2.2 (outside the RP's range). Receivers hang off the Switching flavor's access switches: PC-A 10.1.10.10 (Acc-1 Gi1/0/7, VLAN 10, IGMPv2), PC-C 10.1.10.13 (Acc-1 Gi1/0/8, IGMPv2) and PC-B 10.1.20.10 (Acc-2 Gi1/0/9, VLAN 20, IGMPv3); PIM runs on both distribution SVIs of VLANs 10 and 20 (their own addresses, not the HSRP virtual IP): `ip pim dr-priority 200` makes Dist-1 the DR on Vlan10 and Dist-2 on Vlan20, and Dist-1 (the lowest address) is the IGMP querier on both, so querier ≠ DR on Vlan20; only the DR joins and forwards onto its VLAN. Dist-2 has `ip multicast ttl-threshold 16` on Vlan20 (only a TTL above 16 is forwarded). One run carries every copy: the main receiver's branch ends at the destination, the other copies branch off the router (or switch) that made them.

| Source → group | Input | Expected result in the sample |
| --- | --- | --- |
| Video-1 → 239.1.1.1 | Multicast data | Steady state after the SPT switchover: DC-1 (S,G) flags FT, OIL Te1/1/1 only; Core-1 RPF Te1/0/4, OIL ×2 (Te1/0/1, Te1/0/2); Dist-1 and Dist-2 RPF(S) = Core-1 (O IA 10.2.10.0/24 [110/21]); Acc-1 snooping → Gi1/0/7 and Gi1/0/8; PC-A, PC-C and PC-B get TTL 29 (32 → 31 → 30 → 29), destination MAC 0100.5e01.0101 |
| Video-1 → 239.1.1.1 | First packet | DC-1 registers to the RP (outer 10.0.0.30 → 10.255.0.4, the inner packet untouched); Core-2 decapsulates and forwards down (*,G), OIL ×2 (RPF(RP) on the dists = Te1/1/2, Core-2); Core-2 joins (S,G) toward DC-1 (DC-1 OIL Te1/1/2), the native packet reaches it on Te1/0/4, Register-Stop; then each last-hop router joins (S,G) via Core-1 (DC-1 OIL Te1/1/1 and Te1/1/2), prunes (S,G,rpt) toward Core-2 (its (S,G) ends PT, OIL Null), and Core-2 prunes (S,G) toward DC-1: DC-1's OIL keeps Te1/1/1 |
| Video-1 → 239.1.1.1 | spt-threshold infinity | The data stays on the shared tree: DC-1 → Core-2 (the RP joined the source) → both dists, (*,G) flags SC (no J), RPF on the RP (Te1/1/2) |
| Ticker → 239.1.1.2 | Multicast data | TTL 1 from the source: dropped on DC-1, nothing leaves (`show ip mfib`) |
| Trainer → 239.1.1.3 | Multicast data | TTL 8: PC-A gets it with TTL 5; Dist-2 does not forward out Vlan20 (TTL 5 not above the threshold 16, `show ip multicast interface Vlan20`); delivered to PC-A only |
| Video-1 → 239.1.1.1 | IGMP snooping off | Acc-1 floods the frame to every port of VLAN 10 (Gi1/0/5 PC-1, Gi1/0/7, Gi1/0/8, and the trunk to Dist-2 if spanning tree forwards it) |
| PC-B → 239.1.1.1 | IGMP join | IGMPv3 report to 224.0.0.22; Acc-2 snooping learns Gi1/0/9 and passes it to its mrouter port Te1/1/2; Dist-1 (querier) and Dist-2 (DR, priority 200) both hear it; only Dist-2 creates (*,G) RP 10.255.0.4 and sends a PIM join out of its RPF interface Te1/1/2 to 224.0.0.13, upstream neighbour 10.0.0.14; Core-2 is the RP: the join stops there |
| PC-B → 232.1.1.1 | IGMP join | SSM: IGMPv3 INCLUDE {10.2.10.23}; Dist-2 joins (10.2.10.23, 232.1.1.1) to 10.0.0.10 (Core-1), Core-1 to 10.0.0.26 (DC-1); no RP |
| Feed-1 → 232.1.1.1 | Multicast data | DC-1 → Core-1 (OIL ×1) → Dist-2 → PC-B; no Register; PC-A gets nothing (its IGMPv2 report created no state) |
| PC-A → 232.1.1.1 | IGMP join | IGMPv2 in the SSM range: ignored on Dist-1 (no `ip igmp ssm-map`), no state, no join |
| PC-B → 239.1.1.1 | IGMP join, no PIM on Dist-2–Core-2 | Dist-2's RPF interface toward the RP (Te1/1/2) has no PIM neighbour: RPF neighbour none, the join is never sent (`show ip rpf 10.255.0.4`, `show ip pim neighbor Te1/1/2`) |
| Video-1 → 239.1.1.1 | Multicast data, no PIM on Dist-2–Core-2 | Dist-2 never joined: Core-1's OIL has only Te1/0/1; PC-A and PC-C delivered, PC-B gets nothing |
| PC-B → 239.1.1.1 | IGMP join, no PIM on Dist-2–Core-2, static mroute | `ip mroute 10.255.0.4 255.255.255.255 10.0.0.10` on Dist-2: RPF toward the RP via Core-1 (Te1/1/1); join to 10.0.0.10, Core-1 joins on to Core-2 (10.0.0.22); delivered |
| Lab-Cam → 239.2.2.2 | Multicast data | No RP for 239.2.2.2 (outside 239.1.0.0/16): dropped on DC-1, nothing to register to; no dense-mode fallback |
| PC-A → 239.2.2.2 | IGMP join | Dist-1 holds (*, 239.2.2.2) with RP 0.0.0.0 and sends no join |
| PC-B → 239.1.1.1 | IGMP join, Dist-2 maps the RP to 10.255.0.3 | Dist-2 joins toward 10.255.0.3 via Core-1 (10.0.0.10); Core-1's RP for the group is 10.255.0.4, so it drops the join: `%PIM-6-INVALID_RP_JOIN` |

Every step shows an IOS XE command (`show ip mroute`, `show ip mfib`, `show ip rpf`, `show ip pim neighbor`, `show ip pim interface`, `show ip pim rp mapping`, `show ip pim tunnel`, `show ip igmp groups`, `show ip igmp snooping groups`, `show ip multicast interface`, `show logging | include INVALID_RP_JOIN`). The x-ray keeps the group MAC as destination, rewrites the source MAC and decrements the TTL at each router (snooping changes nothing), shows the Register's outer IP and PIM header over the untouched inner packet, and the IGMP reports and PIM Join/Prunes as their own packets (TTL 1, 224.0.0.22 / 224.0.0.13). Under **HPE Aruba** the flavor is listed but its traces are unavailable for now. Not modelled: Anycast RP and MSDP, Auto-RP and BSR, dense mode, Bidir-PIM, DR election and assert, IGMP querier election and timers, IPv6, mVPN.

## Firewall

Pick **Firewall** in the header (or open `?tech=firewall`). The walk follows one Cisco ASA 9.x (routed, single context; FTD runs the same Lina data path) in the order `packet-tracer` reports it: connection lookup, UN-NAT, route lookup, ACCESS-LIST, NAT, inspection, NAT rpf-check, FLOW-CREATION, next hop. Every step shows the `packet-tracer input … detailed` command for the flow, the matching phase output, and the related `show nat detail`, `show xlate`, `show conn`, `show access-list`, `show route` or `show asp drop`.

The sample is ASA-1: inside (Gi0/1, 10.1.1.1/24, security-level 100), dmz (Gi0/2, 172.16.1.1/24, 50) and outside (Gi0/0, 203.0.113.1/24, 0), default route via 203.0.113.254. Hosts: PC-1 10.1.1.10, Web-1 172.16.1.10, an Internet host 198.51.100.20 and a VPN partner 192.168.50.10 (both via outside). NAT: Section 1 twice NAT `nat (inside,outside) source static INSIDE-NET INSIDE-NET destination static VPN-NET VPN-NET no-proxy-arp route-lookup` (VPN exemption); Section 2 auto NAT `obj-web1` static to WEB1-PUBLIC (203.0.113.10) and `INSIDE-NET` dynamic interface PAT. ACL `outside_in` (`permit tcp any object obj-web1 eq https`, the real address) applied in on outside; no ACL on inside or dmz. `mistakenAcl` binds `outside_in_mapped` (the same entry written for 203.0.113.10) instead, with the **Apply the mistaken ACL** option. Two more options: **Reply in an existing connection** and **First packet took another path (asymmetric)**.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Internet host | TCP/443 | No UN-NAT; route 0.0.0.0/0 → outside; no ACL on inside, 100 → 0 implicit permit; Section 2 line 2 dynamic PAT: 10.1.1.10:51000 → 203.0.113.1:51000 (port ≈); delivered |
| PC-1 → Internet host | TCP/443, outside unavailable | No route to 198.51.100.20: dropped at the route lookup (no-route) |
| Internet host → Web-1 | TCP/443 | Sent to 203.0.113.10; UN-NAT (Section 2 line 1, static) → 172.16.1.10, NAT divert to dmz (routing alone would say outside); `outside_in` line 1 permits the real address; inspection, then the NAT rpf-check (no source NAT); delivered |
| Internet host → Web-1 | TCP/80 | Diverted to dmz, then `outside_in` has no entry: implicit deny (acl-drop) |
| PC-1 → Web-1 | TCP/443 | No NAT rule: the routing table picks dmz (connected); 100 → 50 implicit permit; no translation; delivered |
| PC-1 → VPN partner | TCP/443 | UN-NAT identity by Section 1 line 1, route-lookup → outside; implicit permit; NAT: Section 1 identity wins, the Section 2 PAT rule is never reached; source stays 10.1.1.10; delivered. On a real PA the partner prefix is routed to a tunnel interface; this no-NAT rule is needed because that tunnel interface is in zone untrust (here it is only routed). |
| Internet host → Web-1 | TCP/443, mistaken ACL | `outside_in_mapped` names 203.0.113.10, but the ACL is checked after UN-NAT against 172.16.1.10: implicit deny |
| Web-1 → PC-1 | TCP/443 | No ACL on dmz, 50 → 100: implicit deny |
| Web-1 → Internet host | TCP 443 → 51000, reply | Connection hit (flags UIOB), fast path, no ACL; the static xlate reverses the source to 203.0.113.10; delivered |
| Internet host → PC-1 | TCP 443 → 51000, reply | Sent to 203.0.113.1:51000; connection hit; the PAT xlate un-NATs it to 10.1.1.10:51000; delivered |
| Internet host → PC-1 | TCP 443 → 51000, asymmetric | No connection and not a SYN: dropped (tcp-not-syn, syslog 106015) before NAT and the ACL |

Phase numbers, flags and counters in the commands vary by release and are marked approximate. The pack's **Model scope** panel lists what is not modelled (contexts, transparent mode, failover, VPN crypto, Snort rules, object-groups, NAT64, and more).

### Palo Alto PAN-OS

Pick vendor **Palo Alto** in the header (or open `?tech=firewall&vendor=panos`). The same lab (interfaces, routes, hosts) runs as PA-1, read from the `panos` section of the firewall JSON: ethernet1/2 in zone trust, ethernet1/3 in dmz, ethernet1/1 in untrust. The walk follows the PAN-OS packet flow: ingress (interface → zone), session lookup, forwarding lookup (the route to the original destination gives the pre-NAT zone), NAT policy lookup (on the original packet; for destination NAT the route to the translated address gives the post-NAT zone), security policy (**pre-NAT addresses, post-NAT zone**; then intrazone-default allow, interzone-default deny), session setup, App-ID (the policy again with the application; `application-default` = the application's default ports), NAT applied on egress, egress, deliver. A reply matches the session's s2c flow (fast path, reverse NAT). Commands: `test nat-policy-match`, `test security-policy-match`, `show session all filter`, `show session id`, `show routing route` (legacy engine; `show advanced-routing route` with Advanced Routing), `show counter global filter delta yes packet-filter yes` after a `debug dataplane packet-diag set filter`; session IDs and DIPP ports are illustrative (≈).

NAT rules: `vpn-no-nat` (trust → untrust to VPN-NET, no translation), `web1-dnat` (untrust → untrust to WEB1-PUBLIC 203.0.113.10, destination translation WEB1-PRIVATE 172.16.1.10), `trust-dipp` (trust → untrust, dynamic IP and port on ethernet1/1). Security rules: `trust-to-internet` (trust → untrust, TRUST-NET, web-browsing and ssl, application-default) and `inbound-web1` (untrust → dmz, destination WEB1-PUBLIC, ssl, application-default). Options **Security rule on the post-NAT address** and **Security rule to the pre-NAT zone** rewrite `inbound-web1` (`panos.mistakes`).

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Internet host | TCP/443 | Route → ethernet1/1 (untrust); NAT `trust-dipp`; security `trust-to-internet`; App-ID ssl allowed; source → 203.0.113.1:3986 at egress (DIPP picks the port, ≈); delivered |
| PC-1 → Internet host | TCP/443, outside unavailable | No route: dropped at the forwarding lookup |
| Internet host → Web-1 | TCP/443 | Sent to 203.0.113.10; NAT `web1-dnat` matched untrust → untrust; post-NAT zone dmz; security `inbound-web1` (untrust → dmz, destination 203.0.113.10); destination → 172.16.1.10 at egress; delivered |
| Internet host → Web-1 | TCP/80 | tcp/80 is not a default port of ssl: interzone-default deny |
| Internet host → Web-1 | TCP/443, rule on the post-NAT address | `inbound-web1` names 172.16.1.10; the policy matches 203.0.113.10: interzone-default deny, explained |
| Internet host → Web-1 | TCP/443, rule to the pre-NAT zone | `inbound-web1` names untrust → untrust; the post-NAT zone is dmz: interzone-default deny, explained |
| PC-1 → VPN partner | TCP/443 | NAT `vpn-no-nat` (rule 1) wins over `trust-dipp`; source stays 10.1.1.10; delivered. On a real PA the partner prefix is routed to a tunnel interface; this no-NAT rule is needed because that tunnel interface is in zone untrust (here it is only routed). |
| PC-1 → Internet host | TCP/443, application ssh | First lookup `trust-to-internet` (the port could be ssl); App-ID names ssh: interzone-default deny at App-ID |
| Web-1 → Internet host | TCP 443 → 51000, reply | Session hit (s2c), fast path, no policy; source reversed to 203.0.113.10; delivered |
| Internet host → PC-1 | TCP 443 → 51000, reply | Sent to 203.0.113.1:3986 (the DIPP port the session chose, ≈; DIPP does not keep 51000); session hit; destination reversed to 10.1.1.10:51000; delivered |
| Internet host → PC-1 | TCP 443 → 51000, asymmetric | No session and not a SYN: dropped (`flow_tcp_non_syn_drop`) before any policy |

### Fortinet FortiOS

Pick vendor **Fortinet** in the header (or open `?tech=firewall&vendor=fortios`). The same lab runs as FG-1, read from the `fortios` section of the firewall JSON: port1 (inside), port2 (dmz), port3 (outside). The walk follows the order `diagnose debug flow` prints: ingress (port), session lookup ("allocate a new session"), VIP destination NAT **before the route lookup and the policy** ("find DNAT: IP-172.16.1.10, port-443"), route lookup on the translated address with the reverse path check ("find a route: flag=… gw-… via port2"; loose by default), firewall policy (srcintf, dstintf, srcaddr, dstaddr, service; first match in sequence order; no match = implicit deny, "Denied by forward policy check (policy 0)"), session commit, source NAT on the way out ("SNAT 10.1.1.10->203.0.113.1:port"), egress, deliver. A reply matches the session's reply direction (no policy, reverse NAT). Commands: `diagnose debug flow filter addr` / `diagnose debug flow trace start 10`, `diagnose sys session filter dst` / `diagnose sys session list`, `get router info routing-table details`, `diagnose firewall iprope lookup` (≈), `show firewall vip`, `show firewall policy`; session serials, translated ports and route flags are illustrative (≈).

VIP `WEB1-VIP`: extip 203.0.113.10 → mappedip 172.16.1.10, extintf port3. Policies (in sequence): 1 `LAN-to-Internet` (port1 → port3, LAN-NET → all, HTTP and HTTPS, accept, nat enable: the port3 address) and 2 `Internet-to-Web1` (port3 → port2, all → WEB1-VIP, HTTPS, accept, nat disable). In policy NAT mode, traffic a VIP translated matches a policy whose dstaddr names the VIP, not one on the real address (`set match-vip enable` only lets a deny policy with dstaddr all catch it; an accept policy with dstaddr all also matches it in current 7.x releases, ≈). `set fixedport enable` on a NAT policy keeps the original source port. Option **Policy on the real server address** rewrites policy 2 to WEB1-REAL (`fortios.mistakes`); **Central NAT mode** takes source NAT from `centralSnat` (central-snat-map) and makes policies name the real address.

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Internet host | TCP/443 | No VIP; route 0.0.0.0/0 via port3, reverse path ✓; policy 1 accepts; SNAT to 203.0.113.1 (port ≈) on the way out; delivered |
| PC-1 → Internet host | TCP/443, outside unavailable | No route: dropped at the route lookup |
| Internet host → Web-1 | TCP/443 | Sent to 203.0.113.10; VIP DNAT to 172.16.1.10 first; route via port2; policy 2 (dstaddr WEB1-VIP) accepts; no SNAT; delivered |
| Internet host → Web-1 | TCP/80 | No policy has HTTP from port3 to port2: policy 0 (implicit deny) |
| Internet host → Web-1 | TCP/443, policy on the real server address | Policy 2 names WEB1-REAL; DNAT'd traffic matches only the VIP: policy 0, explained (match-vip does not help) |
| Web-1 → PC-1 | TCP/443 | No policy from port2 to port1: policy 0 |
| PC-1 → Web-1 | TCP/443 | No policy from port1 to port2: policy 0 |
| Web-1 → Internet host | TCP 443 → 51000, reply | Session hit (reply direction), no policy; source reversed to 203.0.113.10; delivered |
| Internet host → PC-1 | TCP 443 → 51000, reply | Sent to 203.0.113.1 on the translated port (≈); session hit; destination reversed to 10.1.1.10:51000; delivered |
| Internet host → PC-1 | TCP 443 → 51000, asymmetric | No session and not a SYN: dropped ("no session matched") before any policy |
| PC-1 → Internet host | TCP/443, first packet on another port | Arrives on port2; the route back to 10.1.1.10 is port1: "reverse path check fail, drop" |
| PC-1 → Internet host | TCP/443, central NAT mode | Policy 1 accepts; SNAT from central-snat-map 1 to 203.0.113.1; delivered |
| Internet host → Web-1 | TCP/443, central NAT mode, policy on the real address | VIP DNAT, then policy 2 on WEB1-REAL accepts; delivered |
| Internet host → Web-1 | TCP/443, central NAT mode, policy on the public address | Policy 2 cannot name the VIP in central NAT mode (FortiOS rejects it); without the real address in dstaddr, policy 0 |

### Juniper SRX

Pick vendor **Juniper** in the header, then **Firewall** (or open `?tech=firewall&vendor=srx`). The same lab runs as SRX-1 in flow mode (Junos 23.x, unified policies off), read from the `srx` section of the firewall JSON: ge-0/0/1.0 in zone trust, ge-0/0/2.0 in dmz, ge-0/0/0.0 in untrust (screen `untrust-screen` with `ip spoofing`). The walk shows every stage of the documented first path, even when nothing matches: ingress (logical interface and zone), session lookup ("no session found, start first path"), screens, **static NAT, then destination NAT** (not consulted when static NAT matched), route lookup in inet.0 **on the translated destination**, the to-zone from the egress interface, the policy lookup (**original source, translated destination**; zone-pair policies in order, then global policies, then the default policy, deny-all), **reverse static NAT, then source NAT** (not consulted when reverse static matched), session installed with an In and an Out wing, egress, deliver. A packet that matches a wing takes the fast path: ingress, session, screen, nat (the wing's translation), egress, deliver. A TCP packet that is not a SYN and matches no session still takes the first path; a denying policy decides first, and a permitted one is dropped at session creation ("first pak not syn"). The SRX does no reverse path check unless `rpf-check` (not modelled) or the ip spoofing screen is configured. Commands: `set security flow traceoptions … packet-filter F1 source-prefix … destination-prefix …` with `show log flow-trace`, `show security flow session`, `show security screen statistics zone`, `show security nat static|destination|source rule`, `show security nat destination pool`, `show security nat proxy-arp`, `show route … table inet.0`, `show interfaces … extensive | match Zone`, `show security match-policies from-zone … to-zone … source-ip … destination-ip … source-port … destination-port … protocol tcp`, `show security policies global`, `show configuration security zones security-zone … host-inbound-traffic`, `show arp no-resolve interface` (MACs in Junos colon form); trace lines, session IDs, policy indexes and translated ports are illustrative (≈).

NAT: destination rule-set `from-untrust` (from zone untrust; 203.0.113.10 → pool `web1-pool`, 172.16.1.10) with proxy-ARP 203.0.113.10/32 on ge-0/0/0.0; source rule-sets `trust-to-untrust` (rule `vpn-no-nat`, source-nat off to 192.168.50.0/24, then rule `trust-out`, interface) and `dmz-to-untrust` (rule `dmz-out`, interface); static rule-set `web1-static` (from zone untrust, 203.0.113.10 ↔ 172.16.1.10), inactive unless **Static NAT rule-set active**. Rule-sets are chosen by context, interface before zone before routing-instance (for source NAT the to context first); rules are checked in order, first match wins (when no rule in the chosen rule-set matches, the twin tries the next one: ≈, not documented). Two source rule-sets with the same from and to context are rejected, as Junos refuses them at commit. Policies: `trust-to-internet` (trust → untrust, TRUST-NET → any, junos-http/junos-https), `inbound-web1` (untrust → dmz, any → WEB1 = 172.16.1.10, junos-https), `web1-out` (dmz → untrust), global `admin-ssh-to-dmz` (trust → dmz, TRUST-NET → WEB1, junos-ssh), `default-policy deny-all`. Options: **Policy on the public address** rewrites `inbound-web1` to WEB1-PUBLIC (`srx.mistakes`), **Proxy-ARP removed**, **Source address arrives on another interface** (spoofing). Traffic to the SRX itself (its interface addresses) is decided by `host-inbound-traffic`, not by transit policies; the twin explains that and stops ("not modeled").

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Internet host | TCP/443 | All 13 first-path blocks; no static or destination NAT; route 0.0.0.0/0 via ge-0/0/0.0, to-zone untrust; policy trust-to-internet on 10.1.1.10; source NAT trust-out to 203.0.113.1 (port ≈) only after the policy; delivered |
| PC-1 → Internet host | TCP/443, outside unavailable | No route in inet.0: dropped at the route lookup |
| Internet host → Web-1 | TCP/443 | Sent to 203.0.113.10; destination NAT web1-dnat to 172.16.1.10 before the route; route via ge-0/0/2.0, to-zone dmz; policy inbound-web1 (WEB1, the real address) permits; no source NAT; delivered |
| Internet host → Web-1 | TCP/80 | No policy has junos-http from untrust to dmz: default-policy deny-all |
| Internet host → Web-1 | TCP/443, policy on the public address | inbound-web1 names WEB1-PUBLIC, but the policy sees the translated 172.16.1.10: default-policy deny-all, explained |
| Internet host → Web-1 | TCP/443, static NAT active | Static NAT web1 translates 203.0.113.10 → 172.16.1.10; destination NAT skipped (static wins); delivered |
| Web-1 → Internet host | TCP/443, static NAT active | Policy web1-out; reverse static NAT gives 203.0.113.10; source NAT skipped (reverse static wins); delivered |
| Web-1 → Internet host | TCP/443 | Static rule-set inactive; source NAT dmz-out gives 203.0.113.1; delivered |
| PC-1 → VPN partner | TCP/443 | Rule vpn-no-nat (source-nat off) matches before trust-out: the source stays 10.1.1.10; delivered |
| PC-1 → Internet host | TCP/443 | Rule trust-out: interface source NAT to 203.0.113.1 |
| PC-1 → Web-1 | TCP/22 | No zone-pair policy trust → dmz; global policy admin-ssh-to-dmz permits; delivered |
| PC-1 → Web-1 | TCP/443 | No zone-pair or global policy matches: default-policy deny-all |
| Web-1 → PC-1 | TCP/443 | Nothing permits dmz → trust: default-policy deny-all |
| Web-1 → Internet host | TCP 443 → 51000, reply | Session hit (Out wing), fast path, no policy; source reversed to 203.0.113.10; delivered |
| Internet host → PC-1 | TCP 443 → 51000, reply | Sent to 203.0.113.1 on the translated port (≈); session hit; destination reversed to 10.1.1.10:51000; delivered |
| PC-1 → Internet host | TCP/443, asymmetric (not a SYN) | No session, but the first path still runs: NAT, route, policy trust-to-internet permits; dropped when the session would be created ("first pak not syn" ≈) |
| Internet host → PC-1 | TCP 443 → 51000, asymmetric | No session; no policy permits untrust → trust, so default-policy deny-all decides before any SYN check |
| PC-1 → Web-1 | TCP/443, source arrives on another interface | 10.1.1.10 enters on ge-0/0/0.0: the ip spoofing screen of zone untrust drops it (without the screen it would reach the policy) |
| Internet host → Web-1 | TCP/443, proxy-ARP removed | The upstream router's ARP for 203.0.113.10 is never answered: the packet never arrives (no path) |
| PC-1 → Internet host | TCP/443, proxy-ARP removed | Unaffected: interface source NAT needs no proxy-ARP; delivered |
| Internet host → 203.0.113.1 | ICMP (another address) | Traffic to SRX-1 itself: decided by host-inbound-traffic (ping on untrust), not by policies; explained, not modeled |

### Check Point

Pick vendor **Check Point** in the header (or open `?tech=firewall&vendor=checkpoint`). The same lab runs as gateway CP-GW (Quantum, Gaia R81.20, managed by SMS-1), read from the `checkpoint` section of the firewall JSON: eth1 (inside, Leads To specific LAN-NET), eth2 (dmz, Leads To This Network), eth0 (outside, Leads To Internet (External)), anti-spoofing Prevent on all three. Objects: LAN-NET 10.1.1.0/24 and DMZ-NET 172.16.1.0/24 with automatic Hide NAT behind the gateway, Web-1 172.16.1.10 with automatic static NAT to 203.0.113.10, Web-1-Public 203.0.113.10, VPN-NET 192.168.50.0/24. The NAT rule base is shown as SmartConsole numbers it: manual 1 (LAN-NET → VPN-NET = Original), manual 2 (LAN-NET → DMZ-NET = Original), automatic static 3 and 4 (Web-1 source, Web-1 valid destination), automatic hide 5–8 (X → X = Original, then X → Any hidden), with translate destination on client side, Automatic ARP configuration and bidirectional NAT on. Access Control has two ordered layers: **Network** (1 Stealth, 2 VPN partner, 3 DMZ → inline layer DMZ-Inline with 3.1 Web published, 3.2 Admin SSH, 3.3 Inline cleanup, 4 DMZ to LAN, 5 LAN web out, 6 DMZ web out, 7 Cleanup) and **Egress-Control** (1 No clear-text web from DMZ, 2 Cleanup accept); the implied rules Accept control connections (First) and Accept ICMP requests (Before Last) are checked at their positions for traffic to the gateway.

The first packet of a connection takes the firewall path (F2F): ingress (fw monitor **i**), SecureXL (no connection, no template), anti-spoofing (the interface topology, not a route lookup), the connections table, one block per ordered layer (first match on the **original packet**; an inline layer's result is final; a drop in any layer drops), the NAT rule base (first match on the original packet: manual top, automatic static, automatic hide, manual bottom), destination NAT at **I** (client side, before routing: no host route needed), the Gaia route on the translated destination, the outbound chain (**o**), source NAT at **O** (hide behind the egress interface, with a new port ≈), offload to SecureXL, egress, deliver. A reply or later packet takes the accelerated path (ingress, securexl, nat, egress, deliver: no rule, the translation reversed by SecureXL); an accept template lets SecureXL create a similar connection itself (ingress, securexl, egress, deliver; a nat step when the template carries a translation, NAT templates being on). Rule 3's inline layer disables template offloads from rule #3 onward (`fwaccel stat`: Accept Templates : disabled by Firewall), so only rules 1–2 are templated. A TCP packet without SYN and without a connection is dropped at the connections table by the first-packet state checks, before the rule base (`fw_first_packet_state_checks Reason: First packet isn't SYN;`, log "TCP packet out of state: First packet isn't SYN; tcp_flags: ACK"), with the global property Drop out of state TCP packets on (the default). The medium path (PXL) is explained, not modelled. Commands: `fw monitor -F "src,0,dst,dport,proto" …` (one filter per form of the packet, the i/I/o/O lines ≈), `fwaccel stat`, `fwaccel stats -s`, `fwaccel conns`, `fwaccel templates`, `fw tab -t connections -u -f`, `fw ctl zdebug + drop` (`Reason: Rulebase drop - on layer "Network" rule 7`, ≈), `show route` (clish) and `ip route get` (expert), `show arp proxy all` and `add arp proxy … · save config`, `arp -an` (colon MACs); the delivery check is the fw monitor O line; rule and NAT lookups point to SmartConsole (Security Policies, Logs & Monitor). One behaviour is modelled by ruling and shown ≈ until checked on a lab gateway: an object with automatic static NAT also matches its valid address in the rule base. Options: **Manual NAT for Web-1**, **Proxy ARP entry added in Gaia**, **Rules name Web-1-Public**, **A similar connection ran before** (accept template), and the shared reply, asymmetric and spoofing options. R82 output is assumed the same for everything modelled (≈).

| Source → destination | Input | Expected result in the sample |
| --- | --- | --- |
| PC-1 → Internet host | TCP/443 | All 14 first-packet blocks; layer Network rule 5 LAN web out accepts, Egress-Control rule 2 Cleanup accepts; NAT rule 6 (automatic hide); i, I and o show 10.1.1.10, O shows 203.0.113.1 (port ≈); offloaded; delivered |
| PC-1 → Internet host | TCP/443, outside unavailable | Policy and NAT match, then no route in Gaia: dropped at the route (fw monitor shows i and I, no o) |
| Internet host → Web-1 | TCP/443 | Sent to 203.0.113.10 (answered by automatic ARP); rule 3 → inline 3.1 Web published accepts on the original packet (≈); NAT rule 4; I shows 172.16.1.10; route via eth2 without a host route; no source NAT; delivered |
| Internet host → Web-1 | TCP/80 | Rule 3 → inline layer DMZ-Inline: 3.1 and 3.2 do not match, 3.3 Inline cleanup drops |
| PC-1 → VPN partner | TCP/443 | Rule 2 VPN partner; manual NAT rule 1 (= Original) beats hide rule 6: the source stays 10.1.1.10; delivered |
| Web-1 → Internet host | TCP/443 | Rule 6 DMZ web out; automatic static rule 3 beats hide rule 8: the source becomes 203.0.113.10; delivered |
| PC-1 → Internet host | TCP/443 (NAT order card) | Rule 6, hide behind eth0: 203.0.113.1; delivered |
| PC-1 → Web-1 | TCP/22 | Rule 3 → inline 3.2 Admin SSH; manual NAT rule 2 (= Original); delivered without translation |
| PC-1 → Web-1 | TCP/80 | Rule 3 → inline 3.3 Inline cleanup drops; rule 5 would accept but is never reached |
| Web-1 → Internet host | TCP/80 | Layer Network rule 6 accepts, layer Egress-Control rule 1 drops: a drop in any layer drops |
| Web-1 → PC-1 | TCP/443 | Rule 4 DMZ to LAN drops |
| Internet host → Web-1 | TCP/443, manual NAT | Web-1 has no automatic NAT: nobody answers ARP for 203.0.113.10, the packet never arrives |
| Internet host → Web-1 | TCP/443, manual NAT, proxy ARP added | Arrives (Gaia proxy ARP), but rule 3 names Web-1, which now matches only 172.16.1.10: rule 7 Cleanup drops; the detail says to name Web-1-Public |
| Internet host → Web-1 | TCP/443, manual NAT, proxy ARP added, rules name Web-1-Public | Rule 3 → 3.1 accepts; manual NAT rule 4 translates the destination; delivered |
| Web-1 → Internet host | TCP 443 → 51000, reply | Accelerated path: SecureXL connection hit, no rule; the source becomes 203.0.113.10; delivered |
| Internet host → PC-1 | TCP 443 → 51000, reply | Sent to 203.0.113.1 on the hide port (≈); accelerated; the destination goes back to 10.1.1.10:51000; delivered |
| PC-1 → Internet host | TCP/443, asymmetric (not a SYN) | No connection: dropped at the connections table by the first-packet state checks (First packet isn't SYN), before the rule base |
| Internet host → PC-1 | TCP 443 → 51000, asymmetric | No connection: dropped as out of state at the connections table, before the rule base |
| PC-1 → Web-1 | TCP/443, source arrives on another interface | 10.1.1.10 enters on eth0 (Leads To Internet (External)), but LAN-NET is behind eth1: anti-spoofing drops it (with anti-spoofing off it reaches the rule base) |
| PC-1 → VPN partner | TCP/443, a similar connection ran before | Accept template for rule 2 (above rule 3, from which the inline layer disables templates): SecureXL creates the connection, no firewall path; delivered |
| Internet host → 203.0.113.1 | ICMP (another address) | Traffic to CP-GW itself: implied Accept control connections (First) does not match, rule 1 Stealth drops it; the rule base decides traffic to the gateway |

## AWS hybrid (Hybrid VPC)

Pick vendor **AWS** in the header (or open `?tech=aws&flavor=hybrid`). The Hybrid flavor walks one packet between the DC-1 data centre and a VPC, over Direct Connect or the Site-to-Site VPN, through TGW-1 or VGW-Legacy. It is written for on-prem network engineers: every AWS step has an "On-prem equivalent" line and its AWS CLI command, the first AWS step a Reachability Analyzer run, and every drop the VPC or Transit Gateway flow-log record that shows it. The presets are the traps that make hybrid walks hard: a reply that comes back over the VPN while the request left over Direct Connect (and dies on the on-prem firewall), a missing propagation or a blackhole route in the Transit Gateway, MTUs (9001, 8500, 1400), NACL ephemeral ports, DNS that answers with a public address, and overlapping CIDRs. The Direct Connect gateway is drawn as what it is: a control-plane-only eBGP route server, never in the packet's path. The Inside-the-VPC flavor (below) walks the Internet edge and the tiers of VPC-App; multi-VPC and load balancers with endpoints follow.

| Preset | Source → destination | Input | Expected result in the sample |
| --- | --- | --- | --- |
| `dx` | App-Srv-1 → App-1 | TCP/443 | Core-1 → FW-1 (INSIDE→AWS-DX inspect, session) → CE-1 eBGP best 10.20.0.0/16 via 169.254.100.1, VLAN 801 → DX → TGW-1: att-dxgw associated with rt-onprem, 10.20.0.0/16 → att-vpc-app (propagated) → VPC-App local → acl-app in rule 100 → sg-app 443 → delivered |
| `dx-reply` | App-1 → App-Srv-1 | TCP 443 → 51000, reply | sg-out tracked; acl-app out rule 100; rtb-app 10.10.0.0/16 → TGW; rt-vpc: 10.10.0.0/16 from DXGW and from VPN, DXGW wins (R3); DX; CE-1; FW-1 session hit (INSIDE-AWS-DX); delivered |
| `aws-new` | App-1 → App-Srv-1 | TCP/443 | Same path, FW-1 AWS-DX→INSIDE inspect permits a new session; delivered |
| `dx-down` | App-Srv-1 → App-1 | TCP/443, DX-FRA-1 unavailable | BGP over DX withdrawn: Core-1 uses FW-1 (local-pref 100); FW-1 encrypts on Tunnel 1; vpn-in; rt-onprem 10.20.0.0/16; delivered |
| `dx-down-reply` | App-1 → App-Srv-1 | reply, DX unavailable | rt-vpc: only the VPN route left; vpn-out Tunnel 1; FW-1 session hit on INSIDE-AWS-VPN; delivered |
| `static-wins` | App-1 → App-Srv-1 | reply, static route to the VPN | rt-vpc: static 10.10.0.0/16 → att-vpn beats DXGW propagated (R3); reply arrives on FW-1 Tunnel 1 (zone AWS-VPN), no session there; not a SYN → dropped on `fw` (asymmetric) |
| `lpm-wins` | App-1 → App-Srv-1 | reply, /24 over the VPN | 10.10.20.0/24 via VPN (longest prefix) beats 10.10.0.0/16 via DXGW before any preference; dropped on FW-1 (asymmetric) |
| `no-prop` | App-1 → App-Srv-1 | TCP/443, no propagation | rtb-app sends it to TGW-1; rt-vpc has no route for 10.10.20.15 → dropped on `tgw-route` (TGW flow log `packets-lost-no-route`) |
| `blackhole` | App-1 → App-Srv-1 | TCP/443, blackhole route | rt-vpc 10.10.20.0/24 blackhole (static, more specific) → dropped (`packets-lost-blackhole`) |
| `jumbo` | App-1 → App-Srv-1 | ping-df, size 8600 | EC2 MTU 9001 lets it out; TGW-1 MTU 8500, entering on a VPC attachment → dropped on `tgw-in`, ICMP Fragmentation Needed (MTU 8500) returned to App-1 (R5) |
| `vpn-mtu` | App-Srv-1 → App-1 | ping-df, size 1500, DX unavailable | FW-1 Tunnel 1 ip mtu 1400 (AWS's sample configuration; the maximum is 1446, R7): DF set → dropped on `handoff`, ICMP Fragmentation Needed to App-Srv-1 (on-prem behaviour) |
| `vpn-mss` | App-Srv-1 → App-1 | TCP/443 SYN, DX unavailable | MSS 1460 → 1379 on Tunnel 1 (`ip tcp adjust-mss 1379` with `ip mtu 1400`, AWS's sample configuration; maxima 1406/1446); delivered |
| `nacl-ok` | App-Srv-1 → App-1 | TCP/443, strict NACL | Inbound rule 100 allows 443; delivered |
| `nacl-ephemeral` | App-1 → App-Srv-1 | reply 443 → 51000, strict NACL | SG allows (tracked); acl-app outbound has only 443 → `*` deny on `nacl-out`; Flow log REJECT record; dropped |
| `dns-public` | User-PC → app.corp.example | TCP/443, DNS forwards everything out | Resolved to 203.0.113.30 (public): Core-1 0.0.0.0/0 → FW-1 INSIDE→INTERNET, PAT 198.51.100.10 → delivered to the Internet: the flow left the hybrid scope via the Internet edge, not Direct Connect |
| `dns-resolver` | User-PC → app.corp.example (App-1) | TCP/443, forward to the Resolver | On-prem DNS forwards corp.example to the Resolver inbound endpoint 10.20.1.53 → 10.20.1.10 → DX path; delivered |
| `overlap` | App-1 → Lab-Host | TCP/22 | rtb-app: 10.20.9.5 is inside 10.20.0.0/16 (local) → `stop` at VPC-App: the local route wins over any on-prem route (R2) |
| `overlap-onprem` | App-Srv-1 → 10.20.9.5 | TCP/22 | Core-1: connected VLAN 209 beats the BGP route 10.20.0.0/16 → delivered to Lab-Host on-prem; AWS never sees it |
| `legacy` | App-Srv-1 → Legacy-1 | TCP/443 | CE-1 .802 private VIF (MTU 9001) → DX → VGW-Legacy (DXGW-Legacy, an eBGP route server, advertises 10.50.0.0/16) → rtb-legacy local → delivered |
| `legacy-pref` | Legacy-1 → App-Srv-1 | TCP/443 | rtb-legacy propagated 10.10.0.0/16 from VGW-Legacy; VGW: DX BGP beats VPN static (R1) → DX; delivered |
| `legacy-dx-down` | Legacy-1 → App-Srv-1 | TCP/443, DX unavailable | VPN static route used; vpn-out on VPN-Legacy tunnel 1; FW-1 AWS-VPN→INSIDE permits 443; delivered |
| (test-only) | — | on-prem advertises 101 prefixes on the transit VIF | `validate` reports that the transit VIF's BGP session would go idle (DOWN) above 100 prefixes (R12) |

### Inside the VPC

Pick the flavor **Inside the VPC** in the AWS tab menu (or open `?tech=aws&flavor=vpc`). It walks one packet inside VPC-App and between it and the Internet, on the same lab: Web-1 (10.20.10.20, public 203.0.113.20) and NAT-A (10.20.10.50, Elastic IP 203.0.113.40) in the public subnet pub-a, App-1, App-2 and App-3 in the application subnets, DB-1 in db-a, the appliance NVA-1 that rtb-app sends 172.16.0.0/16 to, IGW-1, and two Internet hosts. What it teaches, in AWS's documented terms: the internet gateway translates one-to-one between an instance's private address and its public address and filters nothing; a public NAT gateway translates the source to its own private address, and the internet gateway then maps that to the Elastic IP; a NAT gateway accepts no connection from outside, has no security group, and answers a connection idle for 350 seconds with a TCP RST (CloudWatch `IdleTimeoutCount`); network ACLs are read from the lowest rule number and do not filter inside one subnet; a security group rule can name another security group; an instance drops what is neither from nor to it until its source/destination check is off. Every step has its AWS CLI command and an on-prem equivalent, the first AWS step a Reachability Analyzer run, every drop the flow-log line that shows it (three of them are ACCEPT records: the packet passed the network ACL and is lost later, in the NAT gateway or at the internet gateway, where no flow log looks).

| Preset | Source → destination | Input | Expected result in the sample |
| --- | --- | --- | --- |
| `igw-in` | Client → Web-1 | TCP/443 to 203.0.113.20 | IGW-1 translates 203.0.113.20 → 10.20.10.20 (one-to-one); local route; acl-pub rule 100; sg-web 443 from 0.0.0.0/0 → delivered |
| `igw-out` | Web-1 → Client | reply 443 → 51000 | sg-web tracked; acl-pub out rule 100; rtb-pub 0.0.0.0/0 → igw1; IGW-1 translates the source to 203.0.113.20 → delivered |
| `natgw` | App-1 → Client | TCP/443 | rtb-app 0.0.0.0/0 → nat-a; acl-pub in; NAT-A: source → 10.20.10.50 and a port (≈); rtb-pub 0.0.0.0/0 → igw1; IGW-1: 10.20.10.50 → 203.0.113.40 → delivered |
| `natgw-in` | Client → NAT-A | TCP/443 to 203.0.113.40, a new connection | IGW-1 maps the Elastic IP to 10.20.10.50; acl-pub allows it (flow log ACCEPT); NAT-A takes no unsolicited connection → dropped (`stop` on NAT-A) |
| `natgw-idle` | App-1 → Client | TCP/443, idle for more than 350 s | NAT-A timed the connection out (IdleTimeoutCount rose when it went idle): the next segment gets a TCP RST from 10.20.10.50 to App-1, visible in flow logs → dropped on `natgw` |
| `no-public-ip` | App-3 → Client | TCP/443 | rtb-app-b sends 0.0.0.0/0 to igw1, but App-3 has no public address: no one-to-one mapping → dropped on `igw-nat` (≈ where) |
| `web-app` | Web-1 → App-1 | TCP/8080 | rtb-pub local; acl-app rule 110; sg-app 8080 from sg-web (a security group, not an address) → delivered |
| `app-db` | App-1 → DB-1 | TCP/5432 | acl-db rule 100; sg-db 5432 from sg-app → delivered |
| `web-db` | Web-1 → DB-1 | TCP/5432 | acl-db allows the VPC, but Web-1 does not carry sg-app → dropped on `sg-in`, flow log REJECT |
| `nacl-deny-first` | Scanner → Web-1 | TCP/443 from 192.0.2.66 | acl-pub rule 90 deny matches first (the allow in rule 100 is never reached) → dropped on `nacl-in`, flow log REJECT on Web-1's ENI (private address) |
| `same-subnet` | App-1 → App-2 | TCP/443 | Same subnet: ARP answered by the VPC (≈), no network ACL (R14), sg-app 443 from sg-app → delivered |
| `nva` | App-1 → 172.16.5.5 | TCP/443 | rtb-app 172.16.0.0/16 → nva1; NVA-1 is neither source nor destination and its source/destination check is on → dropped on `srcdst` |
| `nva-off` | App-1 → 172.16.5.5 | TCP/443, check off | acl-pub rule 100 (first match; 120 is never reached), sg-nva → delivered to NVA-1, which forwards by its own rules (not walked) |
| (test-only) | — | an instance at .0, .1, .2, .3 or .255 of its subnet | `validate` names the reserved address (network, VPC router, DNS, future use, last address) (R19) |

## AI Fabric (RoCEv2)

Pick vendor **Cisco**, then **AI Fabric** (or open `?tech=aifabric`). The sample is a rail-optimized GPU backend: two scalable units (SU1, SU2), each with two 8-GPU servers (A and B, C and D), one NX-OS rail leaf per rail per SU (16 leaves), 4 spines, every link 400G and 1:1: 32×400G up per leaf, that is 8 parallel 400G links to each spine, drawn as one line (the hash picks one of the 32 next hops; which member is ≈). NIC n of each server is on rail n with a /31 (A·mlx5_3 is 172.16.3.1, its leaf .0); routes are derived. A, B and C have ConnectX-7 NICs; D has a BlueField-3 SuperNIC with out-of-order placement. The NICs mark DSCP 26 with ECT(0) (ToS 106); the leaves put DSCP 26 in qos-group 3, no-drop (PFC priority 3, WRED-ECN 150/3000 KB, marking probability 7 % at Kmax) and DSCP 48 (CNPs) in qos-group 7, strict. **Congestion state / failure** picks a state (an incast queue, a paused link, a hot uplink, a PFC storm, a bad optic) or a spine down; the walk shows what it does to this packet. The ECMP hash is the model's own (≈); the source ports below are chosen so each flow lands on the spine its row needs. Presets use ECMP and PXN unless the row says otherwise.

**NVIDIA Cumulus Linux.** Pick vendor **NVIDIA** (or open `?tech=aifabric&vendor=nvidia`) for the same lab on Spectrum-4 switches with NVUE: `nv set qos roce` (DSCP 26 → switch priority 3 → traffic class 3 with PFC, CNPs in traffic class 6 strict), `swp` port names, colon MACs and `nv show` commands on every switch step. Every available preset walks the same steps to the same outcome as NX-OS (the table below). Per-packet spray becomes adaptive routing, which NVIDIA's NVUE reference lists as off by default. NVIDIA documents no flowlet mode, no pinning and no RoCEv2 BTH field in the ECMP hash, so the two flowlet presets, BTH QP hashing and static pinning are unavailable there, each with a reason.

**Edgecore Enterprise SONiC.** Pick vendor **Edgecore** (or open `?tech=aifabric&vendor=edgecore`) for the same lab on Edgecore AIS800-64D switches (Broadcom Tomahawk 5, labels only) with the Enterprise SONiC CLI (`sonic-cli`): `roce enable` (DSCP 24 and 26 → traffic class 3 → queue 3 with `priority-flow-control priority 3`, DSCP 48 → traffic class 6 → queue 6 strict for CNPs, every other DSCP → traffic class 0), `qos wred-policy` with `ecn green`, the PFC watchdog, `Eth1/N` ports, colon MACs and a `sonic-cli` command on every switch step, for example `show qos map dscp-tc`, `show queue wred-ecn counters`, `show qos interface Eth all priority-flow-control statistics`, `show ars object default` and `show running-configuration | grep load-share`. Every available preset walks the same steps to the same outcome as NX-OS. DLB flowlets and per-packet spray become ARS (Adaptive Routing and Switching) in flowlet-quality and packet-quality mode, and BTH QP hashing becomes `ip load-share hash roce qpn`. ARS is attached to routes, not to a traffic class, and no cited source pins a port to an uplink, so policy-driven DLB and static pinning are unavailable there, each with a reason. Commands not shown verbatim in the cited sources (Supermicro's Enterprise Advanced SONiC 4.5 guide; Dell's Enterprise SONiC QoS brief, AI-fabric proof of concept and Ansible collection), and output columns the sources do not show, are marked ≈; a test keeps it that way.

| Source → destination | Input | Expected result in the sample | Steps |
| --- | --- | --- | --- |
| A·GPU3 → B·GPU3 | UDP 49411 → 4791 | Rail-local: one switch (SU1-Rail3), qos-group 3; delivered | `ingress, classify, lookup, queue, deliver` |
| A·GPU3 → C·GPU3 | UDP 49155 | Same rail across SUs: SU1-Rail3 → Spine-2 → SU2-Rail3, TTL 64 → 61; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU3 → D·GPU5 | PXN off, UDP 49411 | Leaves by A·mlx5_3 on rail 3 and crosses Spine-4 to SU2-Rail5; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU3 → D·GPU5 | PXN on, UDP 49413 | NVLink to A·GPU5, A·mlx5_5 posts the write on rail 5, Spine-2; delivered | `ingress, post, classify, lookup, transit, queue, deliver` |
| A·GPU3 → B·GPU5 | PXN on | NVLink, then rail-local on SU1-Rail5; delivered | `ingress, post, classify, lookup, queue, deliver` |
| A·GPU5 → D·GPU5 | UDP 49413, incast above Kmin | SU2-Rail5 Eth1/2 marks CE; D·mlx5_5 sends a CNP to A's QP and to B's (via Spine-3); both cut their rate; delivered | `ingress, classify, lookup, transit, queue, deliver, cnp, cnp-leaf, cnp-spine, cnp-leaf-2, rate-cut, cnp-b, cnp-b-leaf, rate-cut-b` |
| A·GPU5 → D·GPU5 | below Kmin | No mark, no CNP; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU5 → D·GPU5 | above Kmax | Every outgoing ECT packet marked CE, none dropped; CNP to A; delivered | `ingress, classify, lookup, transit, queue, deliver, cnp, cnp-leaf, cnp-spine, cnp-leaf-2, rate-cut` |
| A·GPU1 → C·GPU1 | UDP 49155, hot uplink | Same uplink as B·GPU1 → D·GPU1 (Spine-2): CE on SU1-Rail1 Eth1/34, PAUSE to A·mlx5_1, whose QP to B·GPU1 waits too; CNP back; delivered | `ingress, classify, lookup, uplink, transit, queue, deliver, cnp, cnp-leaf, cnp-spine, cnp-leaf-2, rate-cut, pause, pause-4` |
| A·GPU1 → C·GPU1 | DLB, hot uplink, no idle gap | No new flowlet: DLB keeps Spine-2, as the hash; delivered | `ingress, classify, lookup, uplink, transit, queue, deliver, cnp, cnp-leaf, cnp-spine, cnp-leaf-2, rate-cut, pause, pause-4` |
| A·GPU1 → C·GPU1 | DLB, hot uplink and an idle gap | New flowlet on the least-loaded Spine-3: no CE, no pause; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU1 → C·GPU1 | per-packet spray, hot uplink | Spray removes the collision, but a packet one or two PSNs earlier went via Spine-2 (path skew): C·mlx5_1 (ConnectX-7, no out-of-order placement) sees a PSN ahead, discarded, NAK and go-back-N | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU1 → D·GPU1 | per-packet spray, hot uplink, UDP 49153 | D's SuperNIC places it out of order; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU1 → D·GPU1 | policy-driven DLB, hot uplink, UDP 49153 | DSCP 26 goes per-packet (Spine-3), everything else stays on ECMP; D's SuperNIC places it out of order; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU1 → C·GPU1 | BTH QP in the hash, hot uplink | `ip load-sharing … rocev2 queuepair` (Silicon One): the destination QP moves it to Spine-1; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU1 → C·GPU1 | a second QP (0x151 → 0x311), UDP 49156, hot uplink | The NIC gives the second QP its own source port: Spine-3, no collision; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU1 → C·GPU1 | static pinning, hot uplink | Eth1/1 pinned to Spine-3 whatever the hash; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU5 → C·GPU5 | UDP 49154, SU2-Rail5 above xoff from Spine-1 | Spine-1 holds TC3 toward SU2-Rail5, paused because B·GPU5 → D·GPU5 (QP 0x2d5) fills it through Spine-1 (victim of the incast to D); delivered after the pause | `ingress, classify, lookup, transit, queue, deliver, pause, pause-2` |
| A·GPU5 → C·GPU5 | UDP 49154, the pause spread to the NICs | As above, then Spine-1 pauses SU1-Rail5, which pauses A·mlx5_5; delivered after the pause | `ingress, classify, lookup, transit, queue, deliver, pause, pause-2, pause-3, pause-4` |
| A·GPU5 → C·GPU5 | UDP 49156, SU2-Rail5 above xoff from Spine-1 | Hashes to Spine-3: the paused link is not on its path; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| A·GPU5 → D·GPU5 | PFC storm from D·mlx5_5 | The PFC watchdog shuts the stuck queue (ignores further PAUSE, drops its packets, restores when the PAUSE stops): dropped on SU2-Rail5 | `ingress, classify, lookup, transit, queue` |
| A·GPU5 → B·GPU5 | SU1-Rail5 matches DSCP 24 | A leaf built from Cisco's blueprint example (24) meets NICs on NVIDIA's default 26: class-default (qos-group 0, lossy); delivered | `ingress, classify, lookup, queue, deliver` |
| A·GPU5 → B·GPU5 | DSCP 24, class-default full | Tail drop: dropped on SU1-Rail5; NAK and go-back-N | `ingress, classify, lookup, queue` |
| A·GPU5 → B·GPU5 | Bad optic on SU1-Rail5 Eth1/1 | 400G to 400G is cut-through: SU1-Rail5 stomps the CRC, discarded by B·mlx5_5; PFC cannot help; NAK and go-back-N | `ingress, classify, lookup, queue, deliver` |
| A·GPU3 → C·GPU3 | UDP 49155, Spine-2 down | Rehashed over 3 spines: Spine-4; delivered | `ingress, classify, lookup, transit, queue, deliver` |
| Storage-1 (NVMe/RoCE) → A·GPU0 | UDP 51456 | DSCP 26: shares no-drop qos-group 3 with the GPUs; delivered | `ingress, classify, lookup, queue, deliver` |

## Files and scope

| Path | Responsibility |
| --- | --- |
| `index.html` | Page and script load order |
| `core/registry.js` | Technology-pack registry and layout helpers |
| `core/scene.js` | 3D fabric, switch cutaways, and packet animation |
| `core/xray.js` | Packet x-ray: compares the header stacks of consecutive steps |
| `core/app.js`, `core/style.css` | Use-case picker, map-to-your-lab form, flow controls, timeline, command box, configuration import/export, and browser persistence |
| `tech/aci/model.js` | ACI forwarding, policy decisions, step explanations, and switch commands |
| `tech/aci/config.js`, `tech/aci/sample-fabric.json` | ACI validation and sample fabric |
| `tech/aci/packs.js` | ACI use cases: traces, the objects they need, and verify commands |
| `tech/aci/pack.js` | Registers ACI with the core |
| `tech/evpn/` | The VXLAN EVPN pack: `config.js`, `model.js`, `packs.js`, `pack.js`, `trace.test.js`, `esi.test.js` |
| `tech/sdwan/` | The Cisco SD-WAN pack: `config.js`, `model.js`, `packs.js`, `pack.js`, and their tests |
| `tech/fortisdwan/` | The Fortinet SD-WAN pack: `config.js`, `model.js`, `packs.js`, `pack.js`, and `trace.test.js` |
| `tech/sda/` | The Cisco SD-Access pack: `config.js`, `model.js`, `packs.js`, `pack.js`, and their tests |
| `tech/mpls/` | The MPLS pack: `config.js`, `model.js`, `packs.js`, `pack.js`, the flavor registry `flavors.js`, the flavors (`te.js` SR-TE + TI-LFA, `rsvp.js` RSVP-TE + FRR, `l2vpn.js` L2VPN), and their tests |
| `tech/campus/` | The Campus pack: the flavor registry `flavors.js`, `config.js` (the merged sample), `dialects.js` (Cisco IOS XE and HPE Aruba AOS-CX), `model.js`, `packs.js`, `pack.js`, the flavors (`switching.js` VLAN · STP · HSRP/VRRP, `routing.js` OSPF · BGP, `wireless.js` Catalyst 9800 · CAPWAP), the IOS XE baseline (`baseline.js`, `iosxe-baseline.json`), and their tests |
| `tech/firewall/` | The Firewall pack (Cisco ASA / FTD order of operations, Palo Alto PAN-OS in `panos.js`, Fortinet FortiOS in `fortios.js`, Juniper SRX in `srx.js`, Check Point in `checkpoint.js`): `config.js`, `model.js`, `panos.js`, `fortios.js`, `srx.js`, `checkpoint.js`, `packs.js`, `pack.js`, and their tests (`dialect.test.js` pins the ASA, PAN-OS, FortiOS and SRX output to `asa-baseline.json`, `panos-baseline.json`, `fortios-baseline.json` and `srx-baseline.json`) |
| `tech/dmvpn/` | The Cisco DMVPN pack: `config.js`, `model.js`, `packs.js`, `pack.js`, and their tests |
| `tech/e2e/` | The end-to-end walk: the combined config, the stitching of the ACI and SD-WAN traces, use cases, and tests |

The ACI pack models a leaf-spine pod with known IPv4 endpoints: same-VRF routing, bridging, and the contract behaviour described above. The editor reads the simulator's JSON format. The app has no APIC connector and makes no changes to lab switches. Compare a modelled flow with your own APIC and leaf evidence when testing real traffic.

## Tests

```sh
node --test
```

Node's built-in test runner, no install. `tech/aci/trace.test.js` encodes the "Try a few traces" table above, `tech/aci/packs.test.js` checks every use case, its mapping form, and that every step has a switch command, and `tech/campus/switching.test.js` the Campus Switching table, `tech/campus/wireless.test.js`, `wireless-flex.test.js` and `wireless-mobility.test.js` the Campus Wireless table (`wireless-config.test.js` its sample and validation), `tech/campus/dialect.test.js` pins the Campus IOS XE output to a baseline and `switching-aoscx.test.js` and `routing-aoscx.test.js` check the AOS-CX dialect, `tech/evpn/trace.test.js` and `esi.test.js` encode the EVPN table and `tech/evpn/srlinux.test.js` checks the Nokia SR Linux dialect (parity with NX-OS and the leak test), `tech/sdwan/trace.test.js` and `packs.test.js` encode the SD-WAN table, `tech/fortisdwan/trace.test.js` the Fortinet SD-WAN table, `tech/sda/trace.test.js` and `packs.test.js` the SD-Access table, `tech/mpls/trace.test.js` and `packs.test.js` encode the MPLS table, and `tech/mpls/te.test.js`, `rsvp.test.js` and `l2vpn.test.js` its SR-TE, RSVP-TE and L2VPN tables, `tech/firewall/trace.test.js` and `config.test.js` the Firewall table, `tech/firewall/panos.test.js` its PAN-OS table, `tech/firewall/fortios.test.js` its FortiOS table, `tech/dmvpn/trace.test.js`, `xray.test.js` and `packs.test.js` the DMVPN table and its header sizes, `tech/firewall/srx.test.js` its Juniper SRX table, `tech/firewall/checkpoint.test.js` its Check Point table, `tech/mpls/dialect.test.js` pins the IOS XR, EOS, Junos and SR OS output to baselines and checks the EOS dialect, `tech/mpls/junos.test.js` checks the Junos dialect (the table above, parity with IOS XR and the leak test), `tech/mpls/sros.test.js` the Nokia SR OS dialect (its table, parity with IOS XR on and off the presets, and the leak test), and `core/contract.test.js` checks that every pack's traces can be drawn. CI runs the same command on every push.

## License

[Apache License 2.0](LICENSE).
