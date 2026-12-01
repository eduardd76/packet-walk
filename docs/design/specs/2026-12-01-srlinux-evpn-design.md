# Nokia SR Linux for VXLAN EVPN: design

Status: approved (owner delegated 2026-12-01 22:45; recommended defaults taken)

## Intent and why

The header lists Cisco, Arista, Juniper, HPE Aruba, Palo Alto and Fortinet. Nokia is the vendor data-centre engineers meet most often outside those four switch vendors: SR Linux on 7220 IXR-D/H and 7250 IXR leaves, built openly (containerlab, learn.srlinux.dev) and widely used for EVPN-VXLAN labs. SR Linux is also the most different object model of the five: every forwarding context is a `network-instance` (`mac-vrf` for a bridge domain, `ip-vrf` for a VRF, `default` for the underlay), VXLAN is a `tunnel-interface vxlan1` with one `vxlan-interface` per instance, the gateway is an `irb0` subinterface with `anycast-gw`, and symmetric IRB is the EVPN interface-less (IFL) model with Type-5 routes. Showing the same walk in those words teaches the model, not just another command set. A parallel plan adds Nokia SR OS to the MPLS tab; both register the vendor "Nokia".

## Goals

1. **Dialect `srl`, label "Nokia SR Linux", vendor "Nokia"** on VXLAN EVPN, fifth in the list (`nxos, eos, junos, aoscx, srl`). `?vendor=nokia` and `?vendor=srl` open it (both already work through `vendorOfDialect`).
2. **The same walk in SR Linux words and commands.** Step IDs, `at`, outcomes and packets equal NX-OS for every available preset, except the two guarded differences below (the lab's shared-VTEP pair, the multicast VNI). Every step has a real SR Linux command (`check.on/cmd/why/approx`). MACs in colon form everywhere (`terms.macText`, `core/mac-format.test.js` covers Nokia automatically: it is not in `DOTTED_VENDORS`).
3. **Object model and names**, derived from the lab, never stored:

   | Lab object | SR Linux name in the walk |
   | --- | --- |
   | VTEP address | `system0.0` (the VXLAN source is always the `system0.0` IPv4 address in the `default` network-instance) |
   | L2VNI (VLAN 10, VNI 10010) | `network-instance mac-vrf-10` (type `mac-vrf`), `vxlan-interface vxlan1.10010` (`type bridged`, `ingress vni 10010`), `protocols bgp-evpn bgp-instance 1 evi 10` (RD/RT auto-derived from the EVI) |
   | VRF (TENANT1, L3VNI 50001, VLAN 2500) | `network-instance TENANT1` (type `ip-vrf`), `vxlan-interface vxlan1.50001` (`type routed`, `ingress vni 50001`), `bgp-evpn bgp-instance 1 evi 2500` |
   | SVI / anycast gateway | `interface irb0 subinterface 10` = `irb0.10`, `ipv4 address 192.168.10.1/24 anycast-gw true`, `anycast-gw virtual-router-id 1` and `anycast-gw anycast-mac 20:20:00:00:00:aa` (the lab's gateway MAC; without it SR Linux derives `00:00:5e:00:01:<VRID>`) |
   | Access port `Eth1/5`, `Po20` | interface `ethernet-1/5`, `lag20`; the mac-vrf member is the bridged subinterface `ethernet-1/5.0` / `lag20.0` (`vlan encap untagged`) |
   | Border handoff `Eth1/49`, VLAN 3001 | routed subinterface `ethernet-1/49.3001` (`vlan encap single-tagged vlan-id 3001`) in the ip-vrf, eBGP under `network-instance TENANT1 protocols bgp` |
   | Underlay / EVPN BGP | `network-instance default protocols bgp` with `afi-safi evpn`; spines route `system0.0` addresses in the default route-table |
   | Ethernet segment ES-1 | `system network-instance protocols evpn ethernet-segments bgp-instance 1 ethernet-segment ES-1` with `esi 00:00:00:00:00:00:00:00:01:01`, `multi-homing-mode all-active`, `interface lag20` |
   | vPC pair Leaf-3/4 | not used (Call 1) |

   Naming rule (Call 4): mac-vrf name `mac-vrf-<vlan>`, EVI = VLAN, vxlan-interface index = VNI. The EVI = VLAN choice makes SR Linux's DF election (modulo over the EVI, RFC 8584 default) give the same DF the twin computes from the VLAN.
4. **Importer** for `show tunnel vxlan-tunnel all` (`EvpnTopology.parseVxlanTunnels`): one row per remote VTEP in a bordered table; new VTEPs become leaves linked to every spine; the pair's shared VTEP is never a leaf (via `addPeers`).

## The design calls

- **Call 1: vPC/MLAG unavailable, `noPairs` applies.** SR Linux has no MC-LAG and no VTEP shared by two leaves; it dual-homes hosts with EVPN multihoming (`ethernet-segment` on a LAG, all-active or single-active). As with Junos, the model term `noPairs:true` treats the pair's members as ordinary leaves on their own `system0.0` and a `vpc` host as single-homed on its `leaf`; the five vPC presets are unavailable with the reason "SR Linux has no MC-LAG and never shares one VTEP between two leaves: it dual-homes a host with EVPN multihoming, an ethernet-segment on a LAG of both leaves (all-active). See the ESI card." The vPC card is titled "vPC / MLAG (not used on SR Linux)". The four ESI presets stay available.
- **Call 2: BUM is ingress replication only (new guarded term `irOnly`).** SR Linux EVPN-VXLAN floods BUM to the `multicast-destinations` list (the flooding list built from Type-3 IMET routes); it has no underlay multicast group for VXLAN BUM. A multicast outer destination would be the first thing an SR Linux engineer calls wrong, so `irOnly:true` makes every VNI use ingress replication: `const irOf=(vni)=>T.irOnly||vni.replication==="ingress"` replaces the five direct `replication==="ingress"` checks in `model.js` (`ir`, `replicate()`, glean prose, packet builder via `ctx.ir`). The lab's group is named once (`T.groupNote`: "the lab’s group 239.1.1.20 is not used: SR Linux replicates BUM at the ingress VTEP"). Only the "Suppression off" preset's packets differ from NX-OS (outer destination a leaf VTEP, the `transit` step a plain spine hop instead of "Replicate"); step IDs and `at` stay equal. NX-OS, EOS, Junos and AOS-CX never set `irOnly`, so their baselines and tests are unchanged.
- **Call 3: symmetric IRB as SR Linux's EVPN IFL model (new guarded term `rt5Hosts`).** SR Linux's symmetric IRB is the Type-5 prefix model (RFC 9136, interface-less ip-vrf-to-ip-vrf): an ARP entry on `irb0.20` becomes a host route (`ipv4 arp host-route populate dynamic`), the ip-vrf advertises it as a Type-5 /32 with the L3VNI and the leaf's router MAC (EVPN Router's MAC extended community), and the ingress leaf resolves it to a VXLAN tunnel and VNI. The mac-vrf separately advertises Type-2 MAC/IP routes (with `ipv4 arp evpn advertise dynamic`) that carry only the L2 VNI. The NX-OS sentence "a /32 from the Type-2 MAC/IP route that carries two VNIs (L2VNI and L3VNI)" is wrong on SR Linux, so routed lookups (local path, aliasing path, inbound from the border), glean prose and the "Labels" fact come from `rt5Hosts` term functions. Packets are unchanged (the outer header, L3VNI and inner router MAC are the same). IP aliasing of a routed ES host is described as Type-5 /32 ECMP from both ES leaves (each has the ARP entry: SR Linux synchronises ARP entries through the Type-2 MAC/IP routes of the ES), marked ≈.
- **Call 4: names derived per Goal 3** (mac-vrf-`<vlan>`, EVI = VLAN, `vxlan1.<vni>`, `irb0.<vlan>`, `ethernet-1/<n>`, `lag<n>`). `T.port` returns the interface (`ethernet-1/5`, `lag20`); text and commands name the subinterface `.0` where SR Linux shows it (mac-table, interface membership).
- **Call 5: ARP suppression = proxy-ARP in the mac-vrf.** The twin's per-VNI `suppressArp` is shown as `bridge-table proxy-arp` on the mac-vrf, populated from EVPN Type-2 MAC/IP routes and answering on the host's behalf. **Unverified:** the exact path, the release that added it and its show command; the command cited at those steps is the verified `show network-instance default protocols bgp routes evpn route-type 2 summary`, with proxy-ARP named in `why` and `approx:true`. If the review finds proxy-ARP absent on the target releases, the reason text and words change (to "ARP from EVPN-learned entries is flooded; the twin's suppression switch stands for proxy-ARP"), not the walk.

## Terms mapping (NX-OS → SR Linux)

| Term key | NX-OS | SR Linux |
| --- | --- | --- |
| `noPairs`, `irOnly`, `rt5Hosts` | (unset) | `true`, `true`, the IFL functions |
| `macText` | (unset) | `colon` |
| `port` | `Eth1/5` | `ethernet-1/5`, `Po20` → `lag20` (`util.srlPort`) |
| `svi`, `sviIf`, `sviNamed` | `Vlan10`, `Vlan10 SVI` | `irb0.10`, `irb0.10 (the anycast-gw subinterface)`, `irb0.20 in mac-vrf-20` |
| `vniMap` | ` (vn-segment 10010)` | ` (bridged subinterface in mac-vrf-10, vxlan-interface vxlan1.10010 with ingress vni 10010)` |
| `gatewayMacSrc` | global anycast-gateway-mac | `anycast-gw anycast-mac on every leaf’s irb0 subinterface` |
| `unknownFlood` | NX-OS default text | "Unknown unicast is flooded like BUM traffic to the mac-vrf’s flooding list, the SR Linux default. " |
| `vtepPort(ip)` / `pointsTo(ip)` | `nve1(ip)` | `vxlan-interface (vtep <ip>)` / `points to the mac-vrf’s vxlan-interface, vtep <ip>` |
| `esiPort(es, ips)` | (unset) | `ES destination <esi> → vteps <ips>` (the "Ethernet Segment Destinations" table) |
| `esi`, `esiFact` | type-3 derived | `ESI 00:00:00:00:00:00:00:00:01:01`, `00:…:01:01 (type 0)` (SR Linux prints the configured 10 bytes in colon form) |
| `esConfig(es)` | ethernet-segment + system-mac | `ethernet-segment ES-1 with esi …, multi-homing-mode all-active and interface lag20 on both leaves, the LAG with the same lacp system-id` |
| `dfShare(es)` | per-VLAN load sharing | "SR Linux elects per EVI (each mac-vrf; here evi 10 = VLAN 10), so the members share BUM across mac-vrfs." |
| `dfTimer` | DF timer | `≈ after the ES activation timer (df-election timers activation-timer, 3 s by default)` |
| `supOn` / `supOff` / `cache` / `cacheTitle` / `supLabel` / `supFact` | ARP suppression / suppression cache | `proxy-ARP is on (bridge-table proxy-arp)` / `proxy-ARP is off` / `proxy-ARP table` / `Proxy-ARP table` / `Proxy-ARP` / `Proxy-ARP` |
| `underlay` | underlay IGP | `underlay routing in the default network-instance (eBGP in most SR Linux designs)` |
| `groupNote(vni)` | (unset) | Call 2 text |
| `lagWord`, `islWord`, `islLabel` | port-channel, peer-link | `LAG`, `pair link`, `Pair link` (fallback; `noPairs` never reaches them) |
| pair words (`pair`, `member`, `peerLink`, `dualNote` …) | vPC | Junos-style neutral fallbacks ("the lab’s shared-VTEP pair", "not an SR Linux design") |

## Commands per step (`srlCheck`, `srlExternal`)

All in the SR Linux CLI. `M` = `mac-vrf-<vlan>`, `X` = `vxlan1.<vni>`, `V` = the ip-vrf name, `BGP` = `show network-instance default protocols bgp routes evpn`. Output wording quoted in `why` is from the documentation and learn.srlinux.dev; anything not seen there is `approx:true`.

| Step | Case | Command |
| --- | --- | --- |
| `ingress` | plain / ES source | `show interface ethernet-1/1.0` / `show system network-instance ethernet-segments ES-1` |
| `gateway` | | `show interface irb0.10` (anycast-gw address; `info from state interface irb0 subinterface 10 anycast-gw` shows the anycast MAC, ≈) |
| `lookup` | bridged known (remote or local) | `show network-instance M bridge-table mac-table all` (remote: type evpn, `vxlan-interface:X vtep:<ip> vni:<vni>`) |
| | unknown unicast | the same, no entry |
| | ARP flood / unknown flood | `show tunnel-interface vxlan1 vxlan-interface X bridge-table multicast-destinations destination *` (the flooding list) |
| | proxy-ARP hit | `BGP route-type 2 summary` (the MAC/IP route the proxy-ARP entry comes from), ≈ |
| | local hit | `show network-instance M bridge-table mac-table all` |
| | aliasing, bridged | `show tunnel-interface vxlan1 vxlan-interface X bridge-table unicast-destinations destination *` (Ethernet Segment Destinations: ESI → both vteps) |
| | routed remote / aliasing routed / glean | `show network-instance V route-table ipv4-unicast prefix <ip>/32` (bgp-evpn route, next hop a VXLAN tunnel, VNI L3VNI; glean: only the irb0 subnet) |
| | routed local / gateway ARP | `show arpnd arp-entries interface irb0` |
| `stop` | unsupported / leaf down / glean | `show network-instance summary` / `show tunnel vxlan-tunnel all` / `BGP route-type 5 summary` |
| `encap` | flood / aliasing / bridged / routed | multicast-destinations / `BGP route-type 1 summary` / unicast-destinations / `show tunnel vxlan-tunnel all` (+ `BGP route-type 5 detail` for the Router MAC in `why`, ≈) |
| `transit` | spine | `show network-instance default route-table ipv4-unicast prefix <vtep>/32` |
| `decap` | bridged / routed | `show tunnel-interface vxlan1 vxlan-interface X detail` (type bridged, mac-vrf) / the same for `vxlan1.<l3vni>` (type routed, ip-vrf) |
| `egress-lookup` | flood / bridged / routed | `show network-instance M interfaces` (≈) / mac-table / `show arpnd arp-entries interface irb0` |
| `deliver` | plain / ES / ARP cases | `show interface ethernet-1/2` / `show lag lag20 lacp-state` (≈) / arpnd or `BGP route-type 2 summary` |
| `df` | | `show system network-instance ethernet-segments ES-1 detail` (Candidates, DF) |
| `local-bias` | | `BGP route-type 1 summary` (per-ES A-D route from the source VTEP) |
| `peer-link` | never reached (noPairs) | `show interface lag1` with a "lab design, not SR Linux" why |
| external `ingress` | in / out | `show network-instance V protocols bgp neighbor` / `show interface ethernet-1/1.0` |
| external `lookup` | out / in | `show network-instance V route-table ipv4-unicast prefix <route>` (+ `BGP route-type 5 summary` in why) / the host /32 |
| external `encap`, `transit`, `decap`, `egress-lookup` | | `show tunnel vxlan-tunnel all`, spine route-table, `vxlan1.<l3vni> detail`, route-table / arpnd |
| external `deliver` | out / in | `show arpnd arp-entries interface ethernet-1/49 subinterface 3001` / `show interface ethernet-1/1` |

## Unavailable presets

`vpc/vpc-dual`, `vpc/vpc-orphan`, `vpc/vpc-down`, `vpc/vpc-from`, `vpc/vpc-route`: unavailable, reason as Call 1. All 21 other presets are available on the sample.

## Leak list (forbidden in SR Linux text)

NX-OS: `/\bnve\d?\b/i, /vPC/, /\bVIP\b/, /\bPIP\b/, /NX-OS/, /anycast-gateway/, /fabric forwarding/, /l2route/, /suppression-cache/, /CFSoE/, /advertise-pip/, /show nve/, /show bgp l2vpn/, /vn-segment/`.
EOS: `/Vxlan1/` (case-sensitive; SR Linux's `vxlan1` is lower case), `/MLAG/, /ip address virtual/, /virtual-router(?!-id)/, /Ethernet\d/, /Port-Channel/, /show vxlan/, /\bEOS\b/, /Arista/`.
Junos: `/lo0\.0/, /\birb\.\d/, /xe-0\//, /\bae\d/, /show ethernet-switching/, /show route table/, /show evpn/, /vtep\.327/, /esi\.17/, /Junos/`.
AOS-CX: `/interface vxlan 1/, /active-gateway/, /\bVSX\b/, /\bISL\b/, /\b1\/1\/\d/, /show interface vxlan/, /show mac-address-table/, /AOS-CX/, /Aruba/, /loopback0/i`.
Cisco and generic: `/\bVlan\d/, /\bEth\d/, /\bPo\d/, /\bSVI\b/, /show ip route/, /show ip arp/, /show mac address-table/, /show interfaces/, /port-channel/i, /peer-link/i, /Loopback\d/`.
Plus no dotted MAC (`core/mac-format.test.js`). Exceptions, as for Junos: the Call 1 reason and the vPC card title may name vPC/MLAG; the editor intro's JSON keys (`vpcPairs`, `vpc: true`).

## Tests

- `tech/evpn/srlinux.test.js` (new): registration (`["srl","Nokia SR Linux","Nokia"]`, `dialectFor("evpn","Nokia")`, `vendorOfDialect("srl"|"nokia")`, `techsFor("Nokia")` includes evpn); parity with NX-OS step for step (`id@at`, outcome) for every available preset with a command on every step; packets equal NX-OS in colon form except presets that touch the shared VTEP (asserted: never mentions it, outer addresses are leaves' own `system0.0`) and `arp/flooded` (asserted: outer destination 10.0.0.2 "(one of 3 copies)", `transit` label "Spine", no 224/4 address anywhere); goldens below; Call 1 unavailable with reason, others available with no reason; leak test over run texts (demo and a lab without `vpcPairs`), pack texts, resolved verify lines (`ethernet-1/5`, `lag20`, no `Eth`/`Po`, colon MACs); importer tests.
- Goldens (sample): routed Web-1 → App-1 `gateway.check.cmd === "show interface irb0.10"`, `lookup.check.cmd === "show network-instance TENANT1 route-table ipv4-unicast prefix 192.168.20.21/32"`, lookup detail matches `/Type-5/` and not `/two VNIs/`, `Labels` fact `"L3VNI 50001 (Type-5 IP prefix route)"`, `egress-lookup` Next hop `"Local, irb0.20"`, `nodes.web.port === "ethernet-1/1 · VLAN 10"`, `transit.check.cmd` names `10.0.0.2/32`; bridged `lookup.check.cmd === "show network-instance mac-vrf-10 bridge-table mac-table all"`; miss flood list `"10.0.0.2, 10.0.0.3, 10.0.0.4"`; ESI aliasing `Points to === "ES destination 00:00:00:00:00:00:00:00:01:01 → vteps 10.0.0.1, 10.0.0.2"`, `app.port === "lag20 · ES-1 · VLAN 10"`; DF `check.cmd === "show system network-instance ethernet-segments ES-1 detail"`; outbound `app.port === "ethernet-1/49.3001 · VLAN 3001"`; Leaf-4 source outer source `10.0.0.4`.
- `tech/evpn/dialect.test.js`: dialect list `["nxos","eos","junos","aoscx","srl"]`, vendors `[…,"HPE Aruba","Nokia"]`; `nxos-baseline.json` untouched. `tech/evpn/aoscx.test.js`: its "last in the list" assertion becomes a `find` (no other change). `junos.test.js`, EOS tests: unchanged.
- `core/contract.test.js` and `core/mac-format.test.js` pick up the variant automatically (only the latter's header comment gains Nokia).

## README and vexpertai.md

- README: the Technologies bullet lists Nokia SR Linux; a "**Vendor: Nokia SR Linux.**" paragraph after the AOS-CX one (names, commands, Calls 1–3 in one sentence each, the importer); `?vendor=nokia`. The EVPN table stays NX-OS.
- vexpertai.md: the Vendor dialects bullet gains `srl` (vendor Nokia): `noPairs`, `irOnly`, `rt5Hosts`, `macText`; the `srlinux.test.js` parity and leak test; the importer `parseVxlanTunnels`. Its overview line names Nokia.
- `docs/TECH-PACK.md`: no new hook (dialects already documented); add `irOnly` and `rt5Hosts` to the EVPN terms list if one is there.

## Header impact (shared with the SR OS plan)

Today six vendors; Nokia is the seventh (eighth if another vendor lands first). Order follows registration: Cisco, Arista, Juniper, HPE Aruba, **Nokia**, Palo Alto, Fortinet (EVPN registers before MPLS and firewall). No registry or app code change: `vendorsOf`, `techsFor`, `dialectFor` and `vendorOfDialect` already handle a new vendor, and `fitHeader` switches to the selects when the tabs overflow. Both Nokia dialects must spell the vendor exactly `"Nokia"` and use distinct dialect IDs (`srl` here; SR OS `sros`). Browser check at 1440/1024/390: at 1440 the vendor tabs plus EVPN's tech tabs may now trigger `.squeeze`; that is the intended fallback, not a bug, but confirm the 1560/1600 px media rules still leave the row readable. Whichever Nokia branch merges second only touches README vendor lists and the `mac-format.test.js` comment.

## Non-goals

SR Linux single-active multihoming, preference-based DF election, EVPN-MPLS, asymmetric IRB, EVPN IFF / Type-2 with two labels (Call 3), proxy-ND/IPv6, MAC duplication and mobility, SR Linux's own `interface-ful` gateway variants, OSPF/IS-IS underlay specifics, gNMI/YANG paths beyond `info from state`, per-release syntax.

## Validation

`node --test` green; `nxos-baseline.json` and the EOS/Junos/AOS-CX tests unchanged apart from list assertions; SR Linux leak and parity tests; browser 1440/1024/390 with 0 console errors (Nokia tab, EVPN, ESI card, vPC card disabled with reason, importer); a Nokia SR Linux expert review (NSP/SRL DC) of every command, `approx` flag, note and Calls 1–5 before merge; owner's go.

## Open questions for the owner

1. **Multicast VNI (Call 2):** walk it as ingress replication (`irOnly`, one preset's packets differ) or keep the lab's group with a note like Junos? *Recommended: `irOnly`.*
2. **Symmetric IRB wording (Call 3):** say Type-5 host routes (EVPN IFL) on SR Linux, through a new `rt5Hosts` term with guarded branches in four sentences? *Recommended: yes; packets unchanged.*
3. **Naming rule (Call 4):** `mac-vrf-<vlan>`, EVI = VLAN, `vxlan1.<vni>`, ip-vrf named as the lab VRF with EVI = the VRF's VLAN? *Recommended: yes (EVI = VLAN keeps the DF election identical).*
4. **Proxy-ARP (Call 5):** if the expert review cannot confirm `bridge-table proxy-arp` on current releases, keep the suppression presets with adjusted words, or mark them unavailable? *Recommended: keep them, adjust the words.*
5. **Release and platform named in notes:** "SR Linux 24.x and later on 7220 IXR-D/H"? *Recommended: yes, no per-release syntax.*
6. **Importer:** `show tunnel vxlan-tunnel all` (one row per remote VTEP, no router MACs)? *Recommended: yes; the local VTEP is not listed, the help says to add it.*
7. **Vendor label and URL:** "Nokia" for both SR Linux and SR OS, `?vendor=nokia`/`srl`; no extra `srlinux` alias? *Recommended: yes.*

## Unverified (for the expert review)

- `bridge-table proxy-arp` path, release and show command (Call 5).
- `anycast-gw anycast-mac` as the leaf name for a configured gateway MAC (docs confirm `anycast-gw virtual-router-id` and the derived `00:00:5E:00:01:VRID`).
- `ipv4 arp host-route populate dynamic` and `evpn advertise dynamic` as the paths that feed the Type-5 /32 (seen in the 24.7 EVPN guide example; confirm wording).
- `show network-instance <mac-vrf> bridge-table mac-table mac <mac>`, `show lag <lag> lacp-state`, `show network-instance <mac-vrf> interfaces`, `route-type 2 … detail` filters (cited with `approx:true`).
- `df-election timers activation-timer` default 3 s.
- That SR Linux has no underlay-multicast BUM for VXLAN on any current release (docs and tutorials show only ingress replication).
- IP aliasing for routed ES hosts as Type-5 ECMP (Call 3).

Verified against Nokia documentation and learn.srlinux.dev: `system0.0` as VTEP source; `tunnel-interface vxlan1` / `vxlan-interface` with `type bridged|routed` and `ingress vni`; `bgp-evpn bgp-instance 1 evi`, RD/RT auto-derived from the EVI; `show tunnel vxlan-tunnel all`; `show tunnel-interface vxlan1 vxlan-interface … bridge-table unicast-destinations|multicast-destinations destination *` (flooding list from IMET; "Ethernet Segment Destinations" for aliasing); `show network-instance <name> bridge-table mac-table all`; ethernet-segment under `system network-instance protocols evpn ethernet-segments bgp-instance 1` with `esi`, `multi-homing-mode all-active`, `interface lag1`; `show system network-instance ethernet-segments ES-1` (Candidates, DF); default DF election modulo over the EVI (RFC 8584); local bias by source VTEP; symmetric IRB only as the RT5 IFL model; anycast-gw with `virtual-router-id`.

## Owner decisions

The owner delegated every open question on 2026-12-01 at 22:45. The recommended default is taken for each: irOnly BUM, Type-5 host-route wording, the naming rule, proxy-ARP wording fallback, "SR Linux 24.x+ on 7220 IXR" in the notes, the parseVxlanTunnels importer, label "Nokia" with ?vendor=nokia and ?vendor=srl.
