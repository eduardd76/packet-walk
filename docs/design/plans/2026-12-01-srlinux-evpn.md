# Nokia SR Linux EVPN Implementation Plan

**Goal:** A fifth VXLAN EVPN dialect, `srl` ("Nokia SR Linux", vendor "Nokia"): the same walks in SR Linux words (network-instances, `system0.0`, `irb0.<n>`, `vxlan1.<vni>`, `ethernet-1/<n>`, `lag<n>`) and commands, with the vPC presets unavailable, BUM by ingress replication only and symmetric IRB as Type-5 host routes.

**Architecture:** One more entry in `tech/evpn/dialects.js` (`SRL` terms, `srlCheck`, `srlExternal`, `util.srlPort`), two new guarded terms in `model.js` (`irOnly`, `rt5Hosts`; `noPairs` reused), an `srl` override block and a generalised `noPairs` path in `packs.js`, a fifth variant in `pack.js`, and `parseVxlanTunnels` in `topology.js`. No core change.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-srlinux-evpn-design.md`

## Global Constraints

- Dialect ID `srl`, label "Nokia SR Linux", vendor exactly "Nokia" (the SR OS plan uses the same string, dialect `sros`). Order `nxos, eos, junos, aoscx, srl`.
- Outputs that must not change: `tech/evpn/nxos-baseline.json`, every assertion in `junos.test.js`, the EOS tests in `dialect.test.js`, `aoscx.test.js` (except its "last in the list" line), the README EVPN table, every other pack's baseline.
- Step IDs, `at` and outcomes equal NX-OS for every available `srl` preset. Packets equal NX-OS in colon form except (a) presets whose NX-OS run contains the pair's shared VTEP `10.0.0.34` (`noPairs`) and (b) `arp/flooded` (`irOnly`). Each exception is asserted, not skipped.
- Every `srl` step has `check = {on, cmd, why, approx}`; `approx:true` wherever the spec's "Unverified" list applies.
- SR Linux text never matches the spec's leak list (`FORBIDDEN_SRL`); MACs in colon form (`macText`).
- Names derived only by the Call 4 rule: `mac-vrf-<vlan>`, `evi <vlan>`, `vxlan1.<vni>`, `irb0.<vlan>`, ip-vrf = `vrf.name` with `evi <vrf.vlan>`.
- No `innerHTML`; dense house style; no AI markers in code, docs or commits; cache bump by the integrator (Task 7).

## Review Focus

1. `irOnly` and `rt5Hosts` are inert for NX-OS/EOS/Junos/AOS-CX: `nxos-baseline.json` passes after Tasks 2 and 3 without regeneration. Tasks 2–3.
2. Call 1: vPC presets unavailable with the exact reason, pair members on their own `system0.0`, no `10.0.0.34` anywhere in an `srl` run. Task 4.
3. Call 2: no multicast outer address in any `srl` packet; flood list `10.0.0.2, 10.0.0.3, 10.0.0.4` from Leaf-1. Task 2.
4. Call 3: no "two VNIs"/"two labels" sentence in `srl` routed text; Type-5 named instead. Task 3.
5. Every command against the spec table; `approx` honest. Task 5 (and the expert review in Task 7).

---

### Task 1: Register the dialect (skeleton)

**Files:** `tech/evpn/dialects.js`, `tech/evpn/pack.js`, `tech/evpn/packs.js`, `tech/evpn/srlinux.test.js` (new), `tech/evpn/dialect.test.js`, `tech/evpn/aoscx.test.js`.

**Interfaces (produced):**
- `EvpnDialects.util.srlPort(p)`: `Eth1/5`/`Ethernet1/5` → `ethernet-1/5`, `Eth1/49.3001` → `ethernet-1/49.3001`, `Po20` → `lag20`, anything else unchanged. Regex like `cxPort`: `p.replace(/^Eth(?:ernet)?1\/(\d+)/i,"ethernet-1/$1").replace(/^Po(?:rt-?channel)?(\d+)/i,"lag$1")`.
- `EvpnDialects.util.srlNames = {macvrf:(vni)=>"mac-vrf-"+vni.vlan, vxif:(vni)=>"vxlan1."+vni, irb:(vlan)=>"irb0."+vlan, sub:(port)=>srlPort(port)+".0"}`.
- `EvpnDialects.srl = {id:"srl", label:"Nokia SR Linux", terms:SRL, check:srlCheck, externalCheck:srlExternal}`; for this task `SRL = {...JUNOS-style neutral pair words, noPairs:true, macText:colon, port:srlPort, svi, sviIf, sviNamed}` and `srlCheck`/`srlExternal` return `{on, cmd:"show version", why:"placeholder", approx:true}` (replaced in Task 5).
- `pack.js`: `dialects` gains `["srl","Nokia SR Linux","Nokia"]`; `variants.srl=make("srl")`; helper `srl=(d)=>d==="srl"`.
- `packs.js`: `kits.srl=kit("srl")` with `srlSchemaLabels` and an empty `srl` override object for now.

- [ ] Tests first (`srlinux.test.js`): `test("the EVPN pack offers Nokia SR Linux, vendor Nokia")`: `PacketWalk.dialects("evpn").find(([d])=>d==="srl")` deep-equals `["srl","Nokia SR Linux","Nokia"]`; `PacketWalk.dialectFor("evpn","Nokia")==="srl"`; `PacketWalk.vendorOfDialect("srl")==="Nokia"` and `("nokia")==="Nokia"`; `PacketWalk.techsFor("Nokia").some((t)=>t.id==="evpn")`; `PacketWalk.tech("evpn","srl").trace(demo,index,{source:"web1",destination:"web2"}).dialect==="srl"`. `test("srlPort names SR Linux interfaces")`: the four mappings above plus `srlPort(undefined)===undefined`.
- [ ] `dialect.test.js`: the list assertion becomes `["nxos","eos","junos","aoscx","srl"]` and vendors `["Cisco","Arista","Juniper","HPE Aruba","Nokia"]`; test name updated. `aoscx.test.js`: `PacketWalk.dialects("evpn").at(-1)` → `.find(([d])=>d==="aoscx")`, test name drops "last in the list".
- [ ] Implement; `node --test` green (contract test walks the new variant; the mac-format test passes because `macText` colons everything). Commit "VXLAN EVPN: register the Nokia SR Linux dialect".

### Task 2: Guarded term `irOnly` (Call 2)

**Files:** `tech/evpn/model.js`, `tech/evpn/dialects.js` (`SRL.irOnly=true`, `SRL.groupNote`), `tech/evpn/srlinux.test.js`.

**Change:** in `trace`, `const irOf=(vni)=>Boolean(T.irOnly)||vni.replication==="ingress";` then `const ir=irOf(src.vni)`; `replicate(vni)` branches on `irOf(vni)` and, when `T.irOnly&&vni.replication!=="ingress"`, appends `T.groupNote(vni)` after the ingress-replication sentence; the glean sentence uses `irOf(dstVni)` instead of `dstVni.replication==="ingress"`; the "by that VNI’s replication" sentence in the decap/egress prose likewise. `packetsFor` already reads `c.ir`. `SRL.groupNote=(vni)=>" The lab’s group "+vni.replication+" is not used: SR Linux has no underlay multicast for VXLAN BUM and replicates at the ingress VTEP."`.

- [ ] Tests first: `test("Call 2: SR Linux floods by ingress replication, never to a group")`: `const r=M.trace(demo,index,{source:"app2",destination:"app1",traffic:"arp",dialect:"srl"})`; `fact(step(r,"lookup"),"Replication")==="Ingress (head-end)"`; `fact(step(r,"lookup"),"Fabric copies")==="10.0.0.2, 10.0.0.3, 10.0.0.4"`; `fact(step(r,"encap"),"Outer destination")==="10.0.0.2 (one of 3 copies)"`; `step(r,"transit").label==="Spine"`; `step(r,"lookup").detail` matches `/239\.1\.1\.20 is not used/`; no packet field anywhere matches `/^2(2[4-9]|3\d)\./`; step `id@at` equal to NX-OS. `test("irOnly is inert without the term")`: NX-OS `arp/flooded` still has `transit` label "Replicate" and outer destination `239.1.1.20` (also covered by the baseline).
- [ ] Implement; `nxos-baseline.json` passes unchanged; `junos.test.js` and `aoscx.test.js` pass unchanged. Commit "VXLAN EVPN: irOnly term (ingress replication only)".

### Task 3: Guarded term `rt5Hosts` (Call 3)

**Files:** `tech/evpn/model.js`, `tech/evpn/dialects.js`, `tech/evpn/srlinux.test.js`.

**Interface:** `T.rt5Hosts` is either unset or an object of text functions; each call site keeps today's NX-OS string when it is unset:
- `routed(owner, ingress, vrf, dstVni, rmacOwner)` → replaces the sentence from "finds a /32 host route from …’s Type-2 MAC/IP route" to "…by its route-target." in the remote routed lookup.
- `aliasRouted(learner, peer, ingress, vrf, dstVni, vteps)` → replaces the Type-2/two-labels sentence in the aliasing routed lookup (the IP-aliasing sentence becomes "both ES leaves hold the ARP entry (synchronised through the ES’s Type-2 MAC/IP routes) and each advertises the /32 as a Type-5 route: ECMP over vteps", ≈).
- `labels(dstVni, vrf)` → value of the `Labels` fact (SR Linux: `"L3VNI "+vrf.l3vni+" (Type-5 IP prefix route)"`).
- `advertised` → the noun used in glean, silent and stop prose ("a Type-2 MAC/IP route" → "a Type-5 host route (from its ARP entry on the irb0 subinterface)").
- `inbound(compute, ep, vrf)` → the border's inbound /32 sentence and its `EVPN route` fact (`"Type-5 IP prefix (/32 host route)"`).
SR Linux values cite `ipv4 arp host-route populate dynamic` once (in `routed`) and the EVPN Router's MAC extended community for the router MAC.

- [ ] Tests first: `test("Call 3: routed lookups name Type-5 host routes, not two-label Type-2 routes")`: for `routing/route`, `routing/return`, `routing/alternate`, `silent/after`, `border/inbound` and `esi`-routed (`source:"app1",destination:"web6",dstPort:8080`) in `srl`: no `title|detail|fact` matches `/two VNIs|two labels|its two labels/`; the routed `lookup.detail` matches `/Type-5/`; `fact(step(route,"lookup"),"Labels")==="L3VNI 50001 (Type-5 IP prefix route)"`; packets equal NX-OS in colon form. `test("NX-OS keeps the Type-2 symmetric IRB wording")`: NX-OS `routing/route` lookup detail still matches `/That route carries two VNIs/`.
- [ ] Implement; baseline unchanged; commit "VXLAN EVPN: rt5Hosts term (symmetric IRB as Type-5 host routes)".

### Task 4: SR Linux words and the vPC presets (Call 1)

**Files:** `tech/evpn/dialects.js` (full `SRL` terms per the spec table), `tech/evpn/packs.js`, `tech/evpn/pack.js`, `tech/evpn/srlinux.test.js`.

**packs.js:** generalise the Junos-only path: `const noPairs=new Set(["junos","srl"])`; `dAvailable` and `unavailableReason` apply to both, with `SRL_REASON` = the spec's Call 1 text; `typeLabels.vpcPairs` "Shared-VTEP pair (not used on SR Linux)"; `srlSchemaLabels` (`endpoints.port` "Interface (Eth1/5 or Po20; shown as ethernet-1/5, lag20)", `vnis.gateway` "Anycast gateway / prefix (irb0.<VLAN>, anycast-gw)", `leaves.vtep` "VTEP address (system0.0)", `externals.port` "Interface (Eth1/49 is shown as ethernet-1/49)", `externals.vlan` "Subinterface / VLAN ID", `vpcPairs.vip` "Shared VTEP (not used on SR Linux)", `ethernetSegments.port` "LAG (Po20 is shown as lag20)"); `portOf` = `util.srlPort`, `colonMacs` true. The `srl` override block: `bridging`, `routing`, `arp`, `silent`, `border` verify lines in SR Linux commands; `vpc:{title:"vPC / MLAG (not used on SR Linux)", summary, labels, verify:["show system network-instance ethernet-segments  (see the ESI card: EVPN multihoming is how SR Linux dual-homes a host)"]}`; `esi:{title:"EVPN multihoming (ethernet-segment)", summary, verify}` with `show system network-instance ethernet-segments {ethernetSegments.es1.name} detail`, `show network-instance default protocols bgp routes evpn route-type 1 summary`, `… route-type 4 summary`, `show tunnel-interface vxlan1 vxlan-interface vxlan1.{vnis.v10.vni} bridge-table unicast-destinations destination *`, `show lag {ethernetSegments.es1.port} lacp-state`.
**pack.js:** `SRL_NOTES` (model summary in SR Linux words; ingress replication only; Call 3; ESI and DF per EVI; proxy-ARP with ≈; "SR Linux 24.x and later on 7220 IXR-D/H"); `leafFields` label "VTEP (system0.0)"; `endpoints` and `failable` treat `srl` like `junos` (no pair suffix); `editorIntro` for `srl`; `links` `["SR Linux EVPN guide","https://documentation.nokia.com/srlinux/"]` and `["learn.srlinux.dev EVPN tutorial","https://learn.srlinux.dev/tutorials/l2evpn/intro/"]`; importer wired in Task 6.

- [ ] Tests first: `test("Call 1: the vPC presets are unavailable on SR Linux with the reason; the hosts stay in the lab")` (mirror of the Junos test with `SRL_REASON` and title "vPC / MLAG (not used on SR Linux)"; every non-vPC preset available with no reason; NX-OS/EOS/AOS-CX keep vPC available). `test("SR Linux: pair members are ordinary leaves on their own system0.0")`: `esi-alias` encap `Outer source==="10.0.0.4"`; miss flood list `"10.0.0.2, 10.0.0.3, 10.0.0.4"`; `web1→web4` delivers at `leaf3`; no `peer` link; no `10.0.0.34` in any available run. `test("SR Linux words")`: routed `gateway.detail` matches `/irb0\.10/` and `/anycast-gw/`; `egress-lookup` Next hop `"Local, irb0.20"`; `nodes.web.port==="ethernet-1/1 · VLAN 10"`; ingress detail matches `/mac-vrf-10/` and `/vxlan1\.10010/`; ESI `app.port==="lag20 · ES-1 · VLAN 10"`, aliasing `Points to==="ES destination 00:00:00:00:00:00:00:00:01:01 → vteps 10.0.0.1, 10.0.0.2"`, deliver detail matches `/multi-homing-mode all-active/`; DF check `why` or detail matches `/per EVI/`; outbound `app.port==="ethernet-1/49.3001 · VLAN 3001"`; NX-OS and EOS keep `Vlan20`.
- [ ] Implement; commit "VXLAN EVPN: SR Linux words, vPC unavailable".

### Task 5: Commands at every step

**Files:** `tech/evpn/dialects.js` (`srlCheck(s,c)`, `srlExternal(s,c)`, signature and `ck` helper as `junosCheck`), `tech/evpn/srlinux.test.js`.

- [ ] Tests first: `test("every available SR Linux preset equals NX-OS step for step, with a command on every step")` (the Junos parity test with `srl`, the `SHARED` exception and the `arp/flooded` exception, and `assert.ok(touched>=3)`). `test("SR Linux commands")`, one assertion per spec row on the sample: bridged `lookup.check.cmd==="show network-instance mac-vrf-10 bridge-table mac-table all"`; miss `lookup.check.cmd==="show tunnel-interface vxlan1 vxlan-interface vxlan1.10010 bridge-table multicast-destinations destination *"`; aliasing bridged uses `… unicast-destinations destination *` and `why` matches `/Ethernet Segment Destinations/`; routed `lookup.check.cmd==="show network-instance TENANT1 route-table ipv4-unicast prefix 192.168.20.21/32"`; `gateway.check.cmd==="show interface irb0.10"`; `transit.check.cmd==="show network-instance default route-table ipv4-unicast prefix 10.0.0.2/32"`; routed `decap.check.cmd==="show tunnel-interface vxlan1 vxlan-interface vxlan1.50001 detail"`; DF `"show system network-instance ethernet-segments ES-1 detail"`; local bias `"show network-instance default protocols bgp routes evpn route-type 1 summary"`; suppressed `lookup.check.approx===true` and `why` matches `/proxy-ARP/`; inbound `ingress.check.cmd==="show network-instance TENANT1 protocols bgp neighbor"`; outbound `deliver.check.cmd==="show arpnd arp-entries interface ethernet-1/49 subinterface 3001"`; every `cmd` starts with `show ` or `info `.
- [ ] Implement every case NX-OS has (`ingress, gateway, lookup, stop, encap, transit, decap, egress-lookup, deliver, df, local-bias, peer-link`; external `ingress, gateway, lookup, encap, transit, decap, egress-lookup, deliver, stop`). Commit "VXLAN EVPN: SR Linux commands".

### Task 6: Importer `show tunnel vxlan-tunnel all`

**Files:** `tech/evpn/topology.js`, `tech/evpn/pack.js`, `tech/evpn/srlinux.test.js`.

**Interface:** `EvpnTopology.parseVxlanTunnels(text, cfg)` → `{leaves, spines, links, notes}` via `addPeers`. Errors: empty → "Paste the output of show tunnel vxlan-tunnel all first."; > 512 KB → "Paste under 512 KB of switch output."; no `VTEP Address` header and no "VXLAN tunnels" summary line → "No VXLAN tunnel table found. Paste the output of show tunnel vxlan-tunnel all (SR Linux)."; no rows → "No VTEPs found. Paste rows like \"| 10.0.0.2 | 160078821962 | …\"". Row regex `/^\s*\|\s*(\d{1,3}(?:\.\d{1,3}){3})\s*\|/` (bordered rows only, so NX-OS, EOS, Junos and AOS-CX output is rejected). Notes: "The leaf you ran the command on is not listed: add it if it is missing. Spines are not in this output." and the router-MAC note (take it from `show network-instance default protocols bgp routes evpn route-type 5 detail`, Router MAC). Variant importer `{id:"srl-tunnels", label:"SR Linux: show tunnel vxlan-tunnel all", parse, help, placeholder}` with a bordered placeholder table.

- [ ] Tests first: sample output with three rows (10.0.0.2, 10.0.0.3, 10.0.0.4) on the 2-leaf `base` → leaves `leaf1..leaf4` with those VTEPs, 8 links, note `/3 peers: 2 new leaves/`, `C.validate` passes; a row with `10.0.0.34` on the demo is never a leaf and the note names the shared VTEP; NX-OS, EOS, Junos, AOS-CX output, `"hello world"` and `""` throw `/VXLAN tunnel|Paste/`; > 512 KB throws `/512 KB/`; `PacketWalk.tech("evpn","srl").ui.topology.importers` has one entry whose placeholder parses.
- [ ] Implement; commit "VXLAN EVPN: SR Linux tunnel importer".

### Task 7: Leak test, docs, integrate, review, ship

**Files:** `tech/evpn/srlinux.test.js`, `core/mac-format.test.js` (header comment: Nokia prints colon MACs), `README.md`, `vexpertai.md`, `docs/TECH-PACK.md` (only if it lists EVPN terms), `index.html`.

- [ ] Tests first: `FORBIDDEN_SRL` (spec leak list) over `texts(run)` for every available preset on the demo and on the demo without `vpcPairs`; over `ui.tagline`, `mapperIntro`, `failable`, `notes`, endpoint and failable labels, leaf field labels, importer label/help/placeholder, `typeLabels`, schema labels, every use case's title (except `vpc`), summary, group, resolved verify lines and preset labels; `editorIntro` with `vpcPairs|vpc: true` removed. Resolved verify lines contain no `\bEth\d|\bPo\d|` dotted MAC and include `ethernet-1/` and `lag20`.
- [ ] README: Technologies bullet names Nokia SR Linux; "**Vendor: Nokia SR Linux.**" paragraph after the AOS-CX one; the Tests paragraph names `srlinux.test.js`. vexpertai.md: overview names Nokia; the Vendor dialects bullet gains the `srl` sentence (`noPairs`, `irOnly`, `rt5Hosts`, `macText`, `parseVxlanTunnels`, `srlinux.test.js`).
- [ ] Cache bump: every `?v=77` in `index.html` → `?v=78` (or the next free number if the SR OS branch merged first: take its number + 1).
- [ ] `node --test` green; baselines untouched (`git diff --stat` shows no `*-baseline.json`).
- [ ] Browser 1440/1024/390, 0 console errors: `?vendor=nokia` opens EVPN in SR Linux; the vendor row shows Nokia between HPE Aruba and Palo Alto (or the selects under `.squeeze`); vPC card presets disabled with the reason; ESI card walks; the importer dialog; the x-ray of `arp/flooded` shows a unicast outer destination.
- [ ] Nokia SR Linux expert review of every command, `approx` flag, note and Calls 1–5 (spec "Unverified" list); fixes. Owner's go; merge `evpn-srl` into `vendors-3`, then to main and push.
