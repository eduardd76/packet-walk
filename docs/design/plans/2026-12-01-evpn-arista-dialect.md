# EVPN Arista EOS Dialect Implementation Plan

**Goal:** A vendor picker (Cisco NX-OS / Arista EOS) for the VXLAN EVPN tab: same model and packet, EOS commands and EOS terms.

**Architecture:** A pack may declare `dialects` and `forDialect(id)` returning a full pack variant (same `id`, same config and storage key). The core picks the variant at load (`?vendor=` or `localStorage`), like the technology, and the dropdown reloads the page as the technology picker does. EVPN builds both variants from one factory; the model takes `flow.dialect` and reads its words and commands from a new `tech/evpn/dialects.js`.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-evpn-arista-dialect-design.md`

## Global Constraints

- Dialect IDs `nxos` (default, label "Cisco NX-OS") and `eos` (label "Arista EOS").
- The dialect is never written into the lab config; `localStorage` key `packetwalk.<techId>.dialect`; URL param `vendor`.
- Step IDs, outcomes, nodes, links and x-ray stacks identical across dialects for every preset.
- NX-OS output byte-identical to today (existing goldens and README tables unchanged).
- EOS text never contains (case-sensitive unless noted): `nve` (case-insensitive, word), `vPC`, `anycast-gateway`, `fabric forwarding`, `l2route`, `NX-OS`, `suppression-cache`, `PIP`, `VIP`. Exception: JSON key names (`vpcPairs`, `vpc: true`) in the EOS editor intro.
- Core stays technology-neutral; no `innerHTML`; dense house style; cache bump to `v=56`; no AI markers in commits or docs.

## Review Focus

1. A stored dialect the active technology does not have (e.g. `eos` saved, then ACI opened, or a removed dialect) → falls back to the pack's first dialect, no error. Task 1.
2. Switching vendor keeps the learner's saved lab and the selected use case (same storage keys). Task 1 (browser check).
3. A learner's lab with no `vpcPairs` and one with 6 leaves render every EOS preset without leaks. Task 3 (leak test runs over the demo and a 2-leaf copy without vpcPairs).
4. North-south (border leaf) traces in EOS: `externalCheck` and its prose are covered. Task 2/3 (leak test includes `ext` presets).
5. EOS importer given NX-OS `show nve peers` output (or garbage) → a clear error, nothing added. Task 4.

---

### Task 1: Core dialect hook and picker

**Files:** `core/registry.js`, `core/app.js`, `index.html`, `core/style.css`, `core/registry.test.js` (create if absent, else extend), `core/contract.test.js`.

**Interfaces:**
- Produces: pack fields `dialects: [[id,label],…]`, `forDialect(id) → pack`; `PacketWalk.tech(id, dialect?)` returns `forDialect(dialect)` when the pack has dialects (unknown/absent dialect → first dialect), else the pack; `PacketWalk.dialects(id) → [[id,label]]|[]`.

- [ ] Tests first (`core/registry.test.js`): a fake pack with two dialects: `tech("x","b").variant==="b"`; `tech("x","zz").variant==="a"`; `tech("x").variant==="a"`; a pack without dialects returns itself for any dialect. Run `node --test core/registry.test.js`: FAIL.
- [ ] Implement in `registry.js`; PASS.
- [ ] `contract.test.js`: run every preset of every dialect variant (loop `PacketWalk.dialects(id)`), not only the default.
- [ ] `app.js`: read `?vendor=` then `localStorage packetwalk.<id>.dialect`; `tech=PacketWalk.tech(id,dialect)`; a `<select id="vendor">` in `#tech-picker` (label "Vendor"), hidden when the pack has fewer than 2 dialects; change → save and reload with `?tech=<id>&vendor=<d>` (same mechanism as the technology picker). Style it like `#tech` select; check the header at 1366/1200/1080/390.
- [ ] `node --test` green; commit "Core: vendor dialects for a technology pack".

### Task 2: EVPN dialect module and commands

**Files:** `tech/evpn/dialects.js` (create), `tech/evpn/model.js`, `tech/evpn/dialect.test.js` (create), `index.html` (script tag before `model.js`).

**Interfaces:**
- Produces: `EvpnDialects = {nxos:{id,label,terms,check(step,ctx),externalCheck(step,ctx)}, eos:{…}}`; `EvpnLab.trace(cfg,index,flow)` honours `flow.dialect` (default `nxos`) and sets `run.dialect`.
- `terms` keys (both dialects; NX-OS values reproduce today's words exactly): `pair` ("vPC"/"MLAG"), `peerLink`, `vtepIf` ("nve1"/"Vxlan1"), `gateway` (the anycast-gateway phrase / "ip address virtual"), `gatewayMac`, `sharedVtep` (VIP / "shared logical VTEP (Loopback1)"), `ownVtep` (PIP / "the member's own Loopback0" or as the expert rules), `orphan`, `os` ("NX-OS"/"EOS").

- [ ] First, capture the NX-OS baseline (see Task 3's baseline step) so both tasks are checked against it.
- [ ] Move today's `checkFor` and `externalCheck` bodies unchanged into `dialects.nxos.check`/`externalCheck`; model calls `D.check`. `node --test tech/evpn`: still green (proves no NX-OS change).
- [ ] Tests first (`dialect.test.js`): for every EVPN preset (via `resolveFlow`) with `dialect:"eos"`: same step IDs and outcome as nxos; every step has `check.cmd`; no forbidden token (Global Constraints) in any `check.cmd`/`check.why`. FAIL.
- [ ] Write `dialects.eos.check`/`externalCheck`, one case per step ID, mirroring the NX-OS branches: `show vxlan vni`, `show vxlan vtep`, `show vxlan address-table`, `show vxlan flood vtep vlan <n>`, `show interfaces vxlan 1`, `show bgp evpn route-type mac-ip <ip>` / `imet` / `ip-prefix`, `show ip virtual-router`, `show running-config interfaces vlan <n>`, `show mac address-table address <mac>`, `show arp vrf <vrf> <ip>`, `show ip route vrf <vrf> <ip>`, `show ip route <vtep>`, `show ip mroute <group>`, `show mlag`, `show mlag interfaces`, `show interfaces <port> counters`, `show bgp vrf <vrf> summary` (or the EOS form the expert confirms). Mark `approx:true` wherever the EOS output wording is from memory.
- [ ] PASS; commit "EVPN: dialect module, Arista EOS commands".

### Task 3: Words in steps and facts

**Files:** `tech/evpn/model.js`, `tech/evpn/dialect.test.js`.

- [ ] Extend the leak test to every step's `label`, `title`, `detail`, each fact key and value, `run.stopText`, `run.deliverText`, node labels/ports and link labels; run it over the demo and over a 2-leaf copy without `vpcPairs`, all presets including `ext`. FAIL.
- [ ] Replace the NX-OS words in model prose with `D.terms` (e.g. `vpcPort` "(vPC)" → `"("+T.pair+")"`, the peer-link label, NVE/anycast-gateway/PIP/VIP sentences). Where EOS differs in structure (MLAG shared logical VTEP on Loopback1, virtual-router MAC), write the EOS sentence in `dialects.eos.terms` as a small function of the values it needs, not by string replace.
- [ ] Before editing prose, capture every preset's NX-OS run with `node -e` into `tech/evpn/nxos-baseline.json`; the test asserts today's NX-OS runs deep-equal it (the file is deleted in Task 5).
- [ ] PASS; commit "EVPN: dialect words in steps and facts".

### Task 4: Pack texts, use cases, importer

**Files:** `tech/evpn/pack.js` (factory `make(dialect)` + `dialects` + `forDialect`), `tech/evpn/packs.js` (`EvpnPacks.forDialect(d)`: verify lists, summaries, titles, preset labels and schema labels per dialect; same pack and preset IDs), `tech/evpn/topology.js` (`parseVxlanVtep` for EOS `show vxlan vtep`), `tech/evpn/topology.test.js`, `tech/evpn/dialect.test.js`.

- [ ] Tests first: EOS variant's `ui.notes`, `tagline`, `mapperIntro`, `failable` labels, `endpoints()` labels, every use case's `summary`/`title`/`verify`/preset `label`, schema field labels: no forbidden token (editor intro exempt for JSON keys). `parseVxlanVtep` on a sample EOS output adds the VTEPs; on NX-OS `show nve peers` output or garbage throws "No VTEPs found" style error. FAIL.
- [ ] Implement; EOS notes state the modelled defaults the expert confirmed (Task 5) and the not-modelled list (EVPN A-A multihoming/ESI, `mlag-system-id` router MAC, CloudVision); importers: NX-OS variant keeps `show nve peers`, EOS variant offers `show vxlan vtep`.
- [ ] PASS, full `node --test` green; commit "EVPN: Arista EOS texts, use cases and importer".

### Task 5: Docs, browser, expert review

**Files:** `README.md` (EVPN section: vendor picker, EOS example commands), `vexpertai.md` (dialect contract bullet), `docs/TECH-PACK.md` (`dialects`/`forDialect`), `index.html` (`v=56`), delete `tech/evpn/nxos-baseline.json`.

- [ ] Docs; cache bump; browser at 1366/1024/390: picker visible only on EVPN, switch keeps lab and use case, every EOS preset plays, 0 console errors, no page overflow.
- [ ] Arista EOS / DC expert review (commands exist, defaults: ARP suppression, MLAG shared VTEP and router MAC, unknown-unicast flooding, glean source); fix; UI/UX look at the header.
- [ ] `node --test` green; commit "EVPN: Arista docs and review fixes"; owner's go before merge.
