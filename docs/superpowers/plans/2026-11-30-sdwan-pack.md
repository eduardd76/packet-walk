# Cisco SD-WAN pack (scope A) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add `tech/sdwan/`, a Packet Walk technology pack that walks one packet across a Cisco Catalyst SD-WAN overlay (service VPN lookup, OMP route → TLOC, data policy, tunnel choice by color/restrict/preference, IPsec, decap, deliver) with an IOS XE SD-WAN command per step.

**Architecture:** Same shape as `tech/evpn/`: `config.js` (demo + validate), `model.js` (pure `trace` + `checkFor`), `packs.js` (use cases via `Core.useCaseKit`), `pack.js` (`registerTech`). Edges are laid out as leaves and transports as spines with `PacketWalk.layout.fabric`. One technology-neutral scene addition: links styled `{kind:"control"}` drawn dashed and dim.

**Tech Stack:** Vanilla JS (classic scripts, globals, `module.exports` tail), Node's built-in test runner (`node --test`), no dependencies.

**Spec:** `docs/superpowers/specs/2026-11-30-sdwan-pack-design.md` (read it first; its sample config is the demo verbatim).

## Global Constraints

- No npm, no build step, no external calls; every file ends with `if (typeof module!=="undefined") module.exports=...`.
- DOM only via `createElement`/`textContent`/`replaceChildren`, never `innerHTML`.
- Dense style matching `tech/evpn/*` (`"use strict"`, IIFE, short names).
- `core/app.js` must not reference SD-WAN; no `ui.topology` hook (Switches button stays hidden).
- Commands are IOS XE SD-WAN (cEdge) syntax; `approx:true` where output wording varies by release.
- Bump every `?v=33` in `index.html` to `?v=34`.
- Pack id `sdwan`, name `Cisco SD-WAN`, title `Cisco SD-WAN Overlay`, viewLabel `SD-WAN OVERLAY`.
- `node --test` must stay green (178 existing tests + new ones).

## Review Focus

1. A learner maps `dc-corp` to their own prefix: "Deny SSH" must still drop (policy matches lans, not literals) — test in Task 3.
2. Overlapping prefixes across VPNs: lookup in VPN 20 for an IP that exists only in VPN 10 must stop with "no route in VPN 20", never deliver to the VPN-10 host — test in Task 2.
3. Both transports down (or the destination edge down): a clear `unreachable` stop, not a crash on `undefined` — test in Task 4.
4. Unicast step to an edge that is not in focus must never land on a compact node (more than 4 edges) — test in Task 2 with a 6-edge config.
5. ICMP flows (no ports) against a policy sequence that matches `dstPort` must not match — test in Task 3.

---

### Task 1: Config and validation

**Files:**
- Create: `tech/sdwan/config.js`
- Test: `tech/sdwan/config.test.js`

**Interfaces:**
- Produces: global `SdwanConfig = {demo, validate}`. `validate(cfg)` throws `Error(readable message)` or returns `index` with Maps keyed by id: `edges, transports, controllers, vpns, lans, endpoints, tlocs`, plus `tlocsOf: Map<edgeId, tloc[]>` and `lansOf: Map<vpnId, lan[]>`.

- [ ] **Step 1: Write failing tests** in `config.test.js`:
  - `the demo validates` → `validate(demo)` returns index with `index.edges.size===4`, `index.tlocsOf.get("br2").length===1`.
  - `overlapping prefixes are allowed across VPNs but not inside one` → clone demo, add lan `{id:"x",edge:"br2",vpn:"pos",prefix:"10.100.10.0/24",interface:"Gi0/0/4"}` validates; with `vpn:"corp"` throws `/overlap/`.
  - `rejects duplicate system IPs, a second TLOC on the same transport, an edge without TLOCs, VPN 0 or 512, an endpoint outside its lan, a policy site that is not an edge, a policy lan that does not exist` → one `assert.throws` per case, regex on a distinctive word of each message.
- [ ] **Step 2: Run** `node --test tech/sdwan/config.test.js` → FAIL (module not found).
- [ ] **Step 3: Implement `config.js`.** Demo = the spec's sample verbatim (tlocs with ids and `preference`, dataPolicy with `sites` and `match.dstLan`). Validation rules exactly as the spec's Validation paragraph; reuse `Core.net.parsePrefix/inPrefix/ipNumber`. Sequence `match` keys allowed: `srcLan, dstLan, protocol ("TCP"|"UDP"|"ICMP"|"any"), dstPort (1–65535)`; `action` `"accept"|"drop"`; `defaultAction` same.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `git add tech/sdwan/config.* && git commit -m "SD-WAN pack: sample overlay and validation"`

### Task 2: Trace — lookup, segmentation, same-site, site-to-site skeleton

**Files:**
- Create: `tech/sdwan/model.js`
- Test: `tech/sdwan/trace.test.js`

**Interfaces:**
- Consumes: `SdwanConfig.validate` index.
- Produces: global `SdwanLab = {trace(cfg,index,flow), routeLookup(cfg,index,edgeId,vpnId,ip), decide(cfg,edgeId,vpnId,srcIp,dstIp,flow), tunnels(cfg,index,srcEdge,dstEdge,down), checkFor(step,ctx)}`.
  - `routeLookup` → `{lan, local:boolean}` (longest prefix over `index.lansOf.get(vpnId)`) or `null`.
  - Run per TECH-PACK.md; nodes: edge ids, transport ids (`type:"Transport"`, label `"MPLS · mpls"`), `vsmart1` (`type:"Controller"`), `web`, `app` (`port:"Gi0/0/2 · VPN 10"`). Links: every TLOC `[edge, transport]`; `[edge,"vsmart1",{kind:"control"}]` for each open edge.
  - Step IDs: `ingress, lookup, policy, encap, transit, decap, egress-lookup, deliver, stop`.
  - Fact keys (tests pin these): lookup `"VPN"`, `"Route"`, `"Learned via"` (`"OMP"`|`"Connected"`), `"Next hops"`; policy `"Data policy"`, `"Matched"`, `"Action"`; encap `"Tunnel"` (`"mpls → mpls"`), `"Outer source"`, `"Outer destination"`, `"BFD session"`, `"Qualifying tunnels"`; decap `"VPN label"`; egress-lookup `"Interface"`.
  - Placement: `Core.layout.fabric(edgeIds, transportIds, focus)`; `vsmart1` xyz = above the transports' centre and behind (`[0, maxSpineY+1.2, minSpineZ-1.5]`, builder tunes).

- [ ] **Step 1: Write failing tests** (`trace(flow)` helper defaults `{protocol:"TCP",dstPort:443}` like EVPN's):
  - `site to site: PC-1 → App-1 is delivered over the overlay` → outcome `deliver`; step ids in order `["ingress","lookup","policy","encap","transit","decap","egress-lookup","deliver"]`; `fact(lookup,"Learned via")==="OMP"`; `fact(lookup,"Route")==="10.100.10.0/24"`; `run.nodes.vsmart1.type==="Controller"`; no step `at==="vsmart1"`.
  - `same site never enters the overlay and has no policy step` → PC-1 → PC-2: ids `["ingress","lookup","deliver"]`, `Learned via` `"Connected"`, `run.local===true`.
  - `segmentation: VPN 20 has no route to a VPN 10 host` → POS-1 → App-1: outcome `unreachable`, last step `stop` at `br1`, its detail includes `"no route in VPN 20 for 10.100.10.10"`.
  - `VPN 20 traffic is delivered inside VPN 20` → POS-1 → Pay-1: `deliver`, `fact(lookup,"VPN")==="20 (POS)"`.
  - `with six edges, every step is on an open node` → add `br4`,`br5` (each one inet TLOC, one corp lan + endpoint); trace PC-1 → App-1; `run.steps.every(s=>!run.nodes[s.at].compact)`.
- [ ] **Step 2: Run** `node --test tech/sdwan/trace.test.js` → FAIL.
- [ ] **Step 3: Implement** `trace` and `routeLookup` with the spec's decision order (route → same edge → policy → tunnel → steps). For this task `decide` may return `{applies:false,permits:true}` and `tunnels` may return the first same-color pair; Tasks 3–4 replace them. `app` node for a lookup that matches a lan with no endpoint at that IP: label `"<ip> (no host)"`.
- [ ] **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `git commit -m "SD-WAN pack: trace through service VPN lookup and the overlay"`

### Task 3: Centralized data policy

**Files:** Modify `tech/sdwan/model.js` (`decide`); Test `tech/sdwan/trace.test.js`.

**Interfaces:** `decide(cfg,edgeId,vpnId,srcIp,dstIp,flow)` → `{applies, permits, seq?, text}`; site-list + VPN-list gate; first matching sequence; else `defaultAction`. `srcLan`/`dstLan` match the lan's prefix; `protocol:"any"` matches all; `dstPort` never matches ICMP.

- [ ] **Step 1: Failing tests:**
  - `SSH from a branch to the DC is dropped by sequence 10` → PC-1 → App-1 dstPort 22: outcome `deny`, last step `policy`, `fact(policy,"Matched")==="seq 10 · block-ssh-to-dc"`, `fact(policy,"Action")==="drop"`.
  - `HTTPS from a branch falls through to the default action` → dstPort 443: `Matched` `"No sequence → default action"`, `Action` `"accept"`.
  - `the DC is not in the site list, so its return traffic is not filtered` → App-1 → PC-1 dstPort 22: `deliver`, `fact(policy,"Data policy")` includes `"not applied"`.
  - `a mapped prefix keeps the drop` → clone demo, set lan `dc-corp.prefix="172.20.0.0/24"` and App-1 ip `172.20.0.10`; PC-1 → App-1 port 22 still `deny`.
  - `ICMP never matches a port sequence` → protocol `ICMP` (no dstPort): `deliver`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `git commit -m "SD-WAN pack: centralized data policy from-service"`

### Task 4: Tunnel choice — color, restrict, preference, failures

**Files:** Modify `tech/sdwan/model.js` (`tunnels`); Test `tech/sdwan/trace.test.js`.

**Interfaces:** `tunnels(cfg,index,srcEdge,dstEdge,down)` → `{all:[{local,remote}], best:[{local,remote}]}`. `all` = pairs with both transports ≠ `down`, both edges ≠ `down`, color rule (same color, or different colors when neither transport is `restrict`). `best` = pairs whose remote TLOC has the max `preference` within `all`, ordered by local transport order then remote. Drawn tunnel = `best[0]`; `run.spine` = `best[0].local.transport`. `"Qualifying tunnels"` fact lists every `best` pair as `"mpls → mpls"` joined by `", "`, suffixed `" (ECMP: per-flow hash)"` when more than one.

- [ ] **Step 1: Failing tests:**
  - `MPLS wins on TLOC preference` → PC-1 → App-1: `run.spine==="mpls"`, `fact(encap,"Tunnel")==="mpls → mpls"`, `Outer source` `"172.16.201.1"`, `Outer destination` `"172.16.100.1"`.
  - `with MPLS down the packet takes biz-internet` → `unavailableSpine:"mpls"`: `run.spine==="inet"`, `Tunnel` `"biz-internet → biz-internet"`.
  - `equal preference lists every tunnel as ECMP` → clone demo with all preferences 0; `fact(encap,"Qualifying tunnels")` endsWith `"(ECMP: per-flow hash)"` and contains both colors.
  - `color restrict: an MPLS-only site cannot reach an Internet-only site` → PC-3 → PC-4: `unreachable`, `stop` at `br2`, detail includes `"restrict"`.
  - `an Internet-only site reaches the DC over biz-internet` → PC-4 → App-1: `deliver`, `run.spine==="inet"`.
  - `both transports down, or the destination edge down, is unreachable` → `unavailableSpine:"dc1"`: `unreachable`; and a clone where br1's only... (use `unavailableSpine:"inet"` for PC-4 → App-1): `unreachable`.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4: Run** → PASS.
- [ ] **Step 5: Commit** `git commit -m "SD-WAN pack: tunnel choice by color, restrict and TLOC preference"`

### Task 5: A command for every step

**Files:** Modify `tech/sdwan/model.js` (`checkFor`, attached as `step.check` in `trace`); Test `tech/sdwan/trace.test.js`.

**Interfaces:** `checkFor(step,ctx)` → `{on, cmd, why, approx}`; commands per the spec's `checkFor` list (lookup `show sdwan omp routes vpn <n> <prefix>`, policy `show sdwan policy from-vsmart`, encap `show sdwan bfd sessions`, decap `show sdwan ipsec inbound-connections`, egress-lookup `show ip route vrf <n> <ip>`, stop by cause).

- [ ] **Step 1: Failing tests:** `every step of every flow above has a command on a known switch` (loop the flows from Tasks 2–4; `s.check.cmd` non-empty, `s.check.on` is an edge name); `lookup names the VPN and prefix` → `check.cmd==="show sdwan omp routes vpn 10 10.100.10.0/24"`.
- [ ] **Step 2–4:** run FAIL, implement, run PASS.
- [ ] **Step 5: Commit** `git commit -m "SD-WAN pack: IOS XE SD-WAN command per step"`

### Task 6: Use cases

**Files:** Create `tech/sdwan/packs.js`; Test `tech/sdwan/packs.test.js`.

**Interfaces:** global `SdwanPacks = Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor})`. Schema types: `endpoints` (name, ip), `lans` (prefix, interface), `vpns` (name, vpn int), `edges` (name, systemIp, siteId int), `tlocs` (ip, interface, preference int). `entitiesFor`: preset endpoints → lans → vpns, + every edge and TLOC.

Use cases (ids/labels fixed): `site` "Site to site (one VPN)" [`s2s` PC-1 → App-1, `return` App-1 → PC-1 port 51000 srcPort 443, `local` PC-1 → PC-2]; `segmentation` "VPN segmentation" [`cross` POS-1 → App-1, `inside` POS-1 → Pay-1]; `policy` "Centralized data policy" [`ssh` PC-1 → App-1 TCP 22 "Deny SSH to the DC", `https` TCP 443]; `transports` "Transports and color restrict" [`mpls-down` PC-1 → App-1 `unavailableSpine:"mpls"`, `inet-only` PC-4 → App-1, `restrict` PC-3 → PC-4]. Each with 3–5 `verify` templates using `{edges.dc1.systemIp}` style placeholders.

- [ ] **Step 1: Failing tests:** `every preset traces to its expected outcome` (table: s2s deliver, return deliver, local deliver, cross unreachable, inside deliver, ssh deny, https deliver, mpls-down deliver, inet-only deliver, restrict unreachable); `every verify placeholder resolves on the demo` (no `{` left after `resolve`); `applyValues keeps presets valid` (map App-1 ip + dc-corp prefix, validate, ssh still deny).
- [ ] **Step 2–4:** run FAIL, implement, run PASS.
- [ ] **Step 5: Commit** `git commit -m "SD-WAN pack: use cases"`

### Task 7: Register, draw control links, wire the page, document

**Files:**
- Create: `tech/sdwan/pack.js`
- Modify: `core/scene.js` (link loop ~line 283: `kind:"control"`), `index.html` (4 script tags after EVPN's; `?v=34` everywhere), `docs/TECH-PACK.md` (styled links: control), `README.md` (technology list, an "SD-WAN" section with the sample and a trace table matching Task 6's outcomes, file table, tests line), `CLAUDE.md` (one bullet on `tech/sdwan/`).

**Interfaces:** `registerTech({id:"sdwan",name,title,sample:SdwanConfig.demo,validate,trace,useCases:SdwanPacks,ui})`; ui hooks per spec (endpoints label `"PC-1 · 10.201.10.11 (Branch-1, VPN 10)"`, summary, focusTargets = edges, failable `{label:"Unavailable transport or edge", choices: transports then edges}`, flowFacts, choices, notes, links). Scene: control link = `line(a,b,"rgba(124,246,201,.30)",1,[3,5])`, skipped by the packet-path highlight.

- [ ] **Step 1:** Run `node --test` → contract tests for `sdwan` fail until `pack.js` exists; add it → all pass (expect 178 + new).
- [ ] **Step 2:** Scene change + `index.html` + docs.
- [ ] **Step 3: Browser check.** `python3 -m http.server 8000 --bind 127.0.0.1`, open `?tech=sdwan` with Playwright: play each preset; confirm vSmart dashed links, packet never visits vSmart, Deny SSH red on Branch-1 policy block, MPLS-down transit through Internet, no console errors. Check ACI and EVPN still render (no regression from the scene change).
- [ ] **Step 4: Commit** `git commit -m "SD-WAN pack: register, control links, docs"`; push only after the user confirms.
