# Packet x-ray Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Show the packet's header stack at every step of every trace (added / removed / changed / read), in a ribbon docked inside the bottom of the diagram.

**Architecture:** Each pack's `trace` attaches `run.packet` (the packet as it arrives) and `step.packet` (the full stack after each step), built by a per-pack `packetsFor(steps, ctx)` next to the existing `checkFor`. A new technology-neutral `core/xray.js` diffs consecutive stacks; `core/app.js` renders the diff as DOM in the ribbon and commits it when the dot reaches the step's block; `core/scene.js` gets a bottom inset so the fabric fits above the ribbon.

**Tech Stack:** Vanilla JS (classic `defer` scripts, globals + `module.exports` tail), DOM via `createElement`, CSS, `node --test`.

**Spec:** `docs/superpowers/specs/2026-11-30-packet-xray-design.md`

## Global Constraints

- No libraries, no build, no `innerHTML`; DOM via `createElement`/`textContent`/`replaceChildren`.
- `core/` stays technology-neutral: no pack names, header names or field names in `core/app.js`, `core/scene.js`, `core/xray.js`.
- Every file ends with `if (typeof module!=="undefined") module.exports=...`; dense house style, `"use strict"`, IIFE modules.
- Only modelled values. Protocol constants plain (VXLAN UDP 4789, iVXLAN UDP 48879, SD-WAN IPsec base port 12346). Addresses the config does not hold are a descriptive value in the slot (`BD gateway MAC`, `spine-proxy TEP`, `router MAC`) flagged with `desc:["<key>"]`. Illustrative computed values (SD-WAN VPN label) flagged with `approx:["<key>"]`.
- Layer contract: `{id, name, group, fields:[[key,value]], read?:[key], enc?:true, approx?:[key], desc?:[key]}`; outermost first; `id` unique per stack and stable across steps; values are strings.
- Shared vocabulary (all packs): layer ids `eth`, `dot1q`, `ip`, `l4`, `arp`, `outer-eth`, `outer-ip`, `outer-udp`, `vxlan`, `ivxlan`, `esp`; field keys `src`, `dst`, `VLAN`, `ports`, `type`, `dst port`, `VNI`, `VNID`, `sclass`, `SP`, `label`. Groups: `Original packet`, `iVXLAN · ACI fabric`, `VXLAN · EVPN fabric`, `IPsec · SD-WAN overlay`.
- Motion: transform/opacity only, ≤ 300 ms, `cubic-bezier(.23,1,.32,1)`; no animation on multi-step jumps; `prefers-reduced-motion` → instant.
- 390 px wide: no horizontal page scroll.
- Cache version `?v=36` on every asset in `index.html`.
- `node --test` green after every task.

## Review Focus

1. **A trace that stops before encap** (ACI contract deny, SD-WAN SSH drop, no-route stop): stack has no outer layers, last step keeps the stack; expect a drop cap, not an empty ribbon. Tests in Tasks 2 and 4.
2. **Return traffic** (source port 443 → 51000): `ports` must follow `srcPort`/`dstPort` of the flow, not a constant. Tests in Tasks 2 and 3.
3. **A learner's mapped values**: change an endpoint IP / TLOC address in a copy of the demo and the stack must show the new value (values come from the config, not literals). Test in Task 2.
4. **Step 1 diff**: a change at ingress (ACI/EVPN access tag consumed) shows as removed on step 1 because step 1 diffs against `run.packet`. Tests in Tasks 1 and 4.
5. **Narrow screens and long values** (SD-WAN outer IPs + inner IPs at 390–1100 px): vertical strip, unchanged inner layers folded, no horizontal scroll. Browser check in Task 6.

---

### Task 1: `core/xray.js` diff

**Files:**
- Create: `core/xray.js`, `core/xray.test.js`
- Modify: `index.html` (script tag after `core/registry.js`, before `core/scene.js`)

**Interfaces:**
- Produces: global `PacketXray` with `diff(prev, cur) → rows` where `prev` may be `undefined`/`[]`, and `depth(stack) → number` (number of layers). Each row: `{id, name, group, state:"added"|"removed"|"same"|"changed", enc, fields:[{key, value, old?, state:"same"|"changed"|"added"|"removed", read:boolean, approx:boolean, desc:boolean}]}`. Removed layers appear at their previous position (ghosts). `summary(rows) → string` for the aria-live line: `"Added Outer IP, UDP, ESP"`, `"Removed VXLAN"`, `"Changed Ethernet src"`, `""` when nothing changed.

- [ ] **Step 1: Write the failing tests** in `core/xray.test.js`:
  - `diff(undefined, [ip])` → one row, state `same`, every field state `same`.
  - adding `outer-ip`,`outer-udp` in front of `ip` → rows `[outer-ip added, outer-udp added, ip same]` in that order.
  - removing `dot1q` from `[eth, dot1q, ip]` → rows `[eth same, dot1q removed, ip same]` (ghost keeps its previous position).
  - `eth` with `src` changed `0200.0000.0010` → `BD gateway MAC` → row state `changed`, field `{state:"changed", old:"0200.0000.0010", value:"BD gateway MAC"}`.
  - `read:["dst"]` on `ip` → that field `read:true`; `approx`/`desc` flags carried per field.
  - `summary` strings for the three cases above; `depth([a,b,c])===3`.
- [ ] **Step 2: Run** `node --test core/xray.test.js` → FAIL (module not found).
- [ ] **Step 3: Implement** `core/xray.js` as an IIFE returning `{diff, depth, summary}`; merge order = walk `cur`, inserting each `prev` layer missing from `cur` right after the `cur` layer that preceded it in `prev` (or at the front).
- [ ] **Step 4: Run** `node --test` → all pass.
- [ ] **Step 5: Commit** `git add core/xray.js core/xray.test.js index.html && git commit -m "Packet x-ray: core diff"`

### Task 2: SD-WAN stacks

**Files:**
- Modify: `tech/sdwan/model.js` (add `packetsFor(steps, ctx)`; call it in `result()` next to `checkFor`; return `packet` on the run), `tech/sdwan/pack.js` (`flowFacts` keeps only non-header context: `["VPN", …]`, plus protocol line only if not in the ribbon → drop it), `tech/sdwan/trace.test.js`

**Interfaces:**
- Consumes: layer contract and vocabulary (Global Constraints).
- Produces: `run.packet` and `step.packet` for every SD-WAN step.

Stack: arrival `[ip {src, dst}, l4 {name TCP/UDP/ICMP, ports "srcPort → dstPort" or ICMP type}]`, group `Original packet`. `ingress`: unchanged. `policy`: `read` = the fields the decision used (`ip.src`/`ip.dst` when the sequence matches LANs, `l4.ports` when it matches a port; nothing extra for default action). `lookup`: `read ip.dst`. `encap`: prepend `outer-ip {src local TLOC ip, dst remote TLOC ip}`, `outer-udp {dst port "12346"}`, `esp {label}` with `enc:true, approx:["label"]`, group `IPsec · SD-WAN overlay`. `transit`: unchanged, `read outer-ip.dst`. `decap`: remove the three outer layers (the label that chose the VPN is visible on the removed `esp` ghost). `egress-lookup`: `read ip.dst`. `deliver`/`stop`: unchanged.

- [ ] **Step 1: Write failing tests** in `tech/sdwan/trace.test.js`:
  - s2s (pc1→app1): `run.packet` ids `["ip","l4"]`; `encap.packet` ids `["outer-ip","outer-udp","esp","ip","l4"]`; `outer-ip` fields `src 172.16.201.1`, `dst 172.16.100.1`; `outer-udp dst port 12346`; `esp` has `enc:true` and `approx` includes `label`; `decap.packet` ids `["ip","l4"]`.
  - return (app1→pc1, srcPort 443): `l4` ports `"443 → 51000"`.
  - ssh drop: last step `policy`, its packet ids `["ip","l4"]`, `read` includes `ports` on `l4`.
  - mapped: copy demo, set `tlocs[br1-mpls].ip="172.31.1.1"`, trace s2s → `outer-ip.src === "172.31.1.1"`.
- [ ] **Step 2: Run** `node --test tech/sdwan` → FAIL.
- [ ] **Step 3: Implement** `packetsFor` (pure; walk steps, keep a working stack, set `s.packet` to a deep copy per step; return the arrival stack).
- [ ] **Step 4: Run** `node --test` → all pass.
- [ ] **Step 5: Commit** `"Packet x-ray: SD-WAN stacks"`

### Task 3: EVPN stacks

**Files:**
- Modify: `tech/evpn/model.js` (`packetsFor` used by `trace` and `traceExternal`), `tech/evpn/pack.js` (`flowFacts` → VNI/VRF context only), `tech/evpn/trace.test.js`

Stack: arrival `[eth {src MAC, dst MAC}, dot1q {VLAN}, ip, l4]` (ARP: `[eth {dst ffff.ffff.ffff}, dot1q, arp {type "who-has <ip>"}]`). `ingress`: remove `dot1q` (VLAN mapped to the L2VNI). `lookup`: `read` the key it used (`eth.dst` bridged, `ip.dst` routed). Routed: rewrite `eth` (src = gateway as `desc` "anycast gateway MAC" unless modelled, dst = destination MAC) at the routing step. `encap`: prepend `outer-ip {src VTEP/VIP, dst VTEP/VIP or flood target}`, `outer-udp {dst port "4789"}`, `vxlan {VNI}` (L2VNI bridged, L3VNI routed), group `VXLAN · EVPN fabric`; no `outer-eth` (not modelled). `transit`: `read outer-ip.dst`. `decap`: remove outer layers. `deliver`: add `dot1q {egress VLAN}`. vPC/peer-link and external paths follow the same rules; flood/ARP outer destination = what the trace already computes.

- [ ] **Step 1: Failing tests**: bridged preset (first EVPN preset) `encap` ids `["outer-ip","outer-udp","vxlan","eth","ip","l4"]`, `vxlan.VNI` = the L2VNI, `outer-udp.dst port "4789"`; `ingress` removes `dot1q` (diff of `run.packet`→`ingress.packet` via `PacketXray.diff` shows `dot1q` removed); `deliver` has `dot1q` with the egress VLAN; a routed preset uses the L3VNI and its `eth` changed vs arrival; a return preset's `ports` reversed.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4:** `node --test` → pass.
- [ ] **Step 5: Commit** `"Packet x-ray: EVPN stacks"`

### Task 4: ACI stacks and the contract check

**Files:**
- Modify: `tech/aci/model.js` (`packetsFor` for `trace` and `traceExternal`), `tech/aci/pack.js` (`flowFacts` → EPG/VRF context), `tech/aci/trace.test.js`, `core/contract.test.js`

Stack: arrival `[eth, dot1q {VLAN}, ip, l4]` (ARP as in EVPN). `ingress`/`source-epg`: remove `dot1q` on the classification step, `read dot1q.VLAN` there. `lookup`: `read ip.dst`. `policy`: no `read` on the original packet (the pcTags come from classification, not from a header). `encap`: prepend `outer-ip {src TEP, dst TEP | "spine-proxy TEP" desc}`, `outer-udp {dst port "48879"}`, `ivxlan {VNID, sclass, SP "1"|"0"}`, group `iVXLAN · ACI fabric`. `transit` (incl. COOP proxy): `read outer-ip.dst`. `decap`: remove outer layers (VNID and sclass stay visible on the removed `ivxlan` ghost). Routed between BDs: `eth.src` → `BD gateway MAC` (`desc`) at delivery, `eth.dst` → destination MAC. `deliver`: add `dot1q {egress VLAN}`. L3Out: router side `eth.dst` `router MAC` (`desc`), no tag unless the trace models one.

- [ ] **Step 1: Failing tests** in `tech/aci/trace.test.js`: a permitted cross-leaf preset `encap` ids start `["outer-ip","outer-udp","ivxlan"]`, `ivxlan.VNID` = the VRF VNID, `sclass` = source pcTag, `outer-udp.dst port "48879"`; `learned:false` preset `outer-ip.dst` is `spine-proxy TEP` with `desc`; a deny preset ends with packet ids `["eth","ip","l4"]` (no outer layers); a routed preset's `deliver` has `eth.src === "BD gateway MAC"`, `desc` includes `src`, and `dot1q` with the egress VLAN.
  In `core/contract.test.js` (all packs, all presets): `run.packet` non-empty; every step has a non-empty `packet`; layer ids unique per stack; every `read`/`approx`/`desc` key exists in that layer's fields; every value is a non-empty string.
- [ ] **Step 2: Run** → FAIL. **Step 3: Implement.** **Step 4:** `node --test` → all pass (contract covers all three packs).
- [ ] **Step 5: Commit** `"Packet x-ray: ACI stacks and contract check"`

### Task 5: Scene bottom inset

**Files:**
- Modify: `core/scene.js` (`createScene` returns also `inset(px)`; `draw` fits the fabric into `h - 110 - inset` and centres it in the area above the inset), `docs/TECH-PACK.md` (one line)

- [ ] **Step 1:** Add `inset(px)`; the fit at `scene.js:202` uses `(h-110-inset)` and the centre `y` shifts up by `inset/2`. Layout coordinates are untouched.
- [ ] **Step 2: Run** `node --test` → pass (`core/topology.test.js` unchanged). Browser: `scene.inset(0)` looks identical to today.
- [ ] **Step 3: Commit** `"Scene: bottom inset for the x-ray ribbon"`

### Task 6: Ribbon, timeline depth, FLOW CONTEXT

Load `emil-design-eng` before this task.

**Files:**
- Modify: `index.html` (ribbon container inside `.viewport` after `.viewbottom`: `<div class="xray" id="xray" aria-label="Packet headers">` + `<p class="sr-only" id="xray-live" aria-live="polite">`; legend/orbit hint move to `.viewtop`; `INNER FLOW` → `FLOW CONTEXT`; `?v=36`), `core/app.js` (`paintXray(animate)`, commit timing in `draw`, stage depth bars/markers in `selectFlow`, `scene.inset(...)` from the ribbon's measured height on resize), `core/style.css`

Behaviour:
- `paintXray` renders `PacketXray.diff(prevStack, step.packet)` where `prevStack` is `run.packet` for step 0: a static packet-coloured dot cap, envelope brackets per `group` (label `"+ <group> · added on <node label>"` when the group's layers were added this step), segments per layer with glyph + word (`+ added`, `− removed`, `Δ changed` with old struck → new, `◉` underline on read fields), `enc` → hatched + lock + caption, `approx` → `≈`, `desc` → italic description. `Original packet` group pinned right. Drop step (`policy` deny or `stop`): end cap `✕ dropped on <node>`.
- Commit timing: while playing, the ribbon for step N appears when `phase ≥ .6` of step N; paused, jumped or reduced motion → immediately. Animate only when the committed step is exactly previous + 1; otherwise render without transitions.
- Width ≥ 1100 px: horizontal ribbon inside the viewport, `scene.inset(ribbonHeight)`. Below: vertical strip directly under the viewport (outermost on top), `scene.inset(0)`, layers in group `Original packet` that are all `same` fold into `▸ N inner layers unchanged` (a `<details>`).
- Stage buttons: a bar whose height ∝ `PacketXray.depth(step.packet)` and a `+`/`−`/`Δ` marker when that step changes the stack.
- `#xray-live` text = `PacketXray.summary(rows)`.
- Fallback: a step without `packet` hides the ribbon.

- [ ] **Step 1:** Implement markup, `paintXray`, timing, stage bars, CSS (tokens from `:root`, light-on-dark, transitions per Global Constraints).
- [ ] **Step 2: Run** `node --test` → pass.
- [ ] **Step 3: Browser check** (Playwright, `python3 -m http.server 8931`): for `?tech=aci`, `?tech=evpn`, `?tech=sdwan`, play the first preset and screenshot the encap and decap steps at 1366×800, 1024×768 and 390×800; console errors = 0; at 390 `document.documentElement.scrollWidth <= 390`; SD-WAN SSH preset shows the drop cap; reduced motion (emulate) shows states without transitions.
- [ ] **Step 4: Commit** `"Packet x-ray: ribbon, timeline depth, flow context"`

### Task 7: Docs

**Files:** `docs/TECH-PACK.md` (the `packet`/`run.packet` contract, vocabulary, `desc`/`approx`), `CLAUDE.md` (one bullet: `packetsFor` next to `checkFor`, `core/xray.js`, contract check), `README.md` (one paragraph + mention in the feature list).

- [ ] **Step 1:** Write the docs. **Step 2:** `node --test` → pass. **Step 3: Commit** `"Packet x-ray: docs"`

After the last task: fresh whole-branch code review, then a CCIE EI review of the three packs' stacks (values, order, what is added/removed where), fixes, then ask the owner before merging.
