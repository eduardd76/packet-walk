# ACI Firewall Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add two production firewall designs to the ACI pack: B1 (FW-Int as the gateway of L2-only BDs, hairpin) and C (FW-Edge as the L3Out peer with interface PAT), with stateful firewall decisions, x-ray stacks and verify commands.

**Architecture:** New config objects (`firewalls`, BD `unicastRouting:false`, VRF `zones`) validated in `tech/aci/config.js`; a pure `firewallDecide` in `tech/aci/model.js`; a new trace path for flows between L2-only zones (`traceZones`) and a firewall leg inside `traceExternal`; two small technology-neutral core additions (`step.drop`, `step.via`) so the scene draws a firewall drop and a second spine crossing.

**Tech Stack:** Vanilla JS, classic scripts, `node --test`.

**Spec:** `docs/superpowers/specs/2026-11-30-aci-firewall-design.md`

## Global Constraints

- No libraries, no `innerHTML`, dense house style, `module.exports` tail; core (`core/*`) has no ACI/firewall vocabulary.
- Only modelled values; firewall CLI is vendor-neutral with per-vendor equivalents in `why`, `approx:true`.
- Replies are explicit: `flow.reply:true`. A reply is permitted by session only if the opposite flow (src↔dst, srcPort↔dstPort, reply false) is permitted end to end; else TCP is dropped "no session (non-SYN)".
- Firewall order: session → route (egress interface or "no route") → first matching rule by `seq` (`from`/`to` default any) → implicit interzone deny → session created → ARP → L2 rewrite. Deny = silent drop.
- B1 legs are bridged: VNID = the BD VNID, sclass = that zone EPG's pcTag, no router MACs, no VRF VNID, no BD gateway MAC.
- C: inside interface = the L3Out peer; outside faces the internet; outbound to the internet gets interface PAT; inbound only from Partner (no NAT).
- Step IDs unique per run; second-leg IDs suffixed `-2`; contract test green for every preset.
- Cache version `v=37`; `tech/aci/sample-fabric.json` regenerated from `TwinConfig.demo`.

## Review Focus

1. **A flow between a zone and a routed BD/outside** must return `unsupported` with the stop text from the spec, never the routed path. Test in Task 4.
2. **Reply without a session** (opposite flow denied) is dropped by the firewall even when a rule matches the reply. Test in Task 3.
3. **Same-leaf collapse**: host and firewall on the same leaf → that leg has no encap/transit; all on one leaf → no transit at all. Tests in Task 4.
4. **Existing ACI traces unchanged** except the L3Out ones (now through FW-Edge); the README table and goldens updated accordingly. Task 5.
5. **Mapped values**: a learner's firewall MAC / interface IPs flow into stacks and facts (no literals). Test in Task 4.

---

### Task 1: Core drop marker and via-node geometry

**Files:** `core/registry.js` (pure `dropIndex(run)`), `core/app.js` (outcome text uses it), `core/scene.js` (red step uses it; a step with `via:nodeId` draws prior → via → next like `transit` with `run.spine`), `core/topology.test.js` or new `core/drop.test.js`, `docs/TECH-PACK.md`.

**Interfaces:** Produces `PacketWalk.dropIndex(run) → number` (index of the first step with `drop:true`; else, when `outcome==="deny"`, the first `policy` step; else -1). `step.via` (node id) is optional.

- [ ] Test first (`core/drop.test.js`): run with `[policy, x{drop:true}]`, outcome deny → 1; run with no drop and deny → index of `policy`; deliver → -1.
- [ ] Run → FAIL. Implement. App: "Dropped on <node>" and red color when `step===PacketWalk.dropIndex(run)`; scene: `denied = step===dropIndex(run)`; `via` geometry. Run `node --test` → pass. Browser: ACI deny preset still red on the policy step.
- [ ] Commit "Core: drop marker and via-node geometry".

### Task 2: Config, validation and the sample

**Files:** `tech/aci/config.js`, `tech/aci/sample-fabric.json`, `tech/aci/config.test.js` (create if absent) or `trace.test.js`.

- [ ] Tests first: demo validates; `index.firewalls`, `index.fwIfOf` (epg id → interface) exist; L2-only BD without `arpFlooding` rejected; L2-only BD with `gateway` rejected; gateway interface whose `epg.bd !== bd` rejected; an `l3out` interface whose IP ≠ L3Out peer rejected; endpoint outside its zone's firewall-interface subnet rejected; `sample-fabric.json` deep-equals the demo (existing test).
- [ ] Implement demo additions exactly as the spec (VRF zones `enforced:false`, BDs zone-a/zone-b, EPGs, hosts: `za1` on l101 in zone-a, `zb1` on l101 and `zb2` on l102 in zone-b, `fw-int`, `fw-edge`, rules: zone-a→zone-b TCP 443 permit, zone-a→zone-b any deny; FW-Edge inside→outside TCP 443/80 permit, outside→inside from Partner TCP 443 to web hosts permit, implicit deny) and validation. Regenerate `sample-fabric.json`.
- [ ] `node --test` → pass (existing goldens still pass: no existing trace changes yet). Commit "ACI firewall: config, validation, sample".

### Task 3: `firewallDecide`

**Files:** `tech/aci/model.js`, `tech/aci/firewall.test.js` (create).

**Interfaces:** `firewallDecide(cfg, index, fw, inIfId, flow, opposite?)` → `{permits, reason:"session"|"rule"|"default"|"no-route"|"no-session", rule, inIf, outIf, nat, text}`; `opposite` is a callback that answers whether the opposite flow is permitted end to end (supplied by the trace).

- [ ] Tests first: permit by rule (seq 10) with in/out interfaces; deny by rule; default deny text says "interzone default deny"; no route → `reason:"no-route"`; reply with opposite permitted → `reason:"session"`, rule `null`; reply with opposite denied, TCP → `permits:false, reason:"no-session"` even though a rule matches; UDP reply with opposite permitted → session (pseudo-session text); outbound to an outside interface with `pat` → `nat:{src:"203.0.113.2", srcPort:<string>}`.
- [ ] Run → FAIL; implement; run → pass. Commit "ACI firewall: stateful decision".

### Task 4: B1 trace (zones through FW-Int)

**Files:** `tech/aci/model.js` (`traceZones`, dispatched from `trace` when either endpoint's BD is L2-only; `checkFor` cases for new step IDs; x-ray via `Xray.walk`), `tech/aci/trace.test.js`.

- [ ] Tests first:
  - hairpin `za1→zb1` TCP 443: outcome deliver; step IDs in order `ingress, source-epg, source-bd, lookup, policy, encap, transit, decap, egress-lookup, to-firewall, firewall, ingress-2, lookup-2, policy-2, encap-2, transit-2, decap-2, egress-lookup-2, destination-epg, deliver`; `encap` ivxlan VNID = zone-a BD VNID, sclass = zone-a pcTag; `encap-2` VNID = zone-b BD VNID; `firewall` eth src = FW-Int MAC (from config), dst = zb1 MAC; no layer value contains "router MAC" or the VRF VNID.
  - firewall drop `za1→zb1` TCP 22: last step `firewall` with `drop:true`, outcome deny; `PacketWalk.dropIndex(run)` is that step.
  - firewall on destination leaf `za1→zb2`: no `encap-2`/`transit-2`.
  - same subnet (two zone-a hosts, add one in the sample if needed) never has a `firewall` step.
  - reply `zb1→za1` srcPort 443 `reply:true`: firewall reason session; reply after a denied forward (port 22) → dropped no-session.
  - `za1→web01` → `unsupported` with the spec's stop text; ARP `za1` to its gateway → stop text from the spec.
  - mapped: change `fw-int.mac` in a copy → `firewall` step eth src follows.
- [ ] Run → FAIL; implement; contract test covers packets; run → pass. Commit "ACI firewall: network-centric trace".

### Task 5: C trace (FW-Edge in `traceExternal`)

**Files:** `tech/aci/model.js`, `tech/aci/trace.test.js`, `README.md` (L3Out rows).

- [ ] Tests first: outbound `web01→ext` (internet): steps end `…, egress-lookup, firewall, deliver`; frame to FW-Edge MAC at the border leaf; `firewall` step PAT: ip src `203.0.113.2`, ports changed; outbound denied by contract never reaches `firewall`; firewall drop outbound (port not in rules) → `firewall` `drop:true`; inbound partner → `firewall` first (outside→inside), then border leaf; inbound permitted by firewall but denied by contract → drop on the compute-leaf `policy`; inbound from Internet range → firewall drop (no NAT, no rule). Update existing L3Out goldens to the new step lists.
- [ ] Run → FAIL; implement; run → pass. Commit "ACI firewall: perimeter firewall on the L3Out".

### Task 6: Use cases, reply option, verify commands

**Files:** `tech/aci/packs.js`, `tech/aci/pack.js` (`ui.options` + `reply`, notes), `tech/aci/packs.test.js`.

- [ ] Tests first: packs "fw-gateway" (presets hairpin, fw-drop, same-subnet, reply-session, reply-no-session, fw-dest-leaf) and "fw-perimeter" (outbound-pat, fw-drop-out, contract-drop-out, partner-in, contract-drop-in) exist, all available on the demo, each expected outcome; every step has a command; `entitiesFor` lists the firewall(s) and zone BDs so "Map to your lab" can edit FW MAC/IPs.
- [ ] Implement; Model scope notes (physical domain/VLAN pool/static path, HA virtual MAC, TTL by vendor, PAN vs ASA NAT match, statefulness); run → pass. Commit "ACI firewall: use cases and commands".

### Task 7: Scene placement, docs, browser check

**Files:** `tech/aci/model.js` (firewall node placement), `index.html` (`v=37`), `README.md`, `CLAUDE.md`, `docs/TECH-PACK.md`.

- [ ] Firewall nodes in front of their leaf (`type:"Firewall"`, `pipeline:true`), never compact; internet endpoint behind FW-Edge.
- [ ] Docs: README section + trace table rows; CLAUDE.md bullet (traceZones, firewallDecide, reply, drop/via); TECH-PACK `step.drop`/`step.via`.
- [ ] Browser (1366, 1024, 390) on every new preset: 0 console errors, no page scroll, firewall drop painted red with "Dropped on FW-…", x-ray legs correct. `node --test` → pass. Commit "ACI firewall: placement and docs".

After the last task: fresh code review; CCIE Security and CCIE Security/DC review of the implementation (traces dumped per preset); fixes; ask the owner before merging.
