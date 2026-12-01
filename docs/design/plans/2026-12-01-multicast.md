# Campus Multicast Implementation Plan

**Goal:** A third Campus flavor, **Multicast (PIM · IGMP)** (IOS XE): PIM-SM with a static RP (register, shared tree, SPT switchover), SSM, IGMP and snooping, RPF at every router, and the classic failures, with the replication tree drawn branch by branch.

**Architecture:** A small generic core addition lets one run carry several branches (`step.from`, `step.to`, `step.result`, helper `PacketWalk.prior`). Inside Campus, the flavor reuses Routing's unicast RIB for RPF through a read-only `CampusRouting.lib` export. A pure state module (`tech/campus/mcast-state.js`) computes RP(G), RPF and the steady-state trees ((*,G)/(S,G) entries, flags, OILs) from the receivers' joins; `tech/campus/multicast.js` walks that state (data, first packet, join), builds the x-ray and checks, and registers the flavor, its sample key `mcast`, use cases and notes.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-multicast-design.md`

## Global Constraints

- Flavor ID `multicast`, label "Multicast (PIM · IGMP)", registered after `routing` (`index.html` order: `switching.js`, `routing.js`, `mcast-state.js`, `multicast.js`, then `config.js`; `config.js` requires `multicast` in Node).
- One new sample key, `mcast`; every other Campus key unchanged. Sample: RP Core-2 Loopback0 10.255.0.4, groups 239.1.0.0/16 (ACL `MCAST-ASM`); SSM 232.0.0.0/8; sources on DC-1 Vlan100: Video-1 10.2.10.20 (TTL 32) → 239.1.1.1 UDP 5004, Ticker 10.2.10.21 (TTL 1) → 239.1.1.2, Trainer 10.2.10.22 (TTL 8) → 239.1.1.3, Feed-1 10.2.10.23 (TTL 32) → 232.1.1.1, and group Lab 239.2.2.2 (outside the RP's ACL); receivers PC-A 10.1.10.10 (Acc-1 Gi1/0/7, VLAN 10, IGMPv2; joins Video, Ticker, Trainer, Lab, Feed), PC-C 10.1.10.13 (Acc-1 Gi1/0/8, IGMPv2; Video), PC-B 10.1.20.10 (Acc-2 Gi1/0/9, VLAN 20, IGMPv3; Video, Trainer, Feed INCLUDE {Feed-1}); `ip multicast ttl-threshold 16` on Dist-2 Vlan20; static mroute on Dist-2 `10.255.0.4/32` via 10.0.0.10 (Core-1), applied only with `flow.mroute` (like the firewall's `mistakenAcl`). Builders may rename IDs, not change the numbers the README table quotes.
- Flow keys: `source`, `destination` (a group, `g:<id>`), `traffic` (`data` default, `join`), `first` (first packet), `sptInfinity`, `noSnooping`, `mroute`, `pimOff` (link ID, e.g. `dist2-core2`), `wrongRp` (router ID whose RP mapping points at Core-1's 10.255.0.3).
- RPF: static mroute (when applied) before the unicast RIB; unicast = Routing's RIB, longest match; ECMP → highest PIM neighbour address; an RPF interface without PIM → RPF neighbour none, no join.
- Step IDs: `ingress`, `rpf[-n]`, `register`, `rp-decap`, `replicate[-n]`, `snoop[-n]`, `deliver[-n]`, `igmp`, `join[-n]`, `spt-join[-n]`, `rpt-prune`, `register-stop`, `stop`; unique per run; router-to-router steps `hop:true` or `from`; no `transit`. Data leg 1 (native), Register leg cyan/1 with its own label, PIM/IGMP control legs violet (`run.legs`). Drops: `drop:true`. Outcome `deliver` if any receiver got the packet (or the join reached the RP/source), else `unreachable`; `run.receivers=[{id, outcome, at, why}]` for goldens.
- X-ray: `eth` (dst = group MAC, src rewritten per routed hop, unchanged by snooping), `ip` (TTL exact, −1 per router), `l4` UDP; Register: `outer-eth`, `outer-ip`, `pim` (group "PIM Register · unicast to the RP"); joins: `igmp` or `pim` layers on their own packets (TTL 1, 224.0.0.13 / 224.0.0.22 / the group).
- Every step has `check` (IOS XE). Routing and Switching goldens, README Campus tables and every other pack's goldens unchanged. Core change generic, documented in `docs/TECH-PACK.md`, covered by `core/contract.test.js`. No `innerHTML`; dense house style; cache bump; commits without AI markers; README "### Multicast" table for the new presets.

## Review Focus

1. RPF uses the source on the SPT and the RP on the RPT, longest match, static mroute first, highest PIM neighbour on ECMP; Dist-1/Dist-2 RPF(S) = Core-1 (O IA [110/21]) while RPF(RP) = Core-2. Task 2.
2. Steady state: DC-1's OIL has only Core-1 (Core-2 pruned after switchover); Core-1 copies ×2; one copy per OIL interface, never per receiver; Acc-1 copies ×2 by snooping. Task 3.
3. First packet: Register outer 10.0.0.30 → 10.255.0.4 over the untouched inner packet; RP decap and (*,G) OIL; SPT join only after the packet arrived on the RPT; prune (S,G,rpt) and Register-Stop in that order. Task 3.
4. Each failure dies where IOS XE says it dies: TTL 1 at DC-1, threshold on Dist-2 Vlan20 only (PC-A still delivered), no PIM on Dist-2's RPF interface (no join), no RP (no register, no (*,G) join), RP mismatch dropped by Core-1, IGMPv2 in 232/8 ignored. Task 4.
5. Branches: `from` names an earlier step, `to` an endpoint linked to the step's node, the x-ray of a branch step diffs against its `from` step, and runs without the new fields draw exactly as before. Task 1.

---

### Task 1: Core branches (lead, branch `core-branches`)

**Files:** `core/registry.js`, `core/scene.js`, `core/app.js`, `core/registry.test.js`, `core/contract.test.js`, `docs/TECH-PACK.md`.

**Interfaces (produced):**
- Step fields: `from: stepId` (the copy leaves that earlier step's node: the path starts at that step's position; takes precedence over `hop`), `to: nodeId` (an endpoint: after the step the path runs to it, drawn like `deliver` to `app`), `result: string` (the result line for this step).
- `PacketWalk.prior(run, i)` → index of the step a step continues from (`from` step, else `i-1`; -1 for the first step). `app.js` uses it for the x-ray diff (both places that use `steps[i-1]`) and `step.result` before its default result text.

- [ ] Tests first: `registry.test.js`: `prior` on a linear run equals `i-1`; on a branched fixture run returns the `from` step; unknown `from` → `i-1`. `contract.test.js`: when present, `from` names an earlier step, `to` names an `Endpoint` node with a link to the step's `at`, `result` is a non-empty string; existing runs unaffected (every current pack green).
- [ ] Implement (scene path rule for `from`/`to` beside `hop`/`via`; app result line and x-ray prev); document the three fields and `prior` in `docs/TECH-PACK.md`; `node --test` green; browser 1440/1024/390 on two existing packs (no visual change); commit "Core: branching steps for replicated copies".

### Task 2: Lab, validation and multicast state (builder, branch `campus-multicast` from `core-branches`)

**Files:** `tech/campus/routing.js` (export `lib:{compute, lpm}` only), `tech/campus/mcast-state.js` (new), `tech/campus/multicast.js` (new: sample `mcast`, `validate`, flavor skeleton with an empty `packs`), `tech/campus/config.js` (require `multicast`), `index.html` (script tags), `tech/campus/multicast-state.test.js` (new).

**Interfaces (produced):** `CampusMcast.state(cfg, index, flow) → {rpOf(router, group), rpf(router, address) → {iface, neighbor, nbrRouter, via:"mroute"|"unicast", route, pim:boolean}, igmp(receiver, group) → {accepted, why}, tree(group, source) → {routers: {id: {sg?, starG?, iif, rpfNbr, flags, oil:[{iface, to, why}]}}, lhrs, fhr, rp}}`; pure, no step text.

- [ ] Tests first: the demo validates; rejects (readable): a receiver on an unknown network or switch, a group outside 224/4, an RP address no router owns, a source outside its network, a duplicate group, an mroute on an unknown router. RPF: Dist-1 RPF(10.2.10.20) = Te1/1/1 / 10.0.0.2 (Core-1), RPF(10.255.0.4) = Te1/1/2 / 10.0.0.6; DC-1 RPF(RP) = Te1/1/2; with `pimOff:"dist2-core2"` Dist-2 RPF(RP) neighbour none; with `mroute` via 10.0.0.10. Trees: Video steady (DC-1 OIL [Te1/1/1], Core-1 OIL [Te1/0/1, Te1/0/2], Core-2 (S,G) OIL empty, flags T on the SPT); `sptInfinity` (DC-1 → Core-2 → both dists); SSM Feed (Dist-2 only); PC-A's IGMPv2 for 232.1.1.1 not accepted; Lab has no RP; `wrongRp:"dist2"` (Core-1 rejects). Every Routing and Switching test still green.
- [ ] Implement; commit "Campus multicast: lab and PIM state".

### Task 3: Data walks (builder)

**Files:** `tech/campus/multicast.js`, `tech/campus/multicast.test.js` (new), `README.md` (the "### Multicast" section, data rows).

- [ ] Tests first (goldens, steps and facts): Video-1 → 239.1.1.1 steady (step order `ingress, rpf, replicate, rpf-2, replicate-2, rpf-3, replicate-3, snoop, deliver, deliver-2, rpf-4 (from replicate-2), replicate-4, snoop-2, deliver-3`; TTL 31/30/29; eth dst 0100.5e01.0101; badges `OIL ×2` on Core-1 and Acc-1; three receivers delivered); first packet (`register` outer 10.0.0.30 → 10.255.0.4, inner unchanged; `rp-decap` on Core-2; `spt-join` legs to Core-1 and DC-1; `rpt-prune`; `register-stop`); `sptInfinity` via Core-2; Ticker TTL 1 (drop on DC-1, outcome `unreachable`); Trainer (PC-A delivered TTL 5, Dist-2 Vlan20 not forwarded: TTL below threshold 16, outcome `deliver`); `noSnooping` (Acc-1 floods every forwarding port of VLAN 10, listed in facts). Each step has `check` and a packet; contract test green.
- [ ] Implement: nodes (routers via `layout.fabric` like Routing, focus = routers on the tree; access switches `size:"slim"` in front of their router; receivers as `Endpoint` nodes, the main one `app`, the others `rcv-<id>` with `port`), links (only the access trunks used: Acc-1–Dist-1, Acc-2–Dist-2), steps, checks (`show ip mroute`, `show ip mfib`, `show ip rpf`, `show ip pim tunnel`, `show ip pim rp mapping`, `show ip igmp snooping groups vlan`, `show ip multicast interface`), x-ray, `ui` (endpoints: sources, receivers, groups; `traffic`; options `first`, `sptInfinity`, `noSnooping`; `failable` links/routers; `flowFacts`; `checkFlow`); presets of use cases "Source tree and replication" and "TTL"; README rows; commit "Campus multicast: data walks".

### Task 4: Join walks, SSM and failures (builder)

**Files:** `tech/campus/multicast.js`, `tech/campus/multicast.test.js`, `README.md` (join, SSM and failure rows).

- [ ] Tests first (goldens): PC-B joins Video (IGMPv3 report, `snoop` learns Gi1/0/9, Dist-2 (*,G), `join` to 10.0.0.14, Core-2 is the RP, `app` = "RP 10.255.0.4 · Loopback0"); SSM PC-B → Feed ((S,G) join via Core-1 to DC-1, no RP); Feed-1 → 232.1.1.1 data (PC-B only); PC-A → Feed (IGMPv2 in the SSM range ignored on Dist-1, `stop`); `pimOff:"dist2-core2"` join (drop on Dist-2: RPF neighbour none, `show ip rpf 10.255.0.4` / `show ip pim neighbor Te1/1/2`) and data (Core-1 OIL ×1, PC-B absent); `pimOff` + `mroute` (join via Core-1, delivered); Lab no RP (data: drop on DC-1 at `register`; join: drop on Dist-1); `wrongRp:"dist2"` (Core-1 drops the (*,G) join for RP 10.255.0.3, `%PIM-6-INVALID_RP_JOIN`).
- [ ] Implement the join walk (control leg colours, PIM Join/Prune and IGMP x-ray layers), the failure branches and their notes; use cases "Receivers join", "SSM", "Where did my multicast die", "IGMP snooping"; `entitiesFor`, `schema` (sources, groups, receivers, RP address); notes (scope, non-goals, IOS XE defaults: spt-threshold 0, sparse-mode interfaces so no dense fallback); README rows; commit "Campus multicast: joins, SSM and failures".

### Task 5: Integrate, review, ship (lead)

- [ ] Merge `campus-multicast` (after `core-branches`) into the release branch; conflicts only in `index.html`, `README.md`; `node --test` green; cache bump.
- [ ] CCIE Enterprise (multicast) review against the spec's anti-goals; fixes; UI/UX review of branches, badges and the x-ray on branch steps; browser regression of every tab at 1440/1024/390, 0 console errors.
- [ ] Docs: `vexpertai.md` (a "Campus Multicast" contract bullet and the branch fields), `docs/TECH-PACK.md` (done in Task 1), README Campus intro lists three flavors; owner's go; merge to main and push.
