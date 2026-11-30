# ACI Service Leaf Implementation Plan

**Goal:** Grow the ACI sample to 3 leaves with Leaf 103 as the combined border/service leaf (FW-Int, FW-Edge, L3Out-WAN), fix the inbound L3Out choice, and keep every lesson teaching what it did.

**Architecture:** Demo change plus two small model changes (`role` validation, inbound L3Out choice); the traces already read leaves from the config. Lessons tied to the old placement move to variants of the sample built in the tests.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-11-30-aci-service-leaf-design.md`

## Global Constraints

- Leaf 103: `{id:"l103",name:"Leaf 103",tep:"192.0.2.103",role:"service"}`, links to s201 and s202; no hosts on it.
- Moves to l103: FW-Int `in-a`/`in-b` (Eth1/30, VLANs 301/302), L3Out `wan` (Eth1/48 VLAN 2048, peer 198.19.255.2; FW-Edge follows it).
- No `l103` literal in `tech/aci/model.js`.
- `role` is `"service"` or absent; anything else is a validation error.
- `sample-fabric.json` regenerated from `TwinConfig.demo`; cache bump in `index.html`.
- No AI markers in commits or docs (repo rule).

## Review Focus

1. A learner's saved 2-leaf config (no l103, L3Out on l102) still validates and traces; presets needing l103 show unavailable, not broken. Test in Task 1.
2. Inbound from a partner range whose external EPG belongs to a second L3Out picks that L3Out, not the VRF's first. Test in Task 1.
3. Firewall placement on a 4-leaf fabric (l101–l104) never overlaps a leaf (existing test, new IDs). Task 2.
4. The hairpin now crosses three leaves: leg 1 l101→l103, leg 2 l103→l101/l102, both with a `transit`. Task 2.
5. Every ACI preset on the new sample has no `undefined`/`NaN`/`null` in facts or checks. Task 3.

---

### Task 1: Demo, role, inbound L3Out choice

**Files:** `tech/aci/config.js`, `tech/aci/model.js:786-788`, `tech/aci/sample-fabric.json`, tests in `tech/aci/trace.test.js` and `tech/aci/firewall.test.js`.

**Interfaces:** Produces the 3-leaf demo; `traceExternal` inbound L3Out = `flow.l3out` → the classifying external EPG's `l3out` → the VRF's first.

- [ ] Tests first:
  - `config: Leaf 103 is the service leaf with FW-Int, FW-Edge and the L3Out` — `index.leaves.get("l103").role==="service"`, `demo.l3outs[0].leaf==="l103"`, both FW-Int interfaces on l103, no endpoint on l103.
  - `config: role must be "service" when present` — `role:"border"` rejects with /role/.
  - `config: a saved 2-leaf lab without l103 still validates` — the old demo shape (l103 removed, L3Out and FW-Int on l102) validates and `fw-hairpin` traces deliver.
  - `inbound: the partner's L3Out is the one its external EPG belongs to` — clone with a second L3Out `wan2` in prod listed first and the partner external EPG on `wan`; inbound partner trace's `from-firewall`/`ingress` is on `wan`'s leaf and names L3Out-WAN.
- [ ] Run → FAIL. Implement (demo edits as Global Constraints, `role` check in `validate`, inbound selection). Regenerate `sample-fabric.json`. Run the new tests → PASS (the 9 known failures remain for Task 2).
- [ ] Commit "ACI: Leaf 103 service leaf in the sample; inbound picks the classifying L3Out".

### Task 2: Tests and lessons on the 3-leaf sample

**Files:** `tech/aci/trace.test.js`, `tech/aci/topology.test.js`, `tech/aci/packs.test.js`, `tech/aci/packs.js:107`, `core/topology.test.js`.

- [ ] Update, keeping each lesson:
  - L3Out goldens (outbound, longest prefix): border leaf l103, TEP 192.0.2.103.
  - "A host on the border leaf": on a variant with web02 on l103 (port Eth1/11 VLAN 110).
  - "third leaf and spine": add l104 / 192.0.2.104.
  - Zones same-leaf collapse: variant with zb2 on l103 (no `encap-2`/`transit-2`).
  - Firewall overlap: added leaves l104/l105.
  - `topology.test.js`: `newLeaf` → l104 / 192.0.2.104; APIC orphan import counts on the new sample.
  - Preset `fw-dest-leaf` → `fw-three-leaves` "Three leaves: firewall on the service leaf" (za1 → zb2, deliver); `packs.test.js` expectations and the form-object list (includes `leaves/l103`).
  - `core/topology.test.js`: rename the 2×2 pin "a 2-leaf, 2-spine fabric keeps its coordinates"; add `the 3-leaf sample: l101 -9.6, l102 0, l103 9.6, spines ±3.3` (assert the values `layout.fabric` returns; fix the numbers to the real output if they differ and note it).
  - New: `hairpin crosses three leaves` — `fw-hairpin` has `transit` and `transit-2`, `to-firewall` and `ingress-2` on l103.
- [ ] `node --test` → all pass. Commit "ACI: tests and lessons on the 3-leaf sample".

### Task 3: Docs, notes, browser

**Files:** `README.md` (sample, rows 82–96, firewall paragraph line 121, Switches text line 53: next IDs `l104`/Leaf 104), `vexpertai.md`, `docs/TECH-PACK.md` ("2×2 sample"), `core/registry.js` comment, `tech/aci/pack.js` (Model scope: combined border/service leaf, vPC pairs not modelled; Switches/summary show the role), `index.html` (`v=46`).

- [ ] Scan: every ACI preset traced; no `undefined|NaN|null` in step facts/checks (one-off node script).
- [ ] Browser at 1366/1024/390: firewall, L3Out, routing use cases; 0 console errors; no page scroll; screenshots kept in the scratchpad.
- [ ] Commit "ACI service leaf: docs and notes". Then CCIE DC review of the moved lessons; fix; ask the owner before merge.
