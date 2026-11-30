# ACI service leaf: design

Status: proposed · 2026-11-30 · branch `aci-service-leaf`

## Intent and why

Production ACI fabrics attach firewalls and load balancers to dedicated service leaves, often the same pair that is the border (owner's call: "connect both FW and F5 to a new service leaf instead of normal leaf"; decision 1A: one combined border/service leaf). It is also better teaching: with the firewall on its own leaf the hairpin crosses three leaves, so both fabric legs are visible. This is the base for the F5 one-arm design (next) and the end-to-end ACI → SD-WAN walk (after it).

## Goals

- The ACI sample grows from 2 to 3 leaves: `l103` "Leaf 103", TEP 192.0.2.103, linked to both spines, `role:"service"`.
- FW-Int (Eth1/30, VLANs 301/302), FW-Edge and the L3Out `wan` (Eth1/48 VLAN 2048, peer 198.19.255.2) move to Leaf 103. No hosts on Leaf 103 (production purity).
- Fix: an inbound flow chooses its L3Out by the external EPG that classifies the outside address (its `l3out`), or `flow.l3out` when given; today it always takes the first L3Out of the VRF.
- Every existing lesson keeps working; lessons that relied on the old placement move to a variant of the sample.

## Non-goals

vPC/leaf pairs (stated in Model scope), a separate border leaf (decision 1A), migrating learners' saved configs (new fields optional; presets that need Leaf 103 show as unavailable on old configs), the F5 (next design).

## Anti-goals

- Hard-coding `l103` in model code: placement and traces read leaves from the config (the end-to-end walk depends on it).
- Leaf names that break `topology.next` ("Leaf 103 (service)" would make the next new leaf collide); the role is a field, not part of the name.
- Silently changing what an existing preset teaches.

## Approach

Change the demo, not the model: the traces already read the L3Out and firewall leaves from the config; the model only gains the inbound L3Out fix and an optional, validated `role` (`"service"` or absent) shown in the Switches dialog and the fabric summary.

Alternatives rejected: a 4-leaf sample with a separate border leaf (wider scene, smaller chassis; decision 1A); keeping the firewalls on Leaf 102 and only adding the F5 (not what production does, and the owner asked for the service leaf).

## Decided design

- **Sample:** `leaves` + l103; `links` l103↔s201, l103↔s202; `firewalls[*].interfaces[*].leaf` and `l3outs.wan.leaf` → l103. `sample-fabric.json` regenerated from the demo.
- **Layout:** `layout.fabric` with 3 leaves (l101 at x −9.6, l102 at 0, l103 at 9.6, spines ±3.3); firewalls stand beside Leaf 103 (`besideFabric`). The 2×2 coordinate pin in `core/topology.test.js` keeps its literal IDs and is renamed; a new pin covers the 3-leaf sample.
- **Inbound L3Out fix:** `traceExternal` picks `flow.l3out` → else the L3Out of the classifying external EPG → else the VRF's first. Test with a second L3Out in the VRF.
- **Lessons that move:**
  - "host on the border leaf" (`l3out-border`) and A3's "Enforced on Leaf 102" run on a variant with web02 on Leaf 103.
  - "Destination on the firewall leaf" becomes "Three leaves" (za1 → FW on Leaf 103 → zb2); the same-leaf collapse is tested on a variant with zb2 on Leaf 103.
- **Tests and goldens that change:** L3Out goldens (border TEP 192.0.2.103, `egress-lookup`/`classify` on Leaf 103), `topology.test.js` (`newLeaf` → l104/192.0.2.104; the APIC-orphan import), A7's added leaf → l104, the firewall-overlap test's added leaves → l104/l105, `packs.test.js` entity lists and expected outcomes, the README trace table.
- **Docs:** README (sample, trace table rows), `vexpertai.md`, `docs/TECH-PACK.md` ("2×2 sample" wording), Model scope note (combined border/service leaf, vPC pairs not modelled). Cache bump.

## Validation

`node --test` green; every ACI preset traced on the new sample (no undefined/NaN/null in facts or checks); browser check at 1366/1024/390 on the firewall, L3Out and routing use cases; a CCIE DC review of the moved lessons before merge.

## Left to the builder

Exact variant fixtures in tests, the summary/Switches wording for the role, whether the role shows as a small tag on the leaf chassis.
