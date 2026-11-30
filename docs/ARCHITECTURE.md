# Architecture

## Layout

```
index.html          loads core/registry.js, each tech pack, then core/scene.js and core/app.js
core/
  registry.js       PacketWalk global: registerTech(), tech(id), techs(), layout.clos(), useCaseKit(), net
  scene.js          3D canvas projection; draws any run from its nodes, links, and steps
  app.js            state, timeline, inspector, CLI box, use cases, mapping form, editor, storage
  style.css
  contract.test.js  checks every registered pack's runs against the scene contract
tech/aci/           the Cisco ACI pack (model, config, use cases, golden traces, pack.js)
tech/evpn/          the VXLAN BGP EVPN pack, same structure
tech/mpls/          the MPLS L3VPN + SR pack (IOS XR provider core), same structure
docs/               ARCHITECTURE.md (this file), TECH-PACK.md (how to write a pack)
```

The core knows nothing about ACI. Everything it needs comes from the pack's registration (`docs/TECH-PACK.md`): the sample, `validate`, `trace`, use cases, and optional UI hooks such as which devices can be focused or failed, which flow options exist, and the Model scope text.

The contract between a pack and the core is the **run** that `trace()` returns:

```js
run = {
  nodes: {id: {type, label, xyz, pipeline?, standby?, port?, tep?}},
  links: [[a, b], ...],
  steps: [{id, label, title, at, detail, facts: [[k, v]], check: {on, cmd, why, approx}}],
  outcome: "deliver" | "deny" | "unreachable" | "unsupported",
  ...
}
```

The scene draws by capability, not by technology. A node with `pipeline: true` is an open chassis with one block per step, and any other node is a box. So a new technology needs no scene changes unless it needs a new device shape.

### Storage

Per technology: `packetwalk.<id>.config` (the validated config) and `packetwalk.<id>.usecase`. Shared: `packetwalk.tech` (last pack) and `packetwalk.cli` (command box on or off). A pack can name a `legacyStorageKey`; ACI reads its pre-rename key `vexpertai.aci-twin.v1` once, so saved labs survive.

## Planned: vendor command sets

The same EVPN trace needs NX-OS, EOS, or Junos commands. So commands move out of `trace()` and into a table keyed by step ID:

```js
{ tech: "evpn", vendor: "eos",
  commands: { lookup: (step, ctx) => ({cmd: "show bgp evpn route-type mac-ip " + ctx.dst.ip, why: "..."}) } }
```

Today's `checkFor()` in `tech/aci/model.js` is the first such table: ACI on NX-OS. Moving it behind a `vendors/` lookup is the next structural step, once a second vendor needs it.

## Roadmap

1. **Publish the ACI twin as it is.** ✅
2. **Extract the core.** ✅ `core/` and `tech/aci/`, a pack registry, a contract test for every pack, and a free topology (both packs now take 1–24 leaves and 1–8 spines with any IDs, laid out automatically, edited in the Switches dialog or imported from APIC or show nve peers).
3. **Second technology: VXLAN BGP EVPN.** ✅ `tech/evpn/`: L2VNI bridging, symmetric IRB, anycast gateway, ARP suppression, ingress replication and multicast BUM, glean. It needed no changes to `core/scene.js` or `core/app.js`. The core gained only shared helpers (`useCaseKit`, `net`). Then Type-5 prefix routes and a border leaf, after a three-reviewer accuracy review.
4. **Second vendor for the same technology** (for example EVPN on Arista EOS). This proves the vendor layer is separate from the semantics.
5. **Topology import** from containerlab (and EVE-NG/GNS3 exports), so an emulated lab can be explained step by step.
6. **Community packs**, each with its golden traces and sources (see CONTRIBUTING.md).

## Design rules to keep

- **Pure functions.** `trace()` is deterministic and side-effect free. That is what makes golden-trace tests possible.
- **No dependencies, works offline.** The canvas renderer is hand-written on purpose: anyone can open `index.html` from disk.
- **Explain, don't emulate.** A step exists only if it teaches a decision. Packet Walk models the logical pipeline, not a specific ASIC.
