# Architecture

## Today: one technology, wired in

The current code is a single Cisco ACI simulator:

| File | Role | Technology-specific? |
| --- | --- | --- |
| `scene.js` | 3D canvas projection, packet animation, step blocks inside each switch | Partly: it draws a leaf/spine chassis and uses a fixed layout |
| `app.js` | State, timeline, inspector, CLI box, use-case picker, map-to-your-lab form | Mostly generic |
| `model.js` | `trace()`: forwarding and policy decisions, step text, switch commands | ACI |
| `config.js` | Config schema, validation, sample fabric | ACI, with a fixed `l101`/`l102`/`s201`/`s202` topology |
| `packs.js` | Use cases: presets, verify commands, mapping-form schema | ACI |

The contract that makes a split possible already exists. **Every trace returns the same `run` shape**, and the scene, timeline, inspector, and CLI box consume only that shape:

```js
run = {
  nodes: {id: {type, label, xyz, tep?, port?}},   // devices and endpoints
  links: [[a, b], ...],
  steps: [{id, label, title, at, detail, facts: [[k, v]], check: {on, cmd, why, approx}}],
  outcome: "deliver" | "deny" | "unreachable" | "unsupported",
  ...
}
```

## Target: a core plus technology packs plus vendor command sets

```
core/        topology + automatic layout, 3D scene, timeline, inspector, CLI box,
             use-case picker, mapping form, persistence
devices/     device types: shape, port layout, pipeline stages
             (leaf, spine, router, firewall, host, ...)
tech/aci/    schema, validate(), trace(), use cases, golden traces
tech/evpn/   VXLAN BGP EVPN: same interface, different semantics
vendors/     command sets per technology: nxos, eos, junos, ...
```

### A technology pack

```js
{
  id: "aci",
  schema,                 // what the mapping form edits
  sample,                 // the demo configuration
  validate(cfg),          // throws a readable Error, returns an index
  trace(cfg, index, flow) // returns run (shape above), step.check left empty
  useCases,               // today's packs.js entries
}
```

### A vendor command set

The same EVPN trace needs NX-OS, EOS, or Junos commands. So commands move out of `trace()` and into a table keyed by step ID:

```js
{ tech: "evpn", vendor: "eos",
  commands: { lookup: (step, ctx) => ({cmd: "show bgp evpn route-type mac-ip " + ctx.dst.ip, why: "..."}) } }
```

Today's `checkFor()` in `model.js` is the first such table: ACI on NX-OS.

## Roadmap

1. **Publish the ACI twin as it is.** ✅ This repository.
2. **Extract the core.** Free the topology: any number of devices, automatic layout, IDs no longer locked. Move ACI into `tech/aci/`. Keep every existing test green during the move.
3. **Second technology: VXLAN BGP EVPN.** It is close to ACI (VNIs, VTEPs, anycast gateway) but uses BGP EVPN route types 2 and 5 instead of COOP and the spine proxy. If the core is right, the second pack needs no scene changes.
4. **Second vendor for the same technology** (for example EVPN on Arista EOS). This proves the vendor layer is separate from the semantics.
5. **Topology import** from containerlab (and EVE-NG/GNS3 exports), so an emulated lab can be explained step by step.
6. **Community packs**, each with its golden traces and sources (see CONTRIBUTING.md).

## Design rules to keep

- **Pure functions.** `trace()` is deterministic and side-effect free. That is what makes golden-trace tests possible.
- **No dependencies, works offline.** The canvas renderer is hand-written on purpose: anyone can open `index.html` from disk.
- **Explain, don't emulate.** A step exists only if it teaches a decision. Packet Walk models the logical pipeline, not a specific ASIC.
