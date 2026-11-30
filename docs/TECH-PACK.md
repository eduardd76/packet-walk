# Writing a technology pack

A technology pack teaches one forwarding technology: Cisco ACI today, and later VXLAN EVPN, OSPF, a firewall, and so on. The core draws the 3D scene, runs the timeline, and shows the inspector and switch commands. The pack decides **what happens to the packet, and why**.

`tech/evpn/` is the smallest complete pack with a Switches dialog, `tech/sdwan/` one without (its own node types and a controller), and `tech/aci/` the largest. Read one next to this page.

## Files

```
tech/<id>/
  model.js        trace(): the forwarding and policy logic (pure function)
  config.js       sample config + validate()
  packs.js        use cases: presets, verify commands, mapping-form schema
  topology.js     optional: Switches dialog hooks (new-switch defaults, importers)
  pack.js         registers everything with PacketWalk.registerTech(...)
  *.test.js       golden traces (Node's built-in runner)
```

The split into `model.js`, `config.js` and `packs.js` is a convention, not a requirement. The core only sees what `pack.js` registers.

Then add the scripts to `index.html`, after `core/registry.js` and before `core/scene.js`:

```html
<script defer src="tech/<id>/config.js?v=N"></script><script defer src="tech/<id>/model.js?v=N"></script>
<script defer src="tech/<id>/packs.js?v=N"></script><script defer src="tech/<id>/topology.js?v=N"></script>
<script defer src="tech/<id>/pack.js?v=N"></script>
```

Once two or more packs are loaded, a **Technology** picker appears in the header. `?tech=<id>` in the URL opens a pack directly.

Why classic scripts and not ES modules: `index.html` must work when it is opened from disk, and browsers block ES modules on `file://`. Every file ends with `if (typeof module!=="undefined") module.exports=...` so Node tests can `require` it.

## The registration

```js
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Model = typeof MyModel!=="undefined" ? MyModel : require("./model.js");
  // ...
  Core.registerTech({
    id: "evpn",                       // URL and storage key: ?tech=evpn, packetwalk.evpn.config
    name: "VXLAN EVPN",               // header and picker
    title: "EVPN Fabric",             // page heading
    sample,                           // demo config object
    validate(cfg),                    // throw Error(readable message), or return an index
    trace(cfg, index, flow),          // return a run (below)
    useCases,                         // Core.useCaseKit({schema, typeLabels, packs, available,
                                      //   resolveFlow, entitiesFor}) adds find, label, applyValues,
                                      //   resolve; see tech/evpn/packs.js
    legacyStorageKey,                 // optional: read saved configs from an older key once
    ui: { ... },                      // optional hooks, below
  });
})();
```

`registerTech` throws if `id`, `name`, `sample`, `validate`, `trace` or `useCases` is missing, or if the `id` is already registered.

### UI hooks (`ui`)

| Hook | Used for | Default |
| --- | --- | --- |
| `endpoints(cfg, index)` → `[[id, label]]` | Source and destination lists. Include `["ext", "…"]` to offer an outside address (the core then asks for an IP and sets `flow.externalIp`). | required |
| `summary(cfg, index)` → `{title, cards:[{title, info}]}` | Heading next to the title, with an expandable list | the pack name |
| `focusTargets(cfg)` → `[[nodeId, name]]` | Camera buttons after "Full fabric". With more than four, only targets drawn open in the current run get buttons; the rest go in a "+N more…" select | none |
| `topology` → see below | The **Switches** dialog (add, rename, remove switches, links, import) | button hidden |
| `failable` → `{label, choices(cfg)}` | "Unavailable …" select; the chosen ID is passed as `flow.unavailableSpine`. It may name any node (EVPN offers spines and vPC member leaves); the scene marks `run.unavailableSpine` down and dashes its links | hidden |
| `options` → `[{key, label, default, title}]` | Checkboxes in Custom trace; each becomes `flow[key]` | none |
| `traffic` → `[[value, label]]`, `noPorts` → `[value]` | Traffic types, and those without L4 ports | IP unicast |
| `checkFlow(flow)` → `""` or a message | Extra validation before tracing | none |
| `flowFacts(run)` → `[[k, v]]` | INNER FLOW in the inspector | source and destination names |
| `choices(of, cfg)` → `[[id, name]]` | Options for mapping-form fields `{type:"ref", of}` | required if a field uses `ref` |
| `viewLabel`, `tagline`, `mapperIntro`, `editorIntro` | Text | generic text |
| `notes` → `[paragraph]`, `links` → `[[text, url]]` | The "Model scope" panel | hidden |

### The Switches dialog (`ui.topology`)

The core edits `cfg.leaves`, `cfg.spines` and `cfg.links` (`[leafId, spineId]` pairs) in a draft, then validates the result with the pack's `validate`. Everything technology-specific comes from this hook:

```js
topology: {
  leafFields: [{key:"tep", label:"TEP address", type:"ipv4"}],   // type: "ipv4" | "mac" | "text"; name is always shown
  limits: {leaves:24, spines:8},                                   // optional: disables "Add" at the limit
  newLeaf(cfg) → {id, name, ...leafFields},                        // smart defaults for the next leaf
  newSpine(cfg) → {id, name},
  leafRefs: [{list:"endpoints", key:"leaf", label:"endpoint"}],    // config items that point at a leaf
  importers: [{id, label, help, placeholder,
               parse(text, cfg) → {leaves, spines, links, notes:[string]}}],  // throw Error(message) on bad input
}
```

`cfg` passed to `newLeaf`, `newSpine` and `parse` is the config with the draft topology. The core helpers in `PacketWalk.topology` make these short: `next(values, fallback)` continues a numbering (`l102` → `l103`, `Leaf-2` → `Leaf-3`), `fullMesh(leafIds, spineIds)`, `leafUsers(cfg, leafRefs, test)` and `applyTopology(cfg, topo, leafRefs, moves)`; `PacketWalk.net.nextIp(addresses)` and `net.nextMac(macs)` pick the next free address. When a leaf that `leafRefs` items use disappears, the dialog asks where to move them (`moves = {oldLeafId: newLeafId}`) or lets the user keep it. See `tech/aci/topology.js` (APIC topSystem/fabricLink import) and `tech/evpn/topology.js` (`show nve peers` import).

## The run: what `trace()` returns

```js
{
  nodes: {
    [id]: {type, label, xyz:[x,y,z],      // every device and endpoint
           compact?,                      // a leaf the packet does not use: small closed box, faint links
           pipeline?, standby?,           // pipeline: draw an open chassis with one block per step;
                                          // standby: block labels before traffic reaches it
           port?, tep?},                  // port: label on the endpoint's access link
    web: {...}, app: {...},               // the source and destination endpoint, always these keys
  },
  links: [[nodeA, nodeB], ...],           // "web" and "app" link to the device they hang off; the
                                          // first "web"/"app" link carries the port label
                                          // [a, b, {kind:"peer", label}]: a styled device-to-device
                                          // link (doubled amber line, label at its midpoint), e.g.
                                          // EVPN's vPC peer-link "peer-link Po1 · VIP 10.0.0.34"
                                          // [a, b, {kind:"control"}]: a control-plane session (thin, dashed,
                                          // dim), never part of the packet path, e.g. SD-WAN edge ↔ vSmart
  steps: [{
    id,                                   // unique in the run
    label, title, detail,                 // block label, heading, the explanation
    at,                                   // the node it happens on
    facts: [[key, value], ...],           // CURRENT DECISION in the inspector
    check: {on, cmd, why, approx},        // the switch command shown on the diagram (optional)
    hop?,                                 // true: the packet moves straight from the previous step's
                                          // node to this one (e.g. across EVPN's vPC peer-link)
  }],
  outcome: "deliver" | "deny" | "unreachable" | "unsupported",
  spine,                                  // the node a "transit" step crosses
  source, destination, protocol, dstPort, srcPort, host,
  deliverText?, stopText?,                // override the outcome text
}
```

Step IDs with roles in the scene and app:

| ID | Role |
| --- | --- |
| `ingress` | The packet path starts at the `web` node |
| `transit` | The path goes through `run.spine` |
| `deliver` | The path ends at the `app` node; the outcome reads "Delivered" |
| `policy` | Drawn red when `outcome` is `deny`; the outcome reads "Dropped on …" |
| `stop` | Ends the run without delivery |

Use `PacketWalk.layout.fabric(leafIds, spineIds, focus)` for leaf/spine positions, or set `xyz` yourself. The scene fits whatever you return. `focus` lists the leaves this trace uses (source and destination leaf, border leaf). It returns `{xyz, compact}`: with up to four leaves every leaf stays an open chassis in one row (the 2×2 sample's coordinates never change); with more, the focus leaves are open in front and the others are in `compact` (a `Set`), placed in up to three rows behind. Give a compact leaf `compact:true` and no `pipeline`, so the scene draws it as a small closed box with its name; never put a step on a compact node (`core/topology.test.js` checks this on a 12-leaf fabric). `layout.clos(...)` returns just `xyz`. `PacketWalk.net` has IPv4 and MAC helpers (`ipNumber`, `parsePrefix`, `inPrefix`, `isMac`).

## Tests you get for free

`core/contract.test.js` finds every `tech/*/pack.js` and, for **every preset of every use case**, checks that the run meets the contract above: known nodes, unique step IDs, steps on known nodes, links between known nodes, `web` and `app` present. You still write the golden traces (see CONTRIBUTING.md). The contract test only proves the scene can draw your run, not that it is right.

```sh
node --test
```
