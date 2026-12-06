# Writing a technology pack

A technology pack teaches one forwarding technology: Cisco ACI today, and later VXLAN EVPN, OSPF, a firewall, and so on. The core draws the 3D scene, runs the timeline, and shows the inspector and switch commands. The pack decides **what happens to the packet, and why**.

`tech/evpn/` is the smallest complete pack with a Switches dialog, `tech/sdwan/` one without (its own node types and a controller), `tech/sda/` one that draws control-plane messages as `hop` steps in their own leg, and `tech/aci/` the largest. Read one next to this page.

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

**Vendor.** Every pack names its vendor (`vendor: "Cisco"`), or one per dialect. The header lists vendors first and then only that vendor's technologies (`PacketWalk.vendors()`, `techsFor(vendor)`); `?vendor=` takes a vendor name or a dialect ID, and the choice is remembered (`packetwalk.vendor`). A link to a technology the current vendor lacks switches to the technology's vendor.

**Flavors (optional).** One technology with several walks over the same lab (MPLS: L3VPN + SR, SR-TE + TI-LFA, RSVP-TE + FRR, L2VPN) adds `flavors: [[id, label], …]` (the first is the default) and `forFlavor(id)`, which returns a variant with the same `id`, `sample`, `validate` and storage, plus `flavor` and `flavorLabel`, and its own `trace`, `useCases`, `title` and `ui` texts. `PacketWalk.tech(id, dialect, flavor)` returns it (an unknown flavor falls back to the first). In the header the technology's tab becomes a menu button (`name ▾`) listing the flavors; the link is `?tech=<id>&flavor=<flavor>`, the last flavor is remembered (`packetwalk.<id>.flavor`), and the phone select lists one option per flavor. A link `[a, b, {kind:"down", label}]` is drawn as a failed link (broken red dashes and a ✕), and `[a, b, {kind:"blocked", label, at?}]` as an STP-blocked link (amber dashes and a ⊘; with `at` naming the end whose port blocks, the label sits next to that port instead of at the midpoint). Example: `tech/mpls/pack.js`, where each flavor lives in its own file and registers in `tech/mpls/flavors.js`.

**Nested lists in the mapping form (optional).** A schema type may be a path to a list inside an object of the lab, with `/` between keys: `"mcast/sources"` is `cfg.mcast.sources`. `find`, `applyValues` and `resolve` (`{mcast/sources.video-1.ip}`) follow the path; a plain type is a top-level list as before.

**Unavailable for a reason (optional).** A use-case kit may add `unavailableReason(preset, cfg) → string | undefined`; the app shows it on a disabled trace instead of "needs objects that are missing" (e.g. a design one vendor does not use).

**Vendor dialects (optional).** A pack that speaks more than one vendor adds `dialects: [[id, label, vendor], …]` (the first is the default) and `forDialect(id)`, which returns a complete pack variant with the same `id`, `sample` and `validate` and a `dialect` field: its own `trace` (EVPN passes `flow.dialect` to the model), `useCases` with the same pack and preset IDs, and `ui` texts. `PacketWalk.tech(id, dialect)` returns the variant (an unknown dialect falls back to the first); `PacketWalk.dialectFor(id, vendor)` picks the variant for the vendor chosen in the header. The dialect never goes into the lab config. `core/contract.test.js` runs every preset of every variant. Example: `tech/evpn/dialects.js` (`terms`, `check`, `externalCheck` per vendor) and `tech/evpn/pack.js`; with flavors, `tech/mpls/pack.js` (each dialect variant has its own `forFlavor`). A flavor's label may differ per dialect (Campus: Switching (VLAN · STP · HSRP) on Cisco, (VLAN · STP · VRRP) on HPE Aruba): each dialect variant carries its own `flavors`, and `PacketWalk.flavors(id, dialect)` returns that variant's list (without a dialect, or one the pack lacks, the registered pack's); the header builds the flavor menu and the phone select with the vendor's dialect. Campus flavors declare their per-dialect texts in a block named after the dialect (`aoscx:{label, title, tagline, summary, endpoints, notes, links, options, failable, flowFacts, packs:{<useCaseId>:{title, summary, verify}}, unavailable, typeLabels, schemaLabels}`; `unavailable` is `{<presetId>:reason}`, `(preset, cfg)=>reason`, or one reason string for the whole flavor; see `tech/campus/pack.js`); anything left out keeps the flavor's IOS XE value. Where the lab names interfaces is declared with `ports` (`[list, key, deviceKey]` entries or an accessor `(cfg)=>[[object, key, device], …]` for nested lists); `CampusDialects.labFor(dialect, cfg, index)` renames per flavor (collisions get the next free port on the device; a flavor that fails revalidation keeps its names alone; a flavor unavailable as a whole is skipped).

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
| `incidents(cfg, index)` → `[incident]` | A fault-and-fix incident under the timeline (the first one returned). An incident is data: `{id, title, summary, note, flowLabel, agent:{label, platform?, xyz?}, broken, fixed, steps:[{on, cmd, output:[line], finding, inject?:{cmd, source}}], rootCause, change:{on, lines, blast, rollback}, postCheck:[{on, cmd, output}]}`. `broken` and `fixed` are flows the pack's own `trace` runs; `on` names a node by its label; outputs are illustrative and shown as ≈. `core/incident.js` plays it under controls outside the agent: only `show` commands run (an `inject` command, an instruction planted in device data, is denied and logged), a change needs the operator's Approve, Stop agent ends the session, the fixed flow is traced again by the model as the only proof, and every action goes into an audit log chained by checksums. While it is open the scene draws the agent (`agent.xyz`) with a control link to each device it queried. Example: `tech/evpn/incidents.js` (Enterprise SONiC only) | hidden |

### The Switches dialog (`ui.topology`)

The core edits `cfg.leaves`, `cfg.spines` and `cfg.links` (`[leafId, spineId]` pairs) in a draft, then validates the result with the pack's `validate`. Everything technology-specific comes from this hook:

```js
topology: {
  leafFields: [{key:"tep", label:"TEP address", type:"ipv4"}],   // type: "ipv4" | "mac" | "text"; name is always shown
  limits: {leaves:24, spines:8},                                   // optional: disables "Add" at the limit
  newLeaf(cfg) → {id, name, ...leafFields},                        // smart defaults for the next leaf
  newSpine(cfg) → {id, name},
  leafRefs: [{list:"endpoints", key:"leaf", label:"endpoint"}],    // config items that point at a leaf;
                                                                   // within:"interfaces" reaches a nested list
                                                                   // (e.g. firewalls[].interfaces[].leaf)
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
                                          // [a, b, {kind:"blocked"|"down", label}]: an STP-blocked (at?: the blocking end) or failed link
                                          // [endpoint, device, {kind:"radio", label}]: an endpoint on the air
                                          // (cyan dots, wave arcs at the device end; the label is drawn at the
                                          // midpoint unless it equals the endpoint's port label, which is still
                                          // drawn on its first link), e.g. a Wi-Fi client ↔ its AP
                                          // [a, b, {kind:"tunnel", label}]: a logical tunnel between two devices
                                          // (thin violet dash-dot, lifted above the floor, label at the midpoint,
                                          // faint toward a compact node), never the packet's path: the packet
                                          // still moves by transit, via and hop. E.g. CAPWAP AP ↔ WLC.
                                          // core/contract.test.js rejects any other kind.
  steps: [{
    id,                                   // unique in the run
    label, title, detail,                 // block label, heading, the explanation
    at,                                   // the node it happens on
    facts: [[key, value], ...],           // CURRENT DECISION in the inspector
    check: {on, cmd, why, approx},        // the switch command shown on the diagram (optional)
    hop?,                                 // true: the packet moves straight from the previous step's
                                          // node to this one (e.g. across EVPN's vPC peer-link)
    from?, to?, result?,                  // branches of a replicated packet (see below)
    packet: [layer, ...],                 // the header stack after this step, outermost first (packet x-ray)
  }],
  packet: [layer, ...],                   // the packet as it arrives on the first device, before any step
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
| `policy` | Drawn red when `outcome` is `deny` and no step is marked `drop`; the outcome reads "Dropped on …" |

Two optional step fields, both technology-neutral:

- `drop:true` marks the step where the packet is dropped, whatever its ID (e.g. a firewall step after a permitting `policy` step). The scene paints it red and the outcome reads "Dropped on …". `PacketWalk.dropIndex(run)` returns that step (else the first `policy` step of a denied run, else -1).
- `via:nodeId` draws the packet from the previous step through that node to the next step, like `transit` does with `run.spine`. Use it for a second fabric crossing (e.g. `transit-2` in ACI's firewall hairpin).
- `leg:n` (1-based) groups steps into legs of the walk, e.g. before and after a firewall; `run.legs=[{label, color?}]` names them. Each leg's path stays drawn in its colour (`PacketWalk.legColor(run, n)`: the run's colour as #rrggbb, else cyan, violet, ember, then teal), a later leg bends a little aside where it crosses a device again, a node whose steps span legs gets one band of block rows per leg, and the step strip and step title carry the leg (the title shows the label up to its first " · ").
- `badge:{text, tone}` pins a short verdict above the step's node once the packet reaches it (`tone`: `permit` mint, `deny` red, `rewrite` ember). Keep `text` under about 32 characters (e.g. "✓ seq 10 a-to-b-https", "PAT → 198.19.200.2:21000").
- Branches (a packet copied several times, e.g. a multicast OIL or a flooded frame): one run may carry every copy. Steps stay in one array; each copy's steps follow the step it branched off.
  - `from:stepId` names an **earlier** step: this step's path starts at that step's block (the copy leaves the device that made it), not at the step listed before it. Only the start moves: `hop`, `transit` (through `run.spine`), `via` and `deliver` still shape the rest, and the path of `transit`/`via` still ends at the next step in the array. Without those, the path runs straight from that block to this step. A `from` that names no earlier step is ignored (the ordinary rules apply, as in `prior`).
  - `to:nodeId` names an `Endpoint` node linked to the step's `at` (put the endpoint first in the link if it has a `port` label): after the step the copy leaves through the device's front to that endpoint, drawn like `deliver` to `app`, and its port label lights up. On a `deliver` step `to` replaces `app`. Not allowed on `ingress`, `transit` or a step with `via` (their path does not end on their own node; the contract test rejects it). The main copy still ends in `deliver` at `app`; give the others IDs like `deliver-2`.
  - `result:"…"` is that step's own result line (e.g. "Delivered to PC-C", "Not forwarded: TTL 15 below threshold 16"). Without it a step with `to` reads "Delivered to <to>", a step with `drop:true` "Dropped on …". `PacketWalk.resultLine(run, i)` → `{text, bad}` is the whole rule the inspector uses (tested in `core/drop.test.js`).
  - `drop:true` may mark several steps when only some copies die: each stays red (a branch dropped earlier keeps a dim red path and block), its result line is red, and its x-ray says dropped. `run.outcome` describes the whole run (e.g. `deliver` when any copy arrived); `PacketWalk.dropIndex` still returns the first marked step.
  - `PacketWalk.prior(run, i)` returns the index of the step step `i` continues from (`from`, else `i-1`; -1 for the first step; a `from` that names no earlier step is ignored). The x-ray diffs a step against that step (and animates the change when the walk moves on from it), so a branch shows what changed since the copy left the replicating device. `core/contract.test.js` checks `from`, `to` and `result` on every preset; `core/branch-fixture.js` is a small branched run.
  - Runs without these fields draw exactly as before.
- Node hints: `tag` is a short role drawn under the name (e.g. "service"); `accent:"steel"` is a cool blue-grey palette (e.g. a load balancer). `size:"slim"` sizes the chassis to its blocks (one row) instead of the standard tray; `accent:"ember"` gives it a warm palette and a brick back wall, and its `peer` links turn ember; `shape:"cloud"` draws an endpoint as a cloud. The scene never keys on technology names: a pack chooses the hints.
| `stop` | Ends the run without delivery |

Use `PacketWalk.layout.fabric(leafIds, spineIds, focus)` for leaf/spine positions, or set `xyz` yourself. The scene fits whatever you return. `focus` lists the leaves this trace uses (source and destination leaf, border leaf). It returns `{xyz, compact}`: with up to four leaves every leaf stays an open chassis in one row (a 2-leaf fabric keeps the coordinates it always had); with more, the focus leaves are open in front and the others are in `compact` (a `Set`), placed in up to three rows behind. Give a compact leaf `compact:true` and no `pipeline`, so the scene draws it as a small closed box with its name; never put a step on a compact node (`core/topology.test.js` checks this on a 12-leaf fabric). `layout.clos(...)` returns just `xyz`. `PacketWalk.net` has IPv4 and MAC helpers (`ipNumber`, `parsePrefix`, `inPrefix`, `isMac`).

## The packet x-ray: `run.packet` and `step.packet`

The ribbon under the diagram shows the packet's headers at each step. The pack gives the full stack; the core (`core/xray.js`, `PacketXray.diff`) works out what was **added**, **removed** (shown as a ghost for one step), **changed** (old → new) and **read**, so a pack never marks those states itself.

```js
layer = {id, name, group, fields:[[key, value], ...],   // values are strings
         read?:[key],     // fields this step's decision used (underlined)
         enc?:true,       // this layer encrypts what follows it (lock, hatched inner layers)
         approx?:[key],   // computed but illustrative values (≈)
         desc?:[key]}     // a description in the slot, not an address the model holds ("BD gateway MAC")
```

- `id` must stay the same for the same header across steps (it is the diff key) and be unique in a stack. Shared IDs: `eth`, `dot1q`, `ip`, `l4`, `arp`, `outer-eth`, `outer-ip`, `outer-udp`, `vxlan`, `ivxlan`, `esp`. Shared field keys: `src`, `dst`, `VLAN`, `ports`, `type`, `dst port`, `VNI`, `VNID`, `sclass`, `SP`, `label`.
- `group` names the envelope shown as a bracket: `Original packet` for the host's packet, one group per overlay (`VXLAN · EVPN fabric`, `iVXLAN · ACI fabric`, `IPsec · SD-WAN overlay`).
- Show only what the model computes. Protocol constants (UDP 4789, 48879, 12346) are plain values; addresses the config does not hold go in as a `desc` value, never as an invented address.
- Build the stacks with `PacketXray.walk(steps, arrival, at)`, next to `checkFor`: `at(step, stack)` returns `{stack?, read?:{layerId:[keys]}}` and `walk` gives each step its own copy. See `packetsFor` in `tech/sdwan/model.js` (the smallest example).
- The scene leaves room for the ribbon with `scene.inset(px)`; layout coordinates do not change.

## Tests you get for free

`core/contract.test.js` finds every `tech/*/pack.js` and, for **every preset of every use case**, checks that the run meets the contract above: known nodes, unique step IDs, steps on known nodes, links between known nodes, `web` and `app` present, and a valid `packet` on the run and on every step (unique layer IDs, string values, `read`/`approx`/`desc` naming real fields). You still write the golden traces (see CONTRIBUTING.md). The contract test only proves the scene can draw your run, not that it is right.

```sh
node --test
```
