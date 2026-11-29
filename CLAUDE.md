# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A browser-only teaching simulator for a Cisco ACI pod with two leaves and two spines. It is the first technology pack of **Packet Walk** (github.com/eduardd76/packet-walk, Apache-2.0). It is plain vanilla JS with no build step, no package.json, and no dependencies; tests use Node's built-in runner. The planned core/plugin split is in `docs/ARCHITECTURE.md`. The "3D" view is a hand-written 2D-canvas projection (`scene.js`). It does not use Three.js or WebGL. Do not add npm tooling, frameworks, or external network calls unless asked: the README describes this as an offline edition with no external packages, APIs, or sign-in.

## Running

```sh
python3 -m http.server 8000 --bind 127.0.0.1   # then open http://127.0.0.1:8000/
```

Opening `index.html` directly also works. Serving over loopback gives a stable origin for `localStorage`.

Tests: `node --test` (Node's built-in runner, no install). `trace.test.js` encodes the README's "Try a few traces" table and also checks that `sample-fabric.json` matches `TwinConfig.demo`. Run one test with `node --test --test-name-pattern="Spine 202"`.

This works because `config.js` and `model.js` end with `if (typeof module!=="undefined") module.exports=...`. For ad-hoc checks:

```sh
node -e 'const C=require("./config.js"),M=require("./model.js");const i=C.validate(C.demo);
const r=M.trace(C.demo,i,{source:"web01",destination:"api01",protocol:"TCP",dstPort:22});
console.log(r.outcome, r.steps.map(s=>s.id))'
```

The README's "Try a few traces" table gives the expected outcomes for the sample fabric. Use it as the regression check after you change `model.js`.

## Architecture

Scripts load as classic `defer` scripts in this order: `config.js`, `model.js`, `scene.js`, `packs.js`, then `app.js`. They talk through globals, not modules:

- **`TwinConfig`** (`config.js`) exposes `{demo, validate}`. `validate(cfg)` throws an `Error` whose message is shown to the user. On success it returns an **index**, an object of `Map`s keyed by entity ID (`index.leaves`, `index.epgs`, `index.bds`, and so on). Validation enforces the fixed topology: leaf IDs must be `l101`/`l102` and spine IDs `s201`/`s202` (only the names change). It also checks entity counts, unique VNIDs, pcTags unique per VRF, non-overlapping BD subnets per VRF, endpoint IPs inside their BD subnet, and consistent port/VLAN→EPG attachments.
- **`AciLab.trace(cfg, index, flow)`** (`model.js`) is a pure function. It takes `flow = {source, destination, protocol, dstPort, unavailableSpine?, learned?, traffic?}` (`traffic` is `"unicast"` by default, or `"arp"`) and returns `run = {nodes, links, steps, outcome, spine, local, ...}`. `outcome` is `deliver`, `deny`, `unreachable`, or `unsupported` (cross-VRF traffic is not modeled). Each step is `{id, label, title, at, detail, facts}`. `at` is the node ID where the step happens, and `facts` holds the `[key, value]` pairs shown in the inspector. All the user-facing teaching prose lives in this file.
- **`createAciScene(canvas, onSelect)`** (`scene.js`) returns `{draw, focus, reset}`. It is stateless with respect to the trace and redraws from `run` every frame. It lays out the steps for each leaf as clickable blocks inside that leaf's chassis.
- **`TwinPacks`** (`packs.js`) holds the use cases ("packs"): pure data and functions, tested in `packs.test.js`. Each pack has `presets` (trace flows), `verify` command templates (`{type.id.key}` placeholders, resolved against the active config), and a group and summary. `entitiesFor(pack, cfg)` derives the map-to-your-lab form from the presets: endpoints → EPGs → BDs → VRFs, the contracts between those EPGs, and both leaves. Nobody lists fields by hand. `applyValues` edits values by ID and never changes IDs, so presets stay valid on a learner's mapped config.
- **`app.js`** owns all state (`configuration`, `index`, `run`, `step`, `phase`, `playing`). It wires the DOM and runs the `requestAnimationFrame` loop, which calls `scene.draw(run, step, phase)`. It also persists a valid config to `localStorage` under key `vexpertai.aci-twin.v1` and falls back to `demo` if the stored config is missing or invalid.

### Cross-file contracts that are easy to break

- **Step IDs are load-bearing.** `scene.js` special-cases `ingress`, `transit`, `deliver`, and `policy` for packet-path geometry and the deny highlight. `app.js` keys the outcome text on `policy`, `stop`, and `deliver`. Step IDs must be unique within a run, because `scene.js` maps `stage.id` to a position.
- **Port labels:** `web`/`app` nodes carry `port` ("Eth1/10 · VLAN 110", or the L3Out interface for the router). `scene.js` draws it on the access link and highlights it on the `ingress`/`deliver` step.
- **Endpoint node keys are fixed.** `trace` always names the source endpoint node `web` and the destination node `app`, whatever the endpoint names are. `scene.js` relies on these keys.
- **Layout is hard-coded** for the four switch IDs in `model.js` (`layout`). This is why `validate` locks those IDs.
- **The demo is duplicated.** `TwinConfig.demo` in `config.js` and `sample-fabric.json` hold the same data, and you must keep them in sync. `app.js` shows the sample-scenario buttons only when the active config deep-equals `demo` (`JSON.stringify` comparison). The scenario buttons are generated from `TwinPacks` presets, which refer to sample IDs (`web01`, `api01`, `bil01`, `web-orders`, …). A preset whose endpoints or contract are missing from the active config is shown disabled, not hidden. Changing the demo also means checking `packs.js` IDs and updating `sample-fabric.json` (regenerate with `JSON.stringify(TwinConfig.demo,null,2)`), the README trace table, and `trace.test.js`.
- **Preset ports come from contracts.** Write `permit:"<contractId>"` (use the contract's first port and protocol) or `avoid:"<contractId>"` (use a port the contract does not allow), not a fixed `dstPort`. Otherwise a learner who maps their own ports gets a "Permit" button that drops. Always run a preset through `TwinPacks.resolveFlow` before `AciLab.trace`.
- **Cache busting:** `index.html` loads assets with `?v=N`. Bump `N` whenever you change a JS or CSS file. Otherwise browsers can pair the new HTML with old cached scripts: for example, a new scenario button ends up calling an old `demoFlows` with no entry for it.
- **Policy semantics:** a contract matches when consumer = source EPG, provider = destination EPG, the protocol matches, and `dstPort` is in `ports`. Contracts are directional, so there is no reverse match. Traffic within one EPG is permitted unless `isolated: true`. The first eligible spine in `cfg.spines` order is chosen.
- **Where policy runs:** `learned` defaults to true. `learned:false` applies only between leaves, and models a first packet: the lookup misses, the outer destination is the spine-proxy TEP, the `transit` step becomes a COOP lookup, and policy runs on the egress leaf after `decap` and `egress-lookup`. So the `policy` step (and a drop) can be on either leaf. Never assume the `policy` step is on `source.leaf`. With egress enforcement, an unreachable path is reported before policy, because the packet never reaches the deciding leaf.
- **Policy is decided in one place:** `decide(cfg, vrf, srcGroup, dstGroup, flow)` in `model.js`. Both trace paths call it. Its order is: unenforced VRF → intra-EPG (isolation) → forward contract on the destination port (with `"any"` = vzAny) → return rule (`applyBothDirections`, with the source port when `reverseFilterPorts`) → preferred group → implicit deny. It returns `{permits, rule, zoning, text}`, and every policy step shows `zoning` as the "Zoning rule" fact. Change policy semantics there only. Flows carry `srcPort` (default 51000). Presets use `replyTo:"<contractId>"` for replies (source port = the contract's port).
- **L3Out (north-south):** a flow whose `source` or `destination` is `"ext"` (plus `externalIp`) goes to `traceExternal`, a separate path in `model.js`. Routes (`l3out.routes`) decide forwarding, and `classifyExternal(cfg, vrf, ip, role)` decides the pcTag by longest prefix across all `externalEpgs` in the VRF. For 0.0.0.0/0 the pcTag is 15 as a destination and the VRF pcTag as a source. Policy always runs on the compute leaf: before the fabric for outbound traffic, after it for inbound. The router reuses the `web` or `app` node slot. `run.stopText`, when set, overrides the stop-step outcome text. Presets name outside addresses with `externalFrom:"<extEpgId>"`. `TwinPacks.outsideAddress` picks an IP that really classifies into that EPG on the active config, so presets follow mapped subnets. `portFrom` takes a contract's port without implying a permit.
- **Flooding and ARP:** these follow the optional BD fields `unknownUnicast` (`proxy`/`flood`), `arpFlooding`, and `gipo`. Flooded traffic uses the GIPo as the outer destination, and its `transit` step is labelled "Replicate". ARP always gets an implicit-permit `policy` step at ingress and never consults contracts. ARP to a host in a different BD becomes a gateway ARP that ends at the ingress leaf: `local` is true, the `app` node is the reply, and `run.host` is set to the reply label because `scene.js` labels the `app` node from `run.host`. `run.deliverText`, when set, overrides the "Delivered to …" outcome text in `app.js`.
- **Switch commands per step:** `checkFor(step, ctx)` in `model.js` gives every step a `check = {on, cmd, why, approx}`, built from the trace's own values (tenant:VRF, VRF VNID as zoning scope, pcTags, IPs, ports). `on` is the step's switch label or `"APIC"`. `app.js` (`paintCheck`) shows it in the `#cli` overlay on the diagram, so it updates while the packet plays. A new step ID needs a `case` in `checkFor`; `packs.test.js` fails if any preset step has no command.
- `scene.draw` receives `.65` as `phase` when the walkthrough is paused at a step boundary or when `prefers-reduced-motion` is set.

## Conventions

- The code style is dense: short names, minimal whitespace, and `"use strict"`. Each module is an IIFE that returns a small API. Match the style of the file you edit.
- The DOM is built with `createElement`/`textContent`/`replaceChildren`, never `innerHTML`. Config text comes from user-imported JSON, so keep it that way.
- Imported files and editor content are capped at 512 KB.
