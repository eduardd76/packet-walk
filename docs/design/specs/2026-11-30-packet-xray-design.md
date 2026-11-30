# Packet x-ray: design

Status: draft for approval · 2026-11-30 · branch `packet-xray`

## Intent and why

Network engineers struggle to *see* what a device running complex protocols does to a packet: which header is added, read, rewritten or removed, and why. Packet Walk already shows where the packet is (diagram), what the device decides (facts) and how to check it (CLI). It does not show **the packet itself**. The x-ray adds that: the header stack at every step, with the changes made at that step.

It is also the building block for the next project, an end-to-end walk across two domains (ACI fabric → L3Out → SD-WAN edge → overlay → branch), where the lesson is watching the packet change at the seam. Without the x-ray an end-to-end walk is just a longer line.

The goal behind both is community reach (engineers sharing "finally I see it") and later a team product for vExpertAI.

## Goals

- At every step of every trace, show the packet's header stack, outermost first, with real values from the trace.
- Make each change visible and named: **added**, **removed**, **changed** (old → new), **read** (the field this step's lookup or policy used). Each has a glyph and a word; colour is never the only signal.
- The change lands when the moving packet reaches the step's block on the device, so cause and effect line up.
- Works for ACI, VXLAN EVPN and SD-WAN, and the data contract already supports a multi-domain run.
- Works at 390 px phone width with no horizontal scroll, and with `prefers-reduced-motion`.

## Non-goals

- Share link and PNG export (postponed; the ribbon is designed to look good in a screenshot).
- The end-to-end multi-domain trace itself (next project).
- Pinning a step to compare two stacks; timeline domain bands (come with end-to-end).
- Fields the model does not compute: TTL, checksums, ESP SPI/sequence, IP ID, DSCP. No fake values.

## Anti-goals (a failure even if it works)

- A value that looks real but is not modelled. CCIE users will catch it and stop trusting the tool. Illustrative values are marked `≈` with a tooltip (as `check.approx` does today).
- Pushing the diagram off the hero spot or making it smaller in a way that hurts reading the fabric.
- Technology knowledge in the core (`core/app.js`, `core/scene.js`).
- Animation that delays stepping: fast clicking or jumping must always feel instant.

## Approaches considered

1. **Each pack's trace outputs the packet (chosen).** Every step carries its full stack; the core diffs consecutive steps and draws. Values come from the same trace logic as the explanation, so they cannot drift; tests can check every preset; end-to-end stitches by handing the packet across.
2. A per-pack display hook that builds the stack separately. Less trace change, but a second copy of forwarding logic that can disagree with the trace, and unusable for end-to-end.
3. The core infers headers from the existing prose facts. Brittle and puts technology vocabulary in the core. Rejected.

Placement (three UI/UX reviews, chosen by the owner): **a ribbon docked inside the bottom of the diagram**, starting from the packet dot. Rejected: a split step card (narrows the prose) and a right-column panel (moves use-case traces and "Map to your lab" behind a menu). All reviewers rejected a callout inside the canvas (moves, covers devices, unreadable on phone, not selectable).

## Decided design

### Data contract (pack → core)

Each step gets `packet`: the full stack after that step, outermost layer first.

```js
step.packet = [
  { id:"outer-ip", name:"Outer IP", group:"IPsec · SD-WAN overlay",
    fields:[["src","172.16.201.1"],["dst","172.16.100.1"]] },
  { id:"udp", name:"UDP", group:"IPsec · SD-WAN overlay", fields:[["dst port","12346"]] },
  { id:"esp", name:"ESP", group:"IPsec · SD-WAN overlay", fields:[["VPN label","1002"]], enc:true, approx:["VPN label"] },
  { id:"ip", name:"IP", group:"Original packet", fields:[["src","10.201.10.11"],["dst","10.100.10.10"]], read:["dst"] },
  { id:"tcp", name:"TCP", group:"Original packet", fields:[["ports","51000 → 443"]] },
]
```

- `id` is stable across steps for the same header (diffing key). Unique within a step.
- `fields` are `[key, value]` pairs; values are strings. Keys unique within a layer.
- `read` (optional): the field keys this step's decision used. Only the pack can know this.
- `enc` (optional): the layer and everything inside it is encrypted on the wire (drawn hatched, values still shown dimmed because this is teaching).
- `approx` (optional): keys whose values are illustrative (`≈`).
- `group`: the envelope name shown as a bracket over its layers ("iVXLAN · ACI fabric", "Original packet"). In an end-to-end run it also carries the domain.

The run also carries `run.packet`: the packet **as it arrives** on the first device's port, before any step. Step 1 is diffed against it, so a change made at ingress (for example the access 802.1Q tag consumed by classification) is shown on the ingress step. *(Builder-check answer; my call.)*

The core computes the diff against the previous step's `packet` (or `run.packet` for step 1): layer present now but not before = **added**; present before but not now = **removed** (shown as a struck-through ghost for this step only); same layer with a field value changed = **changed** (old struck through → new). A step on which the packet is dropped (`policy` deny, `stop`) keeps the stack and the ribbon gets a drop end cap ("✕ dropped on Leaf-101").

A pure function `PacketWalk.xray.diff(prev, cur)` lives in a new `core/xray.js` (classic script, `module.exports` tail like the others) and is unit-tested in `node --test`.

### Values the model does not hold *(builder-check answer; my call)*

- **Protocol constants** (UDP 4789, iVXLAN 48879, IPsec base port 12346) are shown as plain values: they are defined by the protocol or platform, not invented.
- **Addresses the config does not hold** (ACI BD gateway MAC, ACI spine-proxy anycast TEP, an L3Out router's MAC, any rewritten inner MAC) are shown as a **descriptive value in the slot**, e.g. `BD gateway MAC`, `spine-proxy TEP`, `router MAC`, styled as a description (italic, not mono-bright), never as a made-up address. No new config fields in this project.
- `≈` stays for values the trace computes but are illustrative (the SD-WAN VPN label).

### What each pack shows (to be checked by CCIE review before merge)

- **ACI:** arrives as Ethernet (MACs) + 802.1Q (access VLAN) + IP + TCP. The tag is consumed at ingress classification. Encap adds outer IP (source TEP → destination TEP), UDP (iVXLAN port), iVXLAN (VRF or BD VNID, source pcTag/sclass, policy-applied bit). Lookup and policy steps mark what they read (dst IP, pcTags). Decap removes the outer layers. Deliver rewrites MACs when routed (source = BD gateway MAC) and adds the egress 802.1Q tag. L3Out paths follow the same idea for the router side.
- **VXLAN EVPN:** arrives as Ethernet + 802.1Q + IP + TCP. Encap adds outer Ethernet (only if modelled, otherwise omitted), outer IP (VTEP → VTEP or VIP), UDP 4789, VXLAN (L2VNI when bridged, L3VNI when routed, with inner MAC rewrite when routed). Decap removes them; deliver adds the egress VLAN tag.
- **SD-WAN:** arrives as IP + TCP on the service-side interface in its VPN (LAN Ethernet omitted: MACs are not in the model). Encap adds outer IP (TLOC → TLOC), UDP (12346), ESP with the VPN label (label `≈`, as today), encrypted. Decap removes them and the label read decides the VPN. Policy and lookup steps mark what they read.
- ARP, flood and L3Out traces get a sensible stack too (ARP payload as its own layer; flood outer destination = the multicast/replication target as the trace already computes).

### Placement and look

- **Desktop/tablet (viewport wide enough):** an HTML band (not canvas) docked inside the bottom of `.viewport`, frosted surface. Its left cap is a static dot in the packet's colour (pure CSS, not tethered to the moving dot; *my call*). Layers run left to right, outer to inner, each a segment: small mono caps layer name, values in mono with tabular numbers; unchanged fields dimmed. A bracket above groups layers by envelope ("+ IPsec overlay · added on Branch-1", "Original packet"); the original-packet group stays pinned at the right. The orbit/zoom hint moves out of the bottom bar.
- The scene reserves the band's height as **camera padding**, not as node coordinates, so `core/topology.test.js`'s pinned 2×2 coordinates do not change.
- **Narrow screens and phone:** the ribbon becomes a strip attached directly under the viewport, layers stacked vertically (outermost on top, as Wireshark), unchanged inner layers folded into one row ("▸ 2 inner layers unchanged", expandable). No horizontal scroll.
- **States:** `+ added` (mint left rule), `− removed` (dashed ghost, struck through, for one step), `Δ changed` (amber, old → new), `◉ read` (underline on the field in the ribbon). CURRENT DECISION is not cross-highlighted in this project: its keys are prose and the core cannot match them without technology knowledge (*my call*; a fact→field link can come later). Encrypted: diagonal hatching over inner layers, a lock on the encrypting layer, caption "encrypted: the transport sees only the outer headers".
- **INNER FLOW becomes FLOW CONTEXT** (*my call*): the addresses and ports move to the ribbon, so each pack's `ui.flowFacts` drops those duplicates and keeps the context that is not a header (ACI EPG and VRF, EVPN VNI and VRF, SD-WAN VPN, ARP "who has X?"). Nothing the learner sees today is lost.
- **Timeline:** each stage button gets a small bar whose height is the stack depth at that step and a tiny `+`/`−`/`Δ` marker, so the encap/decap profile is visible before pressing Play.

### Motion

- The diff commits when the dot reaches the step's block (the phase at which the block lights), not when the step index changes.
- Added: slide 6 px + fade in, 200 ms, `cubic-bezier(.23,1,.32,1)`; several adds stagger 40 ms from inside out (real encapsulation order); total under 300 ms. Changed: new value rises 3 px + fade, strike draws with `scaleX`. Removed: fades to 40 %, gone at the next step; neighbours slide with transforms, never width animation.
- Jumping more than one step, clicking a stage, or keyboard repeat renders without animation. CSS transitions only (interruptible).
- Reduced motion: no movement, states appear at once; glyphs and words carry the meaning.
- Accessibility: an `aria-live="polite"` line announces the diff in words ("Added Outer IP, UDP, ESP" / "Removed VXLAN").

## Constraints

- Vanilla JS, classic `defer` scripts, DOM via `createElement`/`textContent`, never `innerHTML`; no libraries, no build.
- `core/` stays technology-neutral: it renders whatever `packet` it receives.
- `node --test` must stay green; `core/contract.test.js` gains checks that every step of every preset has a non-empty `packet`, unique layer ids, and `read`/`approx` keys that exist in the layer's fields.
- Golden traces (`tech/*/trace.test.js`) gain stack assertions for key steps (encap, decap, deliver) per pack.
- Bump the cache version to `v=36`.
- Docs: `docs/TECH-PACK.md` (the `packet` contract), `docs/DEVELOPING.md`, README.
- Before merge: CCIE EI review of every pack's stacks (as for SD-WAN) and a fresh code review.

## Left to the builder

- Exact segment widths, truncation of long unchanged values (e.g. last octets with full value on hover/focus), and the breakpoint where the ribbon switches to the vertical strip (around 900–1100 px; choose by testing the widest SD-WAN and ACI stacks).
- How the scene exposes the "block lit" moment to the app (e.g., the phase threshold already used for the rest pose `.65`).
- Exact field keys per layer, as long as they are short, consistent across packs (`src`, `dst`, `VNI`, `VLAN`, `ports`), and modelled.
