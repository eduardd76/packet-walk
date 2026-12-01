# MPLS Flavors Implementation Plan

**Goal:** An `MPLS ▾` tab with four flavors (L3VPN + SR, SR-TE + TI-LFA, RSVP-TE + FRR, L2VPN) sharing one lab.

**Architecture:** A generic core flavor hook (`flavors` + `forFlavor` on a pack, a tab menu, `?flavor=`). Inside MPLS a tiny registry `MplsFlavors` lets each flavor live in its own file (trace, validation, sample additions, use cases, notes) so three builders work in parallel without touching each other's code. Shared helpers (SPF, labels, VRF lookup, x-ray builders) are exported from `model.js`.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-mpls-flavors-design.md`

## Global Constraints

- Flavor IDs `l3vpn` (default), `te`, `rsvp`, `l2vpn`; labels "L3VPN + SR", "SR-TE + TI-LFA", "RSVP-TE + FRR", "L2VPN"; tab name "MPLS".
- One config for every flavor; flavor additions are optional keys (`policies`, `tunnels`, `xconnects`, `bridgeDomains`, site `color`, host `mac`); a lab without them validates and the flavor's presets show unavailable.
- Existing L3VPN goldens (`tech/mpls/trace.test.js`) and README MPLS table unchanged.
- Step IDs unique per run; every step has `check` (IOS XR) and an x-ray stack; contract test runs every flavor variant.
- Illustrative values (RSVP labels, adjacency SIDs, PW labels) marked `approx`/≈; SR node labels exact.
- No `innerHTML`; dense house style; one cache version; no AI markers; docs in `docs/design/`.

## Review Focus

1. `?tech=mpls&flavor=zz`, a stored flavor that no longer exists, or `?flavor=` on a technology without flavors → first flavor / ignored, no error. Task 1.
2. The menu: keyboard (Enter/Space opens, Escape closes and returns focus), outside click, only one menu open, phone select lists every flavor. Task 1 (browser).
3. TI-LFA repair list uses pre-failure forwarding of the routers it traverses (sample: P1–P2 link down, PLR P1 → repair via PE1 then the PE1–P2 adjacency). Task 2 golden.
4. FRR repair: the PLR swaps to the merge point's label before pushing the bypass label; the headend does nothing until convergence. Task 3 golden.
5. VPLS never forwards PW → PW; flooding copies = number of remote PEs in the bridge domain. Task 4 golden.

---

### Task 1: Core flavor hook, menu, MPLS registry (lead, branch `mpls-flavors`)

**Files:** `core/registry.js`, `core/app.js`, `core/scene.js` (link `{kind:"down"}`), `core/style.css`, `index.html`, `core/registry.test.js`, `core/contract.test.js`, `tech/mpls/flavors.js` (new), `tech/mpls/config.js`, `tech/mpls/model.js`, `tech/mpls/packs.js`, `tech/mpls/pack.js`, `tech/mpls/flavors.test.js` (new).

**Interfaces (produced):**
- Pack: `flavors: [[id,label],…]`, `forFlavor(id) → pack` (fields `flavor`, `flavorLabel`). `PacketWalk.tech(id, dialect, flavor)`; `PacketWalk.flavors(id) → [[id,label]]`.
- `MplsFlavors.add({id, label, title, trace(cfg,index,flow), validate?(cfg,index), packs:[useCase], schema?:{type:[fields]}, typeLabels?, notes:[string], options?:[uiOption], failable?})`, `MplsFlavors.get(id)`, `MplsFlavors.list()`.
- `MplsLab.trace` dispatches `flow.flavor` (≠ `l3vpn`) to `MplsFlavors.get(flow.flavor).trace`. `MplsLab.lib = {spf, vpnLabel, ldpLabel, vrfLookup, sidLabel(cfg,router), Xray}` for flavors.
- `MplsConfig.validate` runs every registered flavor's `validate` after the base checks.
- `MplsPacks.forFlavor(id)` → use-case kit with that flavor's packs and merged schema; the base packs tagged `flavor:"l3vpn"`.
- Scene: a link `[a, b, {kind:"down"}]` drawn as a broken red dashed line.

- [ ] Tests first: registry (`tech(id,undefined,"b")`, fallback to first flavor, pack without flavors ignores flavor, `flavors()`); `flavors.test.js` (a fixture flavor added → `MplsLab.trace({flavor:"fx"})` reaches it; its `validate` runs; `MplsPacks.forFlavor("fx").packs` lists only its packs; default variant equals today's packs and goldens).
- [ ] Implement; app: `?flavor=` / `packetwalk.<id>.flavor`; the tab of a pack with flavors renders as a button `name ▾` + popover menu of flavor links (`?tech=mpls&flavor=te`), origin-aware 150 ms ease-out, Escape/outside click, `aria-expanded`; the title shows "MPLS · <flavor label>"; the phone select lists `mpls:te` style options. Contract test loops flavors.
- [ ] Browser 1440/1024/390; `node --test` green; commit "Core: technology flavors and the MPLS menu".

### Task 2: SR-TE + TI-LFA (builder, branch `mpls-te` from `mpls-flavors`)

**Files:** `tech/mpls/te.js` (new: `MplsFlavors.add({id:"te",…})`), `tech/mpls/te.test.js`, `tech/mpls/config.js` (demo additions only), `index.html` (script tag), `README.md` (SR-TE section + table).

- [ ] Tests first (goldens): policy steering (color on a site; segment list, labels per hop, stack shrinks); TI-LFA link protection P1–P2 (PLR P1, repair stack on top, x-ray shows the extra labels); node protection P1 (PLR PE1); converged phase = no repair labels; a lab without `policies` validates and presets are unavailable; invalid policy (unknown router, empty segments) rejected.
- [ ] Implement trace, checks (IOS XR: `show segment-routing traffic-eng policy color … endpoint …`, `show isis fast-reroute … detail`, `show cef …`, `show mpls forwarding labels …`), x-ray, notes; `node --test` green; commit.

### Task 3: RSVP-TE + FRR (builder, branch `mpls-rsvp`)

**Files:** `tech/mpls/rsvp.js`, `tech/mpls/rsvp.test.js`, `tech/mpls/config.js` (demo additions), `index.html`, `README.md`.

- [ ] Tests first: explicit-path tunnel (Resv labels hop by hop, PHP at the tail, VPN label under the tunnel label, autoroute); link protection (NHOP bypass at the PLR: swap to merge point's label then push bypass label); node protection (NNHOP, label from the RRO); after convergence (headend re-signals, make-before-break, no bypass label); a lab without `tunnels` validates.
- [ ] Implement trace, checks (`show mpls traffic-eng tunnels …`, `show mpls traffic-eng fast-reroute database`, `show rsvp session …`, `show mpls forwarding …`), x-ray, notes; green; commit.

### Task 4: L2VPN (builder, branch `mpls-l2vpn`)

**Files:** `tech/mpls/l2vpn.js`, `tech/mpls/l2vpn.test.js`, `tech/mpls/config.js` (demo additions), `index.html`, `README.md`.

- [ ] Tests first: VPWS (frame + control word + PW label + transport label; per-direction PW labels); MTU mismatch → PW down, stop with explanation; VPLS known MAC → one PW; unknown MAC → flood, copies = remote PEs; split horizon (frame from a PW never sent on another PW); a lab without L2VPN keys validates.
- [ ] Implement trace, checks (`show l2vpn xconnect detail`, `show l2vpn bridge-domain detail`, `show l2vpn forwarding bridge-domain mac-address`, `show mpls ldp neighbor`), x-ray (inner Ethernet group, `cw`, `pw`, transport), notes; green; commit.

### Task 5: Integrate, review, ship (lead)

- [ ] Merge branches into `mpls-flavors` (conflicts only in `config.js` demo, `index.html`, README: keep all sides); regenerate nothing else; `node --test` green; cache bump.
- [ ] CCIE SP review per flavor (parallel), fixes; UI/UX review of the menu; browser regression all tabs 1440/1024/390, 0 console errors.
- [ ] Docs (`vexpertai.md`, `docs/TECH-PACK.md` flavors); owner's go; merge to main and push.
