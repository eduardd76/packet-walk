# Nokia SR OS MPLS Dialect Implementation Plan

**Goal:** A Nokia SR OS dialect (`sros`, 7750 SR, MD-CLI, SR OS 24.x) on the MPLS tab over every flavor (L3VPN + SR, SR-TE + TI-LFA, RSVP-TE + FRR, L2VPN), teaching where SR OS really differs from IOS XR: services, SAPs, the `system` interface, `auto-bind-tunnel` over the tunnel table, SDPs, per-VPRN service labels.

**Architecture:** A fourth dialect in the existing walks, the Junos pattern repeated. `MplsDialects` gains `sros` (list entry, SAP/port/LAG names, service and SDP IDs, `srosConfig`, `labFor("sros")`, `srosWords`/`srosRun`, `orderedLdp`) and `picker` gains a 4th positional argument `dx(xr, eos, junos, sros)` with an `[sros?]` marker. Each walk adds SR OS commands (`checkForSros` in `model.js`, `sros?ck(…):junos?…` elsewhere); each flavor adds `sros: {notes, packs, options?}`; `packs.js` builds an `sros` kit. One model branch, shared with Junos: LDP ordered control (`Dialects.orderedLdp(d)`).

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-sros-mpls-dialect-design.md`

## Global Constraints

- Dialect `sros`, label "Nokia SR OS", vendor "Nokia"; order `iosxr, eos, junos, sros`. `PacketWalk.techsFor("Nokia")` includes `mpls` (tests use `includes`, never an exact list: the SR Linux plan adds `evpn` to Nokia in parallel).
- `iosxr-baseline.json`, `eos-baseline.json`, `junos-baseline.json` never change (no `*_BASELINE=write` for them in this work).
- Same lab, presets, preset IDs, step IDs. SR OS runs equal IOS XR (outcome, `id@at`, packets with layer names dropped and MACs colon-normalised) except where `orderedDiffers(flow, xrRun)` is true (the renamed `junosDiffers`, moved into a shared helper).
- Lab values stay (labels, SRGB 16000, PHP, uniform TTL, control word); SR OS texts name the knob that gives the lab's behaviour and say when it is not the SR OS default; anything from memory carries ≈.
- Every SR OS step has `check` with an SR OS `show` command and `on` = the router name; ports in SAP form; loopback = `system`; MACs in colon form; no other vendor's word (`FORBIDDEN_SROS`); a missing SR OS text renders `[sros?]` and fails the leak test.
- Dense house style, no `innerHTML`; cache bump `v=77` → `v=78` (or the next free number at merge, the SR Linux work bumps too: take max+1); commits without AI markers; docs in `docs/design/`.

## Review Focus

1. Three baselines byte-identical after every task. Tasks 1–6.
2. `picker`: IOS XR, EOS and Junos pick exactly as before with 2, 3 or 4 arguments; `sros` with fewer than 4 → `[sros?]`. Task 1.
3. Ordered control: only `orderedLdp(d) && ldp && ldpBreak>1`; SR OS `ldp-broken` is `ingress, lookup, resolve, stop@PE1`, worded with the tunnel table, never "Unlabelled". Task 2.
4. Resolution words: `auto-bind-tunnel resolution filter` and the tunnel-table preference on every `resolve`; RSVP needs no autoroute (`rsvp true` in the filter). Tasks 2–4.
5. L2VPN: Epipe + spoke-SDP, VPLS + mesh-SDP, control word off by default (lab's `true` = `control-word` configured), every VPLS preset available. Task 5.

---

### Task 1: Dialect plumbing, picker, naming, test harness (lead, branch `mpls-sros`)

**Files:** `tech/mpls/dialects.js`, `tech/mpls/pack.js`, `tech/mpls/packs.js`, `tech/mpls/model.js` (only `trace`'s `labFor`/run post-processing and the `ordered` line), `tech/mpls/te.js`, `tech/mpls/rsvp.js`, `tech/mpls/l2vpn.js` (only where `flow.dialect==="junos"` decides post-processing), `tech/mpls/dialect.test.js`, `tech/mpls/junos.test.js` (helper move only), `tech/mpls/dialect-helpers.js` (new, test-only: `runsOf`, `uiOf`, `uiTexts`, `runTexts`, `bare`, `orderedDiffers`), `tech/mpls/sros.test.js` (new).

**Interfaces (produced):**
- `MplsDialects.list` + `["sros","Nokia SR OS","Nokia"]`.
- `picker(d)`: `eos` → `(xr,eo)=>eo`; `junos` → `(xr,eo,jn)=>jn===undefined?"[junos?]":jn`; `sros` → `(xr,eo,jn,sr)=>sr===undefined?"[sros?]":sr`; else `(xr)=>xr`.
- `orderedLdp(d)` → `d==="junos"||d==="sros"`.
- `srosPort(name)`: `Gi0/0/0/1`→`1/1/c1/1`, `GigabitEthernet0/0/1/2`→`1/2/c2/1`, `TenGigE0/0/0/7`→`1/1/c7/1`, `HundredGigE0/0/0/1`→`1/1/c1/1`, `Ethernet3`→`1/1/c3/1`, `Ethernet1/2`→`1/2/c2/1`, `ge-0/0/3`→`1/1/c3/1`, `Bundle-Ether10`/`Port-Channel10`/`ae10`→`lag-10`, `Gi0/0/0/0` and unknown → unchanged.
- `srosSap(name)`: as `srosPort` plus `.N` → `:N` (`Gi0/0/0/4.100`→`1/1/c4/1:100`, `Bundle-Ether10.20`→`lag-10:20`, `ge-0/0/4.100`→`1/1/c4/1:100`, `xe-0/0/3.0`→`1/1/c3/1`).
- `srosText(text)` (SAP names inside free text, `IF_TEXT` plus Junos forms), `srosWords(text)` (VPNv4 → VPN-IPv4; `RT 65000:100` → `target:65000:100`; `Import RT` → `Import targets`; "bridge domain" → "VPLS service"), `srosRun(run)` (words in label/title/detail/facts/badge/check.why, stop/deliver texts, then `Core.net.colonRun`).
- `srosServiceId(cfg, kind, id)`: `vprn` → RD assigned number of that VRF; `epipe`/`vpls` → 1000 + `pwId`. `srosSdpId(cfg, fromPe, farPe)` → last octet of the far end's loopback, next free from 1 on a clash among that PE's far ends.
- `lspName` = today's `junosLsp` (kept exported under both names).
- `srosConfig(cfg)` = `renamed(cfg, srosSap, lspName)`; `labFor("sros", cfg, index)` validated once per lab (own `WeakMap`), keeps the lab on a collision or when any AC/site name is unmappable.
- Run post-processing in `model.js` `trace`: `junos?junosRun(run):sros?srosRun(run):run` for the L3VPN walk and every flavor.
- `pack.js`: `make("sros")`, `SROS_NOTES` (L3VPN), `SROS_LINK = ["Nokia SR OS documentation (MPLS Guide, Layer 3 and Layer 2 Services Guides)","https://documentation.nokia.com/sr/"]`; `variant` takes `f.sros`, endpoints named with `(t)=>Core.net.colonMacs(Dialects.srosText(t))`; option titles per dialect (`sros?…:junos?…`); `variants.sros`.
- `packs.js`: `forFlavor(id, dialect)` key for `sros`; `dialectKit(id, forFlavor(id), f?f.sros??{}:{packs:sros}, Dialects.srosConfig, Core.net.colonMacs)`; an `sros` texts object for L3VPN use cases (filled in Task 2, empty now).
- `dialect-helpers.js` exports the shared test helpers; `junos.test.js` imports them (`junosDiffers` stays as an alias of `orderedDiffers`), no assertion changes.

- [ ] Before any edit: `node --test tech/mpls` green; record `git hash-object tech/mpls/*-baseline.json`.
- [ ] Tests first in `sros.test.js`, `describe("SR OS plumbing")`:
  - "the MPLS pack offers IOS XR, EOS, Junos and SR OS (vendor Nokia), and every flavor in SR OS": `dialects("mpls")` ids `["iosxr","eos","junos","sros"]`; the `sros` entry equals `["sros","Nokia SR OS","Nokia"]`; `vendorsOf("mpls")` `["Cisco","Arista","Juniper","Nokia"]`; `techsFor("Nokia").map(t=>t.id)` includes `mpls`; `dialectFor("mpls","Nokia")==="sros"`; `vendorOfDialect("sros")==="Nokia"` and `vendorOfDialect("nokia")==="Nokia"`; for each flavor `dialect`, `flavor`, `sample` and `flavors` equal IOS XR's.
  - "picker: every dialect picks its own text; a missing SR OS text is a marker": `picker("sros")("x","e","j","s")==="s"`, `picker("sros")("x","e","j")==="[sros?]"`, `picker("junos")("x","e","j","s")==="j"`, `picker("eos")("x","e","j","s")==="e"`, `picker("iosxr")("x","e","j","s")==="x"`, `picker("junos")("x","e")==="[junos?]"`.
  - "SR OS port and SAP names": every case listed under Interfaces above, plus `srosText("on Gi0/0/0/1 and Gi0/0/0/4.100")==="on 1/1/c1/1 and 1/1/c4/1:100"`.
  - "SR OS service and SDP IDs on the sample": VPRN CUST-A/B/C on PE1 → 100/200/300; XC-100 → 1100, XC-200 → 1200, VPLS-RED → 1300; `srosSdpId(C.demo,"pe1","pe2")===4`, `("pe1","pe3")===5`, `("pe2","pe1")===1`; a lab copy with two far ends ending in `.4` gets 4 and 1.
  - "srosConfig renames the lab, labFor validates once": `sites[0].interface==="1/1/c1/1"`, `xconnects[0].a.interface==="1/1/c4/1:100"`, `xconnects[1].a.interface==="1/1/c5/1"`, `bridgeDomains[0].acs[0].interface==="1/1/c6/1:300"`, tunnel names `["PE1-to-PE2","PE1-to-PE3"]`, `C.demo` untouched, `labFor("sros",…)` identical on a second call and different from the Junos lab; a lab with `Gi0/0/0/0` keeps the lab's names.
  - "orderedLdp": true for `junos`, `sros`; false for `iosxr`, `eos`, `undefined`.
  - Per-flavor `describe` blocks for Tasks 2–5, each with `test.todo` for "walks like IOS XR", "no leaks", and the goldens.
- [ ] `FORBIDDEN_SROS` in `sros.test.js`, exactly the spec's list (IOS XR + EOS parts copied from `FORBIDDEN_JUNOS`, the Junos part, the generic part with `/\[sros\?\]/`).
- [ ] Extend the other lists: add `SROS_WORDS = [/\bSR OS\b/, /Nokia/, /\bVPRN\b/i, /\bEpipe\b/i, /tunnel-table/, /show router /, /show service /, /auto-bind-tunnel/, /spoke-sdp|mesh-sdp/, /\bSAP\b/, /\b1\/\d+\/c\d+/, /\bMD-CLI\b/, /\[sros\?\]/]` to `FORBIDDEN` in `dialect.test.js` and to `FORBIDDEN_JUNOS`. Run the existing EOS and Junos leak tests: they must pass unchanged (if any EOS/Junos text matches, stop and report: the baselines may not change).
- [ ] `dialect.test.js`: add `["sros","SR OS","SROS_BASELINE"]` to `pinned` with the test "SR OS output … is pinned after the SR OS review" written as `test.skip` until Task 6; update "the MPLS pack offers …" to the four dialects and four vendors.
- [ ] Implement the interfaces. SR OS walk texts are IOS XR's until Tasks 2–5 (their 4th `dx` argument is missing → `[sros?]`; the leak tests are `todo`). `node --test` green, three baselines unchanged (`git diff --exit-code tech/mpls/*-baseline.json`). Commit "MPLS: SR OS dialect plumbing, SAP names and a 4-way picker".

### Task 2: L3VPN + SR in SR OS (builder, branch `mpls-sros-l3vpn` from `mpls-sros`)

**Files:** `tech/mpls/model.js` (`checkForSros(s,c)`, 4th `dx` arguments, the `ordered` guard via `Dialects.orderedLdp`), `tech/mpls/packs.js` (`sros` use-case texts), `tech/mpls/pack.js` (`SROS_NOTES`, option titles, tagline), `tech/mpls/sros.test.js` (L3VPN block).

**Interfaces (produced):** `checkForSros(s,c)` exported beside `checkForJunos`; `ctx` gains `svc` (the VPRN service-id) and `tunnelPref` (`ldp?9:11`).

- [ ] Tests first (`describe("SR OS L3VPN + SR")`, on the sample; `sr(flavor, flow)` = SR OS trace):
  - "every available preset walks like IOS XR except the LDP ordered-control walk" (`sameAsXr("l3vpn","sros")`).
  - "every step has an SR OS command, and no SR OS text uses another vendor's word" (`noLeaks("l3vpn","sros")`).
  - "A1 → A2: VPRN 100, auto-bind-tunnel over SR-ISIS, two labels": `web.port==="1/1/c1/1 · vprn CUST-A"`; `ingress` cmd `show service id 100 base`, why matches `/sap 1\/1\/c1\/1/` and `/interface "to-ce-a1"/`; `lookup` cmd `show router 100 route-table 172.16.2.0/24 extensive` ≈ with `/10\.0\.0\.4 \(tunneled:SR-ISIS\)/`; `resolve` cmd `show router tunnel-table 10.0.0.4/32`, why `/isis \(0\)/`, `/Pref 11/` ≈, `/auto-bind-tunnel resolution filter/`, `/resolution-filter sr-isis/`, `/never the route table/`; `impose` cmd `show router fp-tunnel-table 1 10.0.0.4/32` with the VPN label from `show router bgp routes vpn-ipv4` in the why; swaps cmd `show router isis prefix-sids` naming `ipv4-node-sid index 4` and `sr-labels start 16000`; `vpn-label` (per-prefix) names `label-mode next-hop` and "SR OS's default is label-mode vrf"; `deliver` cmd `show router 100 arp`; no text matches `/Unlabelled|inet\.3|routing instance/`.
  - "B1 → B2: per-VRF label is the SR OS default": `vpn-label` why `/label-mode vrf \(the SR OS default\)/`, `egress-lookup` cmd `show router 200 route-table 172.16.2.10`.
  - "A1 → A2 over LDP: LDP 9 beats SR-ISIS 11": `resolve` cmd `show router tunnel-table 10.0.0.4/32` why `/ldp/` and `/Pref 9/`; a swap step cmd `show router ldp bindings active prefixes prefix 10.0.0.4/32`; detail mentions "LDP originates only the system address by default".
  - "ldp-broken: ordered control stops the walk at PE1": `id@at` `["ingress@pe1","lookup@pe1","resolve@pe1","stop@pe1"]`, outcome `unreachable`; `resolve` why `/ordered control/` and `/no LDP tunnel to 10\.0\.0\.5/`; the IOS XR walk is still the Unlabelled one (baseline).
  - "no-sid and pe2-down: the VPN route is unresolved": `stop` cmd `show router bgp routes vpn-ipv4 172.16.3.0/24 hunt` ≈, why `/no tunnel/` (no-sid) or `/next hop unreachable/` (pe2-down).
  - "rt typo: no VPRN imports target:65000:300": `stop` why `/vrf-target|vrf-import/`, `/mp-bgp-keep/`.
  - "PHP and explicit-null words": `penultimate` why names `implicit-null-label` (≈, the lab's PHP); with `explicitNull` the why says the lab swaps to 0 and SR OS's own non-PHP form is a real label (UHP) ≈.
  - "SR OS L3VPN notes and use cases": notes match `/auto-bind-tunnel/`, `/tunnel-table-pref/`, `/label-mode vrf/`, `/ordered control/`, `/mpls-labels sr-labels start 16000 end 23999/`, `/ttl-propagate vprn-local/`; every use case has SR OS verify lines resolved on the sample with no `{…}` placeholder.
- [ ] Implement: `checkForSros` (switch on the same step IDs as `checkForJunos`), 4th `dx` arguments everywhere in `traceL3vpn`, `ordered=Dialects.orderedLdp(flow.dialect)&&ldpBreak>1`, `port()` with `" · vprn "` on SR OS, `sros` texts in `packs.js`, `SROS_NOTES` and SR OS option titles. Remove the L3VPN `todo`s. Green, three baselines unchanged; commit.

### Task 3: SR-TE + TI-LFA in SR OS (builder, branch `mpls-sros-te`)

**Files:** `tech/mpls/te.js` (4th `dx`, `sros?ck(…)` branches, `sros: {notes, packs}`), `tech/mpls/sros.test.js` (TE block).

- [ ] Tests first:
  - parity and no-leak for `te`.
  - "voice: the colored route resolves to static SR policy AVOID-P1": `steer` cmd `show router segment-routing sr-policies static color 100 end-point 10.0.0.4` ≈, why `/owner sr-policy/`, `/resolution-filter .*sr-policy/`; binding SID `/reserved label block/` ≈; notes name `p2p-sr-te` as the other way.
  - "te-adj: the headend's adjacency SID picks the interface": why names `1/1/c…` and "not pushed".
  - "tilfa-link: P1's backup from the fp-tunnel-table": `repair` cmd `show router fp-tunnel-table 1` with `/backup/i` and the repair stack; why `/loopfree-alternate ti-lfa/`, and does not match `/load-balance|post-convergence/`.
  - "tilfa-node names node-protection"; converged presets cmd `show router isis lfa-coverage` ≈.
- [ ] Implement; green, baselines unchanged; commit.

### Task 4: RSVP-TE + FRR in SR OS (builder, branch `mpls-sros-rsvp`)

**Files:** `tech/mpls/rsvp.js` (4th `dx`, `sros?…` commands, the `quiet` LSP text at the `Lab.traceL3vpn` fallback for `sros`, `sros: {notes, packs, options?}`), `tech/mpls/sros.test.js` (RSVP block).

- [ ] Tests first:
  - parity and no-leak for `rsvp`.
  - "te1: the RSVP LSP is in the tunnel table at preference 7, no autoroute": `autoroute` step (ID kept) label `"tunnel table"`, cmd `show router tunnel-table 10.0.0.4/32`, why `/rsvp/`, `/Pref 7/` ≈, `/resolution-filter .*rsvp true/`, no `/autoroute|igp-shortcut is needed/`.
  - "autoroute:false reads as rsvp left out of the resolution filter": lab copy with `tunnels[0].autoroute=false` walks like IOS XR, `resolve` detail `/rsvp/` and `/resolution-filter/`.
  - "frr-link and frr-node: facility bypass": cmds `show router mpls bypass-tunnel detail`, why `/frr-method facility/` with `node-protect false` (link) / `node-protect true` (node), bypass name like `/bypass-link10\.0\.0\.3|bypass-node10\.0\.0\.3/` ≈; notes say `one-to-one` detours are not walked.
  - "reopt names adaptive (make-before-break) ≈"; no text matches `/tunnel-te|\bTE1\b|Autoroute|no-install-to-address/`.
  - LSP commands `show router mpls lsp "PE1-to-PE2" path detail`, transit `show router rsvp session detail`.
- [ ] Implement; green, baselines unchanged; commit.

### Task 5: L2VPN in SR OS (builder, branch `mpls-sros-l2vpn`)

**Files:** `tech/mpls/l2vpn.js` (4th `dx`, `sros?…` commands, `pwText` with `sdp:vc`, `sros: {notes, packs}` and no `unavailable`), `tech/mpls/sros.test.js` (L2VPN block).

- [ ] Tests first:
  - parity and no-leak for `l2vpn`.
  - "e1-e2: Epipe 1100, spoke-sdp 4:100": `xconnect` step (ID kept) label `"Epipe"`, cmd `show service id 1100 base`, why `/sap 1\/1\/c4\/1:100/`, `/spoke-sdp 4:100/`; `run.pwText` starts `"10.0.0.4 spoke-sdp 4:100"`; the SDP shown with `show service sdp 4 detail` (`delivery-type mpls`, `sr-isis`); labels via `show router ldp bindings active fec-type services` ≈.
  - "control word: off by default on SR OS": a why names `control-word` as configured (the lab's `true`); a lab copy with `controlWord:false` says "the SR OS default".
  - "mtu preset: the spoke-SDP stays down": `stop` why `/service-mtu/` and the flag ≈; outcome `unreachable`, steps equal IOS XR.
  - "every VPLS preset is available on SR OS and equal to IOS XR": `kit.available(p, C.demo)===true` and `unavailableReason` undefined for every preset; VPLS cmds `show service id 1300 fdb detail` (colon MACs), `show service id 1300 sdp`; split horizon why `/mesh-sdp/` and "one split-horizon group"; no `/bridge group|BG-RED/`.
  - A hand-picked `r1 → r2` flow delivers.
- [ ] Implement; green, baselines unchanged; commit.

### Task 6: Integrate, review, ship (lead)

**Files:** `tech/mpls/sros.test.js` (sweep, UI leak test), `tech/mpls/dialect.test.js` (un-skip the SR OS pin), `tech/mpls/sros-baseline.json` (new), `core/mac-format.test.js` (header comment: Nokia), `README.md`, `vexpertai.md`, `index.html` (cache bump, trademark line).

- [ ] Merge Tasks 2–5 (conflicts only in `sros.test.js` blocks and `packs.js`: keep all sides).
- [ ] Tests first:
  - "SR OS walks off the presets (every endpoint pair, failure and option) match IOS XR step for step and never leak": the EOS sweep pattern with `FORBIDDEN_SROS`, skip parity when `orderedDiffers`, `n > 500`.
  - "SR OS use cases, notes, options and labels never use another vendor's word" (`uiTexts`, no `{…}` placeholder).
  - Then `SROS_BASELINE=write node --test tech/mpls/dialect.test.js`, un-skip the pin test.
- [ ] `index.html`: bump every `?v=` to the next free number (78 unless SR Linux merged first); add `tech/mpls` nothing new (no new script file: `dialects.js` holds SR OS); trademark line "…, and Nokia and SR OS of Nokia" (one edit shared with the SR Linux plan).
- [ ] Docs: README "MPLS L3VPN + SR" top bullet and a `### Nokia SR OS` section with the flavor · trace table (A1 → A2, LDP, ldp-broken, no-sid/pe2-down, C1 → C2, B1 → B2-voice, P1–P2 down (TI-LFA), RSVP te1, FRR, E1 → E2, F1 → F2, VPLS) and `?vendor=nokia&tech=mpls`; `vexpertai.md` "MPLS dialects" paragraph per the spec's Docs section.
- [ ] Browser at 1440/1024/390: Nokia → MPLS ▾, each flavor, the x-ray and the command strip; Cisco, Arista, Juniper unchanged; 0 console errors.
- [ ] Nokia SR OS expert review per flavor (parallel), resolving every ≈ the spec lists as unverified; fixes keep the three baselines; rewrite `sros-baseline.json` only after the review. `node --test` green; owner's go; merge to `vendors-3` and push.
