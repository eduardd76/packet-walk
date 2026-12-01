# Junos MPLS Dialect Implementation Plan

**Goal:** A Juniper Junos dialect on the MPLS tab over every flavor (L3VPN + SR, SR-TE + TI-LFA, RSVP-TE + FRR, L2VPN), teaching where Junos really differs from IOS XR.

**Architecture:** A third dialect in the existing walks. `MplsDialects` gains `junos` (list entry, Junos interface and LSP names, `labFor("junos")`) and a shared `picker(dialect)` that replaces each walk's local `dx` with `dx(xr, eos, junos)`. Each walk adds Junos commands per step beside its EOS ones; each flavor adds `junos: {notes, packs, unavailable}` beside `eos`; `packs.js` builds a kit per dialect. One model branch, guarded on `dialect==="junos"`: LDP ordered control (an LDP hole stops the walk at the ingress PE). Everything else is words: the lab decides the behaviour, the Junos text names the knob.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-junos-mpls-dialect-design.md`

## Global Constraints

- Dialect `junos`, label "Juniper Junos", vendor "Juniper"; dialect order `iosxr`, `eos`, `junos`; `PacketWalk.techsFor("Juniper")` lists `evpn` and `mpls`.
- `tech/mpls/iosxr-baseline.json` and the new `tech/mpls/eos-baseline.json` never change in this work (no `*_BASELINE=write` after Task 1's first step).
- Same lab, presets, pack and preset IDs, and step IDs. Junos runs equal IOS XR (outcome, `id@at`, packets without layer names) except where `junosDiffers(flow, xrRun)` is true: `flow.ldp` and the IOS XR walk has an LDP hole (`unlabelled` step, or Unlabelled at `resolve`).
- Lab values stay (labels, SRGB 16000): Junos texts explain them with Junos pools and knobs, marked ≈ where from memory; a lab setting that is not the Junos default says so (`no-control-word`, `no-install-to-address`).
- Every Junos step has `check` (Junos operational command, `on` = router name); interfaces always with a unit (`ge-0/0/1.0`); no IOS XR, EOS or NX-OS word in any Junos text (leak list in Task 1); a missing Junos text renders as `[junos?]` and fails the leak test.
- Dense house style, no `innerHTML`; cache bump by the integrator; commits without AI markers; docs in `docs/design/`.

## Review Focus

1. IOS XR and EOS outputs byte-identical (`iosxr-baseline.json`, `eos-baseline.json`) after every task. Tasks 1–6.
2. LDP ordered control: only `junos && ldp && hole`; the Junos `ldp-broken` walk is `ingress, lookup, resolve, stop@PE1` with the route hidden for want of an `inet.3` entry; no "Unlabelled" anywhere in Junos. Task 2.
3. `inet.3` resolution and hidden routes phrased right on no-sid, pe2-down, ldp-broken, and RSVP (no knob needed; `autoroute:false` ↔ `no-install-to-address`, same walk). Tasks 2, 4.
4. Protection words: facility bypass = `link-protection` / `node-link-protection` (never `fast-reroute`, which is one-to-one detours); TI-LFA names `post-convergence-lfa`, `use-post-convergence-lfa` and the per-packet load-balance export. Tasks 3, 4.
5. L2VPN: control word on by default on Junos, MTU mismatch = `MM`, VPLS available on Junos with LDP signalling (no `unavailableReason`), no bridge group / `xconnect` / `pw-id` words. Task 5.

---

### Task 1: Dialect plumbing, baselines, test harness (lead, branch `mpls-junos`)

**Files:** `tech/mpls/dialects.js`, `tech/mpls/pack.js`, `tech/mpls/packs.js`, `tech/mpls/model.js`, `tech/mpls/te.js`, `tech/mpls/rsvp.js`, `tech/mpls/l2vpn.js` (only the `dx` line), `tech/mpls/dialect.test.js`, `tech/mpls/eos-baseline.json` (new), `tech/mpls/junos.test.js` (new).

**Interfaces (produced):**
- `MplsDialects.list` + `["junos","Juniper Junos","Juniper"]`; `picker(dialect) → dx(xr, eos, junos)` (Junos with `junos===undefined` → `"[junos?]"`); `junosInterface(name)` (logical, with unit), `junosPhysical(name)` (without unit), `junosText(text)`, `junosLsp(tunnel, cfg)` (`tunnel-teN` → `<HEAD>-to-<TAIL>`, `-N` suffix on a clash), `junosConfig(cfg)`, `labFor("junos", cfg, index)` (validated once per lab; on a name collision keeps the lab's names, like EOS).
- `pack.js`: `make("junos")`, notes `(junos?f.junos?.notes:…)`, a Juniper documentation link; `forDialect("junos")`.
- `packs.js`: `forFlavor(id, dialect)` caches per `dialect+":"+id`; `eosKit` generalised to `dialectKit(id, base, texts, mapCfg)` (EOS uses `eosConfig`, Junos `junosConfig`); Junos texts from `f.junos` (L3VPN's in `packs.js`).
- `junos.test.js` exports nothing; it holds `FORBIDDEN_JUNOS`, `runsOf`, `uiOf`, `runTexts`, `junosDiffers` and one `describe` per flavor that Tasks 2–5 fill (each starts as `test.todo`).

- [ ] First, before any edit: generalise the snapshot in `dialect.test.js` to `<dialect>-baseline.json` (`MPLS_BASELINE=write` writes `iosxr`, `EOS_BASELINE=write` writes `eos`), write `eos-baseline.json` from the current tree, and add the test "EOS output is unchanged" beside the IOS XR one. Commit the baseline alone.
- [ ] Tests first: dialects `["iosxr","eos","junos"]`, `vendorsOf("mpls")` `["Cisco","Arista","Juniper"]`, `techsFor("Juniper")` has `evpn` and `mpls`; every flavor exists in Junos with the same `sample`; `junosInterface`: `Gi0/0/0/1`→`ge-0/0/1.0`, `Gi0/0/0/4.100`→`ge-0/0/4.100`, `GigabitEthernet0/0/1/2`→`ge-0/1/2.0`, `TenGigE0/0/0/7`→`xe-0/0/7.0`, `HundredGigE0/0/0/1`→`et-0/0/1.0`, `Bundle-Ether10`→`ae10.0`, `Ethernet4.100`→`ge-0/0/4.100`, `xe-0/0/3.0` kept; `junosLsp` on the sample (`PE1-to-PE2`, `PE1-to-PE3`); `picker`: IOS XR/EOS pick unchanged, Junos missing → `[junos?]`.
- [ ] `FORBIDDEN_JUNOS` (IOS XR) `/show mpls forwarding/, /show cef/, /show bgp vpnv4/, /show route vrf/, /show l2vpn/, /l2vpn xconnect/, /show isis fast-reroute/, /show segment-routing/, /show mpls traffic-eng/, /show running-config/, /IOS XR/, /IOS XE/, /\bIOS\b/, /GigabitEthernet/, /\bGi\d/, /TenGigE/, /HundredGigE/, /Bundle-Ether/, /tunnel-te/, /path-option/, /Exp-Null-v4/, /ImplNull|ImpNull/, /Unlabelled|No Label/, /sr-prefer/, /autoroute announce/, /\bAutoroute\b/, /bridge group/i, /\bpw-id\b/, /Loopback0/, /vrf forwarding/`; (EOS) `/\bEOS\b/, /Arista/, /show mpls lfib/, /show patch panel/, /show bgp vpn-ipv4/, /show ip route/, /\bEthernet\d/, /Port-Channel/, /tunnel-RIB/, /\bTE\d+\b/, /show traffic-engineering/, /show isis segment-routing/, /show isis ti-lfa/`; `/NX-OS/`, `/\[junos\?\]/`, `/undefined/`. Lab JSON keys in the editor intro (`autoroute`, `xconnects`, `bridgeDomains`) are allowed.
- [ ] Implement the interfaces; Junos walks use IOS XR words until Tasks 2–5 (their leak tests are `todo`). `node --test` green, both baselines unchanged; commit "MPLS: Junos dialect plumbing and the EOS baseline".

### Task 2: L3VPN + SR in Junos (builder, branch `mpls-junos-l3vpn` from `mpls-junos`)

**Files:** `tech/mpls/model.js`, `tech/mpls/packs.js` (Junos use-case texts), `tech/mpls/pack.js` (Junos notes, option titles), `tech/mpls/junos.test.js` (L3VPN block).

- [ ] Tests first (goldens on the sample): a1-a2 `web.port` `ge-0/0/1.0 · CUST-A`; `ingress` cmd `show route instance CUST-A detail`; `lookup` `show route table CUST-A.inet.0 172.16.2.10 detail` with "Protocol next hop 10.0.0.4" and resolution in `inet.3`; `resolve` `show route table inet.3 10.0.0.4/32` (L-ISIS; with `ldp` LDP and `show ldp database`, and LDP/9 over L-ISIS/14 ≈); `impose` `show route forwarding-table vpn CUST-A destination 172.16.2.10 extensive`; swaps `show route table mpls.0 label 16004`; PHP names the `(S=0)` entry; `vpn-label` per-next-hop (Junos default, label → `ge-0/0/1.0`) and for CUST-B `vrf-table-label` (`lsi`, then `egress-lookup`); explicit-null names `protocols mpls explicit-null` / `source-packet-routing explicit-null`; no-sid and pe2-down: the route is hidden (`show route table bgp.l3vpn.0 … hidden extensive`, Unusable next hop); rt typo: no `vrf-import` accepts it (`keep all` would keep it); **ldp-broken in Junos: `ingress@pe1 lookup@pe1 resolve@pe1 stop@pe1`, unreachable, detail names ordered control and the missing `inet.3` route**; IOS XR ldp-broken unchanged (baseline). Notes: per-next-hop default, `vrf-table-label`, `srgb start-label 16000 index-range 8000`, dynamic labels from the Junos pool ≈, `no-propagate-ttl`, ordered control. Leak tests for L3VPN on.
- [ ] Implement: `checkForJunos(s, c)`; third `dx` arguments in `model.js`; the guarded branch (`junos && ldp && ldpBreak>0` → the ingress stop used for a missing label, Junos words); Junos option titles; `packs.js` Junos verify lines. Green, baselines unchanged; commit.

### Task 3: SR-TE + TI-LFA in Junos (builder, branch `mpls-junos-te`)

**Files:** `tech/mpls/te.js` (Junos checks, `dx`, `junos: {notes, packs}`), `tech/mpls/junos.test.js` (TE block).

- [ ] Tests first: voice `steer` cmd `show spring-traffic-engineering lsp name … detail` (segment list, color 100, endpoint 10.0.0.4) and the colored route via `inetcolor.0` ≈; binding SID explained with the static label range (the twin's 24200 illustrative) ≈; te-adj: the headend's own adjacency first hop picks the interface (`ge-0/0/…` name, never pushed); tilfa-link `repair` cmd `show route table mpls.0 label 16004 extensive` (backup next hop, weight 0xf000 ≈) and why naming `post-convergence-lfa` and the per-packet load-balance export; tilfa-node names `node-protection`; converged cases `show isis backup coverage`; notes name `backup-spf-options use-post-convergence-lfa`. Parity with IOS XR on every preset; leak tests for TE on.
- [ ] Implement; green, baselines unchanged; commit.

### Task 4: RSVP-TE + FRR in Junos (builder, branch `mpls-junos-rsvp`)

**Files:** `tech/mpls/rsvp.js`, `tech/mpls/junos.test.js` (RSVP block).

- [ ] Tests first: te1 step `autoroute` labelled "inet.3", why "RSVP LSP PE1-to-PE2 installed in inet.3 (RSVP/7); BGP resolves 10.0.0.4 over it" with no knob; a lab copy with `autoroute:false` walks the same as IOS XR and names `no-install-to-address`; cmds `show mpls lsp ingress extensive`, `show rsvp session transit detail`; frr-link names `link-protection` (LSP and PLR interface) and the automatic `Bypass->…` ≈ (`show mpls lsp bypass`); frr-node names `node-link-protection`; notes say `fast-reroute` is one-to-one detours, not walked; reopt names `adaptive` (SE style, make-before-break) ≈; no text has `tunnel-te`, `TE1`, `Autoroute`. Parity on every preset; leak tests for RSVP on.
- [ ] Implement; green, baselines unchanged; commit.

### Task 5: L2VPN in Junos (builder, branch `mpls-junos-l2vpn`)

**Files:** `tech/mpls/l2vpn.js`, `tech/mpls/junos.test.js` (L2VPN block).

- [ ] Tests first: e1-e2 `xconnect` step (ID kept) labelled "l2circuit", cmd `show l2circuit connections neighbor 10.0.0.4 extensive` (Up, incoming / outgoing label, `virtual-circuit-id 100`), AC `ge-0/0/4.100` with `encapsulation vlan-ccc`, xc200 AC `ge-0/0/5.0` with `ethernet-ccc`; control word true reads as the Junos default (false would name `no-control-word`); mtu preset: status `MM` (mtu mismatch), fix `mtu` or `ignore-mtu-mismatch`; **every VPLS preset available in Junos (`unavailableReason` undefined) and equal to IOS XR**; VPLS cmds `show vpls connections instance VPLS-RED`, `show vpls mac-table instance VPLS-RED`; split horizon names the default mesh group; a hand-picked r1→r2 flow delivers (not `unsupported`). Parity; leak tests for L2VPN on.
- [ ] Implement; green, baselines unchanged; commit.

### Task 6: Integrate, review, ship (lead)

**Files:** `tech/mpls/junos.test.js` (sweep, baseline), `tech/mpls/junos-baseline.json` (new), `README.md` (MPLS section: Junos), `vexpertai.md` ("MPLS dialects": `junos`, `picker`, ordered-control branch), `index.html` (cache bump).

- [ ] Merge Tasks 2–5 (conflicts only in `junos.test.js` blocks and `packs.js`: keep all sides).
- [ ] Tests first: off-preset sweep (every endpoint pair × failure × option × flavor, >500 walks): every Junos step has a command, no leak, parity with IOS XR unless `junosDiffers`; the Junos UI texts (title, notes, options, failable, endpoints, schema, use cases) have no leak; then write `junos-baseline.json` and a test pinning it.
- [ ] Cache bump; browser 1440/1024/390 (Juniper → MPLS ▾, each flavor, Cisco and Arista unchanged), 0 console errors; JNCIE-SP review per flavor (parallel) and fixes (baselines stay); docs; `node --test` green; owner's go; merge to main and push.
