# EVPN ESI Multihoming Implementation Plan

**Goal:** ESI all-active multihoming in the EVPN tab (aliasing, mass withdrawal, DF election, local bias), next to vPC/MLAG, in both dialects.

**Architecture:** Optional `ethernetSegments` in `tech/evpn/config.js` (validated, `index.esOf` leafId → ES); `tech/evpn/model.js` handles endpoints with `es` beside the existing vPC branches (own VTEPs, ECMP aliasing, DF and local bias on BUM); words and commands per vendor in `tech/evpn/dialects.js`; four presets in `tech/evpn/packs.js` (both dialect kits).

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-evpn-esi-multihoming-design.md`

## Global Constraints

- Sample: ES-1 `{id:"es1", name:"ES-1", esi:"00:00:00:00:00:00:00:00:01:01", leaves:["leaf1","leaf2"], port:"Po20", df:"modulo"}`, host Web-6 in VNI 10010 / VLAN 10 with `es:"es1"`.
- Existing EVPN goldens (`trace.test.js`), `sample-fabric`-style data, README EVPN table rows and `tech/evpn/nxos-baseline.json` unchanged; new presets only add runs.
- Each ES leaf keeps its own VTEP; no shared VTEP, no peer-link for ESI.
- DF (modulo): sort the ES leaves by VTEP IP; DF for VLAN v = index (v mod 2).
- EOS text passes the dialect leak test; NX-OS words only in NX-OS.
- Commits without AI markers; cache bump; README table rows for the new presets.

## Review Focus

1. A leaf in both an ES and a vPC pair, an ESI duplicated or malformed, a host with `es` whose `leaf` is not a member → readable validation error. Task 1.
2. A lab without `ethernetSegments` validates and the four presets show unavailable. Task 1/2.
3. Mass withdrawal: with the Leaf-1 ES link down, every remote path to Web-6 uses Leaf-2 only (bridged and routed). Task 2.
4. BUM from the fabric to the ES: only the DF delivers; the non-DF's ES port gets nothing. Task 2.
5. Local bias: BUM from Web-6 entering Leaf-1 is never sent back to Web-6 by Leaf-2, even when Leaf-2 is the DF. Task 2.

---

### Task 1: Config and validation

**Files:** `tech/evpn/config.js`, `tech/evpn/esi.test.js` (new).

- [ ] Tests first: demo validates with `index.esOf.get("leaf1").id==="es1"`; rejects: a vPC member in an ES (/vPC/i), duplicate ESI (/ESI/), malformed ESI (/10 bytes/), one leaf (/two leaves/), host `es` with a non-member leaf (/member/); a lab without `ethernetSegments` validates; existing `trace.test.js` green.
- [ ] Implement; commit "EVPN: Ethernet segments in the config".

### Task 2: Model, dialects, presets, docs

**Files:** `tech/evpn/model.js`, `tech/evpn/dialects.js`, `tech/evpn/packs.js`, `tech/evpn/pack.js` (failable: "es-link:<leaf>" choices, notes), `tech/evpn/esi.test.js`, `tech/evpn/dialect.test.js` (no change expected; must stay green), `README.md`, `index.html`.

- [ ] Tests first (goldens, both dialects): remote → Web-6 bridged: lookup facts list both VTEPs (aliasing via Type-1 per-EVI A-D), outer destination the first; routed to Web-6 likewise; `unavailableSpine:"es-link:leaf1"`: only Leaf-2, fact "mass withdrawal (per-ES Type-1 withdrawn)"; ARP flood from a remote host in VLAN 10: delivered by the DF only, fact names the DF and the non-DF drop; ARP from Web-6 hashed to Leaf-1: Leaf-2 applies local bias (no copy to Po20); every EOS run leak-free; NX-OS baseline unchanged.
- [ ] Implement; dialect terms and per-step commands (NX-OS: `show nve ethernet-segment`, `show bgp l2vpn evpn route-type 1`, `route-type 4`, `show l2route evpn mac all`; EOS: `show bgp evpn route-type auto-discovery`, `route-type ethernet-segment`, `show bgp evpn instance`, `show interfaces Port-Channel20`); presets in group "Multihoming"; README rows; cache bump; commit.
- [ ] CCIE DC + Arista review; fixes; browser 1440/1024/390; merge to main and push (owner's go given).
