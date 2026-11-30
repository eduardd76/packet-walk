# ACI + F5 One-Arm Implementation Plan

**Goal:** An F5 BIG-IP one-arm on the service leaf with VIP/SNAT traces, the no-SNAT asymmetric-return lesson, member down and a contract drop, plus the three service-leaf polish items.

**Architecture:** New optional config (`adcs`, `virtualServers`, `pools`, BD-LB/EPG-LB, two contracts) validated in `tech/aci/config.js`; a pure `adcDecide` and a two-leg `traceVip` in `tech/aci/model.js` reusing the `traceZones` pattern (`step.leg`, `via`, `markLegs`, badges); a generic `accent:"steel"` palette in `core/scene.js`.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-11-30-aci-f5-onearm-design.md`

## Global Constraints

- Values exactly as the spec: F5 `{id:"f5",name:"BIG-IP-01",dialect:"tmsh",mac:"0094.a1f5.0001",leaf:"l103",port:"Eth1/31",vlan:400,epg:"lb",selfIp:"10.9.0.5/24",gateway:"10.9.0.1"}`; VIP 10.9.0.100 (443 automap, 8443 none); pool Web-02, Web-01 :443; BD-LB VNID 1600150 gw 10.9.0.1/24 GIPo 225.0.0.80; EPG LB-OneArm pcTag 16392; contracts `reports-vip` (reports → lb, TCP 443, 8443) and `lb-web` (lb → web, TCP 443).
- Only modelled values; source-port preserve and other BIG-IP defaults marked `approx`.
- Step IDs unique per run; second-leg IDs suffixed `-2`; every step has a `checkFor` case and an x-ray stack (contract test).
- No `l103`/`f5` literals in model code; core stays technology-neutral (`accent:"steel"` is a palette name).
- `sample-fabric.json` regenerated; cache bump; no AI markers in commits/docs.

## Review Focus

1. A learner's saved config without `adcs` validates; the F5 presets show unavailable. Task 1.
2. The no-SNAT reply never has an `adc` step and is a single leg; with a Web → Reports contract added it ends in `client-reset` with `drop:true`. Task 3.
3. All pool members down → `adc` drop, outcome deny, no leg 2. Task 2/3.
4. VIP/self IP overlapping an endpoint IP or outside BD-LB is rejected. Task 1.
5. Existing ACI goldens unchanged (the new BD/EPG/contracts must not alter other traces). Task 3.

---

### Task 1: Config, validation, sample

**Files:** `tech/aci/config.js`, `tech/aci/sample-fabric.json`, `tech/aci/adc.test.js` (create).

- [ ] Tests first: demo validates with `index.adcs`, `index.virtualServers`, `index.pools`; rejects: self IP outside the EPG's BD (/inside/), VIP equal to an endpoint IP (/address/), `snat:"partial"` (/automap or none/), pool member not an endpoint (/member/), ADC EPG in an L2-only BD (/routed/); a config without `adcs` validates.
- [ ] Implement; regenerate the sample. `node --test` green. Commit "ACI F5: config, validation, sample".

### Task 2: `adcDecide`

**Files:** `tech/aci/model.js`, `tech/aci/adc.test.js`.

**Interfaces:** `adcDecide(cfg,index,adc,vs,flow)` → `{member, snat, reason:"pick"|"conn"|"down-skip"|"no-member", text}`; exported.

- [ ] Tests: srcPort 51000 picks members[51000 % 2]; `memberDown:true` skips to the other with reason `down-skip`; both down (two-flag fixture: every member down) → `no-member`; automap → `snat:"10.9.0.5"`, none → `snat:null`; `reply:true` → reason `conn`.
- [ ] Implement; green; commit "ACI F5: load-balancing decision".

### Task 3: `traceVip`, checks, x-ray, packs, scene

**Files:** `tech/aci/model.js` (`traceVip`, dispatch in `trace` for `destination|source` starting `vs:`), `tech/aci/packs.js` (pack `adc-onearm`, group "Load balancers", presets `vip-snat`, `vip-reply`, `vip-member-down`, `vip-contract-drop`, `vip-nosnat`, `vip-nosnat-reply`; `side()`/`available()` accept `vs:` ids; `entitiesFor` adds adc, vs, pool, BD-LB, EPG-LB), `tech/aci/pack.js` (endpoints list includes virtual servers; `leafRefs` + `{list:"adcs",key:"leaf",label:"BIG-IP"}`; Model scope note), `core/scene.js` (`steel` palette), `tech/aci/trace.test.js`, `tech/aci/packs.test.js`.

- [ ] Tests first (goldens): `vip-snat` step IDs as the spec, `adc` at f5 with badge text "→ Web-02 · SNAT 10.9.0.5", leg 1/2, `transit-2` via a spine, x-ray after `adc`: ip src 10.9.0.5 dst 198.51.100.11; `vip-reply` `adc` reason conn, badge "✓ conn · un-SNAT", final ip src 10.9.0.100 → 203.0.113.150; `vip-member-down` member Web-01, leg 2 ends on l101; `vip-contract-drop` deny at `policy` on l102, no `adc`; `vip-nosnat` deliver with fact "Limit IP learning to subnet"; `vip-nosnat-reply` deny at `policy` on l102, no `adc`, one leg labelled "Reply · bypasses BIG-IP"; with a web → reports contract added, last step `client-reset` `drop:true`; every existing ACI golden still passes.
- [ ] Implement; contract test green for all presets; commit "ACI F5: VIP traces, checks, x-ray, use case".

### Task 4: Service-leaf polish, docs, browser

**Files:** `tech/aci/model.js` (`leafNode`: standby blocks only on focus leaves; `role` → node tag, e.g. label suffix in the scene via a generic `node.tag`), `core/scene.js` (`node.tag` drawn small under the label; generic), `tech/aci/topology.js` (APIC import keeps `role` of a matching leaf), `README.md` (F5 section + trace table rows), `vexpertai.md`, `docs/TECH-PACK.md` (`node.tag`, `accent:"steel"`), `index.html` (`v=48`).

- [ ] Tests: APIC import keeps `role`; a leaf not on the path has no `standby`.
- [ ] Hairpin Leaf 103 blocks: verify in the browser that FW port / MAC lookup / Decap no longer overlap (adjust the banded layout if needed).
- [ ] Scan every ACI preset (no undefined/NaN/null); browser 1366/1024/390, 0 errors, no page scroll.
- [ ] Commit "ACI F5: polish and docs". Then F5 specialist + CCIE DC review; fixes; owner's go before merge.
