# Check Point Firewall Dialect Implementation Plan

**Goal:** A Check Point (Gaia R81.20) dialect in the Firewall tab, beside Cisco ASA, Palo Alto PAN-OS, Fortinet FortiOS and Juniper SRX, walking SecureXL → i → anti-spoofing → connections table → ordered layers → NAT rule base → destination NAT (I) → Gaia route → o → source NAT (O) → offload, and the accelerated path.

**Architecture:** The SRX/FortiOS pattern. A new `tech/firewall/checkpoint.js` (`CheckpointLab`) owns validation of `cfg.checkpoint`, the trace, commands, x-ray, use cases and UI texts; it reuses `FirewallConfig.validate` and `FirewallLab.routeLookup` for the shared interfaces, routes and hosts. `pack.js` registers the `checkpoint` variant, `packs.js` routes `forDialect("checkpoint")`. Nothing in `model.js`, `panos.js`, `fortios.js` or `srx.js` changes; an SRX baseline is pinned first so that is provable.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-checkpoint-firewall-design.md`

## Global Constraints

- Dialect `["checkpoint","Check Point (Gaia R81)","Check Point"]`, title "Check Point gateway packet flow (SecureXL and firewall kernel)", node `cp1` (`type:"Firewall"`, `pipeline`, `accent:"ember"`, `tag` = `cfg.checkpoint.platform`), `check.on` = `cfg.checkpoint.name` ("CP-GW") or `"SmartConsole"`, `run.dialect:"checkpoint"`.
- ASA, PAN-OS, FortiOS and SRX output byte-identical: the four baselines are never regenerated after Task 1. Adding `checkpoint` to `FirewallConfig.demo` must not change them (every other dialect ignores unknown keys; Task 2 proves it by running the four baseline tests).
- Check Point text never leaks other vendors' words (`NOT_CHECKPOINT`), and Check Point words never appear in the other four (`CHECKPOINT_WORDS`). Lists exactly as in the Spec, section "Word-cleanliness".
- Every MAC through `Core.net.colonMac` (Gaia `arp -an` form). `core/mac-format.test.js` must stay green.
- Every `check.cmd` is a real Gaia expert/clish command or a SmartConsole path; release-dependent output (fw monitor line format, zdebug reason text, kernel rule numbers, hide ports, fw instance tags) is `approx:true` and written with ≈.
- Step IDs unique per run; `drop:true` (and a deny `badge`) on the dropping step; legs 1/2 split at `outbound` (first packet) or `nat` (accelerated path).
- `checkpoint` is optional: a lab without it validates in the other dialects, and Check Point presets show unavailable with "needs a checkpoint section in the configuration".
- Never `steps[i-1]`; no `innerHTML`; dense house style (IIFE, `"use strict"`, short names); `if (typeof module!=="undefined") module.exports=CheckpointLab`.
- Commits without AI markers or session trailers; design docs stay in `docs/design/`.

## Review Focus

1. The rule base sees the original packet; destination NAT is applied after the policy and before routing (client side); source NAT after routing, between o and O. Task 4 goldens `static`, `hide`, `outside-down`.
2. NAT order: manual top before automatic, automatic static before automatic hide; "hide behind gateway" = egress interface address; bidirectional NAT. Task 3 (`natLookup`) and Task 4 (`vpn`, `web-out`).
3. Ordered layers: each must accept; inline cleanup is final; implied rules at their positions; stealth rule for traffic to the gateway. Task 3 (`policyLookup`) and Task 5.
4. State and acceleration: replies and template hits never reach the firewall kernel; out-of-state TCP dropped at `conn` before any rule. Task 6.
5. Proxy ARP: automatic NAT answered automatically, manual NAT needs a Gaia entry; anti-spoofing from Leads To. Task 6.
6. Baselines byte-identical and the leak tests strict both ways. Tasks 1 and 7.

---

### Task 0: Confirm the two goldens-changing facts (lead, before any code)

**Files:** none (notes go into the Spec's "Could not verify" list, struck through or rewritten).

- [ ] On an R81.20 lab gateway (or with a CCSE reviewer), confirm: (1) with automatic static NAT on host Web-1, rule "Any → Web-1 → https → Accept" permits a connection to the valid address 203.0.113.10; (2) an ACK with no connection is dropped with `fw_first_packet_state_checks … First packet isn't SYN` even when the rule base would drop it (no "Rulebase drop" line for it).
- [ ] If (1) is false: the sample's rules 3 and 3.1 name `Web-1-Public`, `matchesObject` drops the automatic-NAT clause, and use case 5's `manual-real` becomes the permitted case. If (2) is false: `conn` passes the packet and the drop moves to after the policy (SRX shape). Update the Spec before Task 3.

### Task 1: Pin the SRX output (lead)

**Files:** `tech/firewall/srx-baseline.json` (new, generated), `tech/firewall/dialect.test.js`, `tech/firewall/baseline.js` (comment only).

- [ ] Before any Check Point change: `node tech/firewall/baseline.js srx > tech/firewall/srx-baseline.json`.
- [ ] Test "Juniper SRX runs and texts are unchanged by later dialect work", same shape as the FortiOS one (`snapshot("srx")`, texts deep-equal, preset keys equal, each run deep-equal). Add the regenerate line to the comment in `baseline.js`.
- [ ] `node --test` green. Commit "Firewall: pin the SRX output to a baseline".

### Task 2: The `checkpoint` section and its validation (builder)

**Files:** `tech/firewall/config.js` (demo `checkpoint` key and its comment block only), `tech/firewall/checkpoint.js` (new: `validate`, `autoNat`), `tech/firewall/checkpoint.test.js` (new).

**Interfaces (produced):**
- `cfg.checkpoint` exactly as the Spec's schema; sample values as the Spec's Goals (objects, NAT, layers, implied rules, `secureXL`, `stateful`, `mistakes`).
- `CheckpointLab.validate(cfg) → {...FirewallConfig index, cpIfs:Map(ifId→ethN), objects:Map(id→{type, prefix, nat}), services:Map, layers:Map(id→layer), ordered:[layerId], natRules:[{no, kind:"manual-top"|"static"|"hide"|"manual-bottom", original, translated, auto?:objectId}], topologyOf(ifId)}`. Errors name the `checkpoint.` path, for example "checkpoint.layers Network rule 3: inline layer DMZ-Inlin does not exist." 
- `CheckpointLab.autoNat(cfg, objects) → natRules` (manual top, then per static object `[source, destination]`, then per hide object `[X → X = Original, X → Any hide]`, hosts before networks, then manual bottom; numbered 1…n).

- [ ] Tests first (`checkpoint.test.js`):
  - "the sample's checkpoint section validates, and a lab without it still validates for the other vendors": `index.cpIfs.get("outside") === "eth0"`; `index.ordered` deep-equals `["Network","Egress-Control"]`; without `checkpoint`, `FirewallConfig.validate` passes and `CheckpointLab.validate` throws `/needs a checkpoint section/`.
  - "checkpoint validation rejects broken references" (`rejects(mutate, re)` helper as in `srx.test.js`): unknown interface ID in `interfaces`/`topology`/`antiSpoofing`; Gaia name not matching `/^(eth\d+(\.\d+)?|bond\d+(\.\d+)?|Mgmt)$/`; `leadsTo:"specific"` without objects; object value that does not parse; hide/static NAT on a `gateway` object; a rule naming an unknown object or service; `{inline:"X"}` naming no inline layer, or an ordered layer; an inline layer used twice; rule numbers not unique in a layer; a manual NAT rule naming an unknown object; a proxy ARP entry outside its interface subnet; `implicitCleanup` other than drop/accept.
  - "autoNat: manual top, automatic static before hide, hide pairs X → X first": numbers and kinds of the sample's 8 rules deep-equal the Spec's list (1 manual, 2 manual, 3 static source Web-1, 4 static destination Web-1, 5–8 hide pairs).
- [ ] Implement; run `node --test` (four baselines and the existing firewall tests green). Commit "Firewall Check Point: configuration and automatic NAT rules".

### Task 3: Policy and NAT lookups (builder)

**Files:** `tech/firewall/checkpoint.js` (`matchesObject`, `policyLookup`, `natLookup`), `tech/firewall/checkpoint.test.js`.

**Interfaces (produced):**
- `matchesObject(index, objId, ip, {original}) → boolean`: `Any`; the gateway object = any interface address; a host/network by prefix; with `original:true` an object with automatic static NAT also matches its valid address (Task 0 item 1).
- `policyLookup(index, layerId, pkt) → {layer, rule, path:[ruleNo…], action:"accept"|"drop"|"reject", implied?:name, cleanup:"explicit"|"implicit"|null}`; `pkt = {src, dst, protocol, dport, toGateway}`; implied "first" rules, then rules in order (an `{inline}` match descends and returns that inline layer's result, never falling back to the parent), "before-last" implied before the last rule, then the layer's implicit cleanup. `policyAll(index, pkt) → [result per ordered layer]` stops at the first non-accept.
- `natLookup(index, pkt) → {source?:rule, destination?:rule}`: first match on the original packet; with `bidirectional`, a static destination rule and a source rule (static or hide) from different automatic rules may both apply; a manual rule decides both sides alone.

- [ ] Tests first:
  - "policyLookup: first match per layer, inline cleanup is final": PC-1 → Web-1 TCP/80 gives `path ["3","3.3"]`, `action "drop"` (rule 5 not reached); TCP/22 gives `["3","3.2"]` accept; Internet → 203.0.113.10:443 gives `["3","3.1"]` accept; Web-1 → PC-1:443 gives rule 4 drop.
  - "policyAll: a drop in any ordered layer drops": Web-1 → 198.51.100.20:80 gives `[Network rule 6 accept, Egress-Control rule 1 drop]`; Web-1 → :443 gives two accepts.
  - "traffic to the gateway: implied rules first, then the stealth rule": Internet → 203.0.113.1 ICMP gives implied "Accept control connections" not matched, rule 1 drop.
  - "natLookup: manual before automatic, static before hide": PC-1 → 192.168.50.10 → manual 1 (= Original); PC-1 → 172.16.1.10 → manual 2; PC-1 → 198.51.100.20 → rule 6 hide; Web-1 → 198.51.100.20 → rule 3 static (not 8); Internet → 203.0.113.10 → destination rule 4.
- [ ] Implement; green; commit "Firewall Check Point: policy layers and NAT rule base".

### Task 4: First packet, firewall path (builder)

**Files:** `tech/firewall/checkpoint.js` (`trace`, `checkFor`, `packetsFor`), `tech/firewall/checkpoint.test.js`.

Constants in the test: `FIRST = ["ingress","securexl","antispoof","conn","policy","policy-2","nat","dnat","route","outbound","snat","offload","egress","deliver"]`, `FAST = ["ingress","securexl","nat","egress","deliver"]`, `TEMPLATE = ["ingress","securexl","egress","deliver"]`; helpers `step`, `fact`, `ids`, `ip(step)` as in `srx.test.js`.

- [ ] Tests first (each a README row):
  - "PC-1 → Internet: firewall path, policy on the original packet, hide NAT between o and O": `ids` = FIRST; `fact(step(run,"policy"),"Rule")` = "5 LAN web out"; `policy-2` rule "2 Cleanup" accept; `nat` "6 (automatic hide)"; `ip(step(run,"dnat")).dst` = "198.51.100.20"; `ip(step(run,"outbound")).src` = "10.1.1.10"; `ip(step(run,"snat")).src` = "203.0.113.1"; first command starts with `fw monitor -F "10.1.1.10,0,198.51.100.20,443,6"`; `step(run,"policy").check.on` = "SmartConsole"; `step(run,"route").check.on` = "CP-GW"; outcome deliver.
  - "eth0 down: i and I but no o, dropped at routing": ids end at `route`, `drop:true`, outcome unreachable, detail mentions "fw monitor shows i and I".
  - "Internet → 203.0.113.10:443: destination NAT on the client side, before routing": `ip(step(run,"nat")).dst` = "203.0.113.10" (unchanged before `dnat`), `ip(step(run,"dnat")).dst` = "172.16.1.10", `fact(step(run,"dnat"),"fw monitor")` = "I", route via eth2 with detail "no host route", `policy` path "3 → 3.1"; no source NAT (`snat` "no source rule"); delivered.
  - "Internet → Web-1:80: the inline cleanup drops": stops at `policy`, `drop:true`, fact "Rule" = "3.3 Inline cleanup", outcome deny, `check.cmd` of a drop includes `fw ctl zdebug + drop`.
  - "PC-1 → VPN partner: manual rule 1 keeps the source"; "Web-1 → Internet: automatic static beats hide, 203.0.113.10"; "PC-1 → Web-1 TCP/22 through the inline layer, no NAT (manual 2)"; "PC-1 → Web-1 TCP/80: inline cleanup, rule 5 never reached"; "Web-1 → Internet TCP/80: Egress-Control drops after Network accepts" (`policy` accept, `policy-2` `drop:true`); "Web-1 → PC-1: rule 4 DMZ to LAN".
  - "every MAC is in colon form": no `/[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}/` in any step text, fact, command or x-ray field of the PC-1 → Internet run; `egress` command is `arp -an | grep 203.0.113.254`.
- [ ] Implement `trace(cfg, index, flow)` (pure; `standby` = ["SecureXL","Anti-spoof","Conn","Policy","NAT","NAT","Route","Out","NAT","Offload"]; `legs`; `badge` on `securexl`, `policy*`, `nat`; `stopText`; `run.connection` for replies), `checkFor(step, ctx)` per the Spec's command table (one `case` per step ID, `policy-n` handled by prefix), `packetsFor(steps, ctx)` with `Xray.walk` (`dnat` rewrites `ip.dst`, `snat` rewrites `ip.src` and the hide port `approx`, `egress` rewrites `eth`, `nat` on the accelerated path reverses). Nodes: `cp1` at the origin, `web`/`app` on an arc by interface (as `srx.js`), port label "ethN · address · Leads To …". Green; commit "Firewall Check Point: first packet through the firewall path".

### Task 5: Implied rules and traffic to the gateway (builder)

**Files:** `tech/firewall/checkpoint.js`, `tech/firewall/checkpoint.test.js`.

- [ ] Test "Internet → 203.0.113.1 ICMP: the stealth rule drops it; implied rules are checked at their positions": flow `{source:"inet1", destination:"ext", externalIp:"203.0.113.1", protocol:"ICMP"}`; ids `ingress, securexl, antispoof, conn, policy`; `policy` `drop:true`, fact "Implied" = "Accept control connections (First): no match", fact "Rule" = "1 Stealth"; `run.host` = "CP-GW"; detail says the rule base decides traffic to the gateway.
- [ ] Implement (`ext` destination equal to an interface address → `toGateway:true`, `app` node "CP-GW · local"). Green; commit "Firewall Check Point: implied rules and the stealth rule".

### Task 6: Accelerated path, templates, state, anti-spoofing, proxy ARP (builder)

**Files:** `tech/firewall/checkpoint.js`, `tech/firewall/checkpoint.test.js`.

- [ ] Tests first:
  - "replies take the accelerated path: SecureXL reverses the translation, no rule": Web-1 → Internet reply (`srcPort:443, dstPort:51000, reply:true`) has `ids` = FAST, `securexl` badge "accelerated", source becomes 203.0.113.10 at `nat`, command `fwaccel conns | grep 172.16.1.10`; Internet → PC-1 reply is sent to 203.0.113.1 (port ≈) and reversed to 10.1.1.10:51000.
  - "accept template: the first packet of a similar connection is created by SecureXL": `{source:"pc1", destination:"vpn1", template:true}` has ids = TEMPLATE, `securexl` fact "Template" = "hit (rule 2)", command `fwaccel stat` mentions Accept Templates.
  - "asymmetric: out of state at the connections table, before any rule": Internet → PC-1 ACK, `asymmetric:true` → ids `ingress, securexl, antispoof, conn`, `conn` `drop:true`, check cmd includes `First packet isn't SYN`, no `policy` step.
  - "spoofed source on eth0: anti-spoofing from the topology drops it; with anti-spoofing off it reaches the policy": `spoof:true` → `antispoof` `drop:true`, fact "Leads To" = "Internet (External)"; on a copy with `antiSpoofing.outside:"off"` the run reaches `policy`.
  - "manual NAT: no proxy ARP → never arrives; with it, the rule must name the original address": `manualNat` → `ingress, stop`, outcome unreachable, stop cmd `show arp proxy all`; `manualNat`+`proxyArpAdded` → `policy` drop at rule 7 Cleanup, detail names Web-1-Public; `+publicInRule` → delivered, `nat` fact "manual".
  - "automatic NAT needs no manual proxy ARP": the plain `static` golden's `ingress` fact "ARP" = "Automatic ARP configuration".
- [ ] Implement; green; commit "Firewall Check Point: SecureXL paths, state, anti-spoofing and proxy ARP".

### Task 7: Use cases, UI, registration and leak tests (builder)

**Files:** `tech/firewall/checkpoint.js` (`useCases`, `ui`), `tech/firewall/pack.js`, `tech/firewall/packs.js`, `tech/firewall/dialect.test.js`, `core/mac-format.test.js` and `core/registry.js` (comments only), `index.html`.

- [ ] Tests first (`dialect.test.js`):
  - "the Firewall pack has five vendors": `vendorsOf("firewall")` deep-equals `["Cisco","Palo Alto","Fortinet","Juniper","Check Point"]` (replaces the four-vendor test).
  - `NOT_CHECKPOINT` as the Spec; "Check Point text has no ASA, PAN-OS, FortiOS or Junos word" with `assert.equal(NOT_CHECKPOINT.length, FORBIDDEN.length + 36)` (the builder fixes the number to the final list) and `leaks(textsOf("checkpoint"), …)`.
  - `CHECKPOINT_WORDS`; four tests "ASA / PAN-OS / FortiOS / SRX text has no Check Point word" (`leaks(textsOf(d), CHECKPOINT_WORDS, …)`).
  - "every Check Point preset runs and every step has a command on CP-GW or in SmartConsole": available on the sample, `run.dialect === "checkpoint"`, `["CP-GW","SmartConsole"].includes(s.check.on) && s.check.cmd && s.check.why`.
  - "Check Point presets are unavailable, with a reason, on a lab without a checkpoint section".
- [ ] Implement packs per the Spec's use-case list (ids `hide`, `static`, `nat-order`, `layers`, `manual-nat`, `state`; verify templates with `{hosts.…}` placeholders), options (`reply`, `asymmetric`, `spoof`, `template`, `manualNat`, `proxyArpAdded`, `publicInRule`), `failable` "Interface down" (ethN labels), `summary` cards (ethN · Leads To · anti-spoofing), notes (model scope; i/I/o/O; the three paths; not-modelled list from the Spec; ≈ statement), links (Check Point R81.20 Security Management Administration Guide NAT chapters; R81.20 Next Generation Security Gateway guide (SecureXL); sk30583 fw monitor; RFC 3022), `flowFacts` (Source, Destination, Path: "Accelerated (SecureXL)" / "Firewall path (F2F)" / "Accept template"), `editorIntro`, `mapperIntro`. `pack.js`: add `["checkpoint","Check Point (Gaia R81)","Check Point"]` to `dialects`, `const Checkpoint = typeof CheckpointLab!=="undefined" ? CheckpointLab : require("./checkpoint.js")`, variant `checkpoint` in `variants`; header comment names Check Point. `packs.js`: `d==="checkpoint"?checkpoint():…`. `index.html`: `<script defer src="tech/firewall/checkpoint.js?v=78"></script>` after `srx.js`, and every `?v=77` → `?v=78` (cache bump). Comments in `core/mac-format.test.js` and `core/registry.js` (`colonMac`) add Check Point. `node --test` green (contract and MAC-format tests now cover the dialect). Commit "Firewall: Check Point dialect".

### Task 8: Docs, review, ship (lead)

- [ ] README: section "### Check Point" after "### Juniper SRX" (open with `?tech=firewall&vendor=checkpoint`; lab; order with i/I/o/O; paths; commands; options) and the golden table, one row per Task 4–6 golden (20 rows); Files table row for `tech/firewall/` names `checkpoint.js` and `srx-baseline.json`; Tests paragraph names `tech/firewall/checkpoint.test.js` ("its Check Point table").
- [ ] `vexpertai.md`: bullet "Firewall Check Point (`tech/firewall/checkpoint.js`)" after the SRX bullet: dialect `checkpoint` (vendor Check Point) over `cfg.checkpoint`; first-packet step IDs and order, accelerated and template paths; `policyLookup`/`natLookup`/`autoNat` as the only decisions; `check.on` CP-GW or SmartConsole; drops and their steps; `srx-baseline.json` pins SRX; `NOT_CHECKPOINT` and `CHECKPOINT_WORDS`; goldens in `checkpoint.test.js` match the README's Check Point table. Also add "Check Point" to the colon-MAC vendor list in the `PacketWalk.net` paragraph.
- [ ] CCSE/CCTE review of every step text and command (fw monitor format, zdebug strings, clish syntax, NAT rule order, implied rule positions); fixes as their own commit; strike resolved items from the Spec's "Could not verify".
- [ ] Browser 1440/1024/390 on every Check Point preset and one preset per other vendor, 0 console errors (14-block first-packet walk must fit at 390 px: shorten standby labels, never drop steps); `node --test` green; owner's go; merge and push.
