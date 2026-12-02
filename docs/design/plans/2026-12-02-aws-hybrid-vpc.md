# AWS Hybrid VPC Implementation Plan

**Goal:** A new vendor **AWS** with one technology `aws` ("Hybrid VPC") and four flavors over one lab: Hybrid (DX · VPN · TGW) first, then Inside the VPC, Multi-VPC, and Load balancers · endpoints. Every AWS step explains itself in on-prem terms and shows the real AWS CLI command; the on-prem edge (Core-1, FW-1, CE-1) is generic and sits behind a tested seam.

**Architecture:** The MPLS flavor pattern. `tech/aws/flavors.js` (`AwsFlavors.add`), `config.js` (`AwsConfig {demo, validate}`), `lib.js` (`AwsLib`: the only decision functions), `onprem.js` (`AwsOnprem`: the generic edge, the only reader of `cfg.onprem`), `cloud.js` (`AwsCloud`: the AWS segments, never reads `cfg.onprem`), one file per flavor (`hybrid.js`, `vpc.js`, `multivpc.js`, `elb.js`), `model.js` (`AwsLab.trace` dispatches on `flow.flavor`, `checkFor`, `packetsFor`), `packs.js` (`AwsPacks.forFlavor`), `pack.js` (registration). No other pack changes.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-02-aws-hybrid-vpc-design.md`

## Global Constraints

- Offline: no network call, no AWS SDK; the pack models documented behaviour. Every rule the code implements names its spec rule (R1–R30) in a comment; anything ≈ in the spec is `approx` in `check` or the x-ray and written with ≈ in text.
- Registration: `{id:"aws", vendor:"AWS", name:"Hybrid VPC", title:"AWS hybrid packet walk", flavors, forFlavor}`, script tags after `tech/e2e/` so AWS is the ninth vendor.
- Step IDs exactly as the spec's path tables; unique per run; `ingress` first, `deliver`/`stop` last; `transit` on `run.spine` (`dx` or `inet`); drops `drop:true` + deny `badge`; never a step on `dxgw*` or on a compact node; never `steps[i-1]` (use `PacketWalk.prior`).
- `check.on` ∈ {`Core-1`, `FW-1`, `CE-1`, `AWS CLI`} (sample names; the code uses the device names from the config). Every AWS-node step has the fact `On-prem equivalent`; every drop on an AWS node has the fact `Flow log`; the first AWS step's command is the Reachability Analyzer pair.
- Link kinds only `peer`, `control`, `down`, `tunnel` (and plain); MACs only colon form (`Core.net.colonMac`).
- Seam: `AwsCloud` must not read `cfg.onprem`; `AwsOnprem` must not read `cfg.vpcs`, `cfg.tgws`, `cfg.vgws`, `cfg.subnets`, `cfg.instances` (enforced by `seam.test.js` with throwing Proxies).
- No vendor brand in any text (leak test); IOS XE-style commands only on on-prem nodes.
- Dense house style: IIFE, `"use strict"`, short names, `if (typeof module!=="undefined") module.exports=…`; DOM via `createElement`/`textContent` only (no new DOM code is expected).
- Every JS/CSS change ships with a cache bump in `index.html` (`?v=80` → `?v=81` for phase 1, then +1 per later phase).
- Commits without AI markers or session trailers; design docs stay in `docs/design/`.

## Review Focus

1. Route selection: VPC (R1, R2), TGW (R3, R4), VGW (R1 propagated order). Longest prefix always before preference; local never overridden. Tasks 2, 5, 7.
2. The DXGW never on the data path (R9) and allowed prefixes (R10). Tasks 4, 7.
3. Statefulness: SG tracked responses vs NACL ephemeral rules (R13, R16); the on-prem ZBFW session bound to its zone pair, so DX-out/VPN-back drops on FW-1. Tasks 2, 5, 6.
4. MTU: 8500 TGW / transit VIF, 9001 private VIF, 1446/1406 VPN, PMTUD only on VPC/Connect attachments (R5–R7). Task 6.
5. The seam: AWS steps identical with a fake on-prem; no cross-reads. Task 3 and every later task.
6. Commands are real AWS CLI (spot-check every `aws` command against the CLI reference; ≈ items 1–2 confirmed in Task 0).

---

## Phase 1: Hybrid (ships as v=81)

### Task 0: Confirm the printed-command ≈ items (lead, before any code)

**Files:** the spec's "Unverified (≈)" list only.

- [ ] Using the AWS CLI reference (docs.aws.amazon.com/cli/latest/reference/ec2/), confirm: (1) the `search-transit-gateway-routes` filter `route-search.longest-prefix-match`; (2) whether `create-network-insights-path` accepts `--destination-ip` without `--destination`. If (1) is wrong, use `route-search.exact-match` with the matched prefix; if (2) is wrong, use `--destination tgw-attach-…` plus `--destination-ip`. Strike or rewrite items 1–2 in the spec.
- [ ] Also check ≈ 3 (DXGW with VGW and TGW associations) in the Direct Connect User Guide; the sample keeps two DXGWs either way, only the notes change.

### Task 1: Scaffolding, sample lab and validation (builder)

**Files:** `tech/aws/flavors.js` (new, copy of `tech/mpls/flavors.js` as `AwsFlavors`), `tech/aws/config.js` (new), `tech/aws/config.test.js` (new).

**Interfaces (produced):**
- `AwsConfig.demo`: the spec's lab (on-prem, DX, VPN, TGW-1, VGW-Legacy, VPC-App, VPC-Legacy, DNS, mistakes); flavor additions (`igws`, `natGateways`, `peerings`, `endpoints`, `loadBalancers`) arrive in later phases as optional keys.
- `AwsConfig.validate(cfg) → index`: Maps keyed by ID (`vpcs`, `subnets`, `instances`, `routeTables`, `nacls`, `sgs`, `tgws`, `attachments`, `tgwRts`, `vgws`, `vifs`, `dxgws`, `vpns`, `onpremHosts`, `onpremDevices`), plus `subnetOf(ip)`, `vpcOf(ip)`, `hostById(id)` (instance or on-prem host), `flavorChecks` run from `AwsFlavors`.

- [ ] Tests first (`config.test.js`, helper `rejects(mutate, re)` as in `tech/firewall/srx.test.js`):
  - "the sample validates": `index.instances.get("app1").ip === "10.20.1.10"`, `index.attachments.get("att-dxgw").routeTable === "rt-onprem"`, `index.vifs.get("vif-transit").mtu === 8500`.
  - "reserved subnet addresses are rejected with the reason" (R19): App-1 at 10.20.1.1 → `/reserved for the VPC router/`; .2 → `/DNS/`; .3 → `/future use/`; .0 → `/network address/`; .255 → `/broadcast/`.
  - "subnet size and placement": /29 and /15 rejected; a subnet outside its VPC; two overlapping subnets in one VPC.
  - "VIF MTU values" (R6): private 8500 rejected, transit 9001 rejected; VLAN reused on one connection rejected.
  - "ASNs" (R11): DXGW-Hub ASN 64512 (= TGW-1) rejected.
  - "VPN inside CIDRs" (R8): 169.254.5.0/30 and 169.254.169.252/30 rejected; a /29 rejected; a third tunnel rejected; static routing without routes rejected.
  - "TGW references" (R4): an attachment without a route table; a propagation to another TGW's table; a static route to an unknown attachment.
  - "BGP prefix quota" (R12): 101 `advertise` entries on `vif:vif-transit` → `/100 prefixes.*idle/`.
  - "references": unknown SG, NACL, route-table target, mistake object.
- [ ] Implement; `node --test` green. Commit "AWS: sample hybrid lab and validation".

### Task 2: Decision library (builder)

**Files:** `tech/aws/lib.js` (new, `AwsLib`), `tech/aws/lib.test.js` (new).

**Interfaces (produced):**
- `routesOf(cfg, index, rtbId, ctx) → [{prefix, target, origin:"local"|"static"|"prefix-list"|"propagated", source?:"dx"|"vpn-static"|"vpn-bgp"}]` (propagated entries from `ctx.advertise`, the seam's list, through the VGW).
- `vpcRoute(cfg, index, rtbId, dst, ctx) → {route, candidates, why}` (R1, R2).
- `tgwRoutes(cfg, index, rtId, ctx)` and `tgwRoute(cfg, index, rtId, dst, ctx) → {route|null, blackhole:boolean, candidates:[{prefix, attachment, type, rank}], why}` (R3, R4); `ctx.faults` withdraws DX or one tunnel.
- `vgwSelect(cfg, index, vgwId, dst, ctx) → {path:"vif:<id>"|"vpn:<id>", candidates, why}`.
- `nacl(cfg, index, naclId, dir:"in"|"out", pkt) → {action, rule, evaluated}`; `naclApplies(srcSubnet, dstSubnet)` false for the same subnet (R14); `tgwSubnetNacl(…)` per R15.
- `sg(cfg, index, sgIds, dir, pkt, {tracked}) → {permit, rule, tracked}` (R16; source by CIDR or SG membership).
- `pathMtu(cfg, index, segment, {size, df}) → {mtu, ok, icmp:boolean, why}` (R5–R7; EC2 9001).
- `espSize(transform, inner) → {outer, iv, icv, pad}` (AES-GCM: IV 8, ICV 16; tunnel mode).

- [ ] Tests first (`lib.test.js`), one per rule:
  - "VPC: the local route wins over a more specific propagated route" (R2): advertise 10.20.9.0/24 over DX; `vpcRoute(rtb-app, 10.20.9.5).route.origin === "local"`.
  - "VPC: static beats propagated on the same prefix; DX BGP beats VPN static beats VPN BGP" (R1): built on copies with VGW propagation.
  - "TGW: longest prefix first, then static > prefix list > DXGW > VPN" (R3): with `specificOverVpn` the /24 via att-vpn wins; with `staticOverride` the static /16 to att-vpn wins over DXGW; on the sample DXGW wins and `candidates` lists both.
  - "TGW: no route and blackhole" (R4): `noPropagation` → `route === null`; `blackhole` → `blackhole === true`.
  - "TGW: DX down withdraws the DXGW routes; tunnel 1 down keeps tunnel 2".
  - "VGW: DX BGP beats VPN static" and with DX down the VPN static route is chosen.
  - "NACL: first match by rule number; `*` deny; not evaluated in the same subnet; ephemeral reply denied under strictNacl" (R13, R14).
  - "SG: tracked response allowed without an outbound rule; a new flow needs one" (R16).
  - "MTU: VPC attachment 8600 DF → ICMP; VPN 1500 DF → not ok at 1446; private VIF 9001 ok; transit VIF 8500" (R5–R7).
- [ ] Implement; green; commit "AWS: route, NACL, SG and MTU decisions".

### Task 3: The seam and the generic on-prem edge (builder)

**Files:** `tech/aws/onprem.js` (new, `AwsOnprem`), `tech/aws/cloud.js` (new, `AwsCloud`, empty segment shells), `tech/aws/seam.test.js` (new).

**Interfaces (produced, exactly as the spec's "The seam"):**
- `AwsOnprem.advertise(cfg) → [{prefix, path, asPath}]`.
- `AwsOnprem.outbound(cfg, index, flow, {awsRoutes}) → {steps, exit?:{path, packet, mtu, mss?}, session?, stop?}`; steps `ingress`, `fw`, `handoff` (or `stop`, or `fw` with `drop:true`).
- `AwsOnprem.inbound(cfg, index, flow, {arrival, path, session}) → {steps}`; steps `edge-in`, `fw`, `core`, `deliver`.
- `AwsOnprem.firewall(cfg, zonePair, pkt, session) → {action:"inspect"|"pass"|"drop", rule, why, sessionHit}`.
- `AwsCloud.advertised(cfg, index) → [{prefix, path, from}]`; `AwsCloud.inbound(cfg, index, flow, {arrival, path})`; `AwsCloud.outbound(cfg, index, flow) → {steps, exit}` (filled in Task 4).

- [ ] Tests first (`seam.test.js`):
  - "the on-prem edge never reads AWS objects": run `AwsOnprem.outbound` on a config whose `vpcs`, `tgws`, `vgws`, `subnets`, `instances` are Proxies that throw on access; no throw.
  - "the AWS segment never reads cfg.onprem": same for `AwsCloud.inbound/outbound` with `onprem` a throwing Proxy and `ctx.advertise` passed in.
  - "outbound over DX ends in handoff with the wire stack": `exit.path === "vif:vif-transit"`, packet layer IDs `["eth","dot1q","ip","l4"]`, `dot1q` VLAN "801".
  - "FW-1 sessions are bound to the zone pair": a SYN-ACK with the INSIDE-AWS-DX session arriving in zone AWS-VPN → `drop`, `why` matches `/no session.*not a SYN/`.
  - (added in Task 4) "the AWS steps with a fake on-prem equal the stitched run's AWS steps".
- [ ] Implement; green; commit "AWS: generic on-prem edge and the seam".

### Task 4: Hybrid over Direct Connect and the TGW (builder)

**Files:** `tech/aws/cloud.js`, `tech/aws/hybrid.js` (new, `AwsFlavors.add({id:"hybrid", …})`), `tech/aws/model.js` (new: `AwsLab.trace`, `checkFor`, `packetsFor`, `layout`), `tech/aws/hybrid.test.js` (new), `tech/aws/seam.test.js`.

Constants in the test: `DX_IN = ["ingress","fw","handoff","transit","tgw-in","tgw-route","vpc-route","nacl-in","sg-in","deliver"]`, `DX_OUT = ["ingress","sg-out","nacl-out","vpc-route","tgw-in","tgw-route","transit","edge-in","fw","core","deliver"]`; helpers `step`, `fact`, `ids`, `ip(step)` as in `tech/firewall/srx.test.js`.

- [ ] Tests first (each a README row):
  - "`dx`: App-Srv-1 → App-1 over DX": `ids` = DX_IN; `run.spine === "dx"`; `fact(step(run,"tgw-in"),"Route table") === "rt-onprem"`; `fact(step(run,"tgw-route"),"Route")` matches `/10.20.0.0\/16 → att-vpc-app \(propagated\)/`; `nacl-in` rule "100"; `sg-in` permits; outcome deliver; `step(run,"tgw-in").check.cmd` contains `start-network-insights-analysis`; every AWS-node step has `On-prem equivalent`; no step on `dxgw1`; the `dx`–`dxgw1` link is `{kind:"control"}`.
  - "`dx-reply`": `ids` = DX_OUT; `tgw-route` candidates list DXGW and VPN, the chosen one is DXGW with `why` naming the R3 order; `fw` fact "Session" = "hit (INSIDE-AWS-DX)"; outcome deliver.
  - "`aws-new`": `fw` matches AWS-DX→INSIDE inspect; deliver.
  - "x-ray": at `handoff` the stack is `eth, dot1q, ip, l4`; at `transit` `eth`/`dot1q` are gone; at `deliver` `eth.dst` is "02:1a:2b:3c:4d:61"; no dotted MAC anywhere.
  - seam: "the AWS steps with a fake on-prem equal the stitched run's AWS steps" (deep-equal `steps.slice(3)` for `dx`).
- [ ] Implement `AwsLab.trace(cfg, index, flow)` (dispatch by `flow.flavor`, default `hybrid`; `applyMistakes(cfg, flow)` returns a validated copy with the chosen mistakes), the hybrid stitching (`legs`, `badge`, `run.spine`, `run.onprem.session`), `checkFor(step, ctx)` (one `case` per step ID per the spec's command table), `packetsFor(steps, ctx)` with `PacketXray.walk`, and the layout (left on-prem, middle transports, right AWS; unused nodes `compact:true`). Green; commit "AWS Hybrid: on-prem to VPC over Direct Connect and the transit gateway".

### Task 5: VPN, failover and the asymmetric return (builder)

**Files:** `tech/aws/cloud.js`, `tech/aws/onprem.js`, `tech/aws/hybrid.js`, `tech/aws/model.js`, `tech/aws/hybrid.test.js`.

- [ ] Tests first:
  - "`dx-down`": failable `dx:dxcon1`; ids `ingress, fw, handoff, transit, vpn-in, tgw-in, tgw-route, vpc-route, nacl-in, sg-in, deliver`; `run.spine === "inet"`; `handoff` on `fw1` with an ESP stack (`outer-ip` 198.51.100.10 → 192.0.2.10, `esp` `enc`, `esp-trailer`), sizes from `espSize`; the DX link `{kind:"down"}`; deliver.
  - "`dx-down-reply`": `vpn-out` then `transit` then `edge-in` on `fw1`; session hit on INSIDE-AWS-VPN; deliver.
  - "`static-wins`": reply with `staticOverride`; `tgw-route` picks the static route (fact "Why" names "static beats propagated"); `edge-in` on `fw1`; `fw` `drop:true`, badge deny, detail names the session on INSIDE-AWS-DX; outcome deny; `flowFacts` "Return path" = "asymmetric: request DX, reply VPN".
  - "`lpm-wins`": reply with `specificOverVpn`; the /24 wins before any preference; dropped on `fw`.
  - "tunnel 1 down uses tunnel 2": failable `tunnel:vpn-tgw/1` with DX down; `handoff` badge "→ Tunnel 2", tunnel 1 link `{kind:"down"}`.
- [ ] Implement; green; commit "AWS Hybrid: Site-to-Site VPN, failover and the asymmetric return".

### Task 6: TGW faults, MTU/MSS, NACL ephemeral, DNS and overlap (builder)

**Files:** as Task 5.

- [ ] Tests first: `no-prop` (drop on `tgw-route`, outcome unreachable, fact `Flow log` contains `packets-lost-no-route`), `blackhole` (`packets-lost-blackhole`), `jumbo` (ping-df 8600 from App-1: drop on `tgw-in`, fact "ICMP" = "Fragmentation Needed, MTU 8500 to 10.20.1.10"), `vpn-mtu` (drop on `handoff` with ICMP to App-Srv-1), `vpn-mss` (badge "MSS 1460 → 1379", `l4` MSS changed at `handoff`, `approx` set), `nacl-ok`, `nacl-ephemeral` (drop on `nacl-out`; `Flow log` = `2 111122223333 eni-0d61… 10.20.1.10 10.10.20.15 443 51000 6 …REJECT OK` with `start`/`end` ≈), `dns-public` (ingress fact DNS answer 203.0.113.30; `stop` on `fw1`, outcome unsupported, stopText "Left via the Internet edge, not Direct Connect"), `dns-resolver` (DNS fact names 10.20.1.53; ids = DX_IN), `overlap` (`stop` on `vpc-route`, outcome unreachable, why cites the local route), `overlap-onprem` (delivered to Lab-Host by Core-1, detail "AWS never sees it").
- [ ] Implement; green; commit "AWS Hybrid: route table faults, MTU, NACL ephemeral ports, DNS and overlapping CIDRs".

### Task 7: The VGW design (VPC-Legacy) (builder)

**Files:** as Task 5.

- [ ] Tests first: `legacy` (ids `ingress, fw, handoff, transit, vgw-in, vpc-route, nacl-in, sg-in, deliver`; `handoff` on `ce1` VLAN 802; DXGW-Legacy reflects 10.50.0.0/16 (fact on `transit`), `vgw-in` carries the Reachability Analyzer command with `--source vgw-…`), `legacy-pref` (`vgw-out` candidates DX BGP vs VPN static, DX chosen), `legacy-dx-down` (VPN static chosen; `vpn-out` on `vpnl`; deliver).
- [ ] Implement; green; commit "AWS Hybrid: the virtual private gateway design".

### Task 8: Use cases, UI, registration, leak tests (builder)

**Files:** `tech/aws/packs.js` (new), `tech/aws/pack.js` (new), `tech/aws/packs.test.js` (new), `tech/aws/words.test.js` (new), `index.html`, `NOTICE`.

- [ ] Tests first:
  - `packs.test.js`: the Hybrid README table row by row (preset → outcome and the first distinguishing fact); every preset's every step has `check.on/cmd/why` with `on` in the allowed set; every AWS-node step has `On-prem equivalent`; every AWS-node drop has `Flow log`; the first AWS step's command contains `start-network-insights-analysis`; the mapper form: `entitiesFor` lists instances, subnets, SGs, NACLs, route tables, on-prem hosts, VIFs, VPN connections for each use case, and `applyValues` on a mapped IP keeps presets valid.
  - `words.test.js`: the leak lists from the spec; the two allow-listed places (`On-prem equivalent` facts and on-prem-node commands).
  - `PacketWalk.vendors()` ends with `"AWS"`.
- [ ] Implement `AwsPacks.forFlavor("hybrid")` (use cases 1–9 of the spec, `permit:"sg-app"` style ports), `pack.js` (registration, `flavors`, `forFlavor`, `ui`: endpoints, summary, focusTargets, failable, options, traffic, noPorts, checkFlow, flowFacts, choices, notes, links, tagline, mapperIntro, editorIntro). `index.html`: `<script defer src="tech/aws/flavors.js?v=81"></script>` … `config.js`, `lib.js`, `onprem.js`, `cloud.js`, `hybrid.js`, `model.js`, `packs.js`, `pack.js` after the `tech/e2e/` line; every `?v=80` → `?v=81`; fine print adds the AWS trademark sentence. `NOTICE` adds the same sentence. `node --test` green (contract and MAC tests now cover AWS). Commit "AWS: Hybrid VPC tab".

### Task 9: Docs, review, ship phase 1 (lead)

- [ ] README: section "## AWS hybrid (Hybrid VPC)" with the Hybrid golden table (22 rows incl. the test-only quota row), the seam paragraph, on-prem equivalents; Files table row `tech/aws/`; Tests paragraph names `config.test.js`, `lib.test.js`, `seam.test.js`, `hybrid.test.js`, `packs.test.js`, `words.test.js`.
- [ ] `vexpertai.md`: one bullet "AWS hybrid (`tech/aws/`)" after the Firewall Check Point bullet: vendor AWS, flavors via `AwsFlavors`; `AwsLib` as the only decisions (R1–R5 orders in one line); the seam (`AwsOnprem` / `AwsCloud`, `handoff` | `transit`, `transit` | `edge-in`, `session`, no cross-reads, `seam.test.js`); step IDs per path; `check.on` set; `On-prem equivalent` and `Flow log` facts; DXGW never a step; goldens match the README table. Add "AWS" to the colon-MAC vendor list in the `PacketWalk.net` paragraph.
- [ ] `docs/TECH-PACK.md`: no new hook is needed; add one sentence under Flavors naming `tech/aws/` as a second example.
- [ ] Browser 1440/1024/390 on every Hybrid preset plus one preset of every other vendor: 0 console errors; the header at 1440 px not squeezed with nine vendors (`fitHeader`); the 11-block return walks fit at 390 px (shorten `standby` labels, never drop steps).
- [ ] Review by an AWS Advanced Networking Specialty holder (or SA Pro) against R1–R30 and every printed command; a second reviewer for the on-prem prose (IOS XE-style). Fixes as their own commits; resolved ≈ items struck in the spec.
- [ ] `node --test` green; owner's go; merge and push.

---

## Phase 2: Inside the VPC (v=82)

### Task 10: IGW, NAT gateway, three tiers (builder)

**Files:** `tech/aws/config.js` (optional `igws`, `natGateways`, Web-1, App-3, DB-1, NVA-1, `sg-web`, `sg-db`, `rtb-pub`, `rtb-app-b`), `tech/aws/vpc.js` (new flavor), `tech/aws/lib.js` (`igwNat`, `natgw`), `tech/aws/model.js` (`checkFor` cases `igw-nat`, `natgw`, `vpc-route-2`, `arp`, `srcdst`), `tech/aws/vpc.test.js` (new).

- [ ] Tests first, one per row of the spec's Inside-VPC table (`igw-in`, `igw-out`, `natgw`, `natgw-in`, `natgw-idle`, `no-public-ip`, `web-app`, `app-db`, `web-db`, `nacl-deny-first`, `same-subnet` with no NACL step, `nva`, `nva-off`) and the reserved-address validation test; Hybrid goldens unchanged (run `hybrid.test.js`).
- [ ] Implement; commands `aws ec2 describe-internet-gateways`, `aws ec2 describe-addresses`, `aws ec2 describe-nat-gateways --nat-gateway-ids …`, `aws ec2 describe-network-interfaces` (SourceDestCheck), CloudWatch metric name `IdleTimeoutCount` in the `natgw-idle` detail. Green; commit "AWS: Inside the VPC flavor".

### Task 11: Packs, README, ship phase 2 (lead)

- [ ] `AwsPacks.forFlavor("vpc")`; README subsection "### Inside the VPC" with its table; `vexpertai.md` sentence; cache `?v=82`; browser check; reviewer pass; owner's go.

## Phase 3: Multi-VPC (v=83)

### Task 12: Peering and TGW between VPCs (builder)

**Files:** `config.js` (optional `peerings`, VPC-Shared, VPC-Data, `att-vpc-data`), `tech/aws/multivpc.js`, `lib.js` (`peering` decision: non-transitive, no edge-to-edge), `model.js` (`peer` case: `aws ec2 describe-vpc-peering-connections`), `multivpc.test.js`.

- [ ] Tests first: the spec's multi-VPC rows (`peer`, `peer-transit` stop, `tgw`, `lpm-mix`, `edge-to-edge` stop, `peer-mtu`) and the overlap validation; Hybrid and VPC goldens unchanged.
- [ ] Implement; green; commit "AWS: Multi-VPC flavor".

### Task 13: Ship phase 3 (lead)

- [ ] Packs, README "### Multi-VPC", cache `?v=83`, browser, review, owner's go.

## Phase 4: Load balancers · endpoints (v=84)

### Task 14: ALB, NLB (builder)

**Files:** `config.js` (optional `loadBalancers`, target groups), `tech/aws/elb.js`, `lib.js` (`albRoute`, `nlbPick`), `model.js` (`lb`, `ingress-2` cases: `aws elbv2 describe-listeners`, `describe-rules`, `describe-target-health`, `describe-target-group-attributes`), `elb.test.js`.

- [ ] Tests first: `alb-path` (two legs, ALB node source ≈, `X-Forwarded-For` appended), `alb-default`, `nlb-client-ip`, `nlb-zonal` (≈ 11); implement; commit "AWS: load balancers".

### Task 15: Gateway and interface endpoints (builder)

**Files:** `config.js` (optional `endpoints`), `elb.js`, `lib.js` (prefix-list routes in `vpcRoute`, R25), `model.js` (`aws ec2 describe-vpc-endpoints`, `aws ec2 describe-prefix-lists`), `elb.test.js`.

- [ ] Tests first: `s3-gw`, `s3-onprem` (stop, R25), `sqs-if` (≈ 12); implement; commit "AWS: VPC endpoints".

### Task 16: Ship phase 4 (lead)

- [ ] Packs, README "### Load balancers and endpoints", cache `?v=84`, browser, review, owner's go.

## Follow-up (not planned here)

- Composite pack(s) using the seam (Campus Routing ↔ AWS; Firewall pack dialects as the on-prem firewall ↔ AWS): reuse `AwsCloud` unchanged, replace `AwsOnprem` by the other pack's trace, pass `exit.packet` as `flow.arrival`, keep the `handoff`/`transit`/`edge-in` IDs, map the firewall pack's `run.conn` to `session`.
