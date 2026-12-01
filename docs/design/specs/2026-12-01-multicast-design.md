# Campus Multicast (PIM-SM · IGMP): design

Status: approved · 2026-12-01 · branches `core-branches` (generic replication hooks), `campus-multicast`

## Intent and why

IP multicast is where routing engineers lose confidence: the state is built backwards (receivers pull, joins travel toward the source or the RP), forwarding depends on a check the unicast world does not have (RPF), and one packet becomes several. "Where did my multicast die" is almost always one of a handful of causes: the source's TTL, no RP or the wrong RP for the group, an RPF interface without PIM, an IGMPv2 receiver in the SSM range, a TTL threshold. A packet walk that shows the (S,G)/(*,G) entry, the RPF check and the outgoing interface list at every router answers exactly that, with the IOS XE command that proves it.

## Goals

- A third **Campus** flavor, **Multicast (PIM · IGMP)** (Cisco IOS XE, Catalyst), on the same lab: Routing's routers, links, OSPF costs and networks give the unicast RIB that RPF uses; Switching's Acc-1/Acc-2 are the receivers' access switches (IGMP snooping). The flavor owns one new key, `mcast` (RP, SSM range, sources, groups, receivers, TTL thresholds, optional static mroutes).
- **PIM-SM with a static RP** (Core-2 Loopback0 10.255.0.4 for 239.1.0.0/16, `ip pim rp-address … <acl>` on every router), default `spt-threshold 0`:
  - **Steady state** (default walk): the source tree after SPT switchover. Every router: RPF check on the packet's incoming interface (unicast RIB, longest match; static mroute first when present; on ECMP the highest PIM neighbour address), the (S,G) entry and flags, the OIL from `show ip mroute`/`show ip mfib`, TTL decrement, one copy per OIL interface; the last-hop router's OIL comes from IGMP, the access switch forwards only to snooped ports plus the mrouter port.
  - **First packet** (option): DR registers to the RP (PIM Register, unicast-encapsulated), the RP decapsulates and forwards down the (*,G) shared tree, then the control leg: the last-hop routers switch to the SPT ((S,G) join toward the source, (S,G,rpt) prune toward the RP), the RP sends Register-Stop.
  - **Shared tree only** (option `spt-threshold infinity`): data stays on the RPT through the RP.
  - **Receiver join** (traffic type "IGMP join"): IGMP report → snooping learns the port → LHR (*,G) (or (S,G) for SSM) → PIM Join/Prune hop by hop toward the RP (or the source), each hop's RPF neighbour as upstream neighbour.
- **SSM** (`ip pim ssm default`, 232/8): IGMPv3 INCLUDE (S,G) report, (S,G) join straight to the source's DR, no RP, no register; an IGMPv2 receiver in the SSM range gets nothing.
- **Failures, each a preset with the command that proves it:** source TTL 1 (dies on the first-hop router), `ip multicast ttl-threshold` on one OIL interface (one branch dropped, the others delivered), RPF interface without PIM (no RPF neighbour, the join is never sent; a static mroute fixes it), no RP for the group (no register, no (*,G) join), RP mismatch (the upstream router drops a (*,G) join naming another RP: `%PIM-6-INVALID_RP_JOIN`), IGMP snooping off (flooded to every port of the VLAN).
- **Replication drawn, not only listed:** one run carries every branch of the tree for the group; the selected receiver's branch is the main path (`deliver` to `app`), the others branch off the router that copied the packet and end at their own receiver. Each replicating router gets a badge (`OIL ×2`).
- **X-ray:** Ethernet dst = the group's MAC (01:00:5e + low 23 bits; the 32:1 overlap in the facts), source MAC rewritten per routed hop, IP TTL exact from the source's TTL and decremented per router, UDP; Register = outer IP (DR's interface toward the RP → RP address) + `pim` Register header over the untouched inner packet; joins and reports as their own packets (IGMP to the group or 224.0.0.22, PIM Join/Prune to 224.0.0.13 with TTL 1 and the upstream neighbour field).
- Every step has a real IOS XE `check`: `show ip mroute <G> <S>`, `show ip mfib <G> <S>`, `show ip rpf <addr>`, `show ip pim neighbor <if>`, `show ip pim interface`, `show ip pim rp mapping <G>`, `show ip pim tunnel`, `show ip igmp groups <G> detail`, `show ip igmp snooping groups vlan <v> <G>`, `show ip igmp snooping mrouter vlan <v>`, `show ip multicast interface <if>`, `show logging | include INVALID_RP_JOIN`.
- **Core (generic, technology-neutral):** a step may branch (`from: stepId`: the copy leaves that earlier step's node), hand its copy to an extra endpoint (`to: nodeId`, drawn like `deliver` to `app`), and carry its own result line (`result`). The x-ray diffs a branch step against its `from` step. Useful later for VPLS and EVPN BUM copies.

## Non-goals (v1)

Anycast RP and MSDP (v2: two RPs with one address, SA messages; the natural next flavor step), Auto-RP and BSR (static RP only), PIM dense mode and dense fallback, Bidir-PIM, DR election and assert on a LAN with two PIM routers (every receiver VLAN has one router in this lab), IGMP querier election and timers, MLD/IPv6, multicast VPN (mVPN, Rosen, MVPN over SR), multicast in VXLAN/ACI/SD-Access, PIM over GRE, multicast boundaries with ACLs, `ip multicast multipath`, RPF via MBGP, rate limits and QoS, timing (join/prune 60 s, (S,G) expiry 210 s are text only).

## Anti-goals (what a CCIE would call wrong)

RPF on the destination (it is on the source, or the RP on the shared tree); RPF ignoring longest match or a static mroute; ECMP RPF on the "first" next hop (IOS XE picks the highest PIM neighbour address); a join sent to the PIM neighbour out of any interface but the RPF interface; data forwarded out of the interface it arrived on; the RP joining the receivers (joins go toward the RP, never from it); register packets drawn as native multicast, or the inner TTL changed by the encapsulation; SPT switchover before any packet has arrived on the shared tree, or the RP pruned before the SPT delivers; an IGMPv2 report creating state in the SSM range; IGMP snooping drawn as routing (it is per-VLAN L2 forwarding, the TTL does not change); a TTL threshold applied on the incoming interface; one copy per receiver instead of one per OIL interface.

## Approach

- **A. New pack `tech/multicast/`.** Clean, but it copies the routing lab and its RIB (RPF needs it), adds a fourth Cisco enterprise tab, and the learner cannot compare the unicast path with the RPF path on the same lab.
- **B. Campus flavor (chosen).** `tech/campus/multicast.js` registers with `CampusFlavors`; RPF reuses Routing's RIB through a new read-only export `CampusRouting.lib = {compute, lpm}` (no behaviour change). Multicast state (RP(G), RPF, joins, OILs) is computed as steady state from the receivers' joins in one pure function, and every walk (data, first packet, join) reads it. The Routing goldens show the unicast path; the multicast presets show the same costs deciding RPF.
- **C. Both** (flavor now, pack later for mVPN/EVPN multicast): not needed until a non-campus multicast design exists.
- **Replication drawing:** chosen: all branches in one run through the three generic step fields (the OIL is the lesson). Rejected: one receiver per run with the OIL only in facts (hides "one in, several out" and makes the TTL-threshold and RPF-without-PIM cases look like whole-run failures when only one branch dies).
- **Walk shape:** steady state by default (what is in `show ip mroute` when someone calls), first packet as an option (the register and switchover story), join walk as a traffic type. Step IDs: `ingress` (source → FHR), `rpf`, `register`, `rp-decap`, `replicate`, `snoop`, `deliver`; numbered per router (`rpf-2`, `replicate-2`, `deliver-2`), router-to-router steps `hop:true` (no `transit`, as in MPLS), control legs (joins, prunes, register-stop) `leg` 2/3 with `run.legs`; drops `drop:true` on the step that drops; `stop` only when no receiver gets anything and nothing earlier dropped.

## Validation

Goldens per preset and a README "Multicast" table; Routing and Switching goldens and README tables unchanged; contract test over the new flavor (branches included); registry tests for the branch helper; x-ray stacks checked (TTL per hop, MAC mapping, Register outer/inner); browser 1440/1024/390 (branches, badges, x-ray on a branch step); CCIE Enterprise review; owner's go before merge.

## Left to the builder

Exact node placement of access switches and extra receivers; IDs and names of sources, groups and receivers beyond the ones in the plan; IGMP/PIM x-ray layer field names; the badge and result texts; whether the first-hop router's inner TTL in a Register is shown decremented (check IOS XE behaviour and state it in the notes); the precise RFC 7761 wording quoted for the RP-mismatch drop.

## Owner decisions (2026-12-01)

- Campus flavor "Multicast (PIM · IGMP)".
- Core branching steps approved (draw replication as branches).
- Anycast RP / MSDP: v2.
