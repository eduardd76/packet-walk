"use strict";
// Campus Multicast: the lab's validation and the PIM state (RP(G), RPF, IGMP, the trees) the walks read.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");
const S = require("./mcast-state.js");

const clone = () => JSON.parse(JSON.stringify(C.demo));
const state = (flow = {}, cfg = C.demo) => S.state(cfg, C.validate(cfg), flow);
const oil = (t, router, kind = "sg") => t.routers[router]?.[kind]?.oil.map((o) => o.iface);
const bad = (change, re) => { const cfg = clone(); change(cfg.mcast, cfg); assert.throws(() => C.validate(cfg), re); };

test("the demo validates; without an mcast key the lab still validates and index.mcast is null", () => {
  assert.ok(C.validate(C.demo).mcast);
  const {mcast: _, ...rest} = clone();
  assert.equal(C.validate(rest).mcast, null);
});

test("readable rejections: unknown network or switch, a group outside 224/4, an RP no router owns, a source outside its network, a duplicate group, an mroute on an unknown router", () => {
  bad((m) => { m.receivers[0].network = "nowhere"; }, /Receiver PC-A: unknown network nowhere/);
  bad((m) => { m.receivers[0].switch = "acc9"; }, /Receiver PC-A: unknown access switch acc9/);
  bad((m) => { m.groups[0].address = "10.1.1.1"; }, /Group Video: 10\.1\.1\.1 is not a multicast group address \(224\.0\.0\.0\/4\)/);
  bad((m) => { m.rps[0].address = "10.255.9.9"; }, /RP 10\.255\.9\.9 is not an address of any router/);
  bad((m) => { m.sources[0].ip = "10.9.9.9"; }, /Source Video-1: 10\.9\.9\.9 is not in srv-100/);
  bad((m) => { m.groups[1].address = "239.1.1.1"; }, /Duplicate group 239\.1\.1\.1/);
  bad((m) => { m.mroutes[0].router = "dist9"; }, /Static mroute d2-rp: unknown router dist9/);
  bad((m) => { m.receivers[0].port = "Gi1/0/5"; }, /Acc-1 Gi1\/0\/5 is already used/);
  bad((m) => { m.receivers[2].joins[2].sources = ["video-1"]; m.receivers[2].igmp = 2; }, /only IGMPv3/);
});

test("RPF: the source on the SPT, the RP on the RPT, longest match on Routing's RIB", () => {
  const s = state();
  const d1s = s.rpf("dist1", "10.2.10.20"), d1rp = s.rpf("dist1", "10.255.0.4");
  assert.deepEqual([d1s.iface, d1s.neighbor, d1s.nbrRouter, d1s.via], ["Te1/1/1", "10.0.0.2", "core1", "unicast"]);
  assert.equal(d1s.route.code + " " + d1s.route.prefix + " [" + d1s.route.ad + "/" + d1s.route.metric + "]", "O IA 10.2.10.0/24 [110/21]");
  assert.deepEqual([d1rp.iface, d1rp.neighbor, d1rp.nbrRouter], ["Te1/1/2", "10.0.0.6", "core2"]);
  assert.deepEqual([s.rpf("dist2", "10.2.10.20").neighbor, s.rpf("dist2", "10.255.0.4").neighbor], ["10.0.0.10", "10.0.0.14"]);
  assert.equal(s.rpf("dc1", "10.255.0.4").iface, "Te1/1/2");
  assert.equal(s.rpf("dc1", "10.2.10.20").connected, true);
  assert.equal(s.rpf("core2", "10.255.0.4").self, true);
});

test("RPF: an RPF interface without PIM has no RPF neighbour; the static mroute (applied with flow.mroute) wins", () => {
  const off = state({pimOff: "dist2-core2"}).rpf("dist2", "10.255.0.4");
  assert.deepEqual([off.iface, off.neighbor, off.pim], ["Te1/1/2", null, false]);
  const m = state({pimOff: "dist2-core2", mroute: true}).rpf("dist2", "10.255.0.4");
  assert.deepEqual([m.iface, m.neighbor, m.nbrRouter, m.via], ["Te1/1/1", "10.0.0.10", "core1", "mroute"]);
  assert.equal(state({mroute: true}).rpf("dist2", "10.2.10.20").via, "unicast", "the mroute covers only 10.255.0.4/32");
  assert.equal(state({unavailableSpine: "pim:dist2-core2"}).rpf("dist2", "10.255.0.4").neighbor, null, "the failure select names pim:<link>");
});

test("RPF on ECMP: the highest PIM neighbour address", () => {
  const cfg = clone();
  cfg.rlinks.find((l) => l.id === "core2-dc1").cost = 10;   // Core-2's Type-3 for 10.2.10.0/24 drops to 11: Dist-1 has 21 via either core
  const tie = state({}, cfg).rpf("dist1", "10.2.10.20");
  assert.deepEqual(tie.ecmp.map((h) => h.ip), ["10.0.0.2", "10.0.0.6"]);
  assert.equal(tie.neighbor, "10.0.0.6", "IOS XE picks the highest PIM neighbour, not the first next hop");
  assert.equal(state({pimOff: "dist1-core2"}, cfg).rpf("dist1", "10.2.10.20").neighbor, "10.0.0.2", "only PIM neighbours count");
  assert.equal(state().rpf("dist1", "10.2.10.20").ecmp, null);
});

test("RP(G): the static RP for 239.1.0.0/16, SSM for 232/8, none for 239.2.2.2; wrongRp points one router at Core-1", () => {
  const s = state();
  assert.equal(s.rpOf("dist1", "239.1.1.1").address, "10.255.0.4");
  assert.equal(s.rpOf("dist1", "232.1.1.1").ssm, true);
  assert.equal(s.rpOf("dist1", "239.2.2.2"), null);
  const w = state({wrongRp: "dist2"});
  assert.equal(w.rpOf("dist2", "239.1.1.1").address, "10.255.0.3");
  assert.equal(w.rpOf("core1", "239.1.1.1").address, "10.255.0.4");
});

test("IGMP: an IGMPv2 report in the SSM range creates no state; IGMPv3 INCLUDE does", () => {
  const s = state();
  assert.equal(s.igmp("pc-a", "232.1.1.1").accepted, false);
  assert.match(s.igmp("pc-a", "232.1.1.1").why, /IGMPv2.*SSM/);
  assert.equal(s.igmp("pc-b", "232.1.1.1").accepted, true);
  assert.deepEqual(s.igmp("pc-b", "232.1.1.1").sources, ["10.2.10.23"]);
  assert.equal(s.igmp("pc-a", "239.1.1.1").accepted, true);
});

test("tree: Video in steady state after SPT switchover", () => {
  const t = state().tree("239.1.1.1", "10.2.10.20");
  assert.equal(t.mode, "asm"); assert.equal(t.rp.router, "core2"); assert.equal(t.fhr, "dc1");
  assert.deepEqual(t.lhrs.map((l) => l.router), ["dist1", "dist2"]);
  assert.deepEqual(oil(t, "dc1"), ["Te1/1/1"], "Core-2 pruned off DC-1's OIL");
  assert.deepEqual(oil(t, "core1"), ["Te1/0/1", "Te1/0/2"]);
  assert.deepEqual(oil(t, "core2"), [], "the RP's (S,G) has a null OIL");
  assert.deepEqual(oil(t, "core2", "starG"), ["Te1/0/1", "Te1/0/2"]);
  assert.deepEqual(oil(t, "dist1"), ["Vlan10"]);
  assert.equal(t.routers.core1.sg.flags, "T"); assert.equal(t.routers.dc1.sg.flags, "FT"); assert.equal(t.routers.dist1.sg.flags, "JT");
  assert.equal(t.routers.core2.sg.flags, "PT", "the RP's (S,G) after the (S,G,rpt) prunes"); assert.equal(t.routers.dist1.starG.flags, "SJC");
  assert.equal(t.routers.core1.sg.iif, "Te1/0/4"); assert.equal(t.routers.dist2.sg.rpfNbr, "10.0.0.10");
  assert.deepEqual(t.failures, []);
});

test("tree: spt-threshold infinity keeps the data on the shared tree through the RP", () => {
  const t = state({sptInfinity: true}).tree("239.1.1.1", "10.2.10.20");
  assert.deepEqual(oil(t, "dc1"), ["Te1/1/2"]);
  assert.deepEqual(oil(t, "core2"), ["Te1/0/1", "Te1/0/2"]);
  assert.equal(t.routers.core1, undefined);
  assert.equal(t.routers.dist1.sg, undefined); assert.equal(t.routers.dist1.starG.iif, "Te1/1/2");
  assert.equal(t.routers.dist1.starG.flags, "SC", "spt-threshold infinity: no J flag");
});

test("tree: SSM Feed builds (S,G) from Dist-2 only, no RP", () => {
  const t = state().tree("232.1.1.1", "10.2.10.23");
  assert.equal(t.mode, "ssm"); assert.equal(t.rp, null);
  assert.deepEqual(t.lhrs.map((l) => l.router), ["dist2"]);
  assert.deepEqual(oil(t, "core1"), ["Te1/0/2"]); assert.deepEqual(oil(t, "dc1"), ["Te1/1/1"]);
  assert.equal(t.routers.dist1, undefined);
});

test("tree: Lab has no RP; PIM off on Dist-2–Core-2 and a wrong RP on Dist-2 leave Dist-2 off the tree", () => {
  const lab = state().tree("239.2.2.2", "10.2.10.24");
  assert.equal(lab.mode, "none"); assert.deepEqual(lab.failures.map((f) => f.kind), ["no-rp"]);
  const off = state({pimOff: "dist2-core2"}).tree("239.1.1.1", "10.2.10.20");
  assert.deepEqual(oil(off, "core1"), ["Te1/0/1"]);
  assert.deepEqual(off.failures.map((f) => [f.router, f.kind]), [["dist2", "rpf-none"]]);
  const w = state({wrongRp: "dist2"}).tree("239.1.1.1", "10.2.10.20");
  assert.deepEqual(w.failures.map((f) => [f.router, f.kind, f.rp]), [["core1", "invalid-rp", "10.255.0.3"]]);
  assert.deepEqual(oil(w, "core1"), ["Te1/0/1"]);
  const fixed = state({pimOff: "dist2-core2", mroute: true}).tree("239.1.1.1", "10.2.10.20");
  assert.deepEqual(fixed.failures, []);
  assert.deepEqual(oil(fixed, "core1", "starG"), ["Te1/0/2"], "Dist-2's (*,G) join goes via Core-1 with the mroute");
});

test("joinPath: hop by hop toward the RP or the source", () => {
  const s = state();
  assert.deepEqual(s.joinPath("dist2", "239.1.1.1").map((h) => [h.router, h.neighbor ?? null, h.final ?? false]), [["dist2", "10.0.0.14", false], ["core2", null, true]]);
  assert.deepEqual(s.joinPath("dist2", "232.1.1.1", "10.2.10.23").map((h) => [h.router, h.neighbor ?? null]), [["dist2", "10.0.0.10"], ["core1", "10.0.0.26"], ["dc1", null]]);
});

test("each receiver VLAN: PIM on both SVIs, the DR by ip pim dr-priority (Dist-1 on Vlan10, Dist-2 on Vlan20), the IGMP querier is the lowest address", () => {
  const L = C.validate(C.demo).mcast.lans;
  const v10 = L.get(10), v20 = L.get(20);
  assert.deepEqual(v10.pim.map((p) => [p.router, p.ip, p.priority]), [["dist1", "10.1.10.2", 200], ["dist2", "10.1.10.3", 1]]);
  assert.deepEqual([v10.dr.router, v10.dr.ip, v10.querier.router, v10.querier.ip], ["dist1", "10.1.10.2", "dist1", "10.1.10.2"]);
  assert.deepEqual([v20.dr.router, v20.dr.ip, v20.querier.router, v20.querier.ip], ["dist2", "10.1.20.3", "dist1", "10.1.20.2"], "querier ≠ DR is normal");
  // Only the DR joins and forwards onto the VLAN: move Vlan20's DR to Dist-1 and Dist-2 leaves the tree.
  const cfg = clone(); cfg.mcast.drPriority = cfg.mcast.drPriority.filter((d) => d.vlan !== 20).concat([{id: "d1-v20", router: "dist1", vlan: 20, priority: 200}]);
  const t = state({}, cfg).tree("239.1.1.1", "10.2.10.20");
  assert.deepEqual(t.lhrs.map((l) => l.router), ["dist1"]);
  assert.deepEqual(oil(t, "dist1"), ["Vlan10", "Vlan20"]);
  assert.equal(t.routers.dist2, undefined);
  bad((m) => { m.drPriority[0].vlan = 30; m.drPriority[0].router = "core1"; }, /DR priority d1-v10: Core-1 has no SVI in VLAN 30/);
});
