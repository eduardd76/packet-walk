"use strict";
// Campus · Wireless: the sample, its validation, the lab without wireless keys, and the AOS-CX dialect (not modelled).
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
const C = require("./config.js");
const WL = require("./wireless.js");
require("./pack.js");

const clone = () => JSON.parse(JSON.stringify(C.demo));
const tech = PacketWalk.tech("campus", "iosxe", "wireless");
const presets = tech.useCases.packs.flatMap((u) => u.presets);
const KEYS = ["wlcs","aps","wlans","policyProfiles","policyTags","siteTags","flexProfiles","acls","clients","mobility"];

test("the merged sample validates; index.wireless holds the maps and vlanOf", () => {
  const W = C.validate(C.demo).wireless;
  assert.deepEqual([W.wlcs.size, W.aps.size, W.wlans.size, W.clients.size], [3, 4, 4, 6]);
  assert.equal(W.vlanOf("wlc1", 10).subnet, "10.1.10.0/24");
  assert.equal(W.vlanOf("wlc1", 30), null, "VLAN 30 is not on WLC-1's uplink");
  assert.equal(W.vlanOf("anchor", 50).subnet, "192.168.50.0/24");
  assert.equal(W.vlanOf("wlc2", 110).name, "USERS-B");
  assert.deepEqual([...W.peers.get("wlc1")].sort(), ["anchor","wlc2"]);
  assert.equal(tech.flavorLabel, "Wireless (9800 · CAPWAP)");
  assert.equal(PacketWalk.flavors("campus")[0][0], "switching", "Switching stays the default flavor");
});

test("the Switching sample is unchanged: wireless adds only its own keys", () => {
  const SW = require("./switching.js");
  for (const [k, v] of Object.entries(SW.sample)) assert.deepEqual(C.demo[k], v, k);
  for (const k of KEYS) assert.ok(C.demo[k], k + " in the sample");
});

test("a lab without the wireless keys validates; every wireless preset is unavailable there", () => {
  const c = clone();
  for (const k of KEYS) delete c[k];
  assert.equal(C.validate(c).wireless, null);
  for (const p of presets) assert.equal(tech.useCases.available(p, c), false, p.id);
  assert.throws(() => tech.trace(c, C.validate(c), tech.useCases.resolveFlow(presets[0], c)), /no wireless part/);
  for (const p of presets) assert.equal(tech.useCases.available(p, C.demo), true, p.id + " on the sample");
});

test("validation rejects broken wireless labs, with a Campus wireless prefix", () => {
  const bad = (change, re) => { const c = clone(); change(c); assert.throws(() => C.validate(c), re); };
  const ap = (c, id) => c.aps.find((a) => a.id === id);
  bad((c) => { ap(c, "ap1").switch = "acc9"; }, /^Error: Campus wireless: AP AP-1: acc9 is not a switch of the lab/);
  bad((c) => { ap(c, "ap1").port = "Gi1/0/5"; }, /AP AP-1: Acc-1 Gi1\/0\/5 is already used by the wired lab/);
  bad((c) => { c.policyTags[0].map[0].wlan = "nope"; }, /policy tag PT-HQ names an unknown WLAN nope/);
  bad((c) => { c.policyTags[0].map[0].policy = "nope"; }, /policy tag PT-HQ names an unknown policy profile nope/);
  bad((c) => { delete c.siteTags[1].flexProfile; }, /site tag ST-FLEX is not a local site \(FlexConnect\) and needs a flex profile/);
  bad((c) => { c.flexProfiles[0].vlans = c.flexProfiles[0].vlans.filter((v) => v.vlan !== 20); }, /PP-SCAN: VLAN 20 is not in flex profile FLEX-ACC1/);
  bad((c) => { c.wlcs[0].allowed = "20,99"; }, /PP-CORP: VLAN 10 is not in WLC-1's uplink allowed list/);
  bad((c) => { c.clients[0].ip = "10.1.20.101"; }, /client Laptop-1: 10\.1\.20\.101 is not in VLAN 10's subnet 10\.1\.10\.0\/24/);
  bad((c) => { c.mobility = c.mobility.filter((m) => m.peer !== "anchor" && m.wlc !== "anchor"); }, /anchor Anchor-WLC is not a mobility peer of WLC-1/);
  bad((c) => { c.mobility = c.mobility.filter((m) => !(m.wlc === "anchor")); }, /mobility peer Anchor-WLC is configured on WLC-1 but not the other way round/);
  bad((c) => { c.clients[0].mac = "8c85.9001.zz01"; }, /client Laptop-1: 8c85\.9001\.zz01 is not a MAC address/);
  bad((c) => { c.clients[1].mac = c.clients[0].mac; }, /duplicate MAC 8c85\.9001\.0001/);
  bad((c) => { c.clients[0].ip = "10.1.10.11"; }, /duplicate IP 10\.1\.10\.11: PC-1 and client Laptop-1/);
  bad((c) => { c.policyProfiles[0].central = false; }, /local switching needs a FlexConnect site tag/);
  bad((c) => { c.clients[0].wlan = "flex-corp"; }, /AP-1 does not broadcast WLAN flex-corp/);
});

test("resolveClient: mode from the site tag, VLAN from the policy profile, roles and anchors", () => {
  const index = C.validate(C.demo), R = (id, f) => WL.lib.resolveClient(C.demo, index, id, f);
  const l = R("laptop1");
  assert.deepEqual([l.mode, l.policy.name, l.vlan, l.role, l.wlc.name], ["local", "PP-CORP", 10, "local", "WLC-1"]);
  assert.deepEqual([R("phone1").mode, R("phone1").central, R("phone1").flex.name], ["flex", false, "FLEX-ACC1"]);
  const g = R("guest1");
  assert.deepEqual([g.role, g.anchor.name, g.vlan], ["export-foreign", "Anchor-WLC", 50]);
  assert.equal(R("guest1", {unavailableSpine:"anchor"}).anchor, null);
  const roam = R("laptop1", {roamTo:"ap4"});
  assert.deepEqual([roam.role, roam.roam, roam.wlc.name, roam.anchor.name, roam.vlan, roam.localPolicy.vlan], ["foreign", "inter-L3", "WLC-2", "WLC-1", 10, 110]);
  assert.deepEqual([R("laptop1", {roamTo:"ap2"}).role, R("laptop1", {roamTo:"ap2"}).roam], ["local", "intra"]);
  assert.deepEqual(WL.lib.bssid(index.wireless.aps.get("ap1"), index.wireless.wlans.get("guest")), {mac:"6c71.0d31.a021", approx:true});
  assert.deepEqual(WL.lib.bssid({...index.wireless.aps.get("ap1"), bssids:{guest:"6c71.0d31.aaaa"}}, index.wireless.wlans.get("guest")), {mac:"6c71.0d31.aaaa", approx:false});
});

test("UI hooks: endpoints (clients, roam targets, wired hosts, Internet), summary, failable", () => {
  const index = C.validate(C.demo), ids = tech.ui.endpoints(C.demo, index).map(([id]) => id);
  for (const id of ["laptop1","laptop1@ap2","laptop1@ap4","guest2@ap1","phone1","pc1","prn1","ext"]) assert.ok(ids.includes(id), id);
  assert.ok(!ids.includes("phone1@ap1"), "AP-1 does not broadcast FLEX-CORP");
  assert.equal(tech.ui.summary(C.demo, index).title, "3 WLCs · 4 APs · 4 WLANs");
  assert.deepEqual(tech.ui.failable.choices(C.demo).map(([id]) => id), ["wlc1","wlc2","anchor","ap1","ap2","ap3","ap4"]);
});

test("Map to your lab: every use case's form round-trips to a valid lab, and edited values keep the presets walking", () => {
  const kit = tech.useCases;
  const formOf = (pack, cfg) => kit.entitiesFor(pack, cfg).flatMap(({type, id}) => kit.schema[type].map((f) => {
    const v = kit.find(cfg, type, id)[f.key];
    return {type, id, key:f.key, raw:f.type === "bool" ? Boolean(v) : v === undefined ? "" : String(v)};
  }));
  for (const pack of kit.packs) {
    const same = kit.applyValues(C.demo, formOf(pack, C.demo));
    assert.deepEqual(same, C.demo, pack.id + ": the unedited form changes nothing");
  }
  const local = kit.packs.find((p) => p.id === "local");
  const edit = {"clients/laptop1/ip":"10.1.10.150","siteTags/st-hq/name":"ST-CAMPUS","policyTags/pt-hq/name":"PT-CAMPUS","acls/acl-corp/name":"ACL-WIFI","policyProfiles/pp-corp/name":"PP-WIFI"};
  const values = formOf(local, C.demo).map((v) => ({...v, raw:edit[v.type + "/" + v.id + "/" + v.key] ?? v.raw}));
  const next = kit.applyValues(C.demo, values), index = C.validate(next);
  for (const p of local.presets) assert.ok(kit.available(p, next), p.id);
  const run = tech.trace(next, index, kit.resolveFlow(local.presets[0], next));
  assert.equal(run.outcome, "deliver");
  assert.equal(run.packet.find((l) => l.id === "ip").fields[0][1], "10.1.10.150");
  assert.match(run.steps.find((s) => s.id === "ingress").check.why, /PT-CAMPUS.*PP-WIFI/);
  const telnet = tech.trace(next, index, kit.resolveFlow(local.presets[1], next));
  assert.equal(telnet.stopText, "Denied on WLC-1: ACL-WIFI seq 10");
  // A FlexConnect site tag edited to a local site without changing its policy profiles is rejected, not walked wrongly.
  const flex = kit.packs.find((p) => p.id === "flex");
  const broken = kit.applyValues(C.demo, formOf(flex, C.demo).map((v) => v.type === "siteTags" && v.key === "local" ? {...v, raw:true} : v));
  assert.throws(() => C.validate(broken), /local switching needs a FlexConnect site tag/);
});

test("HPE Aruba AOS-CX: the Wireless flavor is listed but every preset is unavailable, with the reason", () => {
  const cx = PacketWalk.tech("campus", "aoscx", "wireless");
  assert.equal(cx.flavor, "wireless");
  for (const p of cx.useCases.packs.flatMap((u) => u.presets)) {
    assert.equal(cx.useCases.available(p, C.demo), false, p.id);
    assert.match(cx.useCases.unavailableReason(p, C.demo), /Aruba wireless is a different architecture/);
  }
  const xe = PacketWalk.tech("campus", "iosxe", "wireless");
  assert.equal(xe.useCases.unavailableReason?.(presets[0], C.demo) ?? null, null);
  for (const p of PacketWalk.tech("campus", "aoscx", "switching").useCases.packs.flatMap((u) => u.presets).filter((p) => p.id !== "legacy"))
    assert.equal(PacketWalk.tech("campus", "aoscx", "switching").useCases.available(p, C.demo), true, "AOS-CX switching untouched: " + p.id);
});
