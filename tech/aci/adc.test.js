"use strict";
// Load balancers in the ACI pack: an F5 BIG-IP one-arm on the service leaf (config, the decision, the traces).
const test = require("node:test");
const assert = require("node:assert/strict");
const TwinConfig = require("./config.js");

const demo = TwinConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const rejects = (mutate, pattern) => { const cfg = clone(); mutate(cfg); assert.throws(() => TwinConfig.validate(cfg), pattern); };
const adc = (c) => c.adcs.find((a) => a.id === "f5");
const vs = (c, id) => c.virtualServers.find((v) => v.id === id);

test("config: the sample has BIG-IP-01 one-arm on the service leaf, two virtual servers and a pool", () => {
  const ix = TwinConfig.validate(demo);
  assert.deepEqual([...ix.adcs.keys()], ["f5"]);
  assert.deepEqual([...ix.virtualServers.keys()], ["vs-web", "vs-web-nosnat"]);
  assert.deepEqual(ix.pools.get("web-pool").members.map((m) => m.endpoint), ["web02", "web01"]);
  assert.equal(adc(demo).leaf, "l103");
  assert.equal(ix.bds.get("lb").gateway, "10.9.0.1/24");
  assert.equal(ix.epgs.get("lb").pcTag, 16392);
});

test("config: a lab without load balancers still validates", () => {
  const c = clone(); delete c.adcs; delete c.virtualServers; delete c.pools;
  assert.doesNotThrow(() => TwinConfig.validate(c));
});

test("config: the self IP sits inside the BD of the ADC's EPG, which must be routed", () => {
  rejects((c) => { adc(c).selfIp = "10.99.0.5/24"; }, /inside/);
  rejects((c) => { adc(c).epg = "zone-a"; }, /routed/);
});

test("config: a VIP cannot reuse another address in the VRF, and SNAT is automap or none", () => {
  rejects((c) => { vs(c, "vs-web").vip = "10.9.0.5"; }, /address/);
  rejects((c) => { vs(c, "vs-web").snat = "partial"; }, /automap or none/);
});

test("config: pool members are endpoints in the ADC's VRF", () => {
  rejects((c) => { c.pools[0].members.push({endpoint: "nobody", port: 443}); }, /member/);
  rejects((c) => { c.pools[0].members.push({endpoint: "za1", port: 443}); }, /member/);
});

// ---- The BIG-IP's decision: virtual server → pool member (round robin, monitor) → SNAT; replies hit the connection ----
const AciLab = require("./model.js");
const index = TwinConfig.validate(demo);
const decide = (vsId, flow) => AciLab.adcDecide(demo, index, index.adcs.get("f5"), index.virtualServers.get(vsId),
  {protocol: "TCP", srcPort: 51000, ...flow});

test("adc: the rotation picks a member from the client's source port; automap translates to the self IP", () => {
  const d = decide("vs-web", {});
  assert.deepEqual([d.member.endpoint, d.reason, d.snat], ["web02", "pick", "10.9.0.5"]);
  assert.equal(decide("vs-web", {srcPort: 51001}).member.endpoint, "web01");
  assert.equal(decide("vs-web-nosnat", {}).snat, null);
});

test("adc: a member the monitor marks down is skipped; with every member down there is none", () => {
  const d = decide("vs-web", {memberDown: true});
  assert.deepEqual([d.member.endpoint, d.reason], ["web01", "down-skip"]);
  const none = decide("vs-web", {memberDown: "all"});
  assert.deepEqual([none.member, none.reason], [null, "no-member"]);
});

test("adc: a reply belongs to the connection, the rules are not evaluated again", () => {
  assert.equal(decide("vs-web", {reply: true}).reason, "conn");
});

// ---- The VIP traces (goldens; the README table matches) ----
const TwinPacks = require("./packs.js");
const run = (id, c = demo) => { const p = TwinPacks.packs.flatMap((k) => k.presets).find((x) => x.id === id);
  return AciLab.trace(c, TwinConfig.validate(c), TwinPacks.resolveFlow(p, c)); };
const st = (r, id) => r.steps.find((s) => s.id === id);
const ip = (s) => Object.fromEntries(s.packet.find((l) => l.id === "ip").fields);

test("vip: Reports-01 → VIP crosses the fabric to the BIG-IP, which picks Web-02 and SNATs; the second leg crosses again", () => {
  const r = run("vip-snat");
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(r.steps.map((s) => s.id).slice(-13, -11), ["to-adc", "adc"]);
  assert.equal(st(r, "policy").at, "l101");
  assert.equal(st(r, "policy-2").at, "l103");
  assert.equal(st(r, "adc").at, "f5");
  assert.equal(st(r, "adc").badge.text, "→ Web-02 · SNAT 10.9.0.5");
  assert.deepEqual(ip(st(r, "adc")), {src: "10.9.0.5", dst: "198.51.100.11"});
  assert.equal(st(r, "transit-2").via, r.steps.find((s) => s.id === "transit-2").at);
  assert.equal(st(r, "deliver").at, "l102");
  assert.ok(r.steps.every((s) => s.leg === (r.steps.indexOf(s) <= r.steps.findIndex((x) => x.id === "adc") ? 1 : 2)));
});

test("vip: the reply hits the connection and is translated back to the VIP → client", () => {
  const r = run("vip-reply");
  assert.equal(r.outcome, "deliver");
  assert.equal(st(r, "adc").badge.text, "✓ conn · un-SNAT");
  assert.deepEqual(ip(st(r, "deliver")), {src: "10.9.0.100", dst: "203.0.113.150"});
  assert.equal(st(r, "deliver").at, "l101");
});

test("vip: a member down sends the connection to the other member; Orders-01 has no contract to the VIP", () => {
  const down = run("vip-member-down");
  assert.match(st(down, "adc").badge.text, /Web-01/);
  assert.equal(st(down, "deliver").at, "l101");
  const drop = run("vip-contract-drop");
  assert.equal(drop.outcome, "deny");
  assert.equal(drop.steps.at(-1).id, "policy");
  assert.equal(drop.steps.at(-1).at, "l102");
  assert.equal(st(drop, "adc"), undefined);
});

test("vip: with every member down the BIG-IP drops it", () => {
  const r = AciLab.trace(demo, index, {protocol: "TCP", source: "rep01", destination: "vs:vs-web", memberDown: "all"});
  assert.equal(r.outcome, "deny");
  assert.equal(st(r, "adc").drop, true);
  assert.equal(st(r, "ingress-2"), undefined);
});

test("vip: without SNAT the request is delivered with the client's own address, and the leaf learns no client IP", () => {
  const r = run("vip-nosnat");
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ip(st(r, "deliver")), {src: "203.0.113.150", dst: "198.51.100.11"});
  assert.match(JSON.stringify(st(r, "ingress-2").facts), /Limit IP learning to subnet/);
});

test("vip: without SNAT the reply never reaches the BIG-IP; if ACI allowed it the client would reset it", () => {
  const r = run("vip-nosnat-reply");
  assert.equal(r.outcome, "deny");
  assert.equal(st(r, "adc"), undefined);
  assert.equal(r.legs.length, 1);
  assert.match(r.legs[0].label, /bypasses BIG-IP-01/);
  assert.equal(r.steps.at(-1).id, "policy");
  assert.equal(r.steps.at(-1).at, "l102");
  const c = clone();
  c.contracts.push({id: "web-reports", name: "Web-to-Reports", consumer: "web", provider: "reports", protocol: "TCP", ports: [51000]});
  const open = run("vip-nosnat-reply", c);
  assert.equal(open.outcome, "deny");
  assert.equal(open.steps.at(-1).id, "client-reset");
  assert.equal(open.steps.at(-1).drop, true);
});
