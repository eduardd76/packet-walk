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
