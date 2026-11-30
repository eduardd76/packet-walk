"use strict";
// Firewalls in the ACI pack: configuration (network-centric zones, perimeter firewall) and the stateful decision.
const test = require("node:test");
const assert = require("node:assert/strict");
const TwinConfig = require("./config.js");

const demo = TwinConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const rejects = (mutate, pattern) => { const cfg = clone(); mutate(cfg); assert.throws(() => TwinConfig.validate(cfg), pattern); };
const fw = (cfg, id) => cfg.firewalls.find((f) => f.id === id);
const bd = (cfg, id) => cfg.bds.find((b) => b.id === id);

test("config: the sample has an internal and a perimeter firewall and two L2-only zones", () => {
  const index = TwinConfig.validate(demo);
  assert.deepEqual([...index.firewalls.keys()], ["fw-int", "fw-edge"]);
  assert.equal(bd(demo, "zone-a").unicastRouting, false);
  assert.equal(demo.vrfs.find((v) => v.id === "zones").enforced, false);
  assert.equal(index.fwIfOf.get("zone-a").iface.ip, "10.30.1.1/24", "the zone's gateway is the firewall interface");
  assert.equal(index.fwIfOf.get("zone-a").fw.id, "fw-int");
});

test("config: an L2-only BD needs ARP flooding and no gateway of its own", () => {
  rejects((c) => { bd(c, "zone-a").arpFlooding = false; bd(c, "zone-a").unknownUnicast = "proxy"; }, /ARP flooding/);
  rejects((c) => { bd(c, "zone-a").gateway = "10.30.1.254/24"; }, /no gateway/);
});

test("config: a gateway interface must sit in an EPG of its BD, and every L2-only BD needs one", () => {
  rejects((c) => { fw(c, "fw-int").interfaces[0].epg = "web"; }, /L2-only/);
  rejects((c) => { fw(c, "fw-int").interfaces.splice(1, 1); }, /firewall gateway/);
});

test("config: the perimeter firewall's inside interface is the L3Out peer", () => {
  rejects((c) => { fw(c, "fw-edge").interfaces.find((i) => i.l3out).ip = "198.19.255.6/30"; }, /peer/);
});

test("config: zone hosts must be inside the firewall interface's subnet", () => {
  rejects((c) => { c.endpoints.find((e) => e.id === "za1").ip = "10.99.0.5"; }, /inside/);
});

test("config: firewall rules are validated", () => {
  rejects((c) => { fw(c, "fw-int").rules[0].action = "allow"; }, /permit or deny/);
  rejects((c) => { fw(c, "fw-int").rules[0].src = "10.30.1.0"; }, /prefix/);
  rejects((c) => { fw(c, "fw-int").rules[0].from = "nowhere"; }, /zone/);
});

// ---- The firewall decision: session → route → rule → implicit interzone deny ----
const AciLab = require("./model.js");
const index = TwinConfig.validate(demo);
const decide = (fwId, inIf, flow, opposite) => AciLab.firewallDecide(demo, index, index.firewalls.get(fwId), inIf,
  {protocol: "TCP", srcPort: 51000, ...flow}, opposite);

test("firewall: a rule permits and the egress interface comes from the route lookup", () => {
  const d = decide("fw-int", "in-a", {src: "10.30.1.11", dst: "10.30.2.11", dstPort: 443});
  assert.equal(d.permits, true);
  assert.equal(d.reason, "rule");
  assert.equal(d.rule.seq, 10);
  assert.equal(d.outIf.id, "in-b");
});

test("firewall: an explicit deny rule and the implicit interzone deny", () => {
  const denied = decide("fw-int", "in-a", {src: "10.30.1.11", dst: "10.30.2.11", dstPort: 22});
  assert.deepEqual([denied.permits, denied.reason, denied.rule.seq], [false, "rule", 20]);
  const implicit = decide("fw-int", "in-b", {src: "10.30.2.11", dst: "10.30.1.11", dstPort: 443});
  assert.deepEqual([implicit.permits, implicit.reason], [false, "default"]);
  assert.match(implicit.text, /interzone default deny/);
});

test("firewall: no route for the destination", () => {
  const d = decide("fw-int", "in-a", {src: "10.30.1.11", dst: "172.16.9.9", dstPort: 443});
  assert.deepEqual([d.permits, d.reason], [false, "no-route"]);
});

test("firewall: a reply in a session skips the rules", () => {
  const d = decide("fw-int", "in-b", {src: "10.30.2.11", dst: "10.30.1.11", srcPort: 443, dstPort: 51000, reply: true}, () => true);
  assert.deepEqual([d.permits, d.reason, d.rule], [true, "session", null]);
});

test("firewall: a TCP reply without a session is dropped even when a rule would match", () => {
  const d = decide("fw-int", "in-a", {src: "10.30.1.11", dst: "10.30.2.11", srcPort: 51000, dstPort: 443, reply: true}, () => false);
  assert.deepEqual([d.permits, d.reason], [false, "no-session"]);
});

test("firewall: a UDP reply in a session is a pseudo-session", () => {
  const d = decide("fw-int", "in-b", {src: "10.30.2.11", dst: "10.30.1.11", protocol: "UDP", srcPort: 53, dstPort: 51000, reply: true}, () => true);
  assert.equal(d.reason, "session");
  assert.match(d.text, /pseudo-session|idle timeout/);
});

test("firewall: outbound to the internet is translated to the outside interface (PAT)", () => {
  const d = decide("fw-edge", "inside", {src: "198.51.100.10", dst: "198.19.99.10", dstPort: 443});
  assert.equal(d.permits, true);
  assert.equal(d.outIf.id, "outside");
  assert.equal(d.nat.src, "198.19.200.2");
  assert.ok(d.nat.srcPort && d.nat.srcPort !== "51000");
});

test("firewall: inbound from the partner is routed to the inside (the L3Out) without NAT", () => {
  const d = decide("fw-edge", "outside", {src: "198.19.20.15", dst: "198.51.100.10", dstPort: 443});
  assert.deepEqual([d.permits, d.outIf.id, d.nat], [true, "inside", null]);
});

// ---- Code review fixes ----
const TwinPacks = require("./packs.js");
test("review: the mapping form's empty gateway on an L2-only BD is not stored", () => {
  const lab = TwinPacks.applyValues(demo, [{type: "bds", id: "zone-a", key: "gateway", raw: ""}, {type: "bds", id: "zone-b", key: "gateway", raw: ""}]);
  assert.doesNotThrow(() => TwinConfig.validate(lab));
});
test("review: a firewall on an L3Out needs an outside interface; empty entries get friendly errors", () => {
  rejects((c) => { const f = fw(c, "fw-edge"); f.interfaces = f.interfaces.filter((i) => i.l3out); f.rules = []; }, /outside interface/);
  rejects((c) => { fw(c, "fw-int").interfaces.push(null); }, /needs an ID and a zone/);
  rejects((c) => { fw(c, "fw-int").rules.push(null); }, /seq/);
});

// ---- The service leaf: Leaf 103 is the border and service leaf ----
const legacy = () => { // a learner's saved 2-leaf lab from before the service leaf
  const c = clone();
  delete c.adcs; delete c.virtualServers; delete c.pools; // saved before the load balancer existed
  c.leaves = c.leaves.filter((l) => l.id !== "l103");
  c.links = c.links.filter(([a]) => a !== "l103");
  c.l3outs.forEach((o) => { o.leaf = "l102"; });
  fw(c, "fw-int").interfaces.forEach((i) => { if (i.leaf) i.leaf = "l102"; });
  return c;
};
test("config: Leaf 103 is the service leaf with FW-Int, FW-Edge and the L3Out, and no hosts", () => {
  const ix = TwinConfig.validate(demo);
  assert.equal(ix.leaves.get("l103").role, "service");
  assert.equal(demo.l3outs.find((o) => o.id === "wan").leaf, "l103");
  assert.ok(fw(demo, "fw-int").interfaces.every((i) => i.leaf === "l103"));
  assert.ok(!demo.endpoints.some((e) => e.leaf === "l103"));
});
test("config: a leaf's role is \"service\" when present", () => {
  rejects((c) => { c.leaves.find((l) => l.id === "l103").role = "border"; }, /role/);
});
test("config: a saved 2-leaf lab without Leaf 103 still validates and traces", () => {
  const c = legacy(), ix = TwinConfig.validate(c);
  const p = TwinPacks.packs.flatMap((k) => k.presets).find((x) => x.id === "fw-hairpin");
  assert.equal(AciLab.trace(c, ix, TwinPacks.resolveFlow(p, c)).outcome, "deliver");
});
test("use cases: \"Three leaves\" is unavailable on a saved 2-leaf lab, where its title would be false", () => {
  const p = TwinPacks.packs.flatMap((k) => k.presets).find((x) => x.id === "fw-three-leaves");
  assert.equal(TwinPacks.available(p, demo), true);
  assert.equal(TwinPacks.available(p, legacy()), false);
});
