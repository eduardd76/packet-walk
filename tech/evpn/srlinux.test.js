"use strict";
// Nokia SR Linux dialect: the same model and packets as NX-OS, SR Linux words (network-instances, system0.0, irb0.<n>,
// vxlan1.<vni>, ethernet-1/<n>, lag<n>) and commands, the vPC/MLAG use case unavailable (SR Linux dual-homes with an
// ethernet-segment), BUM by ingress replication only, symmetric IRB as Type-5 host routes, and the
// show tunnel vxlan-tunnel all importer.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js"), Topo = require("./topology.js"), D = require("./dialects.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const demo = C.demo, index = C.validate(demo);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];

test("the EVPN pack offers Nokia SR Linux, vendor Nokia", () => {
  assert.deepEqual(PacketWalk.dialects("evpn").find(([d]) => d === "srl"), ["srl", "Nokia SR Linux", "Nokia"]);
  assert.equal(PacketWalk.dialectFor("evpn", "Nokia"), "srl");
  assert.equal(PacketWalk.vendorOfDialect("srl"), "Nokia");
  assert.equal(PacketWalk.vendorOfDialect("nokia"), "Nokia");
  assert.ok(PacketWalk.techsFor("Nokia").some((t) => t.id === "evpn"));
  const t = PacketWalk.tech("evpn", "srl");
  assert.equal(t.dialect, "srl");
  assert.equal(t.trace(demo, index, {source: "web1", destination: "web2"}).dialect, "srl");
});

test("srlPort names SR Linux interfaces", () => {
  const {srlPort} = D.util;
  assert.equal(srlPort("Eth1/5"), "ethernet-1/5");
  assert.equal(srlPort("Ethernet1/5"), "ethernet-1/5");
  assert.equal(srlPort("Eth1/49.3001"), "ethernet-1/49.3001");
  assert.equal(srlPort("Po20"), "lag20");
  assert.equal(srlPort(undefined), undefined);
});

// ---- Call 2: BUM by ingress replication only ----
const ids = (r) => r.steps.map((s) => s.id + "@" + s.at);
const allFields = (r) => [r.packet, ...r.steps.map((s) => s.packet)].flatMap((st) => (st ?? []).flatMap((l) => l.fields.map(([, v]) => String(v))));
test("Call 2: SR Linux floods by ingress replication, never to a group", () => {
  const f = {source: "app2", destination: "app1", traffic: "arp"};
  const r = M.trace(demo, index, {...f, dialect: "srl"}), nx = M.trace(demo, index, {...f, dialect: "nxos"});
  assert.equal(fact(step(r, "lookup"), "Replication"), "Ingress (head-end)");
  assert.equal(fact(step(r, "lookup"), "Fabric copies"), "10.0.0.2, 10.0.0.3, 10.0.0.4");
  assert.equal(fact(step(r, "encap"), "Outer destination"), "10.0.0.2 (one of 3 copies)");
  assert.equal(step(r, "transit").label, "Spine");
  assert.match(step(r, "lookup").detail, /239\.1\.1\.20 is not used/);
  for (const v of allFields(r)) assert.doesNotMatch(v, /^2(2[4-9]|3\d)\./, v);
  assert.deepEqual(ids(r), ids(nx));
  // The glean ARP into the App VNI also goes by ingress replication.
  const glean = M.trace(demo, index, {source: "web1", destination: "app1", protocol: "TCP", dstPort: 8080, learned: false, dialect: "srl"});
  assert.match(step(glean, "lookup").detail, /by that VNI’s replication \(ingress replication\)/);
});
test("irOnly is inert without the term", () => {
  const nx = M.trace(demo, index, {source: "app2", destination: "app1", traffic: "arp", dialect: "nxos"});
  assert.equal(step(nx, "transit").label, "Replicate");
  assert.equal(fact(step(nx, "encap"), "Outer destination"), "239.1.1.20");
});
