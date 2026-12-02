"use strict";
// AI Fabric packet x-ray: the RoCEv2 frame, the CNP and the PFC PAUSE frame.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");
const L = require("./model.js");
const {PORTS} = require("./packs.js");

const index = C.validate(C.demo);
const tr = (flow) => L.trace(C.demo, index, {pxn: true, ...flow});
const step = (r, id) => r.steps.find((s) => s.id === id);
const layer = (stack, id) => stack.find((l) => l.id === id);
const f = (stack, id, key) => layer(stack, id)?.fields.find(([k]) => k === key)?.[1];

test("the arriving RoCEv2 frame: Eth · IPv4 · UDP 4791 · BTH · RETH · payload · ICRC", () => {
  const r = tr({source: "a-g3", destination: "c-g3", srcPort: PORTS.a3c3.s2});
  assert.deepEqual(r.packet.map((l) => l.id), ["eth", "ip", "l4", "bth", "reth", "payload", "icrc"]);
  assert.equal(f(r.packet, "ip", "DSCP"), "26");
  assert.equal(f(r.packet, "ip", "ECN"), "10 ECT(0)");
  assert.equal(f(r.packet, "ip", "length"), "4156");
  assert.equal(f(r.packet, "l4", "dst port"), "4791");
  assert.equal(f(r.packet, "l4", "src port"), String(PORTS.a3c3.s2));
  assert.equal(f(r.packet, "l4", "length"), "4136");
  assert.match(f(r.packet, "bth", "opcode"), /^0x06 /);
  assert.equal(f(r.packet, "bth", "dest QP"), "0x303");
  assert.equal(f(r.packet, "payload", "bytes"), "4096");
  assert.equal(layer(r.packet, "ip").group, "Ethernet · IPv4");
  assert.equal(layer(r.packet, "bth").group, "RoCEv2 (IBTA Annex A17)");
  assert.ok(layer(r.packet, "bth").approx.includes("PSN"));
  assert.ok(layer(r.packet, "icrc").desc.includes("value"));
  // TTL −1 per routed hop: ingress leaf, spine, egress leaf.
  assert.equal(f(r.packet, "ip", "TTL"), "64");
  assert.equal(f(step(r, "lookup").packet, "ip", "TTL"), "63");
  assert.equal(f(step(r, "transit").packet, "ip", "TTL"), "62");
  assert.equal(f(step(r, "queue").packet, "ip", "TTL"), "61");
  assert.equal(f(step(r, "queue").packet, "eth", "dst"), "b8ce.f600.0c03");
  assert.ok(layer(step(r, "lookup").packet, "l4").read.includes("src port"));
});

test("CE: ECN 10 → 11 on the marking queue", () => {
  const r = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:incast"});
  assert.equal(f(step(r, "transit").packet, "ip", "ECN"), "10 ECT(0)");
  assert.equal(f(step(r, "queue").packet, "ip", "ECN"), "11 CE");
  const h = tr({source: "a-g1", destination: "c-g1", srcPort: PORTS.a1c1.s2, unavailableSpine: "state:hot-uplink"});
  assert.equal(f(step(h, "uplink").packet, "ip", "ECN"), "11 CE");
});

test("the BTH destination QP is read by the lookup when the hash uses it", () => {
  const r = tr({source: "a-g1", destination: "c-g1", lb: "high-entropy"});
  assert.ok(layer(step(r, "lookup").packet, "bth").read.includes("dest QP"));
});

test("the CNP: opcode 0x81 to the sender's QP, DSCP 48, addresses swapped; each sender gets its own", () => {
  const r = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:incast"});
  const cnp = step(r, "cnp").packet;
  assert.deepEqual(cnp.map((l) => l.id), ["eth", "ip", "l4", "bth", "cnp-rsvd", "icrc"]);
  assert.equal(f(cnp, "bth", "opcode"), "0x81 CNP");
  assert.equal(f(cnp, "bth", "dest QP"), "0x105");
  assert.equal(f(cnp, "ip", "DSCP"), "48");
  assert.equal(f(cnp, "ip", "src"), "172.16.5.7");
  assert.equal(f(cnp, "ip", "dst"), "172.16.5.1");
  assert.equal(f(cnp, "ip", "length"), "60");
  assert.equal(layer(cnp, "bth").group, "RoCEv2 CNP");
  assert.equal(f(step(r, "cnp-b").packet, "bth", "dest QP"), "0x2c5");
  assert.equal(f(step(r, "cnp-b").packet, "ip", "dst"), "172.16.5.3");
  assert.equal(f(step(r, "rate-cut").packet, "eth", "dst"), "b8ce.f600.0a05");
});

test("the PFC PAUSE frame: MAC Control 0x8808, opcode 0x0101, priority 3 enabled", () => {
  const r = tr({source: "a-g5", destination: "c-g5", srcPort: PORTS.a5c5.s1, unavailableSpine: "state:pfc-3"});
  const p = step(r, "pause").packet;
  assert.deepEqual(p.map((l) => l.id), ["eth", "pfc"]);
  assert.equal(f(p, "eth", "dst"), "0180.c200.0001");
  assert.equal(f(p, "eth", "type"), "0x8808 (MAC Control)");
  assert.equal(f(p, "pfc", "opcode"), "0x0101 (PFC)");
  assert.equal(f(p, "pfc", "class-enable vector"), "0x0008 (priority 3)");
  assert.ok(layer(p, "pfc").approx.includes("time[3]"));
  assert.equal(layer(p, "pfc").group, "MAC Control (802.1Qbb)");
  assert.match(f(step(r, "pause-4").packet, "eth", "src"), /SU1-Rail5/);
});
