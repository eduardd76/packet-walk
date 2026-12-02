"use strict";
// AI Fabric lab: the sample validates and every validation rule rejects a broken lab with a readable message.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");

const clone = () => JSON.parse(JSON.stringify(C.demo));
const rejects = (mutate, re) => { const cfg = clone(); mutate(cfg); assert.throws(() => C.validate(cfg), re); };

test("the sample validates: 2 SUs, 16 rail leaves, 4 spines, 32 NICs", () => {
  const index = C.validate(C.demo);
  assert.equal(index.leaves.size, 16);
  assert.equal(index.spines.size, 4);
  assert.equal(index.nics.size, 32);
  assert.equal(C.demo.links.length, 64);
  assert.equal(index.nics.get("d-nic5").reorder, true);
  assert.equal(index.nics.get("c-nic5").reorder, false);
  assert.equal(index.nics.get("a-nic3").ip, "172.16.3.1");
  assert.equal(index.nics.get("c-nic5").ip, "172.16.5.5");
  assert.equal(index.nics.get("a-nic5").leaf, "su1-r5");
  assert.equal(index.gpus.get("a-g3").name, "A·GPU3");
  assert.equal(index.endpoints.get("stor1").leaf, "su1-r0");
  assert.equal(index.oversub("su1-r0"), 1);
  assert.deepEqual(index.uplinks.get("su1-r1").map((u) => [u.spine, u.port]), [["s1", "Eth1/33"], ["s2", "Eth1/34"], ["s3", "Eth1/35"], ["s4", "Eth1/36"]]);
  assert.equal(index.states.size, 10);
});

test("the QoS profile and the mistaken match", () => {
  const index = C.validate(C.demo);
  const roce = (p) => p.classes.find((c) => c.noDrop);
  assert.deepEqual(roce(index.profileOf("su1-r5", {})).match.dscp, [26]);
  assert.deepEqual(roce(index.profileOf("su1-r5", {mistakenQos: true})).match.dscp, [24]);
  assert.deepEqual(roce(index.profileOf("su1-r4", {mistakenQos: true})).match.dscp, [26]);
  assert.deepEqual(roce(index.profileOf("s1", {mistakenQos: true})).match.dscp, [26]);
});

test("the derived routing table: connected /31s on the leaf, the rest via every spine; the spine reaches every /31", () => {
  const index = C.validate(C.demo);
  const leaf = index.rib("su1-r5");
  assert.ok(leaf.some((r) => r.prefix === "172.16.5.0/31" && r.code === "C" && r.iface === "Eth1/1"));
  const far = leaf.find((r) => r.prefix === "172.16.5.4/31");
  assert.equal(far.code, "B");
  assert.deepEqual(far.via.map((v) => v.spine), ["s1", "s2", "s3", "s4"]);
  const spine = index.rib("s2").find((r) => r.prefix === "172.16.5.4/31");
  assert.equal(spine.via[0].leaf, "su2-r5");
});

test("every rule rejects a broken lab, naming the path", () => {
  rejects((c) => { c.version = 2; }, /version 1/);
  rejects((c) => { c.spines = []; c.links = []; }, /1–8 spines/);
  rejects((c) => { c.rails = 9; }, /rails is 1–8/);
  rejects((c) => { c.leaves[1].rail = 0; }, /one leaf per SU and rail: SU1 rail 0/);
  rejects((c) => { c.leaves[0].su = "su9"; }, /leaves su1-r0: su su9 does not exist/);
  rejects((c) => { c.leaves[1].id = "su1-r0"; }, /Duplicate ID su1-r0/);
  rejects((c) => { c.servers[0].su = "su9"; }, /servers a: su su9 does not exist/);
  rejects((c) => { c.servers[0].nics.pop(); }, /servers a: needs 8 NICs, one per rail/);
  rejects((c) => { c.servers[1].nics[5].leafPort = "Eth1/1"; }, /servers b nics rail 5: leafPort Eth1\/1 is already used on SU1-Rail5/);
  rejects((c) => { c.links[0].spine = "s9"; }, /links su1-r0–s9: spine s9 does not exist/);
  rejects((c) => { c.links[1].leafPort = "Eth1/33"; }, /links su1-r0–s2: leafPort Eth1\/33 is already used on SU1-Rail0/);
  rejects((c) => { c.links[0].leafPort = "Eth1/1"; }, /leafPort Eth1\/1 is already used on SU1-Rail0/);
  rejects((c) => { c.servers[0].nics[3].ip = "172.16.3.300"; }, /servers a nics rail 3: ip 172.16.3.300/);
  rejects((c) => { c.servers[0].nics[3].ip = "172.16.3.2"; }, /the odd address of its \/31/);
  rejects((c) => { c.servers[1].nics[3].ip = "172.16.3.1"; }, /172\.16\.3\.1 is used twice/);
  rejects((c) => { c.servers[0].nics[3].mac = "b8ce.f600"; }, /servers a nics rail 3: mac/);
  rejects((c) => { c.hostQos.roceDscp = 64; }, /hostQos\.roceDscp is 0–63/);
  rejects((c) => { c.hostQos.pfcPriority = 8; }, /hostQos\.pfcPriority is 0–7/);
  rejects((c) => { c.hostQos.ncclTc = 104; }, /ToS 104 is DSCP 26 with ECN 00/);
  rejects((c) => { c.qosProfiles[0].classes[1].noDrop = true; }, /exactly one no-drop class/);
  rejects((c) => { c.qosProfiles[0].classes[0].pfcPriority = 9; }, /pfcPriority is 0–7/);
  rejects((c) => { c.qosProfiles[0].classes[0].strict = true; }, /at most one strict class/);
  rejects((c) => { c.qosProfiles[0].classes[0].ecn.kminKB = 3000; }, /kminKB 3000 must be below kmaxKB 3000/);
  rejects((c) => { c.qosProfiles[0].classes[0].ecn.pmax = 0; }, /pmax is 1–100/);
  rejects((c) => { c.qosProfiles[0].classes[1].match.dscp = [26]; }, /DSCP 26 is matched by two classes/);
  rejects((c) => { c.qosProfiles[0].classes.pop(); }, /needs a default class/);
  rejects((c) => { c.leafQos = "nope"; }, /leafQos nope does not exist/);
  rejects((c) => { c.mistakenQos.leaf = "su9-r0"; }, /mistakenQos\.leaf su9-r0 does not exist/);
  rejects((c) => { c.loadBalancing.mode = "random"; }, /loadBalancing\.mode is one of ecmp, high-entropy, dlb, spray, selective-spray, pinning/);
  rejects((c) => { c.loadBalancing.pins[0].downlink = "Eth1/7"; }, /pins su1-r1 Eth1\/7: Eth1\/7 is not a server port on SU1-Rail1/);
  rejects((c) => { c.loadBalancing.pins[0].uplink = "s9"; }, /pins su1-r1 Eth1\/1: SU1-Rail1 has no uplink to s9/);
  rejects((c) => { c.states[0].leaf = "su9-r0"; }, /states incast: leaf su9-r0 does not exist/);
  rejects((c) => { c.states[0].port = "Eth1/7"; }, /states incast: SU2-Rail5 has no port Eth1\/7/);
  rejects((c) => { c.states[3].from = "s9"; }, /states pfc-1: SU2-Rail5 has no uplink to s9/);
  rejects((c) => { c.states[5].flow = "bg9"; }, /states hot-uplink: flow bg9 does not exist/);
  rejects((c) => { c.states[0].senders = ["bg9"]; }, /states incast: sender bg9 does not exist/);
  rejects((c) => { c.states[9].with = "nope"; }, /states gap: with nope must name an uplink state/);
  rejects((c) => { c.background[0].dst = "z-g1"; }, /background bg1: dst z-g1 is not a GPU/);
  rejects((c) => { c.background[0].srcPort = 49152; }, /background bg1: B·GPU1 → D·GPU1 hashes onto Spine-\d, not Spine-2/);
  rejects((c) => { c.storage[0].leaf = "su9-r0"; }, /storage stor1: leaf su9-r0 does not exist/);
});

test("the model hash folds the UDP source port into the bucket (≈, the model's own)", () => {
  // x = ipS ^ ipD ^ ((sport << 16) | 4791) ^ 17, folded with x >>> 16: the low bits see the source port.
  const ip = (s) => s.split(".").reduce((a, b) => a * 256 + Number(b), 0);
  const x = (ip("172.16.3.1") ^ ip("172.16.3.5") ^ ((50000 << 16) | 4791) ^ 17) >>> 0;
  assert.equal(C.hash("172.16.3.1", "172.16.3.5", 50000), (x ^ (x >>> 16)) >>> 0);
  assert.notEqual(C.hash("172.16.3.1", "172.16.3.5", 50000) % 4, C.hash("172.16.3.1", "172.16.3.5", 50001) % 4);
  assert.notEqual(C.hash("172.16.3.1", "172.16.3.5", 50000, 0x301) % 4, C.hash("172.16.3.1", "172.16.3.5", 50000, 0x302) % 4);
});
