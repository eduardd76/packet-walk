"use strict";
// AI Fabric load balancing: the uplink each mode picks on the ingress leaf.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");
const L = require("./model.js");
const {PORTS} = require("./packs.js");

const index = C.validate(C.demo);
const up = index.uplinks.get("su1-r1");
const base = {leaf: "su1-r1", up, srcIp: "172.16.1.1", dstIp: "172.16.1.5", srcPort: PORTS.a1c1.s2, qp: 0x301, downlink: "Eth1/1", roce: true};
const lb = (o) => L.lib.lb(C.demo, index, {...base, ...o});

test("the model hash: two hand-computed cases", () => {
  // 172.16.1.1 ^ 172.16.1.5 = 4: x = sport << 16 | (4 ^ 4791 ^ 17); folded, the low 16 bits are 4 ^ 4791 ^ 17 ^ sport.
  const bucket = (sport) => ((4 ^ 4791 ^ 17 ^ sport) & 0xffff) % 4;
  assert.equal(C.hash("172.16.1.1", "172.16.1.5", 49155) % 4, bucket(49155));
  assert.equal(C.hash("172.16.1.1", "172.16.1.5", 49156) % 4, bucket(49156));
  assert.equal(lb({mode: "ecmp"}).uplink.spine, "s2");
  assert.equal(lb({mode: "ecmp", srcPort: PORTS.a1c1.s3}).uplink.spine, "s3");
});

test("BTH destination QP hashing changes the bucket when only the QP differs", () => {
  const spines = [0x301, 0x302, 0x303, 0x304].map((qp) => lb({mode: "high-entropy", qp}).uplink.spine);
  assert.ok(new Set(spines).size > 1, spines.join());
  assert.equal(lb({mode: "ecmp", qp: 0x302}).uplink.spine, lb({mode: "ecmp", qp: 0x303}).uplink.spine);
});

test("DLB keeps the hash uplink without an idle gap; a new flowlet after a gap avoids the loaded uplink", () => {
  const keep = lb({mode: "dlb", hot: "s2"});
  assert.equal(keep.uplink.spine, "s2");
  assert.equal(keep.moved, false);
  const moved = lb({mode: "dlb", hot: "s2", gap: true});
  assert.equal(moved.uplink.spine, "s3");
  assert.equal(moved.hashUplink.spine, "s2");
  assert.equal(moved.moved, true);
});

test("per-packet spray takes the least-loaded uplink; the previous packet of the QP took the hash's", () => {
  const r = lb({mode: "spray", hot: "s2"});
  assert.equal(r.uplink.spine, "s3");
  assert.equal(r.hashUplink.spine, "s2");
  assert.equal(r.moved, true);
});

test("selective spray sprays only the RoCE class; anything else falls back to ECMP", () => {
  assert.equal(lb({mode: "selective-spray", hot: "s2"}).uplink.spine, "s3");
  const other = lb({mode: "selective-spray", hot: "s2", roce: false});
  assert.equal(other.uplink.spine, "s2");
  assert.equal(other.moved, false);
});

test("static pinning returns the pin whatever the hash; a port with no pin uses the hash", () => {
  assert.equal(lb({mode: "pinning"}).uplink.spine, "s3");
  assert.equal(lb({mode: "pinning", downlink: "Eth1/2"}).uplink.spine, "s2");
});

test("the golden ports land where the README says", () => {
  const sp = (s, d, p, n = 4) => "s" + (C.hash(s, d, p) % n + 1);
  assert.equal(sp("172.16.3.1", "172.16.3.5", PORTS.a3c3.s2), "s2");
  assert.equal(sp("172.16.1.1", "172.16.1.7", PORTS.a1d1.s2), "s2");
  assert.equal(sp("172.16.5.1", "172.16.5.5", PORTS.a5c5.s1), "s1");
  assert.equal(sp("172.16.5.1", "172.16.5.5", PORTS.a5c5.s3), "s3");
});
