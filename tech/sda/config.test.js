"use strict";
// SD-Access pack: the sample fabric and the validation rules.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const clone = () => JSON.parse(JSON.stringify(demo));

test("the demo validates", () => {
  const index = validate(demo);
  assert.equal(index.edges.size, 2);
  assert.equal(index.border.id, "bcp1");
  assert.equal(index.poolsOf.get("campus").length, 2);
});

test("overlapping pools are allowed across VNs but not inside one", () => {
  const cfg = clone();
  cfg.pools.push({id: "x", name: "X", vn: "iot", prefix: "10.10.10.0/24", gateway: "10.10.10.1", gatewayMac: "0000.0c9f.f460", vlan: 1040, l2InstanceId: 8200});
  assert.ok(validate(cfg));
  cfg.pools.at(-1).vn = "campus";
  assert.throws(() => validate(cfg), /overlap/);
});

test("rejects broken configs with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => validate(cfg), re); };
  broken((c) => { c.edges[1].rloc = c.edges[0].rloc; }, /RLOC/);
  broken((c) => { c.borders[0].rloc = c.edges[0].rloc; }, /RLOC/);
  broken((c) => { c.edges[0].rloc = "192.168.255"; }, /RLOC/);
  broken((c) => { c.vns[1].instanceId = 4099; }, /instance-id/);
  broken((c) => { c.pools[0].l2InstanceId = 4100; }, /instance-id/, "an L2 instance-id may not reuse an L3 one");
  broken((c) => { c.pools[0].gateway = "10.10.99.1"; }, /gateway/);
  broken((c) => { c.endpoints[0].ip = "10.10.99.11"; }, /inside/);
  broken((c) => { c.endpoints[0].ip = "10.10.10.1"; }, /gateway/);
  broken((c) => { c.groups[0].sgt = 1; }, /SGT/);
  broken((c) => { c.groups[0].sgt = 65520; }, /SGT/);
  broken((c) => { c.groups[1].sgt = 17; }, /SGT/);
  broken((c) => { c.matrix.cells.push({src: "employees", dst: "servers", sgacl: "deny-ip"}); }, /matrix cell/);
  broken((c) => { c.matrix.cells[0].sgacl = "nope"; }, /SGACL/);
  broken((c) => { c.matrix.cells[0].src = "nope"; }, /groups/);
  broken((c) => { c.endpoints[0].group = "nope"; }, /group/);
  broken((c) => { c.endpoints[0].edge = "int1"; }, /edge/);
  broken((c) => { c.endpoints[0].pool = "nope"; }, /pool/);
  broken((c) => { c.links.push(["edge1", "edge2"]); }, /link/);
  broken((c) => { c.links = c.links.filter(([a]) => a !== "edge2"); }, /no link/);
  broken((c) => { c.controlPlane = "edge1"; }, /controlPlane/);
  broken((c) => { c.borders[0].cp = false; }, /controlPlane/);
  broken((c) => { c.borders[0].internalPrefixes[0].prefix = "10.10.0.0/16"; }, /overlaps/);
  broken((c) => { c.fusion.routes.push({vn: "nope", prefix: "0.0.0.0/0"}); }, /VN/);
  broken((c) => { c.sgacls[0].aces[0].dstPort = 70000; }, /dstPort/);
  broken((c) => { c.sgacls[1].aces[0].dstPort = 22; }, /dstPort/, "a port needs TCP or UDP");
  broken((c) => { c.edges = Array.from({length: 25}, (_, i) => ({id: "e" + i, name: "E" + i, rloc: "192.168.1." + i})); }, /1–24/);
  broken((c) => { c.intermediates = Array.from({length: 9}, (_, i) => ({id: "i" + i, name: "I" + i})); }, /1–8/);
  broken((c) => { c.pools[1].vlan = 1021; }, /VLAN/);
  broken((c) => { c.borders[0].handoff.vlans[0].vlan = 1021; }, /VLAN/);
});
