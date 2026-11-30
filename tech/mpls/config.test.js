"use strict";
// MPLS pack: the sample provider network and the validation rules.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate, community} = require("./config.js");
const clone = () => JSON.parse(JSON.stringify(demo));

test("the demo validates", () => {
  const index = validate(demo);
  assert.equal(index.routers.size, 6);
  assert.equal(index.adjacent.get("p2").length, 4);
  assert.equal(index.sitesOf.get("CUST-A").length, 3);
});

test("RDs and route targets: ASN:nn or IPv4:nn", () => {
  for (const ok of ["65000:100", "10.0.0.1:100", "4200000000:7", "1:4294967295"]) assert.ok(community(ok), ok);
  for (const bad of ["65000", "65000:", "10.0.0.256:1", "4200000000:70000", "10.0.0.1:70000", "a:1"]) assert.ok(!community(bad), bad);
});

test("overlapping prefixes are allowed across VRFs but not inside one", () => {
  const cfg = clone();
  cfg.sites.push({id: "x", name: "x", vrf: "c-pe2", interface: "Gi0/0/0/9", prefix: "172.16.1.0/24"});
  assert.ok(validate(cfg));
  cfg.sites.at(-1).vrf = "a-pe2";
  assert.throws(() => validate(cfg), /overlap in VRF CUST-A/);
});

test("rejects broken configs with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => validate(cfg), re); };
  broken((c) => { c.routers = c.routers.slice(0, 1); }, /routers/);
  broken((c) => { c.routers[1].role = "CE"; }, /role/);
  broken((c) => { c.routers[1].loopback = c.routers[0].loopback; }, /loopback/);
  broken((c) => { c.routers[1].sidIndex = 1; }, /prefix-SID/);
  broken((c) => { c.routers[1].sidIndex = 8000; }, /prefix-SID index must be/);
  broken((c) => { c.srgb = {base: 1048000, size: 8000}; }, /1048575/);
  broken((c) => { c.srgb.base = 3; }, /16000/);
  broken((c) => { c.links.push({a: "pe1", b: "pe1", metric: 10}); }, /itself/);
  broken((c) => { c.links.push({a: "p1", b: "pe1", metric: 10}); }, /Two links/);
  broken((c) => { c.links[0].metric = 0; }, /metric/);
  broken((c) => { c.links[0].metric = 16777216; }, /metric/);
  broken((c) => { c.vrfs[0].pe = "p1"; }, /P routers hold no VRFs/);
  broken((c) => { c.vrfs[3].rd = c.vrfs[0].rd; }, /RD/);
  broken((c) => { c.srgb.base = 15000; }, /16000/);
  broken((c) => { c.vrfs[0].rd = "100"; }, /RD/);
  broken((c) => { c.vrfs[0].import = ["65000"]; }, /route targets/);
  broken((c) => { c.vrfs[0].labelMode = "per-ce"; }, /labelMode/);
  broken((c) => { c.vrfs[3].name = "CUST-A"; }, /defined twice/);
  broken((c) => { c.hosts[0].ip = "10.9.9.9"; }, /inside/);
  broken((c) => { c.hosts.push({id: "dup", name: "Dup", site: "a1", ip: "172.16.1.10"}); }, /host address/);
  broken((c) => { c.sites[3].interface = "Gi0/0/0/1"; }, /used twice/);
});

test("one VRF may share its RD across PEs, but two VRFs may not share one", () => {
  const cfg = clone();
  cfg.vrfs.find((v) => v.id === "a-pe2").rd = cfg.vrfs.find((v) => v.id === "a-pe1").rd;
  assert.ok(validate(cfg));
});
