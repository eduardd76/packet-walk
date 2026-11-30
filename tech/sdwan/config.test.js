"use strict";
// SD-WAN pack: the sample overlay and the validation rules.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const clone = () => JSON.parse(JSON.stringify(demo));

test("the demo validates", () => {
  const index = validate(demo);
  assert.equal(index.edges.size, 4);
  assert.equal(index.tlocsOf.get("br2").length, 1);
  assert.equal(index.lansOf.get("corp").length, 4);
});

test("overlapping prefixes are allowed across VPNs but not inside one", () => {
  const cfg = clone();
  cfg.lans.push({id: "x", edge: "br2", vpn: "pos", prefix: "10.100.10.0/24", interface: "Gi0/0/4"});
  assert.ok(validate(cfg));
  cfg.lans.at(-1).vpn = "corp";
  assert.throws(() => validate(cfg), /overlap/);
});

test("rejects broken configs with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => validate(cfg), re); };
  broken((c) => { c.edges[1].systemIp = c.edges[0].systemIp; }, /system IP/);
  broken((c) => { c.tlocs.push({id: "br1-mpls2", edge: "br1", transport: "mpls", ip: "172.16.201.9", interface: "Gi0/0/5"}); }, /one TLOC/);
  broken((c) => { c.tlocs = c.tlocs.filter((t) => t.edge !== "br3"); c.lans = c.lans.filter((l) => l.edge !== "br3"); c.endpoints = c.endpoints.filter((e) => e.id !== "pc4"); }, /TLOC/);
  broken((c) => { c.vpns[0].vpn = 0; }, /VPN/);
  broken((c) => { c.vpns[0].vpn = 512; }, /VPN/);
  broken((c) => { c.endpoints[0].ip = "10.9.9.9"; }, /inside/);
  broken((c) => { c.dataPolicy.sites.push("nope"); }, /site/);
  broken((c) => { c.dataPolicy.sequences[0].match.dstLan = "nope"; }, /lan/);
  broken((c) => { c.dataPolicy.sequences[0].action = "reject"; }, /action/);
});
