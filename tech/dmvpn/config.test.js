"use strict";
// DMVPN lab and validation: the sample ACME-DMVPN and the checks a learner's own lab must pass.
const test = require("node:test");
const assert = require("node:assert/strict");
const Config = require("./config.js");

const demo = Config.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const router = (cfg, id) => cfg.routers.find((r) => r.id === id);
const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => Config.validate(cfg), re); };

test("the sample is the spec's ACME-DMVPN lab", () => {
  const index = Config.validate(demo);
  assert.equal(demo.name, "ACME-DMVPN");
  assert.equal(index.hub.id, "hub1");
  assert.deepEqual([...index.spokes.keys()], ["spoke1", "spoke2"]);
  const hub = router(demo, "hub1"), s1 = router(demo, "spoke1"), s2 = router(demo, "spoke2");
  assert.deepEqual([hub.tunnel.ip, hub.nbma.ip, s1.tunnel.ip, s1.nbma.ip, s2.tunnel.ip, s2.nbma.ip],
    ["10.0.0.1", "203.0.113.1", "10.0.0.11", "198.51.100.11", "10.0.0.12", "192.0.2.12"]);
  for (const r of demo.routers) {
    assert.equal(r.nbma.interface, "GigabitEthernet0/1");
    assert.equal(r.nbma.vrf, "INET");
    assert.deepEqual([r.tunnel.mask, r.tunnel.mtu, r.tunnel.mss, r.nhrp.networkId], [24, 1400, 1360, 1]);
    assert.equal(r.tunnel.key, undefined);
  }
  assert.equal(hub.nhrp.redirect, true);
  assert.deepEqual(s1.nhrp.nhs, {ip: "10.0.0.1", nbma: "203.0.113.1"});
  assert.equal(s1.nhrp.shortcut, true);
  assert.deepEqual(demo.lans.map((l) => [l.router, l.prefix]), [["hub1", "10.10.10.0/24"], ["spoke1", "192.168.1.0/24"], ["spoke2", "192.168.2.0/24"]]);
  assert.deepEqual(demo.endpoints.map((e) => [e.name, e.ip]), [["Server-1", "10.10.10.10"], ["PC-1", "192.168.1.10"], ["PC-2", "192.168.2.10"]]);
  assert.deepEqual(demo.crypto, {ikev2: {proposal: "aes-gcm-256", prf: "sha384", group: 19}, transform: "esp-gcm 256", mode: "transport"});
  assert.deepEqual(demo.routing, {protocol: "EIGRP", as: 100, summary: "192.168.0.0/16", nextHopSelf: true, splitHorizon: true});
  assert.equal(index.nbmaOf.get("10.0.0.12"), "192.0.2.12");
  assert.equal(index.lans.get("lan2").router, "spoke2");
  assert.equal(index.endpoints.get("pc1").lan, "lan1");
  assert.equal(index.routers.get("spoke1").name, "Spoke-1");
});

test("exactly one hub", () => {
  broken((c) => { router(c, "hub1").role = "spoke"; }, /exactly one hub/);
  broken((c) => { router(c, "spoke1").role = "hub"; }, /exactly one hub/);
  broken((c) => { router(c, "spoke1").role = "branch"; }, /role/);
});

test("tunnel addresses are unique and in the hub's tunnel subnet", () => {
  broken((c) => { router(c, "spoke2").tunnel.ip = "10.0.0.11"; }, /tunnel address/);
  broken((c) => { router(c, "spoke2").tunnel.ip = "10.0.1.12"; }, /10\.0\.0\.0\/24/);
  broken((c) => { router(c, "spoke2").tunnel.mask = 25; }, /mask/);
});

test("NBMA addresses are unique", () => {
  broken((c) => { router(c, "spoke2").nbma.ip = "198.51.100.11"; }, /NBMA/);
  broken((c) => { router(c, "spoke2").nbma.transport = "mpls"; }, /transport/);
});

test("each spoke's NHS is the hub's tunnel address and NBMA", () => {
  broken((c) => { router(c, "spoke1").nhrp.nhs.ip = "10.0.0.2"; }, /NHS/);
  broken((c) => { router(c, "spoke1").nhrp.nhs.nbma = "203.0.113.2"; }, /NHS/);
  broken((c) => { delete router(c, "spoke2").nhrp.nhs; }, /NHS/);
});

test("endpoints sit inside their LAN; LANs do not overlap", () => {
  broken((c) => { c.endpoints[1].ip = "192.168.9.10"; }, /inside 192\.168\.1\.0\/24/);
  broken((c) => { c.lans[2].prefix = "192.168.0.0/16"; }, /overlap/);
  broken((c) => { c.lans[0].router = "nope"; }, /router/);
  broken((c) => { c.endpoints[0].lan = "nope"; }, /lan/);
});

test("the transform set and mode must be known", () => {
  broken((c) => { c.crypto.transform = "esp-3des esp-md5-hmac"; }, /transform/);
  broken((c) => { c.crypto.mode = "beet"; }, /mode/);
  const cbc = clone(); cbc.crypto.transform = "esp-aes 256 esp-sha256-hmac"; cbc.crypto.mode = "tunnel";
  assert.ok(Config.validate(cbc));
});

test("the TCP MSS must leave 40 bytes under ip mtu (the message names both values)", () => {
  broken((c) => { router(c, "spoke1").tunnel.mss = 1380; }, /1380.*1400|1400.*1380/);
  const ok = clone(); router(ok, "spoke1").tunnel.mss = 1360; assert.ok(Config.validate(ok));
});

test("tunnel key is optional (a number when set)", () => {
  const keyed = clone(); for (const r of keyed.routers) r.tunnel.key = 100;
  assert.ok(Config.validate(keyed));
  broken((c) => { router(c, "hub1").tunnel.key = "abc"; }, /key/);
});

test("the routing block is EIGRP with a valid summary", () => {
  broken((c) => { c.routing.protocol = "OSPF"; }, /EIGRP/);
  broken((c) => { c.routing.summary = "192.168.0.1/16"; }, /summary/);
  const none = clone(); delete none.routing.summary; assert.ok(Config.validate(none));
});
