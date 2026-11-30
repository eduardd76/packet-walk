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
