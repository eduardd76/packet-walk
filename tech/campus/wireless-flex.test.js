"use strict";
// Campus · Wireless, FlexConnect local switching: golden walks (the README's Campus › Wireless table).
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
const C = require("./config.js");
require("./pack.js");

const tech = PacketWalk.tech("campus", "iosxe", "wireless");
const cfg = C.demo, index = C.validate(cfg);
const walk = (flow) => tech.trace(cfg, index, {protocol:"TCP", dstPort:443, ...flow});
const ids = (run) => run.steps.map((s) => s.id + "@" + s.at);
const step = (run, id) => run.steps.find((s) => s.id === id);
const layers = (s) => s.packet.map((l) => l.id);
const field = (s, layer, key) => s.packet.find((l) => l.id === layer)?.fields.find(([k]) => k === key)?.[1];
const capwap = (run) => run.steps.some((s) => s.packet.some((l) => ["capwap","outer-ip","outer-udp"].includes(l.id)));

test("Phone-1 on AP-3 → PC-1: AP-3 converts and tags VLAN 10 itself; Acc-1 delivers; nothing goes to the WLC", () => {
  const run = walk({source:"phone1", destination:"pc1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@ap3","assoc@ap3","convert@ap3","bridge@ap3","trunk-in@acc1","wired-in@acc1","w-lookup@acc1","deliver@acc1"]);
  assert.ok(!capwap(run), "no CAPWAP data layer: local switching");
  assert.ok(!run.steps.some((s) => s.at === "wlc1"));
  assert.deepEqual(layers(step(run, "convert")), ["eth","ip","l4"]);
  assert.equal(field(step(run, "convert"), "eth", "dst"), "a4c3.f001.0011", "same VLAN: Addr3 = PC-1's MAC");
  assert.equal(field(step(run, "bridge"), "dot1q", "VLAN"), "10");
  assert.equal(step(run, "trunk-in").hop, true);
  assert.equal(step(run, "trunk-in").check.cmd, "show interfaces Gi1/0/22 trunk");
  assert.equal(step(run, "ingress").check.cmd, "show wireless tag site detailed ST-FLEX");
  assert.deepEqual([step(run, "assoc").check.on, step(run, "assoc").check.cmd], ["AP-3", "show capwap client rcb"]);
  assert.match(step(run, "assoc").check.why, /ApMode: FlexConnect/);
  assert.deepEqual([step(run, "convert").check.on, step(run, "convert").check.cmd], ["AP-3", "show capwap client config"]);
  assert.match(step(run, "convert").check.why, /WLAN 3 .*VLAN 10.*local switching/);
  // trunk-in (the allowed list) and wired-in (the MAC learned in VLAN 10) say different things.
  const tin = step(run, "trunk-in"), win = step(run, "wired-in");
  assert.notEqual(tin.check.cmd, win.check.cmd);
  assert.equal(win.check.cmd, "show mac address-table address 8c85.9001.0021");
  assert.equal(win.title, "MAC 8c85.9001.0021 learned on Gi1/0/22 · VLAN 10");
  assert.ok(!win.facts.some(([k, v]) => tin.facts.some(([k2, v2]) => k === k2 && v === v2)), "no repeated fact");
  assert.equal(step(run, "bridge").check.cmd, "show wireless profile flex detailed FLEX-ACC1");
  assert.ok(run.links.some(([a, b, s]) => a === "ap3" && b === "wlc1" && s?.kind === "tunnel" && /control only/.test(s.label)), "the CAPWAP control tunnel is drawn");
  assert.equal(run.nodes.ap3.tag, "flex");
});

test("Scanner-1 on AP-3 → Printer-1: FLEX-SCAN maps to VLAN 20, not allowed on Acc-1 Gi1/0/22: dropped at trunk-in", () => {
  const run = walk({source:"scanner1", destination:"prn1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress@ap3","assoc@ap3","convert@ap3","bridge@ap3","trunk-in@acc1"]);
  const t = step(run, "trunk-in");
  assert.equal(t.drop, true);
  assert.equal(t.check.cmd, "show interfaces Gi1/0/22 trunk");
  assert.match(t.check.why, /allowed on trunk 10,30, without 20/);
  assert.equal(field(t, "dot1q", "VLAN"), "20");
  assert.equal(run.stopText, "Dropped on Acc-1: VLAN 20 is not allowed on Gi1/0/22");
  assert.match(step(run, "assoc").detail, /after the PSK/);
});

test("Phone-1 → PC-1 with WLC-1 down: FlexConnect standalone keeps switching locally", () => {
  const run = walk({source:"phone1", destination:"pc1", unavailableSpine:"wlc1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@ap3","assoc@ap3","convert@ap3","bridge@ap3","trunk-in@acc1","wired-in@acc1","w-lookup@acc1","deliver@acc1"]);
  assert.deepEqual(step(run, "assoc").facts.find(([k]) => k === "CAPWAP"), ["CAPWAP","down: standalone, local switching continues for associated clients"]);
  assert.equal(step(run, "assoc").check.on, "AP-3");
  assert.equal(run.unavailableSpine, "wlc1");
  assert.ok(run.links.some(([a, b, s]) => a === "ap3" && b === "wlc1" && s?.kind === "tunnel"));
});
