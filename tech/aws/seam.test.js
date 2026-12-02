"use strict";
// The seam between the generic on-prem edge (AwsOnprem) and the AWS segment (AwsCloud): neither reads the other's objects,
// the hand-off is a packet stack, a path and a session, and the AWS steps do not depend on how the arrival was produced.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const Onprem = require("./onprem.js");
const Cloud = require("./cloud.js");
const Lib = require("./lib.js");

const clone = () => JSON.parse(JSON.stringify(demo));
const index = validate(demo);
const trap = (what) => new Proxy([], {get(_, key) { throw new Error("read " + what + "." + String(key)); }});
const flowDx = {source: "srv1", srcIp: "10.10.20.15", srcName: "App-Srv-1", dstIp: "10.20.1.10", dstName: "App-1", protocol: "TCP", srcPort: 51000, dstPort: 443, size: 1400, df: true};

test("the on-prem edge never reads AWS objects", () => {
  const cfg = clone();
  for (const k of ["vpcs", "tgws", "vgws", "subnets", "instances"]) cfg[k] = trap(k);
  const awsRoutes = Cloud.advertised(demo, index, Lib.faults());
  assert.doesNotThrow(() => Onprem.outbound(cfg, index, flowDx, {awsRoutes}));
  assert.doesNotThrow(() => Onprem.advertise(cfg));
  const exit = Onprem.outbound(demo, index, flowDx, {awsRoutes}).exit;
  assert.doesNotThrow(() => Onprem.inbound(cfg, index, {...flowDx, srcIp: "10.20.1.10", dstIp: "10.10.20.15", srcPort: 443, dstPort: 51000, reply: true},
    {arrival: exit.packet, path: exit.path, session: {zonePair: {from: "INSIDE", to: "AWS-DX"}, name: "INSIDE-AWS-DX", tuple: {src: "10.10.20.15", dst: "10.20.1.10", proto: "tcp", sport: 51000, dport: 443}}}));
});

test("the AWS segment never reads cfg.onprem", () => {
  const cfg = clone();
  cfg.onprem = trap("onprem");
  const advertise = Onprem.advertise(demo);
  const arrival = Onprem.outbound(demo, index, flowDx, {awsRoutes: Cloud.advertised(demo, index, Lib.faults())}).exit.packet;
  assert.doesNotThrow(() => Cloud.inbound(cfg, index, flowDx, {arrival, path: "vif:vif-transit", advertise}));
  assert.doesNotThrow(() => Cloud.outbound(cfg, index, {source: "app1", srcIp: "10.20.1.10", srcName: "App-1", dstIp: "10.10.20.15", dstName: "App-Srv-1", protocol: "TCP", srcPort: 443, dstPort: 51000, size: 1400, df: true, reply: true}, {advertise}));
  assert.doesNotThrow(() => Cloud.advertised(cfg, index, Lib.faults()));
});

test("outbound over DX ends in handoff with the wire stack", () => {
  const out = Onprem.outbound(demo, index, flowDx, {awsRoutes: Cloud.advertised(demo, index, Lib.faults())});
  assert.deepEqual(out.steps.map((s) => s.id), ["ingress", "fw", "handoff"]);
  assert.equal(out.steps.at(-1).at, "ce1");
  assert.equal(out.exit.path, "vif:vif-transit");
  assert.equal(out.exit.mtu, 8500);
  assert.deepEqual(out.exit.packet.map((l) => l.id), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(Object.fromEntries(out.exit.packet[1].fields).VLAN, "801");
  assert.equal(out.session.name, "INSIDE-AWS-DX");
  // What AWS learns from on-prem, and what on-prem learns from AWS (R10: the allowed prefixes, from the DXGW ASN).
  assert.deepEqual(Onprem.advertise(demo)[0], {prefix: "10.10.0.0/16", path: "vif:vif-transit", asPath: [65010]});
  assert.deepEqual(Cloud.advertised(demo, index, Lib.faults()).filter((a) => a.path === "vif:vif-transit"), [{prefix: "10.20.0.0/16", path: "vif:vif-transit", from: "dxgw:dxgw1", asPath: [64600], approx: true}]);
});

test("FW-1 sessions are bound to the zone pair", () => {
  const session = {zonePair: {from: "INSIDE", to: "AWS-DX"}, name: "INSIDE-AWS-DX", tuple: {src: "10.10.20.15", dst: "10.20.1.10", proto: "tcp", sport: 51000, dport: 443}};
  const synAck = {src: "10.20.1.10", dst: "10.10.20.15", proto: "tcp", sport: 443, dport: 51000, flags: "SYN-ACK"};
  const wrong = Onprem.firewall(demo, {from: "AWS-VPN", to: "INSIDE"}, synAck, session);
  assert.equal(wrong.action, "drop");
  assert.match(wrong.why, /no session.*not a SYN/);
  const right = Onprem.firewall(demo, {from: "AWS-DX", to: "INSIDE"}, synAck, session);
  assert.deepEqual([right.action, right.sessionHit], ["inspect", true]);
  const fresh = Onprem.firewall(demo, {from: "AWS-DX", to: "INSIDE"}, {...synAck, sport: 51001, dport: 443, flags: "SYN"}, null);
  assert.deepEqual([fresh.action, fresh.sessionHit], ["inspect", false]);
  assert.equal(Onprem.firewall(demo, {from: "AWS-DX", to: "INSIDE"}, {...synAck, sport: 51001, dport: 22, flags: "SYN"}, null).action, "drop");
});

test("the AWS steps with a fake on-prem equal the stitched run's AWS steps", () => {
  const Lab = require("./model.js");
  const run = Lab.trace(demo, index, {flavor: "hybrid", source: "srv1", destination: "app1", protocol: "TCP", srcPort: 51000, dstPort: 443});
  // A hand-built arrival (what any on-prem router would put on VLAN 801) and a hand-written advertise list.
  const arrival = [
    {id: "eth", name: "Ethernet", group: "Original packet", fields: [["src", "router MAC"], ["dst", "AWS VIF MAC"]], desc: ["src", "dst"]},
    {id: "dot1q", name: "802.1Q", group: "Direct Connect VIF", fields: [["VLAN", "801"]]},
    {id: "ip", name: "IP", group: "Original packet", fields: [["src", "10.10.20.15"], ["dst", "10.20.1.10"], ["protocol", "6 (TCP)"], ["length", "60"], ["flags", "DF"]], approx: ["length"]},
    {id: "l4", name: "TCP", group: "Original packet", fields: [["ports", "51000 → 443"], ["flags", "SYN"], ["MSS", "1460"]]}];
  const advertise = [{prefix: "10.10.0.0/16", path: "vif:vif-transit"}, {prefix: "10.20.9.0/24", path: "vif:vif-transit"},
    {prefix: "10.10.0.0/16", path: "vif:vif-private"}, {prefix: "10.20.9.0/24", path: "vif:vif-private"}, {prefix: "10.10.0.0/16", path: "vpn:vpn-tgw"}];
  const fake = Cloud.inbound(demo, index, flowDx, {arrival, path: "vif:vif-transit", advertise});
  const view = (s) => ({id: s.id, at: s.at, label: s.label, title: s.title, detail: s.detail, facts: s.facts, check: s.check, badge: s.badge, drop: s.drop, packet: s.packet});
  assert.equal(fake.outcome, "deliver");
  assert.deepEqual(fake.steps.map(view), run.steps.slice(3).map(view));
});
