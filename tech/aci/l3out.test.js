"use strict";
// Two L3Outs in one VRF, BD subnets advertised out of an L3Out, and a packet handed over by another domain
// (flow.arrival). All on a copy of the sample: the demo and its README table stay as they are.
const test = require("node:test");
const assert = require("node:assert/strict");
const TwinConfig = require("./config.js");
const AciLab = require("./model.js");

const border = TwinConfig.demo.l3outs[0].leaf;
function twoOuts() {
  const cfg = structuredClone(TwinConfig.demo);
  cfg.l3outs.push({id: "sdwan", name: "L3Out-SDWAN", vrf: "prod", leaf: border, port: "Eth1/47", vlan: 2047, ip: "198.19.254.1/30", peer: "198.19.254.2",
    protocol: "BGP", routes: ["10.201.10.0/24", "10.202.10.0/24"], advertise: ["web", "api"]});
  cfg.externalEpgs.push({id: "branches", name: "Branches", l3out: "sdwan", pcTag: 16393, subnets: ["10.201.10.0/24", "10.202.10.0/24"]});
  cfg.contracts.push({id: "branches-web", name: "Branches-to-Web", consumer: "branches", provider: "web", protocol: "TCP", ports: [443]},
    {id: "web-branches", name: "Web-to-Branches", consumer: "web", provider: "branches", protocol: "TCP", ports: [443]});
  return cfg;
}
const traceOn = (cfg, flow) => AciLab.trace(cfg, TwinConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];

test("two L3Outs: the longest route picks L3Out-SDWAN for a branch, 0/0 still leaves via L3Out-WAN and FW-Edge", () => {
  const cfg = twoOuts();
  const branch = traceOn(cfg, {source: "web01", destination: "ext", externalIp: "10.201.10.11"});
  assert.equal(branch.outcome, "deliver");
  assert.equal(branch.external.l3out, "sdwan");
  assert.equal(fact(step(branch, "lookup"), "Matched route"), "10.201.10.0/24");
  assert.equal(fact(step(branch, "classify"), "External EPG"), "Branches");
  assert.equal(step(branch, "deliver").at, border, "no firewall on this L3Out: the border leaf delivers to the peer");
  assert.equal(branch.deliverText, "Sent to 198.19.254.2 via L3Out-SDWAN");
  assert.ok(!branch.steps.some((s) => s.id === "firewall"));
  const internet = traceOn(cfg, {source: "web01", destination: "ext", externalIp: "198.19.99.10"});
  assert.equal(internet.external.l3out, "wan");
  assert.ok(internet.steps.some((s) => s.id === "firewall"), "FW-Edge is still the L3Out-WAN peer");
});

test("inbound on the L3Out the flow names: classified by longest prefix, advertised BD explained", () => {
  const cfg = twoOuts();
  const run = traceOn(cfg, {source: "ext", externalIp: "10.201.10.11", destination: "web01", l3out: "sdwan"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.external.l3out, "sdwan");
  assert.equal(step(run, "ingress").at, border);
  assert.equal(fact(step(run, "ingress"), "Interface"), "Eth1/47 · VLAN 2047");
  assert.equal(fact(step(run, "ingress"), "Advertised"), "198.51.100.0/24 (BD-Web)");
  assert.match(step(run, "ingress").detail, /advertises BD-Web’s subnet 198\.51\.100\.0\/24/);
  assert.equal(fact(step(run, "source-epg"), "External EPG"), "Branches");
  assert.equal(step(run, "policy").at, "l101", "policy on the compute leaf");
  const reports = traceOn(cfg, {source: "ext", externalIp: "10.201.10.11", destination: "rep01", l3out: "sdwan"});
  assert.equal(fact(step(reports, "ingress"), "Advertised"), undefined, "BD-Reports is not advertised");
});

test("advertise is validated: routed BDs in the L3Out's VRF, not empty, no repeats", () => {
  for (const [advertise, why] of [[[], "empty"], [["nope"], "unknown BD"], [["zone-a"], "L2-only BD in another VRF"], [["web", "web"], "repeated"]]) {
    const cfg = twoOuts();
    cfg.l3outs[1].advertise = advertise;
    assert.throws(() => TwinConfig.validate(cfg), /advertise lists routed BDs/, why);
  }
  assert.doesNotThrow(() => TwinConfig.validate(twoOuts()));
  assert.ok(TwinConfig.demo.l3outs.every((o) => o.advertise === undefined), "the sample's L3Out has no advertise");
});

test("flow.arrival: an inbound packet handed over by another domain is the run's arrival stack", () => {
  const cfg = twoOuts();
  const arrival = [
    {id: "eth", name: "Ethernet", group: "Original packet", fields: [["src", "Gi0/0/4.2047 MAC"], ["dst", "BGP peer MAC"]], desc: ["src", "dst"], read: ["dst"]},
    {id: "dot1q", name: "802.1Q", group: "Original packet", fields: [["VLAN", "2047"]]},
    {id: "ip", name: "IP", group: "Original packet", fields: [["src", "10.201.10.11"], ["dst", "198.51.100.10"]]},
    {id: "l4", name: "TCP", group: "Original packet", fields: [["ports", "51000 → 443"]]}];
  const run = traceOn(cfg, {source: "ext", externalIp: "10.201.10.11", destination: "web01", l3out: "sdwan", arrival});
  assert.deepEqual(run.packet.map((l) => l.id), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(run.packet[0].fields[0][1], "Gi0/0/4.2047 MAC", "the handed-over frame, not a generic router frame");
  assert.equal(run.packet[0].read, undefined, "read flags of the previous domain's step are dropped");
  assert.equal(arrival[0].read[0], "dst", "the caller's stack is not changed");
  assert.ok(!step(run, "source-epg").packet.some((l) => l.id === "dot1q"), "the sub-interface tag is removed on the border leaf");
  const plain = traceOn(cfg, {source: "ext", externalIp: "10.201.10.11", destination: "web01", l3out: "sdwan"});
  assert.equal(plain.packet[0].fields[0][1], "router MAC");
});
