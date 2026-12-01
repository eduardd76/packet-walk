"use strict";
// Golden traces for the DMVPN pack. The preset rows are the README's DMVPN table (checked in packs.test.js).
const test = require("node:test");
const assert = require("node:assert/strict");
const Config = require("./config.js");
const Lab = require("./model.js");

const demo = Config.demo;
const index = Config.validate(demo);
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => Lab.trace(cfg, Config.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const field = (s, id, key) => s.packet.find((l) => l.id === id)?.fields.find(([k]) => k === key)?.[1];
const design = (flow = {}) => Lab.lib.designFor(demo, index, flow);
const routes = (id, flow) => Lab.lib.rib(demo, index, id, design(flow)).map((r) => [r.code, r.prefix, r.nh ?? r.iface, r.ad]);

test("rib: Spoke-1 in Phase 3 learns the DC /24 and the summary /16 from the hub (EIGRP, AD 90)", () => {
  assert.deepEqual(routes("spoke1"), [
    ["C", "192.168.1.0/24", "GigabitEthernet0/0", 0], ["C", "10.0.0.0/24", "Tunnel0", 0],
    ["D", "10.10.10.0/24", "10.0.0.1", 90], ["D", "192.168.0.0/16", "10.0.0.1", 90]]);
});

test("rib: the hub has the spoke LANs via their tunnel addresses and the summary's discard route to Null0", () => {
  assert.deepEqual(routes("hub1"), [
    ["C", "10.10.10.0/24", "GigabitEthernet0/0", 0], ["C", "10.0.0.0/24", "Tunnel0", 0],
    ["D", "192.168.1.0/24", "10.0.0.11", 90], ["D", "192.168.2.0/24", "10.0.0.12", 90], ["D", "192.168.0.0/16", "Null0", 5]]);
});

test("rib: Phase 2 (no summary, no next-hop-self, no split-horizon) keeps Spoke-2 as next hop", () => {
  assert.deepEqual(routes("spoke1", {phase2: true}), [
    ["C", "192.168.1.0/24", "GigabitEthernet0/0", 0], ["C", "10.0.0.0/24", "Tunnel0", 0],
    ["D", "10.10.10.0/24", "10.0.0.1", 90], ["D", "192.168.2.0/24", "10.0.0.12", 90]]);
  assert.deepEqual(routes("spoke1", {phase2Summary: true}).slice(2), [["D", "10.10.10.0/24", "10.0.0.1", 90], ["D", "192.168.0.0/16", "10.0.0.1", 90]]);
});

test("rib: split horizon alone (no summary) hides the other spokes; next-hop-self alone rewrites the next hop", () => {
  const cfg = clone(); delete cfg.routing.summary;
  const i = Config.validate(cfg);
  const r = (routing) => Lab.lib.rib(cfg, i, "spoke1", Lab.lib.designFor({...cfg, routing: {...cfg.routing, ...routing}}, i, {})).filter((x) => x.code === "D").map((x) => x.prefix + " via " + x.nh);
  assert.deepEqual(r({}), ["10.10.10.0/24 via 10.0.0.1"]);
  assert.deepEqual(r({splitHorizon: false}), ["10.10.10.0/24 via 10.0.0.1", "192.168.2.0/24 via 10.0.0.1"]);
  assert.deepEqual(r({splitHorizon: false, nextHopSelf: false}), ["10.10.10.0/24 via 10.0.0.1", "192.168.2.0/24 via 10.0.0.12"]);
});

test("PC-1 → Server-1: spoke to hub, direct", () => {
  const run = trace({source: "pc1", destination: "server1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "nhrp", "encap", "crypto", "transit", "decrypt", "decap", "deliver"]);
  assert.deepEqual(run.steps.map((s) => s.at), ["spoke1", "spoke1", "spoke1", "spoke1", "spoke1", "inet", "hub1", "hub1", "hub1"]);
  assert.equal(run.spine, "inet");
  assert.equal(fact(step(run, "lookup"), "Route"), "D 10.10.10.0/24 via 10.0.0.1, Tunnel0 (AD 90)");
  assert.equal(fact(step(run, "nhrp"), "NBMA"), "203.0.113.1");
  assert.match(fact(step(run, "nhrp"), "Entry"), /static/);
  const encap = step(run, "encap"), crypto = step(run, "crypto");
  assert.equal(field(encap, "outer-ip", "src"), "198.51.100.11");
  assert.equal(field(encap, "outer-ip", "dst"), "203.0.113.1");
  assert.equal(field(encap, "outer-ip", "protocol"), "47 (GRE)");
  assert.equal(field(crypto, "outer-ip", "protocol"), "50 (ESP)");
  assert.equal(field(run.steps[0], "ip", "TTL"), "64");
  assert.equal(field(crypto, "ip", "TTL"), "63");
  assert.equal(field(step(run, "deliver"), "ip", "TTL"), "62");
  assert.deepEqual(step(run, "decrypt").packet.map((l) => l.id), ["outer-ip", "gre", "ip", "l4"]);
  assert.deepEqual(step(run, "decap").packet.map((l) => l.id), ["ip", "l4"]);
  assert.match(fact(encap, "TCP MSS"), /1360 = 1400 − 20 − 20/);
  assert.ok(run.steps.every((s) => s.check?.cmd && s.check.on && run.nodes[s.at]));
  assert.equal(step(run, "lookup").check.cmd, "show ip route 10.10.10.10");
  assert.equal(step(run, "crypto").check.cmd, "show crypto ipsec sa peer 203.0.113.1");
  assert.equal(step(run, "transit").check.cmd, "show ip route vrf INET 203.0.113.1");
  assert.equal(step(run, "transit").check.on, "Spoke-1");
  assert.equal(step(run, "deliver").check.cmd, "show ip arp 10.10.10.10");
});

test("Server-1 → PC-1: the hub uses its dynamic NHRP entry from Spoke-1's registration", () => {
  const run = trace({source: "server1", destination: "pc1", srcPort: 443, dstPort: 51000});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "nhrp", "encap", "crypto", "transit", "decrypt", "decap", "deliver"]);
  assert.equal(fact(step(run, "lookup"), "Route"), "D 192.168.1.0/24 via 10.0.0.11, Tunnel0 (AD 90)");
  assert.match(fact(step(run, "nhrp"), "Entry"), /dynamic.*registration/);
  assert.equal(fact(step(run, "nhrp"), "NBMA"), "198.51.100.11");
  assert.equal(step(run, "nhrp").check.cmd, "show ip nhrp 10.0.0.11");
  assert.equal(field(step(run, "encap"), "outer-ip", "src"), "203.0.113.1");
  assert.equal(field(step(run, "encap"), "outer-ip", "dst"), "198.51.100.11");
  assert.equal(step(run, "deliver").at, "spoke1");
  assert.ok(run.steps.every((s) => s.id !== "hub" && !s.badge));
});
