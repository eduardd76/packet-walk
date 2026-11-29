"use strict";
// Golden traces for the VXLAN EVPN pack. Each test is a row of the README's EVPN table.
const test = require("node:test");
const assert = require("node:assert/strict");
const EvpnConfig = require("./config.js");
const EvpnLab = require("./model.js");

const demo = EvpnConfig.demo;
const index = EvpnConfig.validate(demo);
const trace = (flow) => EvpnLab.trace(demo, index, {protocol: "TCP", dstPort: 443, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];

test("bridging across VTEPs uses the L2VNI and the remote MAC from a Type-2 route", () => {
  const run = trace({source: "web1", destination: "web2"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "Points to"), "nve1(10.0.0.2)");
  assert.equal(fact(step(run, "lookup"), "Learned via"), "BGP EVPN Type-2 (MAC)");
  assert.equal(fact(step(run, "encap"), "VNI"), "10010 (L2VNI)");
  assert.equal(fact(step(run, "encap"), "Inner destination MAC"), "0050.0000.1012", "bridged frames keep their MACs");
  assert.equal(fact(step(run, "decap"), "Learns from data plane"), "No");
  assert.equal(run.spine, "spine1");
});

test("unknown unicast is flooded by ingress replication to the Type-3 flood list", () => {
  const run = trace({source: "web1", destination: "web2", learned: false});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.flooded, true);
  assert.equal(fact(step(run, "lookup"), "Result"), "Miss → flood");
  assert.match(fact(step(run, "encap"), "Outer destination"), /^10\.0\.0\.2 \(one of 1 copies\)/);
  assert.equal(fact(step(run, "egress-lookup"), "Port"), "Eth1/1", "the egress leaf knows its local host");
});

test("bridging on one leaf never enters the fabric", () => {
  const run = trace({source: "web1", destination: "web3"});
  assert.equal(run.outcome, "deliver");
  assert.ok(run.steps.every((s) => s.at === "leaf1"));
  assert.equal(step(run, "encap"), undefined);
});

test("symmetric IRB: routed into the L3VNI with the egress router MAC, routed again at the egress leaf", () => {
  const run = trace({source: "web1", destination: "app1", dstPort: 8080});
  assert.equal(run.outcome, "deliver");
  assert.ok(step(run, "gateway"), "the host sends to the anycast gateway");
  assert.equal(fact(step(run, "lookup"), "Route"), "192.168.20.21/32 via 10.0.0.2");
  assert.equal(fact(step(run, "lookup"), "L3VNI"), 50001);
  assert.equal(fact(step(run, "encap"), "VNI"), "50001 (L3VNI)");
  assert.equal(fact(step(run, "encap"), "Inner destination MAC"), "5254.0002.0002 (router MAC)");
  assert.equal(fact(step(run, "decap"), "Maps to"), "VRF TENANT1");
  assert.equal(fact(step(run, "egress-lookup"), "New source MAC"), "2020.0000.00aa");
});

test("with Spine-1 unavailable the underlay uses Spine-2", () => {
  assert.equal(trace({source: "web1", destination: "app1", unavailableSpine: "spine1"}).spine, "spine2");
});

test("routing between VNIs on one leaf stays on the leaf", () => {
  const run = trace({source: "web1", destination: "app2"});
  assert.equal(run.outcome, "deliver");
  assert.ok(run.steps.every((s) => s.at === "leaf1"));
});

test("ARP suppression: the ingress leaf answers from its cache and nothing crosses the fabric", () => {
  const run = trace({source: "web1", destination: "web2", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, true);
  assert.equal(run.spine, undefined);
  assert.equal(fact(step(run, "lookup"), "Cache entry"), "192.168.10.12 → 0050.0000.1012");
  assert.equal(run.host, "Web-1 · ARP reply");
});

test("ARP suppression with no cache entry floods the request", () => {
  const run = trace({source: "web1", destination: "web2", traffic: "arp", learned: false});
  assert.equal(run.flooded, true);
  assert.equal(fact(step(run, "lookup"), "Suppression"), "On, cache miss");
});

test("ARP in a VNI without suppression is flooded to its multicast group, replicated by the spine", () => {
  const run = trace({source: "app2", destination: "app1", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "encap"), "Outer destination"), "239.1.1.20");
  assert.equal(step(run, "transit").label, "Replicate");
});

test("ARP for an off-subnet host is answered by the anycast gateway", () => {
  const run = trace({source: "web1", destination: "app1", traffic: "arp"});
  assert.equal(run.arpTarget, "192.168.10.1");
  assert.equal(fact(step(run, "deliver"), "Reply MAC"), "2020.0000.00aa");
  assert.ok(run.steps.every((s) => s.at === "leaf1"));
});

test("a silent host: the first routed packet triggers a glean ARP and is dropped", () => {
  const run = trace({source: "web1", destination: "app1", learned: false});
  assert.equal(run.outcome, "unreachable");
  assert.equal(fact(step(run, "lookup"), "Best route"), "192.168.20.0/24 · direct, Vlan20");
  assert.equal(fact(step(run, "lookup"), "Host route"), "None");
  assert.equal(step(run, "stop").at, "leaf1");
  assert.equal(run.stopText, "First packet dropped while gleaning");
});

test("every step names a command for the switch it runs on", () => {
  for (const flow of [{source: "web1", destination: "web2"}, {source: "web1", destination: "app1"},
    {source: "app2", destination: "app1", traffic: "arp"}, {source: "web1", destination: "app1", learned: false}]) {
    for (const s of trace(flow).steps) assert.ok(s.check?.cmd, s.id + " has no command");
  }
  assert.equal(step(trace({source: "web1", destination: "app1"}), "lookup").check.cmd, "show ip route vrf TENANT1 192.168.20.21");
});

test("validation catches the usual EVPN mistakes", () => {
  const bad = (change, pattern) => {
    const cfg = structuredClone(demo);
    change(cfg);
    assert.throws(() => EvpnConfig.validate(cfg), pattern);
  };
  bad((c) => { c.vnis[1].vni = 10010; }, /Duplicate VNI/);
  bad((c) => { c.vrfs[0].l3vni = 10020; }, /Duplicate VNI/);
  bad((c) => { c.vnis[0].replication = "10.1.1.1"; }, /ingress" or a multicast group/);
  bad((c) => { c.endpoints[0].ip = "192.168.20.50"; }, /inside 192\.168\.10\.1\/24/);
  bad((c) => { c.leaves[1].vtep = "10.0.0.1"; }, /Duplicate VTEP/);
  bad((c) => { c.vnis[1].vlan = 2500; }, /Duplicate VLAN/);
});

test("the topology is free: a third leaf joins the flood list", () => {
  const cfg = structuredClone(demo);
  cfg.leaves.push({id: "leaf3", name: "Leaf-3", vtep: "10.0.0.3", rmac: "5254.0003.0003"});
  cfg.links.push(["leaf3", "spine1"], ["leaf3", "spine2"]);
  const run = EvpnLab.trace(cfg, EvpnConfig.validate(cfg), {source: "web1", destination: "web2", learned: false});
  assert.equal(fact(step(run, "lookup"), "Replication"), "Ingress (head-end)");
  assert.match(fact(step(run, "encap"), "Outer destination"), /one of 2 copies/);
});
