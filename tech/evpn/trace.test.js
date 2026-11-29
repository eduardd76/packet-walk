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

test("unknown unicast is flooded by ingress replication, and the egress leaf misses too", () => {
  const run = trace({source: "web1", destination: "web2", learned: false});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.flooded, true);
  assert.equal(fact(step(run, "lookup"), "Result"), "Miss → flood");
  assert.equal(fact(step(run, "encap"), "Outer destination"), "10.0.0.2", "one copy per remote VTEP; here there is one");
  assert.equal(fact(step(run, "egress-lookup"), "Port"), "All ports in VLAN 10", "a silent host is unknown on its own leaf too");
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
  assert.equal(fact(step(run, "lookup"), "Labels"), "L2VNI 10020 · L3VNI 50001", "the VNIs are the route's labels, not communities");
  assert.match(step(run, "lookup").detail, /Router MAC extended community/);
  assert.equal(fact(step(run, "encap"), "VNI"), "50001 (L3VNI)");
  assert.equal(fact(step(run, "encap"), "Inner destination MAC"), "5254.0002.0002 (router MAC)");
  assert.equal(fact(step(run, "decap"), "Maps to"), "VRF TENANT1");
  assert.equal(fact(step(run, "decap"), "Inner destination MAC"), "5254.0002.0002 = own router MAC → route");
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
  assert.equal(fact(step(run, "lookup"), "Cache entry"), "192.168.10.12 → 0050.0000.1012 (remote)");
  assert.equal(run.host, "Web-1 · ARP reply");
});

test("ARP suppression with no cache entry floods the request", () => {
  const run = trace({source: "web1", destination: "web2", traffic: "arp", learned: false});
  assert.equal(run.flooded, true);
  assert.equal(fact(step(run, "lookup"), "Suppression"), "On, cache miss");
});

test("ARP in a VNI without suppression is a broadcast flooded to its multicast group, replicated by the spine", () => {
  const run = trace({source: "app2", destination: "app1", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "encap"), "Outer destination"), "239.1.1.20");
  assert.equal(fact(step(run, "encap"), "Inner destination MAC"), "ffff.ffff.ffff (broadcast)");
  assert.equal(fact(step(run, "deliver"), "Destination MAC"), "ffff.ffff.ffff (broadcast)");
  assert.equal(step(run, "transit").label, "Replicate");
});

test("ARP for a host on the same leaf: suppression forwards a local hit to the port, no suppression floods", () => {
  const hit = trace({source: "web1", destination: "web3", traffic: "arp"});
  assert.equal(fact(step(hit, "lookup"), "Cache entry"), "192.168.10.13 → 0050.0000.1013 (local)");
  assert.equal(hit.flooded, false);
  const cfg = structuredClone(demo);
  cfg.endpoints.push({id: "app3", name: "App-3", vni: "v20", leaf: "leaf1", ip: "192.168.20.23", mac: "0050.0000.2023", port: "Eth1/4"});
  const flood = EvpnLab.trace(cfg, EvpnConfig.validate(cfg), {source: "app2", destination: "app3", traffic: "arp"});
  assert.equal(flood.flooded, true, "without suppression the leaf floods into the fabric even when the target is local");
  assert.match(step(flood, "lookup").detail, /into the fabric/);
});

test("Destination learned is honoured on one leaf: a silent local host is gleaned too", () => {
  const run = trace({source: "web1", destination: "app2", learned: false});
  assert.equal(run.outcome, "unreachable");
  assert.equal(step(run, "stop").at, "leaf1");
});

test("ARP for an off-subnet host is answered by the anycast gateway", () => {
  const run = trace({source: "web1", destination: "app1", traffic: "arp"});
  assert.equal(run.arpTarget, "192.168.10.1");
  assert.equal(fact(step(run, "deliver"), "Reply MAC"), "2020.0000.00aa");
  assert.equal(fact(step(run, "deliver"), "Also flooded"), "No", "VNI 10010 has suppression on");
  assert.equal(fact(step(trace({source: "app2", destination: "web1", traffic: "arp"}), "deliver"), "Also flooded"), "Yes, in VNI 10020");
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

test("the return path routes into the L3VNI with Leaf-1's router MAC: both leaves route", () => {
  const run = trace({source: "app1", destination: "web1", srcPort: 8080, dstPort: 51000});
  assert.equal(fact(step(run, "encap"), "Inner destination MAC"), "5254.0001.0001 (router MAC)");
  assert.equal(step(run, "deliver").at, "leaf1");
});

const outside = (flow) => EvpnLab.trace(demo, index, {protocol: "TCP", dstPort: 443, ...flow});

test("outbound by Type-5: the partner /24 beats the default route, then the border routes out over eBGP", () => {
  const run = outside({source: "web1", destination: "ext", externalIp: "203.0.113.50"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "Route"), "203.0.113.0/24 via 10.0.0.2");
  assert.equal(fact(step(run, "lookup"), "EVPN route"), "Type-5 IP prefix");
  assert.match(step(run, "lookup").detail, /beats 0\.0\.0\.0\/0/);
  assert.equal(fact(step(run, "encap"), "VNI"), "50001 (L3VNI)");
  assert.equal(fact(step(run, "egress-lookup"), "Next hop"), "172.16.0.2");
  assert.equal(fact(step(run, "deliver"), "Egress interface"), "Eth1/49.3001");
  assert.equal(run.deliverText, "Sent to 172.16.0.2 via WAN-Edge");
});

test("outbound to the internet uses the Type-5 default route", () => {
  const run = outside({source: "web1", destination: "ext", externalIp: "192.0.2.10"});
  assert.equal(fact(step(run, "lookup"), "Route"), "0.0.0.0/0 via 10.0.0.2");
});

test("inbound, the border leaf reaches the host by its Type-2 /32, not the subnet", () => {
  const run = outside({source: "ext", destination: "web1", externalIp: "203.0.113.50"});
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "ingress").at, "leaf2");
  assert.equal(fact(step(run, "lookup"), "Route"), "192.168.10.11/32 via 10.0.0.1");
  assert.equal(fact(step(run, "lookup"), "EVPN route"), "Type-2 MAC/IP");
  assert.equal(step(run, "deliver").at, "leaf1");
});

test("a host on the border leaf goes straight out: no VXLAN", () => {
  const run = outside({source: "app1", destination: "ext", externalIp: "192.0.2.10"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, true);
  assert.equal(step(run, "encap"), undefined);
  assert.ok(run.steps.every((s) => s.at === "leaf2"));
});

test("no matching prefix: the compute leaf drops the packet", () => {
  const cfg = structuredClone(demo);
  cfg.externals[0].routes = ["203.0.113.0/24"];
  const run = EvpnLab.trace(cfg, EvpnConfig.validate(cfg), {source: "web1", destination: "ext", externalIp: "192.0.2.10"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.stopText, "No route to 192.0.2.10");
});

test("presets pick outside addresses that match the intended route on a mapped config", () => {
  const Packs = require("./packs.js");
  const cfg = structuredClone(demo);
  cfg.externals[0].routes = ["0.0.0.0/0", "198.51.100.0/24"];
  assert.equal(Packs.outsideAddress(cfg, "wan", 1), "198.51.100.50");
  assert.equal(Packs.outsideAddress(cfg, "wan", 0), "192.0.2.10");
});
