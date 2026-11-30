"use strict";
// Service-side BGP neighbors redistributed into OMP, and outside addresses ("ext") behind them. All on a copy of the
// sample: the demo and the README's SD-WAN table stay as they are.
const test = require("node:test");
const assert = require("node:assert/strict");
const SdwanConfig = require("./config.js");
const SdwanLab = require("./model.js");

const peer = {id: "dcfab", name: "DC fabric", edge: "dc1", vpn: "corp", interface: "Gi0/0/4", vlan: 2047, ip: "198.19.254.2/30", peer: "198.19.254.1",
  protocol: "BGP", routes: ["198.51.100.0/24", "203.0.113.0/25"]};
const withPeer = (extra = {}) => ({...structuredClone(SdwanConfig.demo), neighbors: [{...peer, ...extra}]});
const traceOn = (cfg, flow) => SdwanLab.trace(cfg, SdwanConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const layers = (stack) => stack.map((l) => l.id);

test("a branch reaches an address behind the DC edge's BGP neighbor: OMP to the DC, then BGP via the peer", () => {
  const run = traceOn(withPeer(), {source: "pc1", destination: "ext", externalIp: "198.51.100.10"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "policy", "lookup", "encap", "transit", "decap", "egress-lookup", "deliver"]);
  assert.equal(fact(step(run, "lookup"), "Learned via"), "OMP", "on the branch the neighbor's route is an OMP route");
  assert.equal(fact(step(run, "lookup"), "Route"), "198.51.100.0/24");
  assert.match(step(run, "lookup").detail, /learned it over BGP from 198\.19\.254\.1/);
  assert.equal(step(run, "lookup").check.cmd, "show sdwan omp routes vpn 10 198.51.100.0/24");
  assert.match(step(run, "lookup").check.why, /advertise bgp under OMP/);
  assert.equal(step(run, "decap").at, "dc1");
  assert.equal(fact(step(run, "egress-lookup"), "Next hop"), "198.19.254.1");
  assert.equal(fact(step(run, "egress-lookup"), "Route"), "198.51.100.0/24 · BGP");
  assert.equal(step(run, "egress-lookup").check.cmd, "show ip route vrf 10 198.51.100.10");
  assert.equal(step(run, "deliver").at, "dc1");
  assert.equal(step(run, "deliver").check.cmd, "show ip arp vrf 10 198.19.254.1");
  assert.equal(run.deliverText, "Sent to 198.19.254.1 (DC fabric)");
  assert.equal(run.nodes.app.port, "Gi0/0/4.2047 · VPN 10");
  assert.deepEqual(layers(step(run, "deliver").packet), ["eth", "dot1q", "ip", "l4"], "the edge adds Ethernet and the sub-interface tag toward the peer");
  assert.equal(step(run, "deliver").packet[1].fields[0][1], "2047");
});

test("an outside source arrives from the neighbor: the edge strips its L2 header and routes over OMP", () => {
  const run = traceOn(withPeer(), {source: "ext", externalIp: "198.51.100.10", destination: "pc1", srcPort: 443, dstPort: 51000});
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "ingress").at, "dc1");
  assert.equal(fact(step(run, "ingress"), "Neighbor"), "198.19.254.1 · BGP");
  assert.equal(fact(step(run, "ingress"), "Interface"), "Gi0/0/4.2047 · VPN 10");
  assert.equal(step(run, "ingress").check.cmd, "show ip bgp vpnv4 vrf 10 summary");
  assert.match(step(run, "ingress").check.why, /show bgp vpnv4 unicast vrf 10 summary/);
  assert.doesNotMatch(step(run, "ingress").check.why, /Older releases/);
  assert.equal(fact(step(run, "policy"), "Data policy"), "None on DC-Edge-1 (not in the site-list)");
  assert.equal(step(run, "deliver").at, "br1");
  assert.deepEqual(layers(run.packet), ["eth", "dot1q", "ip", "l4"]);
  assert.deepEqual(layers(step(run, "ingress").packet), ["ip", "l4"]);
  assert.equal(run.nodes.web.label, "DC fabric · 198.51.100.10");
});

test("flow.arrival replaces the generic neighbor frame; flow.neighbor picks the neighbor", () => {
  const cfg = withPeer();
  cfg.neighbors.push({...peer, id: "other", name: "Other", interface: "Gi0/0/5", vlan: 100, ip: "198.19.253.2/30", peer: "198.19.253.1", routes: ["192.0.2.0/24"]});
  const arrival = [{id: "eth", name: "Ethernet", group: "Original packet", fields: [["src", "L3Out interface MAC"], ["dst", "router MAC"]], desc: ["src", "dst"], read: ["dst"]},
    {id: "dot1q", name: "802.1Q", group: "Original packet", fields: [["VLAN", "2047"]]},
    {id: "ip", name: "IP", group: "Original packet", fields: [["src", "198.51.100.10"], ["dst", "10.201.10.11"]]},
    {id: "l4", name: "TCP", group: "Original packet", fields: [["ports", "51000 → 443"]]}];
  const run = traceOn(cfg, {source: "ext", externalIp: "198.51.100.10", destination: "pc1", neighbor: "dcfab", arrival});
  assert.equal(run.packet[0].fields[0][1], "L3Out interface MAC");
  assert.equal(run.packet[0].read, undefined);
  assert.equal(fact(step(run, "ingress"), "Neighbor"), "198.19.254.1 · BGP");
  const byRoute = traceOn(cfg, {source: "ext", externalIp: "192.0.2.10", destination: "pc1"});
  assert.equal(fact(step(byRoute, "ingress"), "Neighbor"), "198.19.253.1 · BGP", "without flow.neighbor: the neighbor whose routes cover the source");
});

test("on the neighbor's own edge the route is BGP via the peer, routed locally", () => {
  const run = traceOn(withPeer(), {source: "app1", destination: "ext", externalIp: "203.0.113.20"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "policy", "lookup", "deliver"]);
  assert.equal(fact(step(run, "lookup"), "Learned via"), "BGP via 198.19.254.1");
  assert.equal(step(run, "lookup").check.cmd, "show ip route vrf 10 203.0.113.20");
  assert.equal(run.local, true);
});

test("longest prefix across lans and neighbor routes; other VPNs and uncovered addresses have no route", () => {
  const run = traceOn(withPeer({routes: ["0.0.0.0/0"]}), {source: "pc1", destination: "app1"});
  assert.equal(fact(step(run, "egress-lookup"), "Route"), "10.100.10.0/24 · connected", "the /24 LAN beats the neighbor's default route");
  const dflt = traceOn(withPeer({routes: ["0.0.0.0/0"]}), {source: "pc1", destination: "ext", externalIp: "8.8.8.8"});
  assert.equal(dflt.outcome, "deliver");
  const pos = traceOn(withPeer(), {source: "pos1", destination: "ext", externalIp: "198.51.100.10"});
  assert.equal(pos.outcome, "unreachable");
  assert.equal(pos.stopText, "No route in VPN 20");
  assert.match(pos.steps.at(-1).detail, /No LAN and no service-side neighbor/);
  const none = traceOn(withPeer(), {source: "pc1", destination: "ext", externalIp: "192.0.2.10"});
  assert.equal(none.outcome, "unreachable");
});

test("the neighbor's edge down: its routes are withdrawn with its OMP paths", () => {
  const run = traceOn(withPeer(), {source: "pc1", destination: "ext", externalIp: "198.51.100.10", unavailableSpine: "dc1"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.stopText, "DC-Edge-1 is down");
  const mpls = traceOn(withPeer(), {source: "pc1", destination: "ext", externalIp: "198.51.100.10", unavailableSpine: "mpls"});
  assert.equal(fact(step(mpls, "encap"), "Tunnel"), "biz-internet → biz-internet");
  // BFD does not change the OMP best path: the entry stays, the data plane skips the tunnel whose BFD session is down.
  assert.match(step(mpls, "lookup").check.why, /OMP entry is unchanged.*mpls path still shows C,I,R.*show sdwan bfd sessions shows mpls down.*remote color biz-internet/);
  assert.equal(step(mpls, "lookup").check.approx, true);
  assert.match(fact(step(mpls, "encap"), "Encapsulation"), /12366, 12386/);
  const up = traceOn(withPeer(), {source: "pc1", destination: "ext", externalIp: "198.51.100.10"});
  assert.match(step(up, "egress-lookup").check.why, /Known via "bgp <AS>", distance 20, metric 0 \(eBGP\)/);
  assert.doesNotMatch(step(up, "lookup").check.why, /OMP entry is unchanged/);
  assert.match(step(traceOn(withPeer(), {source: "pos1", destination: "ext", externalIp: "198.51.100.10"}), "lookup").check.why, /% Network not in table \(or % Subnet not in table\)/);
});

test("neighbors are validated", () => {
  const bad = [[{edge: "nope"}, /existing edge and VPN/], [{peer: "10.0.0.1"}, /peer address in that subnet/], [{ip: "198.19.254.2"}, /prefix/],
    [{protocol: "OSPF"}, /BGP peers/], [{routes: []}, /routes it advertises/], [{routes: ["10.100.10.0/24"]}, /already a LAN/],
    [{ip: "10.100.10.250/30", peer: "10.100.10.249"}, /overlaps LAN dc-corp/], [{vlan: 5000}, /VLAN 1–4094/]];
  for (const [patch, message] of bad) assert.throws(() => SdwanConfig.validate(withPeer(patch)), message, JSON.stringify(patch));
  const twice = withPeer();
  twice.neighbors.push({...peer, id: "b"});
  assert.throws(() => SdwanConfig.validate(twice), /already a LAN or another neighbor's route/);
  assert.equal(SdwanConfig.demo.neighbors, undefined, "the sample has no neighbors");
  assert.deepEqual([...SdwanConfig.validate(SdwanConfig.demo).routesOf.values()].flat(), []);
});
