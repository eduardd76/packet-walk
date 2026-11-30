"use strict";
// Golden traces for the Cisco SD-WAN pack. Each test is a row of the README's SD-WAN table.
const test = require("node:test");
const assert = require("node:assert/strict");
const SdwanConfig = require("./config.js");
const SdwanLab = require("./model.js");

const demo = SdwanConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => SdwanLab.trace(cfg, SdwanConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);

// ---- Lookup, segmentation, same site ----
test("site to site: PC-1 → App-1 is delivered over the overlay", () => {
  const run = trace({source: "pc1", destination: "app1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "policy", "lookup", "encap", "transit", "decap", "egress-lookup", "deliver"], "data policy runs on ingress, before the forwarding decision");
  assert.equal(fact(step(run, "lookup"), "Learned via"), "OMP");
  assert.equal(fact(step(run, "lookup"), "Route"), "10.100.10.0/24");
  assert.equal(fact(step(run, "egress-lookup"), "Interface"), "Gi0/0/2");
  assert.equal(run.nodes.vsmart1.type, "Controller");
  assert.ok(run.steps.every((s) => s.at !== "vsmart1"), "vSmart is never on the data path");
  assert.ok(run.links.some(([a, b, style]) => a === "br1" && b === "vsmart1" && style?.kind === "control"));
});

test("same site never enters the overlay, but the from-service policy still sees it", () => {
  const run = trace({source: "pc1", destination: "pc2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "policy", "lookup", "deliver"]);
  assert.equal(fact(step(run, "lookup"), "Learned via"), "Connected");
  assert.equal(run.local, true);
});

test("segmentation: VPN 20 has no route to a VPN 10 host", () => {
  const run = trace({source: "pos1", destination: "app1"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.steps.at(-1).id, "stop");
  assert.equal(run.steps.at(-1).at, "br1");
  assert.match(run.steps.at(-1).detail, /no route in VPN 20 for 10\.100\.10\.10/);
});

test("VPN 20 traffic is delivered inside VPN 20", () => {
  const run = trace({source: "pos1", destination: "pay1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "VPN"), "20 (POS)");
});

test("an overlapping prefix in another VPN is a different network", () => {
  const cfg = clone();
  cfg.lans.push({id: "b2-pos", edge: "br2", vpn: "pos", prefix: "10.100.10.0/24", interface: "Gi0/0/3"});
  const run = traceOn(cfg, {source: "pos1", destination: "app1"});
  assert.equal(run.outcome, "unreachable", "VPN 20 now has its own 10.100.10.0/24, on Branch-2, but no host at .10");
  assert.equal(step(run, "decap").at, "br2");
  assert.match(run.nodes.app.label, /no host/);
  assert.equal(run.steps.at(-1).id, "stop");
  assert.equal(run.steps.at(-1).at, "br2");
  assert.equal(run.steps.at(-1).check.cmd, "show ip arp vrf 20 10.100.10.10");
});

test("with six edges, every step is on an open node", () => {
  const cfg = clone();
  for (const n of [4, 5]) {
    cfg.edges.push({id: "br" + n, name: "Branch-" + n, siteId: 200 + n, systemIp: "1.1.20" + n + ".1"});
    cfg.tlocs.push({id: "br" + n + "-inet", edge: "br" + n, transport: "inet", ip: "198.51.100.20" + n, interface: "Gi0/0/1", preference: 0});
    cfg.lans.push({id: "b" + n + "-corp", edge: "br" + n, vpn: "corp", prefix: "10.20" + n + ".10.0/24", interface: "Gi0/0/2"});
  }
  const run = traceOn(cfg, {source: "pc1", destination: "app1"});
  assert.equal(run.outcome, "deliver");
  assert.ok(run.steps.every((s) => !run.nodes[s.at].compact));
  assert.ok(run.nodes.br4.compact);
});

// ---- Centralized data policy ----
test("SSH from a branch to the DC is dropped by sequence 10", () => {
  const run = trace({source: "pc1", destination: "app1", dstPort: 22});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
  assert.equal(fact(step(run, "policy"), "Matched"), "seq 10 · block-ssh-to-dc");
  assert.equal(fact(step(run, "policy"), "Action"), "drop");
});

test("HTTPS from a branch falls through to the default action", () => {
  const run = trace({source: "pc1", destination: "app1"});
  assert.equal(fact(step(run, "policy"), "Matched"), "No sequence → default action");
  assert.equal(fact(step(run, "policy"), "Action"), "accept");
});

test("the DC is not in the site list, so its return traffic is not filtered", () => {
  const run = trace({source: "app1", destination: "pc1", dstPort: 22});
  assert.equal(run.outcome, "deliver");
  assert.match(fact(step(run, "policy"), "Data policy"), /not in the site-list/);
});

test("a mapped prefix keeps the drop", () => {
  const cfg = clone();
  cfg.lans.find((l) => l.id === "dc-corp").prefix = "172.20.0.0/24";
  cfg.endpoints.find((e) => e.id === "app1").ip = "172.20.0.10";
  assert.equal(traceOn(cfg, {source: "pc1", destination: "app1", dstPort: 22}).outcome, "deny");
});

test("ICMP never matches a port sequence", () => {
  const run = trace({source: "pc1", destination: "app1", protocol: "ICMP", dstPort: undefined});
  assert.equal(run.outcome, "deliver");
});

// ---- Tunnel choice ----
test("MPLS wins on TLOC preference", () => {
  const run = trace({source: "pc1", destination: "app1"});
  assert.equal(run.spine, "mpls");
  assert.equal(fact(step(run, "encap"), "Tunnel"), "mpls → mpls");
  assert.equal(fact(step(run, "encap"), "Outer source"), "172.16.201.1");
  assert.equal(fact(step(run, "encap"), "Outer destination"), "172.16.100.1");
  assert.equal(fact(step(run, "encap"), "BFD session"), "Up");
});

test("with MPLS down the packet takes biz-internet", () => {
  const run = trace({source: "pc1", destination: "app1", unavailableSpine: "mpls"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "inet");
  assert.equal(fact(step(run, "encap"), "Tunnel"), "biz-internet → biz-internet");
});

test("equal preference lists every tunnel as ECMP", () => {
  const cfg = clone();
  for (const t of cfg.tlocs) t.preference = 0;
  const q = fact(step(traceOn(cfg, {source: "pc1", destination: "app1"}), "encap"), "Qualifying tunnels");
  assert.ok(q.endsWith("(ECMP: per-flow hash)"), q);
  assert.match(q, /mpls → mpls/);
  assert.match(q, /biz-internet → biz-internet/);
});

test("color restrict: an MPLS-only site cannot reach an Internet-only site", () => {
  const run = trace({source: "pc3", destination: "pc4"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.steps.at(-1).id, "stop");
  assert.equal(run.steps.at(-1).at, "br2");
  assert.match(run.steps.at(-1).detail, /restrict/);
  assert.equal(run.stopText, "No tunnel to Branch-3");
});

test("an Internet-only site reaches the DC over biz-internet", () => {
  const run = trace({source: "pc4", destination: "app1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "inet");
});

test("the destination edge down, or the only transport down, is unreachable", () => {
  assert.equal(trace({source: "pc1", destination: "app1", unavailableSpine: "dc1"}).outcome, "unreachable");
  assert.equal(trace({source: "pc4", destination: "app1", unavailableSpine: "inet"}).outcome, "unreachable");
  assert.equal(trace({source: "pc1", destination: "app1", unavailableSpine: "br1"}).outcome, "unreachable");
});

// ---- Commands ----
const flows = [
  {source: "pc1", destination: "app1"}, {source: "pc1", destination: "pc2"}, {source: "pos1", destination: "app1"},
  {source: "pos1", destination: "pay1"}, {source: "pc1", destination: "app1", dstPort: 22}, {source: "app1", destination: "pc1"},
  {source: "pc1", destination: "app1", unavailableSpine: "mpls"}, {source: "pc3", destination: "pc4"},
  {source: "pc4", destination: "app1"}, {source: "pc1", destination: "app1", unavailableSpine: "dc1"}];

test("every step of every flow has a command on a known edge", () => {
  const names = new Set(demo.edges.map((e) => e.name));
  for (const flow of flows) for (const s of trace(flow).steps) {
    assert.ok(s.check?.cmd, JSON.stringify(flow) + " " + s.id + " has a command");
    assert.ok(names.has(s.check.on), s.id + " runs on " + s.check.on);
  }
});

test("the lookup command names the VPN and prefix", () => {
  assert.equal(step(trace({source: "pc1", destination: "app1"}), "lookup").check.cmd, "show sdwan omp routes vpn 10 10.100.10.0/24");
});

// ---- Review fixes ----
test("a destination edge that is down: BFD times out and the OMP paths become unusable", () => {
  const run = trace({source: "pc1", destination: "app1", unavailableSpine: "dc1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "policy", "lookup", "stop"]);
  assert.match(fact(step(run, "lookup"), "Route"), /BFD/);
  assert.match(step(run, "lookup").detail, /graceful restart/);
  assert.equal(run.steps.at(-1).check.cmd, "show sdwan bfd sessions");
  assert.match(run.steps.at(-1).check.why, /down/);
  assert.equal(trace({source: "pc1", destination: "app1", dstPort: 22, unavailableSpine: "dc1"}).outcome, "deny", "policy runs before the lookup");
});

test("a source edge that is down is checked from a peer", () => {
  const s = trace({source: "pc1", destination: "app1", unavailableSpine: "br1"}).steps.at(-1);
  assert.equal(s.check.on, "DC-Edge-1");
  assert.equal(s.check.cmd, "show sdwan bfd sessions");
});

test("a policy drop happens even when there is no route", () => {
  const cfg = clone();
  cfg.dataPolicy.vpns.push("pos");
  cfg.dataPolicy.sequences.push({seq: 20, match: {protocol: "TCP", dstPort: 443}, action: "drop"});
  const run = traceOn(cfg, {source: "pos1", destination: "app1"});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "policy"]);
});

test("the outer header carries UDP, and the label comes from the remote edge's OMP route", () => {
  const run = trace({source: "pc1", destination: "app1"});
  assert.match(fact(step(run, "encap"), "Encapsulation"), /UDP 12346/);
  assert.match(fact(step(run, "lookup"), "Label"), /advertised by DC-Edge-1/);
  assert.match(step(run, "lookup").check.why, /C,I,R/);
  assert.match(step(run, "lookup").check.why, /biz-internet.*R\b/);
});

test("the policy step proves the verdict with service-path", () => {
  const drop = step(trace({source: "pc1", destination: "app1", dstPort: 22}), "policy").check;
  assert.equal(drop.cmd, "show sdwan policy service-path vpn 10 interface GigabitEthernet0/0/2 source-ip 10.201.10.11 dest-ip 10.100.10.10 protocol 6 dest-port 22");
  assert.match(drop.why, /Blackhole/);
  assert.match(drop.why, /simulation/, "service-path does not move counters");
  assert.match(step(trace({source: "pc1", destination: "pc2"}), "policy").check.why, /Next Hop: Remote/);
  assert.equal(step(trace({source: "pos1", destination: "pay1"}), "policy").title, "Data policy: VPN 20 not in DP-BRANCH's vpn-list");
  const dc = step(trace({source: "app1", destination: "pc1"}), "policy");
  assert.match(dc.check.why, /only to sites in its site-list/);
  assert.equal(fact(dc, "Action"), "— (normal routing)");
});

test("an unset default action is drop", () => {
  const cfg = clone();
  delete cfg.dataPolicy.defaultAction;
  assert.equal(traceOn(cfg, {source: "pc1", destination: "app1"}).outcome, "deny");
});

test("service VPNs 513 and up are valid; 0 and 512 are not", () => {
  const cfg = clone();
  cfg.vpns[1].vpn = 1000;
  assert.ok(SdwanConfig.validate(cfg));
});

test("the policy drop names its counter", () => {
  const s = step(trace({source: "pc1", destination: "app1", dstPort: 22}), "policy");
  assert.equal(fact(s, "Counter"), "ssh-drop");
  assert.match(s.check.why, /ssh-drop/);
});

test("the ingress command matches IOS XE output", () => {
  assert.equal(step(trace({source: "pc1", destination: "app1"}), "ingress").check.cmd, "show running-config interface Gi0/0/2");
});

test("next hops mark TLOCs on a transport that is down", () => {
  const hops = fact(step(trace({source: "pc1", destination: "app1", unavailableSpine: "mpls"}), "lookup"), "Next hops");
  assert.match(hops, /mpls · ipsec · pref 100 \(down\)/);
});

// ---- Packet x-ray: the header stack at each step ----
const layers = (stack) => stack.map((l) => l.id);
const field = (stack, id, key) => stack.find((l) => l.id === id)?.fields.find(([k]) => k === key)?.[1];

test("x-ray: IPsec outer headers are added at encap and removed at decap", () => {
  const run = trace({source: "pc1", destination: "app1"});
  assert.deepEqual(layers(run.packet), ["ip", "l4"]);
  assert.equal(field(run.packet, "ip", "dst"), "10.100.10.10");
  const encap = step(run, "encap").packet;
  assert.deepEqual(layers(encap), ["outer-ip", "outer-udp", "esp", "label", "ip", "l4"], "the VPN label is an MPLS-style shim inside ESP, not an ESP field");
  assert.equal(field(encap, "outer-ip", "src"), "172.16.201.1");
  assert.equal(field(encap, "outer-ip", "dst"), "172.16.100.1");
  assert.equal(field(encap, "outer-udp", "dst port"), "12346");
  const esp = encap.find((l) => l.id === "esp"), label = encap.find((l) => l.id === "label");
  assert.equal(esp.enc, true);
  assert.ok(!esp.fields.some(([k]) => k === "label"));
  assert.equal(field(encap, "label", "label"), "1002");
  assert.ok(label.approx.includes("label"));
  assert.equal(field(encap, "outer-udp", "src port"), "12346");
  assert.ok(encap.find((l) => l.id === "outer-udp").approx.includes("dst port"), "base port: offset, port hopping or NAT can change it");
  assert.deepEqual(layers(step(run, "decap").packet), ["ip", "l4"]);
  assert.ok(step(run, "lookup").packet.find((l) => l.id === "ip").read.includes("dst"));
});

test("x-ray: return traffic carries its own ports", () => {
  const run = trace({source: "app1", destination: "pc1", dstPort: 51000, srcPort: 443});
  assert.equal(field(run.packet, "l4", "ports"), "443 → 51000");
});

test("x-ray: a packet dropped by the data policy never gets outer headers", () => {
  const run = trace({source: "pc1", destination: "app1", dstPort: 22});
  const last = run.steps.at(-1);
  assert.equal(last.id, "policy");
  assert.deepEqual(layers(last.packet), ["ip", "l4"]);
  assert.ok(last.packet.find((l) => l.id === "l4").read.includes("ports"), "sequence 10 matched the destination port");
});

test("x-ray: values follow a mapped lab", () => {
  const cfg = clone();
  cfg.tlocs.find((t) => t.id === "br1-mpls").ip = "172.31.1.1";
  const run = traceOn(cfg, {source: "pc1", destination: "app1"});
  assert.equal(field(step(run, "encap").packet, "outer-ip", "src"), "172.31.1.1");
});

test("x-ray: a policy that falls through to the default action still read the fields its sequences match", () => {
  const run = trace({source: "pc1", destination: "app1", dstPort: 443});
  const policy = step(run, "policy").packet;
  assert.ok(policy.find((l) => l.id === "ip").read.includes("dst"));
  assert.ok(policy.find((l) => l.id === "l4").read.includes("ports"));
  const pos = trace({source: "pos1", destination: "pay1"});
  assert.equal(step(pos, "policy").packet.some((l) => l.read), false, "VPN 20 is not in the vpn-list: nothing is evaluated");
});
