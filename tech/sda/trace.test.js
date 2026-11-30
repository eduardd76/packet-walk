"use strict";
// Golden traces for the Cisco SD-Access pack. Each test is a row of the README's SD-Access table.
const test = require("node:test");
const assert = require("node:assert/strict");
const SdaConfig = require("./config.js");
const SdaLab = require("./model.js");

const demo = SdaConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => SdaLab.trace(cfg, SdaConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (l, key) => l.fields.find(([k]) => k === key)?.[1];
const OUT = "203.0.113.10";

// ---- Known destination ----
test("Emp-1 → Srv-1 HTTPS: map-cache hit, VXLAN-GPO with SGT 17, permitted at Edge-2", () => {
  const run = trace({source: "emp1", destination: "srv1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "encap", "transit", "decap", "egress-lookup", "policy", "deliver"]);
  assert.equal(fact(step(run, "lookup"), "Map-cache"), "10.10.20.10/32 → RLOC 192.168.255.2 (Edge-2)");
  assert.equal(run.spine, "int1");
  assert.equal(step(run, "policy").at, "edge2", "SGACLs are enforced at the egress edge");
  assert.equal(fact(step(run, "policy"), "Matched"), "Allow_HTTPS: permit tcp dst eq 443");
  assert.deepEqual(step(run, "policy").badge, {text: "✓ Allow_HTTPS permit tcp 443", tone: "permit"});
  const vx = layer(step(run, "encap"), "vxlan");
  assert.equal(vx.name, "VXLAN-GPO");
  assert.equal(vx.group, "VXLAN-GPO · SD-Access fabric");
  assert.deepEqual(vx.fields, [["flags", "G=1 I=1"], ["Group Policy ID", "17 (0x0011)"], ["VNI", "4099"]]);
  assert.deepEqual(layer(step(run, "encap"), "outer-ip").fields, [["src", "192.168.255.1"], ["dst", "192.168.255.2"]]);
  assert.equal(field(layer(step(run, "encap"), "outer-udp"), "dst port"), "4789");
  assert.ok(!step(run, "decap").packet.some((l) => l.group === vx.group), "decap strips the fabric headers");
  assert.deepEqual(layer(step(run, "egress-lookup"), "eth").fields, [["src", "0000.0c9f.f45d"], ["dst", "0050.56a2.0010"]]);
  assert.deepEqual(run.packet.map((l) => l.id), ["eth", "ip", "l4"], "no 802.1Q and no SGT in the host's frame");
  assert.equal(field(run.packet[0], "dst"), "0000.0c9f.f45c", "the anycast gateway MAC");
  assert.equal(run.nodes.ise.type, "Controller");
  assert.ok(run.steps.every((s) => s.at !== "ise"), "ISE never forwards data");
  assert.ok(run.links.some(([a, b, style]) => a === "edge1" && b === "ise" && style?.kind === "control"));
  assert.ok(run.steps.every((s) => s.check?.cmd), "every step has a command");
});

test("Int-1 unavailable: the underlay uses Int-2", () => {
  const run = trace({source: "emp1", destination: "srv1", unavailableSpine: "int1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "int2");
  assert.equal(fact(step(run, "encap"), "Underlay"), "Int-2");
});

test("return Srv-1 → Emp-1: no cell, the matrix default permits it at Edge-1", () => {
  const run = trace({source: "srv1", destination: "emp1", dstPort: 51000, srcPort: 443});
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "policy").at, "edge1");
  assert.equal(step(run, "policy").badge.text, "✓ default permit ip");
  assert.equal(field(layer(step(run, "encap"), "vxlan"), "Group Policy ID"), "20 (0x0014)");
  assert.equal(step(run, "ingress").check.cmd, "show cts role-based sgt-map vrf Campus all", "Srv-1's SGT is static");
});

// ---- First packet ----
test("map-cache miss: Map-Request to Border/CP-1, proxy Map-Reply, then the data path", () => {
  const run = trace({source: "emp1", destination: "srv1", learned: false});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "map-request", "map-reply", "encap", "transit", "decap", "egress-lookup", "policy", "deliver"]);
  const req = step(run, "map-request"), rep = step(run, "map-reply");
  assert.equal(req.at, "bcp1");
  assert.equal(rep.at, "edge1");
  assert.ok(req.hop && rep.hop);
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 2, 2, 3, 3, 3, 3, 3, 3]);
  assert.equal(run.legs[1].label, "LISP control · UDP 4342 · the first packet goes to the PETR or is dropped");
  assert.equal(run.legs[1].color, "#b28cff");
  assert.equal(rep.badge.text, "→ 192.168.255.2");
  assert.match(fact(req, "Registration"), /proxy-reply/);
  const strip = (stack) => stack.map(({read, ...l}) => l);
  assert.deepEqual(strip(req.packet), strip(step(run, "lookup").packet), "control steps leave the data packet alone");
  assert.deepEqual(strip(rep.packet), strip(req.packet));
  assert.equal(rep.check.cmd, "show lisp instance-id 4099 ipv4 map-cache 10.10.20.10/32");
});

test("map-cache miss with the control plane down: no answer, dropped on Edge-1", () => {
  const run = trace({source: "emp1", destination: "srv1", learned: false, unavailableSpine: "bcp1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "lookup", "stop"]);
  assert.equal(run.steps.at(-1).at, "edge1");
});

test("a cached destination still works with Border/CP-1 down: the data plane does not use the control plane", () => {
  const run = trace({source: "emp1", destination: "srv1", unavailableSpine: "bcp1"});
  assert.equal(run.outcome, "deliver");
  assert.ok(!run.nodes.bcp1.pipeline);
});

// ---- Group-based policy ----
test("Emp-1 → Srv-1 SSH: crosses the fabric, dropped at Edge-2 by the cell's catch-all", () => {
  const run = trace({source: "emp1", destination: "srv1", dstPort: 22});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
  assert.equal(run.steps.at(-1).at, "edge2");
  assert.ok(ids(run).includes("transit"), "the drop happens after the fabric");
  assert.equal(run.steps.at(-1).badge.text, "✕ deny ip");
  assert.equal(run.steps.at(-1).check.cmd, "show cts role-based counters from 17 to 20");
  assert.deepEqual(run.steps.at(-1).packet.find((l) => l.id === "l4").read, ["ports"]);
});

test("Con-1 → Srv-1 HTTPS: dropped at Edge-2 by Deny_IP", () => {
  const run = trace({source: "con1", destination: "srv1"});
  assert.equal(run.outcome, "deny");
  assert.equal(step(run, "policy").at, "edge2");
  assert.equal(step(run, "policy").badge.text, "✕ Deny_IP deny ip");
  assert.equal(field(layer(step(run, "encap"), "vxlan"), "Group Policy ID"), "18 (0x0012)");
});

test("Emp-1 → Emp-2: same edge and VLAN, bridged, SGACL still runs locally (default permit)", () => {
  const run = trace({source: "emp1", destination: "emp2", dstPort: 445});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "policy", "deliver"]);
  assert.ok(run.steps.every((s) => s.at === "edge1"));
  assert.equal(field(run.packet[0], "dst"), "0050.56a1.0012", "same subnet: the host sends to Emp-2's MAC");
  assert.equal(step(run, "policy").badge.text, "✓ default permit ip");
  assert.equal(run.local, true);
});

test("two pools on one edge: routed locally with the anycast gateway MAC rewrite", () => {
  const cfg = clone();
  cfg.endpoints.find((e) => e.id === "srv1").edge = "edge1";
  const run = traceOn(cfg, {source: "emp1", destination: "srv1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "policy", "deliver"]);
  assert.deepEqual(layer(step(run, "lookup"), "eth").fields, [["src", "0000.0c9f.f45d"], ["dst", "0050.56a2.0010"]]);
});

// ---- Leaving the fabric ----
test("Emp-1 → 203.0.113.10, map-cache empty: negative Map-Reply, use-petr, hand-off to Fusion-1", () => {
  const run = trace({source: "emp1", destination: "ext", externalIp: OUT, learned: false});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "lookup", "map-request", "map-reply", "encap", "transit", "decap", "border-route", "deliver"]);
  assert.equal(fact(step(run, "map-request"), "Answer"), "Negative Map-Reply 128.0.0.0/1 · forward-native");
  assert.equal(step(run, "map-reply").badge.text, "negative · use PETR");
  assert.equal(field(layer(step(run, "encap"), "outer-ip"), "dst"), "192.168.255.10");
  assert.equal(step(run, "decap").at, "bcp1");
  assert.equal(fact(step(run, "border-route"), "Route"), "0.0.0.0/0 · eBGP from Fusion-1");
  assert.equal(field(layer(step(run, "border-route"), "dot1q"), "VLAN"), "3001");
  assert.equal(run.nodes.app.label, "Fusion-1");
  assert.equal(run.nodes.app.type, "Router");
  assert.ok(!ids(run).includes("policy"), "no SGACL toward the outside in this model");
});

test("Emp-1 → 10.200.1.10: the internal border's prefix resolves to its RLOC", () => {
  const run = trace({source: "emp1", destination: "ext", externalIp: "10.200.1.10"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "Map-cache"), "10.200.0.0/16 → RLOC 192.168.255.10 (Border/CP-1, internal border)");
  assert.equal(fact(step(run, "border-route"), "Route"), "10.200.0.0/16 · eBGP from Fusion-1");
});

test("Cam-1 → 203.0.113.10: VN IoT has no route, dropped on Border/CP-1", () => {
  const run = trace({source: "cam1", destination: "ext", externalIp: OUT});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run).slice(-3), ["decap", "border-route", "stop"]);
  assert.equal(run.steps.at(-1).at, "bcp1");
  assert.equal(field(layer(step(run, "encap"), "vxlan"), "VNI"), "4100");
  assert.equal(run.stopText, "No route in VN IoT");
});

test("Border/CP-1 unavailable: the PETR's RLOC is gone, unreachable on Edge-1", () => {
  const run = trace({source: "emp1", destination: "ext", externalIp: OUT, unavailableSpine: "bcp1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "lookup", "stop"]);
  assert.equal(run.steps.at(-1).check.cmd, "show ip route 192.168.255.10");
});

test("Emp-1 → Cam-1: another VN is outside VN Campus; leaking on the fusion is not modelled", () => {
  const run = trace({source: "emp1", destination: "cam1"});
  assert.equal(run.outcome, "unsupported");
  assert.match(fact(step(run, "lookup"), "Map-cache"), /^Negative 10\.16\.0\.0\/12/);
  assert.equal(run.steps.at(-1).at, "bcp1");
});

// ---- Out of scope and edge cases ----
test("same subnet across two edges is not modelled", () => {
  const cfg = clone();
  cfg.endpoints.find((e) => e.id === "emp2").edge = "edge2";
  const run = traceOn(cfg, {source: "emp1", destination: "emp2"});
  assert.equal(run.outcome, "unsupported");
  assert.deepEqual(ids(run), ["ingress", "stop"]);
});

test("an unregistered address inside a pool: negative reply for the hole (1 min), use-petr, the border drops it", () => {
  const run = trace({source: "emp1", destination: "ext", externalIp: "10.10.20.99"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "lookup", "encap", "transit", "decap", "stop"]);
  assert.match(fact(step(run, "lookup"), "Map-cache"), /^Negative 10\.10\.20\.64\/26 \(inside pool Servers\) · TTL 1 min/);
  assert.equal(field(layer(step(run, "encap"), "outer-ip"), "dst"), "192.168.255.10");
  assert.equal(run.steps.at(-1).at, "bcp1", "the border finds no registration and drops");
  assert.match(run.steps.at(-1).detail, /no registration/);
});

test("an unregistered address inside a pool, map-cache empty: the trace does not throw and the reply is negative", () => {
  const run = trace({source: "emp1", destination: "ext", externalIp: "10.10.20.99", learned: false});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "lookup", "map-request", "map-reply", "encap", "transit", "decap", "stop"]);
  const req = step(run, "map-request");
  assert.equal(req.check.cmd, "show lisp instance-id 4099 ipv4 server 10.10.20.99/32");
  assert.equal(req.check.approx, true);
  assert.match(req.check.why, /No registration for 10\.10\.20\.99: the answer is a negative Map-Reply/);
  assert.equal(fact(step(run, "map-reply"), "TTL"), "1 min (unregistered space inside a pool)");
  assert.equal(run.steps.at(-1).at, "bcp1");
});

test("an unregistered address in the source's own subnet is same-subnet (L2) traffic: not modelled", () => {
  const run = trace({source: "emp1", destination: "ext", externalIp: "10.10.10.99"});
  assert.equal(run.outcome, "unsupported");
  assert.deepEqual(ids(run), ["ingress", "stop"]);
});

test("source = destination is not a flow", () => {
  const run = trace({source: "emp1", destination: "emp1"});
  assert.equal(run.outcome, "unsupported");
  assert.match(run.steps[0].check.cmd, /^show device-tracking/);
});

test("the inner Ethernet header is rewritten at encap: the edge routed the packet", () => {
  const run = trace({source: "emp1", destination: "srv1"});
  const e = layer(step(run, "encap"), "eth");
  assert.equal(field(e, "src"), "0000.0c9f.f45c");
  assert.ok(e.desc.includes("dst") && e.approx.includes("dst"), "the inner destination MAC is a placeholder, not a modelled value");
  assert.equal(field(e, "dst"), "placeholder");
  assert.match(step(run, "encap").detail, /fixed placeholder destination that the egress edge ignores/);
});

test("the SGACL step shows it used the source SGT carried in the GPO header", () => {
  const run = trace({source: "emp1", destination: "srv1"});
  const ip = layer(step(run, "policy"), "ip");
  assert.equal(field(ip, "SGT"), "17 (from the GPO header, at decap)");
  assert.ok(ip.desc.includes("SGT") && ip.read.includes("SGT"));
  assert.equal(field(layer(step(run, "decap"), "ip"), "SGT"), "17 (from the GPO header, at decap)");
  assert.equal(field(layer(step(run, "deliver"), "ip"), "SGT"), undefined, "the host never sees the SGT");
  const local = trace({source: "emp1", destination: "emp2", dstPort: 445});
  assert.equal(field(layer(step(local, "policy"), "ip"), "SGT"), "17 (local binding)");
  assert.deepEqual(layer(step(run, "lookup"), "eth").fields, [["src", "0050.56a1.0011"], ["dst", "0000.0c9f.f45c"]], "unchanged until encap");
});

test("local enforcement says why it runs: enforcement on the VLAN (bridged) or globally (routed)", () => {
  const run = trace({source: "emp1", destination: "emp2", dstPort: 445});
  const p = step(run, "policy");
  assert.equal(p.check.cmd, "show running-config | include cts role-based enforcement");
  assert.match(p.detail, /cts role-based enforcement vlan-list 1021/);
  assert.match(p.detail, /Catalyst Center/);
});

test("checks the reviewer asked for: transit CEF, miss map-cache text, policy authored in Catalyst Center", () => {
  const known = trace({source: "emp1", destination: "srv1"});
  assert.equal(step(known, "transit").check.cmd, "show ip cef 192.168.255.2");
  assert.match(step(known, "policy").check.why, /Policy > Group-Based Access Control/);
  const miss = trace({source: "emp1", destination: "srv1", learned: false});
  assert.match(step(miss, "lookup").check.why, /static-send-map-request.*Encapsulating to proxy ETR/);
  assert.match(step(miss, "lookup").check.why, /10\.10\.10\.0\/24/);
  assert.match(step(miss, "map-request").detail, /The Map-Server function never forwards data; this node forwards data only in its border\/PETR role/);
});

test("traffic from outside is not modelled", () => {
  const run = trace({source: "ext", destination: "srv1", externalIp: OUT});
  assert.equal(run.outcome, "unsupported");
  assert.equal(run.nodes.web.label, "Fusion-1");
});

test("decide: cell, ACE, catch-all, default", () => {
  assert.equal(SdaLab.decide(demo, 17, 20, {protocol: "TCP", dstPort: 443}).ace.action, "permit");
  assert.equal(SdaLab.decide(demo, 17, 20, {protocol: "UDP", dstPort: 443}).final, "deny");
  assert.equal(SdaLab.decide(demo, 18, 20, {protocol: "TCP", dstPort: 443}).permits, false);
  assert.equal(SdaLab.decide(demo, 20, 17, {protocol: "TCP", dstPort: 443}).cell, null);
  const cfg = clone();
  cfg.matrix.defaultAction = "deny";
  delete cfg.matrix.cells[0].final;
  const d = SdaLab.decide(cfg, 17, 20, {protocol: "TCP", dstPort: 22});
  assert.equal(d.permits, false, "no ACE, no catch-all: the matrix default");
});

test("with eight edges, every step is on an open node", () => {
  const cfg = clone();
  for (let n = 3; n <= 8; n++) {
    cfg.edges.push({id: "edge" + n, name: "Edge-" + n, rloc: "192.168.255." + n});
    cfg.links.push(["edge" + n, "int1"], ["edge" + n, "int2"]);
  }
  const run = traceOn(cfg, {source: "emp1", destination: "srv1", learned: false});
  assert.equal(run.outcome, "deliver");
  assert.ok(run.steps.every((s) => !run.nodes[s.at].compact));
  assert.ok(run.nodes.edge5.compact);
});
