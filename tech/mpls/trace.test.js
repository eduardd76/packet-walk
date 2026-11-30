"use strict";
// Golden traces for the MPLS L3VPN + SR pack. Each of the first tests is a row of the README's MPLS table.
const test = require("node:test");
const assert = require("node:assert/strict");
const MplsConfig = require("./config.js");
const MplsLab = require("./model.js");

const demo = MplsConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => MplsLab.trace(cfg, MplsConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const where = (run) => run.steps.map((s) => s.id + "@" + s.at);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, id, key) => layer(s, id)?.fields.find(([k]) => k === key)?.[1];
const labels = (s) => s.packet.filter((l) => l.group === "MPLS label stack").map((l) => field(s, l.id, "label"));

// ---- README table ----
test("A1 → A2 over SR: push 16004 | 24006, swap, PHP, VPN label, delivered", () => {
  const run = trace({source: "ha1", destination: "ha2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
  const lookup = step(run, "lookup");
  assert.equal(fact(lookup, "Route"), "172.16.2.0/24");
  assert.equal(fact(lookup, "RD"), "10.0.0.4:100");
  assert.equal(fact(lookup, "Route target"), "65000:100");
  assert.equal(fact(lookup, "Next hop"), "10.0.0.4 (PE2)");
  assert.equal(fact(step(run, "resolve"), "IGP path"), "PE1 → P1 → P2 → PE2 · metric 30");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24006"]);
  assert.equal(step(run, "impose").badge.text, "push 16004 | 24006");
  assert.deepEqual(labels(step(run, "swap-1")), ["16004", "24006"], "SR: the same label on every router");
  assert.equal(step(run, "swap-1").badge.text, "swap 16004 (same SID)");
  assert.equal(step(run, "swap-1").title, "Swap 16004 (same SID, uniform SRGB)");
  assert.deepEqual(labels(step(run, "penultimate")), ["24006"], "PHP pops the transport label, never the VPN label");
  assert.equal(step(run, "penultimate").badge.text, "pop (PHP)");
  assert.deepEqual(labels(step(run, "vpn-label")), []);
  assert.equal(step(run, "vpn-label").badge.text, "24006 → CUST-A");
  assert.equal(step(run, "egress-lookup"), undefined, "per-prefix label: no IP lookup on the egress PE");
  assert.equal(run.host, "A2");
});

test("Reply A2 → A1: the path and labels in the other direction", () => {
  const run = trace({source: "ha2", destination: "ha1", dstPort: 51000, srcPort: 443});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe2", "lookup@pe2", "resolve@pe2", "impose@pe2", "swap-1@p2", "penultimate@p1", "vpn-label@pe1", "deliver@pe1"]);
  assert.deepEqual(labels(step(run, "impose")), ["16001", "24006"]);
  assert.equal(field(step(run, "impose"), "l4", "ports"), "443 → 51000");
});

test("A1 → A2 over LDP: labels are local, so they change hop by hop", () => {
  const run = trace({source: "ha1", destination: "ha2", ldp: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(labels(step(run, "impose")), ["24001", "24006"]);
  assert.deepEqual(labels(step(run, "swap-1")), ["24000", "24006"]);
  assert.equal(step(run, "swap-1").badge.text, "swap 24001→24000");
  assert.deepEqual(labels(step(run, "penultimate")), ["24006"]);
  assert.match(step(run, "resolve").detail, /sr-prefer/, "SR and LDP together: IOS XR prefers LDP unless sr-prefer");
  assert.ok(layer(step(run, "impose"), "lsp").approx.includes("label"), "LDP labels are illustrative");
  assert.equal(step(run, "resolve").check.cmd, "show mpls ldp bindings 10.0.0.4/32");
});

test("A1 → A3 over LDP: P3 mid-path runs no LDP, P2 has no label toward it, P3 drops the IP packet", () => {
  const run = trace({source: "ha1", destination: "ha3", ldp: true});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "swap-1@p1", "unlabelled@p2", "stop@p3"]);
  assert.deepEqual(labels(step(run, "impose")), ["24003", "24006"]);
  assert.deepEqual(labels(step(run, "unlabelled")), [], "the twin removes the whole stack, VPN label included");
  assert.match(step(run, "unlabelled").detail, /On IOS \(No Label\) the whole stack is removed; the twin models that/);
  assert.match(step(run, "stop").detail, /global table/);
  assert.match(step(run, "stop").detail, /prefix-SID; transit routers need no SID of their own/);
  assert.equal(run.stopText, "Unlabelled at P2, dropped on P3");
});

test("an LDP gap at the egress PE is hedged the same way", () => {
  const cfg = clone();
  cfg.routers.find((r) => r.id === "p3").ldp = true;
  const run = traceOn(cfg, {source: "ha1", destination: "ha3", ldp: true});
  assert.deepEqual(where(run).slice(-2), ["unlabelled@p3", "stop@pe3"]);
  assert.match(step(run, "stop").detail, /plain IP packet for 172.16.3.10 on a core interface/);
});

test("A1 → A2 with explicit-null: P2 swaps to 0, PE2 still gets two labels", () => {
  const run = trace({source: "ha1", destination: "ha2", explicitNull: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(labels(step(run, "penultimate")), ["0", "24006"]);
  assert.match(step(run, "penultimate").detail, /pipe model: the egress PE queues on the core's EXP\/TC marking/);
  assert.equal(step(run, "penultimate").badge.text, "swap 16004→0 exp-null");
  assert.ok(!layer(step(run, "penultimate"), "lsp").approx.includes("label"), "label 0 is exact");
  assert.deepEqual(labels(step(run, "vpn-label")), []);
});

test("B1 → B2: the same addresses as CUST-A, kept apart by the RD; per-VRF label means an IP lookup", () => {
  const run = trace({source: "hb1", destination: "hb2"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "RD"), "10.0.0.4:200");
  assert.equal(fact(step(run, "lookup"), "Route target"), "65000:200");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24007"]);
  assert.deepEqual(ids(run).slice(-3), ["vpn-label", "egress-lookup", "deliver"]);
  assert.match(step(run, "vpn-label").check.why, /Aggregate/);
  assert.equal(run.host, "B2");
});

test("A1 → C2: another VRF is another table", () => {
  const run = trace({source: "ha1", destination: "hc2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "stop@pe1"]);
  assert.match(step(run, "lookup").detail, /10\.30\.2\.0\/24 \(RD 10\.0\.0\.4:300, from PE2\) is not imported: RT 65000:300 ≠ 65000:100/);
  assert.equal(run.stopText, "No route in VRF CUST-A");
});

test("C1 → C2: the route-target typo stops it at the VRF lookup", () => {
  const run = trace({source: "hc1", destination: "hc2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "stop@pe1"]);
  assert.match(step(run, "lookup").detail, /not imported: RT 65000:300 ≠ 65000:30\b/);
  assert.equal(step(run, "stop").check.on, "PE2");
  assert.equal(step(run, "stop").check.cmd, "show bgp vpnv4 unicast rd 10.0.0.4:300 10.30.2.0/24 detail");
  assert.match(step(run, "stop").check.why, /retain route-target all/);
  assert.equal(run.stopText, "Route target not imported");
  assert.equal(field(step(run, "lookup"), "ip", "TTL"), "64", "a dropped packet is not forwarded, so its TTL is untouched");
});

test("C2 → C1: the other direction's route targets match", () => {
  const run = trace({source: "hc2", destination: "hc1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(labels(step(run, "impose")), ["16001", "24008"]);
});

test("A1 → A3: no prefix-SID on PE3, so no SR label: dropped at PE1's resolve step", () => {
  const run = trace({source: "ha1", destination: "ha3"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "stop@pe1"]);
  assert.equal(fact(step(run, "resolve"), "Transport label"), "None");
  assert.match(step(run, "resolve").detail, /Real routers typically forward with only the VPN label; the first P drops it, or misforwards it if it has bound that value locally\. The twin stops at the ingress to show where the LSP is missing\./);
  assert.equal(step(run, "resolve").check.cmd, "show isis segment-routing label table");
});

test("A1 → A2 with P1 unavailable: IS-IS reroutes over PE1–P2, the SR label stays 16004", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "p1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
  assert.equal(fact(step(run, "resolve"), "IGP path"), "PE1 → P2 → PE2 · metric 40");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24006"]);
  assert.equal(run.nodes.p1.pipeline, undefined, "a router that is down has no pipeline");
});

test("A1 → A2 with PE2 unavailable: next hop 10.0.0.4 leaves the IGP", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "pe2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "stop@pe1"]);
  assert.equal(run.stopText, "Next hop 10.0.0.4 unreachable");
  assert.match(step(run, "stop").detail, /summary or default route/);
});

// ---- Semantics a CCIE SP would check ----
test("P routers swap the top label only: they never read or change the IP header", () => {
  const run = trace({source: "ha1", destination: "ha2"});
  for (const id of ["swap-1", "penultimate"]) {
    const s = step(run, id);
    assert.equal(field(s, "ip", "TTL"), "63", id + ": the IP TTL is not decremented in the core");
    assert.equal(layer(s, "ip").read, undefined);
    assert.match(s.detail, /does not route on the VPN label or the IP header/);
    assert.deepEqual(layer(s, "lsp")?.read ?? ["label"], ["label"]);
    assert.equal(s.hop, true);
    assert.equal(run.nodes[s.at].size, "slim");
  }
});

test("TTL follows the uniform model: 64 in, 63 at PE1, label TTLs 62 and 61, 60 out of PE2", () => {
  const run = trace({source: "ha1", destination: "ha2"});
  assert.equal(field(run.steps[0], "ip", "TTL"), "64");
  assert.equal(field(step(run, "impose"), "lsp", "TTL"), "63");
  assert.equal(field(step(run, "swap-1"), "lsp", "TTL"), "62");
  assert.equal(field(step(run, "penultimate"), "vpn", "TTL"), "61");
  assert.equal(field(step(run, "deliver"), "ip", "TTL"), "60");
});

test("the S bit is set on the VPN label only", () => {
  const s = step(trace({source: "ha1", destination: "ha2"}), "impose");
  assert.equal(field(s, "lsp", "S"), "0");
  assert.equal(field(s, "vpn", "S"), "1");
});

test("an address in another VRF's range is routed by the source VRF: A1 → B2 reaches A2", () => {
  const run = trace({source: "ha1", destination: "hb2"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.host, "A2");
  assert.equal(run.deliverText, "Delivered to A2 in CUST-A (not B2)");
});

test("two PEs on one link: the ingress is the penultimate hop and pushes only the VPN label", () => {
  const cfg = clone();
  cfg.links.push({a: "pe1", b: "pe2", metric: 5});
  const run = traceOn(cfg, {source: "ha1", destination: "ha2"});
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "vpn-label@pe2", "deliver@pe2"]);
  assert.deepEqual(labels(step(run, "impose")), ["24006"]);
  assert.equal(step(run, "vpn-label").hop, true);
  assert.match(step(run, "impose").check.why, /labels imposed \{ImplNull 24006\}/);
  const exp = traceOn(cfg, {source: "ha1", destination: "ha2", explicitNull: true});
  assert.deepEqual(labels(step(exp, "impose")), ["0", "24006"]);
});

test("a local site never gets a label", () => {
  const cfg = clone();
  cfg.sites.push({id: "a4", name: "CUST-A site 4", vrf: "a-pe1", interface: "Gi0/0/0/4", prefix: "172.16.4.0/24"});
  cfg.hosts.push({id: "ha4", name: "A4", site: "a4", ip: "172.16.4.10"});
  const run = traceOn(cfg, {source: "ha1", destination: "ha4"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "deliver@pe1"]);
  assert.equal(run.local, true);
});

test("equal-cost paths: the first predecessor found is drawn and ECMP is named", () => {
  const cfg = clone();
  cfg.links.find((l) => l.a === "pe1" && l.b === "p2").metric = 20;
  const run = traceOn(cfg, {source: "ha1", destination: "ha2"});
  assert.equal(fact(step(run, "resolve"), "IGP path"), "PE1 → P2 → PE2 · metric 30", "P2 is reached from PE1 first (distance order)");
  assert.match(step(run, "resolve").detail, /load-share/);
});

test("with six PEs, every step is on an open node", () => {
  const cfg = clone();
  for (const n of [6, 7, 8]) {
    cfg.routers.push({id: "pe" + n, name: "PE" + n, role: "PE", loopback: "10.0.1." + n, sidIndex: 10 + n, ldp: true});
    cfg.links.push({a: "pe" + n, b: "p1", metric: 10});
  }
  const run = traceOn(cfg, {source: "ha1", destination: "ha2"});
  assert.equal(run.outcome, "deliver");
  assert.ok(run.steps.every((s) => run.nodes[s.at].pipeline && !run.nodes[s.at].compact));
  assert.ok(run.nodes.pe6.compact);
});

test("the ingress PE down stops the walk on it", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "pe1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "stop@pe1"]);
});

test("the same RD for one VRF on several PEs validates and still traces", () => {
  const cfg = clone();
  for (const v of cfg.vrfs.filter((x) => x.name === "CUST-A")) v.rd = "65000:100";
  const run = traceOn(cfg, {source: "ha1", destination: "ha2"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "RD"), "65000:100");
  assert.equal(run.host, "A2");
});
