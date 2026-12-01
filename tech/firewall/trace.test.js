"use strict";
// Golden traces for the Firewall pack (Cisco ASA 9.x order of operations). Each test is a row of the README's Firewall table.
const test = require("node:test");
const assert = require("node:assert/strict");
const FirewallConfig = require("./config.js");
const FirewallLab = require("./model.js");
const FirewallPacks = require("./packs.js");

const demo = FirewallConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => FirewallLab.trace(cfg, FirewallConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const ip = (s) => Object.fromEntries(s.packet.find((l) => l.id === "ip").fields);
const ports = (s) => s.packet.find((l) => l.id === "l4").fields.find(([k]) => k === "ports")[1];
// 9.x packet-tracer: ACCESS-LIST → NAT (source) → INSPECT, or ACCESS-LIST → INSPECT → NAT rpf-check when only the destination is translated.
const SLOW = ["ingress", "conn", "un-nat", "route", "policy", "nat", "inspect", "flow", "egress", "deliver"];
const RPF = ["ingress", "conn", "un-nat", "route", "policy", "inspect", "nat", "flow", "egress", "deliver"];

// ---- NAT ----
test("inside → Internet: route lookup picks outside, implicit permit 100 → 0, Section 2 dynamic PAT to the interface", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), SLOW, "ASA 9.x order of operations");
  assert.equal(fact(step(run, "un-nat"), "Rule"), "None");
  assert.equal(fact(step(run, "route"), "Decided by"), "Routing table");
  assert.equal(fact(step(run, "route"), "Egress"), "outside (level 0)");
  assert.equal(fact(step(run, "policy"), "Result"), "Implicit permit");
  assert.equal(fact(step(run, "nat"), "Rule"), "Section 2 (auto NAT) line 2");
  assert.deepEqual(ip(step(run, "policy")), {src: "10.1.1.10", dst: "198.51.100.20"}, "the ACL phase sees the real source");
  assert.deepEqual(ip(step(run, "nat")), {src: "203.0.113.1", dst: "198.51.100.20"}, "PAT to the outside interface address");
  assert.ok(step(run, "nat").packet.find((l) => l.id === "l4").approx.includes("ports"), "the PAT port is illustrative");
  assert.equal(step(run, "egress").packet[0].fields[0][1], "5000.0001.0000", "Ethernet rewritten with the outside MAC");
  assert.equal(step(run, "ingress").check.cmd, "packet-tracer input inside tcp 10.1.1.10 51000 198.51.100.20 443 detailed");
  assert.equal(step(run, "ingress").check.on, "ASA-1");
});

test("Internet → Web-1's public address: un-NAT to the real address, NAT divert to dmz, ACL on the real address", () => {
  const run = trace({source: "inet1", destination: "web1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), RPF, "only the rpf-check: NAT after inspection");
  assert.equal(step(run, "nat").title, "NAT rpf-check");
  assert.equal(step(run, "nat").check.cmd, "show nat detail");
  assert.deepEqual(ip(step(run, "ingress")), {src: "198.51.100.20", dst: "203.0.113.10"}, "the client uses the mapped address");
  assert.deepEqual(ip(step(run, "un-nat")), {src: "198.51.100.20", dst: "172.16.1.10"}, "un-NAT before routing");
  assert.equal(fact(step(run, "un-nat"), "Egress"), "NAT divert → dmz");
  assert.equal(fact(step(run, "route"), "Decided by"), "NAT divert");
  assert.match(step(run, "route").detail, /would send 203\.0\.113\.10 to outside/);
  assert.equal(fact(step(run, "policy"), "Checked against"), "Real addresses 198.51.100.20 → 172.16.1.10");
  assert.match(fact(step(run, "policy"), "Match"), /^line 1: permit tcp any object obj-web1 eq https/);
  assert.equal(fact(step(run, "nat"), "Rule"), "None", "the source is not translated");
  assert.match(step(run, "nat").check.why, /rpf-check/);
  assert.match(step(run, "un-nat").check.why, /NAT divert to egress interface dmz · Untranslate 203\.0\.113\.10\/443 to 172\.16\.1\.10\/443/);
  assert.equal(run.nodes.web.shape, "cloud");
  assert.equal(run.nodes.web.port, "outside · 203.0.113.1 · level 0");
  assert.equal(run.nodes.app.port, "dmz · 172.16.1.1 · level 50");
});

test("Internet → Web-1 on port 80: diverted to dmz, then outside_in's implicit deny", () => {
  const run = trace({source: "inet1", destination: "web1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "conn", "un-nat", "route", "policy"]);
  assert.equal(step(run, "policy").drop, true);
  assert.equal(fact(step(run, "policy"), "Match"), "No entry → implicit deny");
  assert.match(step(run, "policy").check.why, /Implicit Rule.*acl-drop/);
});

test("PC-1 → Web-1: no NAT rule, so the routing table chooses dmz", () => {
  const run = trace({source: "pc1", destination: "web1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "route"), "Decided by"), "Routing table");
  assert.equal(fact(step(run, "route"), "Egress"), "dmz (level 50)");
  assert.equal(fact(step(run, "nat"), "Rule"), "None", "(inside,outside) PAT does not apply toward dmz");
  assert.deepEqual(ip(step(run, "deliver")), {src: "10.1.1.10", dst: "172.16.1.10"});
});

test("VPN exemption: Section 1 twice NAT identity beats Section 2 PAT; route-lookup decides the egress", () => {
  const run = trace({source: "pc1", destination: "vpn1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "un-nat"), "Rule"), "Section 1 (manual NAT) line 1");
  assert.equal(fact(step(run, "un-nat"), "Egress"), "Route lookup (route-lookup)");
  assert.equal(fact(step(run, "route"), "Decided by"), "Routing table");
  assert.equal(fact(step(run, "nat"), "Rule"), "Section 1 (manual NAT) line 1");
  assert.equal(fact(step(run, "nat"), "Not reached"), "Section 2 (auto NAT) line 2", "the PAT rule also matches but comes later");
  assert.deepEqual(ip(step(run, "deliver")), {src: "10.1.1.10", dst: "192.168.50.10"}, "identity: the real source leaves");
  assert.equal(step(run, "nat").badge.text, "identity NAT");
  assert.deepEqual(ids(run), SLOW, "identity NAT is a source translation: NAT before inspection");
  assert.match(step(run, "nat").check.why, /flags sIT idle .* and NAT from outside:192\.168\.50\.0\/24 to inside:192\.168\.50\.0\/24 flags sIT/);
});

test("Section 2 orders static before dynamic, then the longest prefix", () => {
  const cfg = clone();
  cfg.objects.push({id: "PC1", type: "host", value: "10.1.1.10"}, {id: "PC1-PUBLIC", type: "host", value: "203.0.113.11"});
  // Listed after the subnet PAT, but static and /32: the ASA puts it first.
  cfg.nat.push({id: "pc1-static", section: 2, object: "PC1", realIf: "inside", mappedIf: "outside", type: "static", mapped: "PC1-PUBLIC"});
  const table = FirewallLab.natTable(cfg);
  assert.deepEqual(table.map((r) => r.id), ["vpn-exempt", "pc1-static", "web-static", "inside-pat"]);
  const run = traceOn(cfg, {source: "pc1", destination: "inet1"});
  assert.deepEqual(ip(step(run, "deliver")), {src: "203.0.113.11", dst: "198.51.100.20"});
  assert.equal(fact(step(run, "nat"), "Rule"), "Section 2 (auto NAT) line 1");
});

test("outside down: no route to the Internet, dropped at the route lookup", () => {
  const run = trace({source: "pc1", destination: "inet1", unavailableSpine: "outside"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "conn", "un-nat", "route"]);
  assert.equal(step(run, "route").drop, true);
  assert.equal(fact(step(run, "route"), "Route"), "None (outside down)");
  assert.match(step(run, "route").check.why, /no-route/);
});

test("NAT divert to a down interface drops the packet", () => {
  const run = trace({source: "inet1", destination: "web1", unavailableSpine: "dmz"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.steps.at(-1).id, "route");
  assert.match(run.steps.at(-1).detail, /NAT divert pointed at it/);
});

// ---- Access control ----
test("the mistaken ACL on the mapped address never matches: implicit deny after un-NAT", () => {
  const run = trace({source: "inet1", destination: "web1", mistakenAcl: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "conn", "un-nat", "route", "policy"]);
  assert.equal(fact(step(run, "policy"), "access-group"), "outside_in_mapped in interface outside (the mistaken ACL)");
  assert.equal(fact(step(run, "policy"), "Checked against"), "Real addresses 198.51.100.20 → 172.16.1.10");
  assert.match(step(run, "policy").detail, /names 203\.0\.113\.10, the mapped address/);
  assert.equal(step(run, "policy").badge.text, "✕ implicit deny (outside_in_mapped)");
  assert.deepEqual(ip(step(run, "policy")), {src: "198.51.100.20", dst: "172.16.1.10"});
});

test("security levels without an ACL: 100 → 50 permitted, 50 → 100 denied, equal levels denied by default", () => {
  assert.equal(fact(step(trace({source: "pc1", destination: "web1"}), "policy"), "Result"), "Implicit permit");
  const deny = trace({source: "web1", destination: "pc1"});
  assert.equal(deny.outcome, "deny");
  assert.equal(fact(step(deny, "policy"), "Result"), "Implicit deny");
  const cfg = clone();
  cfg.interfaces[1].level = 100;
  assert.equal(traceOn(cfg, {source: "web1", destination: "pc1"}).outcome, "deny", "same-security-traffic is not permitted by default");
  cfg.sameSecurityPermit = true;
  assert.equal(traceOn(cfg, {source: "web1", destination: "pc1"}).outcome, "deliver");
});

test("once an ACL is applied, security levels no longer matter on that interface", () => {
  const cfg = clone();
  cfg.accessLists.push({id: "inside_in", entries: [{action: "permit", protocol: "tcp", src: "any", dst: "any", port: 80}]});
  cfg.accessGroups.push({acl: "inside_in", interface: "inside"});
  const run = traceOn(cfg, {source: "pc1", destination: "inet1"});
  assert.equal(run.outcome, "deny", "100 → 0 is no longer implicitly permitted");
  assert.equal(fact(step(run, "policy"), "Match"), "No entry → implicit deny");
});

test("equal security levels need same-security-traffic permit even with an ACL permit", () => {
  const cfg = clone();
  cfg.interfaces[1].level = 0;
  cfg.accessGroups[0].interface = "outside";
  const run = traceOn(cfg, {source: "inet1", destination: "web1"});
  assert.equal(run.outcome, "deny", "outside_in permits it, but 0 → 0 is same-security");
  assert.equal(fact(step(run, "policy"), "Result"), "Implicit deny");
  cfg.sameSecurityPermit = true;
  assert.equal(traceOn(cfg, {source: "inet1", destination: "web1"}).outcome, "deliver");
});

test("show conn flags: B when the first SYN came from the lower-security side", () => {
  assert.match(step(trace({source: "web1", destination: "inet1", srcPort: 443, dstPort: 51000, reply: true}), "conn").check.why, /flags UIOB\b/);
  assert.match(step(trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true}), "conn").check.why, /flags UIO\b/);
});

test("inspection: TCP/443 has no engine in the default global_policy", () => {
  const s = step(trace({source: "pc1", destination: "inet1"}), "inspect");
  assert.doesNotMatch(s.check.why, /np-inspect/);
  assert.match(s.check.why, /no inspection engine for TCP\/443 \(class-default\)/);
  assert.equal(s.check.approx, true);
});

// ---- State ----
test("Web-1's reply hits the connection: fast path, no ACL, the static xlate reversed", () => {
  const run = trace({source: "web1", destination: "inet1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "conn", "nat", "egress", "deliver"]);
  assert.equal(fact(step(run, "conn"), "ACL"), "Not checked (state)");
  assert.deepEqual(ip(step(run, "nat")), {src: "203.0.113.10", dst: "198.51.100.20"});
  assert.match(step(run, "nat").check.why, /NAT from dmz:172\.16\.1\.10 to outside:203\.0\.113\.10 flags s/);
});

test("the Internet's reply to PC-1 is un-NATed by the PAT xlate", () => {
  const run = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ip(step(run, "ingress")), {src: "198.51.100.20", dst: "203.0.113.1"}, "the reply goes to the PAT address");
  assert.deepEqual(ip(step(run, "nat")), {src: "198.51.100.20", dst: "10.1.1.10"});
  assert.equal(ports(step(run, "nat")), "443 → 51000");
  assert.match(step(run, "conn").check.why, /TCP outside 198\.51\.100\.20:443 inside 10\.1\.1\.10:51000/);
});

test("asymmetric return: no connection and not a SYN, dropped before NAT and the ACL", () => {
  const run = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, asymmetric: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "conn", "stop"]);
  assert.equal(step(run, "stop").drop, true);
  assert.equal(fact(step(run, "stop"), "Drop reason"), "tcp-not-syn");
  assert.match(step(run, "stop").check.why, /First TCP packet not SYN/);
  assert.equal(run.stopText, "Dropped: TCP packet without SYN");
});

test("a reply whose forward direction is denied finds no connection either", () => {
  const run = trace({source: "pc1", destination: "web1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(run.outcome, "deny", "dmz → inside was never permitted, so there is no connection");
  assert.equal(run.steps.at(-1).id, "stop");
});

test("a UDP reply without a connection is simply a new flow (no SYN rule)", () => {
  const run = trace({source: "inet1", destination: "pc1", protocol: "UDP", srcPort: 53, dstPort: 51000, asymmetric: true});
  assert.notEqual(run.steps.at(-1).id, "stop");
  assert.equal(step(run, "policy").drop, true, "outside_in has no entry for it: implicit deny");
});

// ---- Every preset ----
test("every preset step has a command on ASA-1, and the first is the preset's packet-tracer", () => {
  const index = FirewallConfig.validate(demo);
  for (const pack of FirewallPacks.packs) for (const preset of pack.presets) {
    const run = FirewallLab.trace(demo, index, FirewallPacks.resolveFlow(preset, demo));
    for (const s of run.steps) assert.ok(s.check?.cmd && s.check.on === "ASA-1", pack.id + "/" + preset.id + "/" + s.id + " needs a command");
    assert.match(run.steps[0].check.cmd, /^packet-tracer input \w+ tcp /, pack.id + "/" + preset.id);
  }
});

test("every preset is available on the sample, and the README's outcomes hold", () => {
  const index = FirewallConfig.validate(demo);
  const expected = {pat: "deliver", "outside-down": "unreachable", static: "deliver", "static-80": "deny", divert: "deliver", routed: "deliver", vpn: "deliver",
    internet: "deliver", real: "deliver", mapped: "deny", "high-low": "deliver", "low-high": "deny", reply: "deliver", "pat-reply": "deliver", asymmetric: "deny"};
  for (const pack of FirewallPacks.packs) for (const preset of pack.presets) {
    assert.ok(FirewallPacks.available(preset, demo), preset.id);
    assert.equal(FirewallLab.trace(demo, index, FirewallPacks.resolveFlow(preset, demo)).outcome, expected[preset.id], preset.id);
  }
  const cfg = clone(); delete cfg.mistakenAcl;
  const mapped = FirewallPacks.packs.find((p) => p.id === "acl").presets.find((p) => p.id === "mapped");
  assert.equal(FirewallPacks.available(mapped, cfg), false);
  assert.match(FirewallPacks.unavailableReason(mapped, cfg), /mistakenAcl/);
});

test("the use-case kit resolves verify templates against the sample", () => {
  const all = FirewallPacks.packs.flatMap((p) => p.verify.map((v) => FirewallPacks.resolve(v, demo)));
  assert.ok(all.every((v) => !/\{[a-z]+\.[^}]+\}/i.test(v)), all.find((v) => /\{[a-z]+\.[^}]+\}/i.test(v)));
});
