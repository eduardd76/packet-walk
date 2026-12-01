"use strict";
// Golden traces for the Fortinet SD-WAN pack. Each test is a row of the README's Fortinet SD-WAN table.
const test = require("node:test");
const assert = require("node:assert/strict");
const Config = require("./config.js");
const Lab = require("./model.js");
const Packs = require("./packs.js");

const demo = Config.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => Lab.trace(cfg, Config.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const preset = (useCase, id) => { const p = Packs.packs.find((u) => u.id === useCase).presets.find((x) => x.id === id); return Lab.trace(demo, Config.validate(demo), Packs.resolveFlow(p, demo)); };

test("VoIP: rule 1 (best quality, latency) picks port1 MPLS, the lowest latency", () => {
  const run = preset("rules", "voip");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "rule", "member", "policy", "encap", "transit", "decap", "deliver"]);
  assert.equal(fact(step(run, "rule"), "Rule"), "1 VoIP");
  assert.equal(fact(step(run, "member"), "Strategy"), "Best quality (latency)");
  assert.equal(fact(step(run, "member"), "Chosen"), "H1_MPLS (over port1, MPLS)");
  assert.equal(run.spine, "mpls");
  assert.equal(step(run, "deliver").at, "hub1");
  assert.match(step(run, "member").title, /^H1_MPLS \(over port1, MPLS\) is chosen/);
  assert.equal(fact(step(run, "policy"), "Policy"), "1 LAN-to-Overlay");
  assert.equal(fact(step(run, "policy"), "srcintf → dstintf"), "port5 → overlay");
  assert.match(step(run, "member").detail, /link-cost-threshold \(default 10 %\)/);
  assert.match(step(run, "ingress").check.cmd, /diagnose debug enable/);
  assert.match(step(run, "ingress").check.why, /received a packet\(proto=17, .*\) from port5\./);
});

test("CRM: rule 2 (lowest cost SLA) picks port2 Internet, cost 1 and in SLA", () => {
  const run = preset("rules", "crm");
  assert.equal(fact(step(run, "rule"), "Rule"), "2 CRM");
  assert.equal(fact(step(run, "member"), "Chosen"), "H1_INET (over port2, Internet)");
  assert.match(fact(step(run, "member"), "H1_INET"), /in SLA/);
  assert.equal(run.spine, "inet");
  const outer = step(run, "encap").packet.find((l) => l.id === "outer-ip");
  assert.deepEqual(outer.fields, [["src", "198.51.100.1"], ["dst", "203.0.113.100"]]);
  assert.ok(step(run, "encap").packet.find((l) => l.id === "esp").enc);
});

test("CRM with Internet out of SLA: MPLS is the only member in SLA", () => {
  const run = preset("sla", "inet-fail");
  assert.equal(run.outcome, "deliver");
  assert.match(fact(step(run, "member"), "H1_INET"), /out of SLA/);
  assert.equal(fact(step(run, "member"), "Chosen"), "H1_MPLS (over port1, MPLS)");
  assert.equal(run.spine, "mpls");
});

test("the measured values in the config decide the SLA (a learner can break a member)", () => {
  const cfg = clone();
  cfg.members.find((m) => m.id === "br1-p2").measured.loss = 5;
  const run = traceOn(cfg, {source: "pc1", destination: "crm1"});
  assert.equal(fact(step(run, "member"), "Chosen"), "H1_MPLS (over port1, MPLS)");
});

test("CRM with Internet down: the dead member leaves the candidates", () => {
  const run = preset("sla", "inet-down");
  assert.equal(fact(step(run, "member"), "Chosen"), "H1_MPLS (over port1, MPLS)");
  assert.match(fact(step(run, "member"), "H1_INET"), /dead/);
  assert.ok(run.links.some(([a, b, s]) => a === "br1" && b === "inet" && s?.kind === "down"));
});

test("both members dead: the rule is skipped, no route is left", () => {
  const cfg = clone();
  cfg.members = cfg.members.filter((m) => m.id !== "br1-p1");
  const run = traceOn(cfg, {source: "pc1", destination: "crm1", unavailableSpine: "br1-p2"});
  assert.equal(run.outcome, "unreachable");
  assert.match(fact(step(run, "rule"), "Skipped"), /2 CRM/);
  assert.equal(run.steps.at(-1).id, "stop");
});

test("Office365: rule 3 (manual) sends it out port2 with source NAT", () => {
  const run = preset("rules", "o365");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "rule", "member", "policy", "nat", "transit", "deliver"]);
  assert.equal(fact(step(run, "member"), "Strategy"), "Manual");
  assert.equal(fact(step(run, "member"), "Chosen"), "port2 (underlay, Internet)");
  assert.equal(fact(step(run, "policy"), "Policy"), "2 LAN-to-Internet");
  assert.equal(fact(step(run, "nat"), "Policy"), "2 LAN-to-Internet");
  assert.equal(step(run, "transit").check.cmd, "diagnose sniffer packet port2 'host 52.96.1.10' 4");
  assert.equal(step(run, "transit").check.why, "packets leave port2 from 198.51.100.1 to 52.96.1.10");
  assert.equal(step(run, "nat").packet.find((l) => l.id === "ip").fields[0][1], "198.51.100.1");
  assert.equal(run.spine, "inet");
});

test("SSH matches no rule: the implicit rule follows the routing table (ECMP)", () => {
  const run = preset("rules", "implicit");
  assert.equal(fact(step(run, "rule"), "Rule"), "implicit");
  assert.match(fact(step(run, "member"), "Strategy"), /routing table/);
  assert.match(step(run, "rule").detail, /shown as sd-wan in the GUI/);
  assert.match(step(run, "member").detail, /tie-break/);
  assert.equal(fact(step(run, "member"), "Chosen"), "H1_MPLS (over port1, MPLS)");
});

test("the firewall policy decides after the SD-WAN choice", () => {
  const cfg = clone();
  cfg.policies.unshift({id: 5, name: "block-telnet", srcintf: "port5", dstintf: "overlay", protocol: "TCP", dstPort: 23, action: "deny"});
  const run = traceOn(cfg, {source: "pc1", destination: "crm1", dstPort: 23});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
  assert.equal(fact(step(run, "policy"), "Policy"), "5 block-telnet");
});

test("ADVPN: the first packet to Branch-2 goes through the hub", () => {
  const run = preset("advpn", "via-hub");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "rule", "member", "policy", "encap", "transit", "hub", "transit-2", "decap", "deliver"]);
  assert.equal(step(run, "hub").at, "hub1");
  assert.equal(step(run, "deliver").at, "br2");
  assert.ok(step(run, "transit-2").via);
  assert.match(step(run, "hub").detail, /learned by BGP from Branch-2 over the overlay/);
});

test("ADVPN shortcut: Branch-1 → Branch-2 directly", () => {
  const run = preset("advpn", "shortcut");
  assert.deepEqual(ids(run), ["ingress", "rule", "member", "policy", "encap", "transit", "decap", "deliver"]);
  const outer = step(run, "encap").packet.find((l) => l.id === "outer-ip");
  assert.deepEqual(outer.fields, [["src", "172.16.1.1"], ["dst", "172.16.2.1"]]);
  assert.ok(run.steps.every((s) => s.at !== "hub1"));
  assert.match(step(run, "encap").detail, /keeps Branch-2's overlay address as next hop \(the hub reflects it unchanged\); with the shortcut up, that next hop resolves through H1_MPLS_0 instead of the hub/);
});

test("every verify placeholder resolves and every preset is available on the demo", () => {
  for (const u of Packs.packs) {
    for (const cmd of u.verify) assert.ok(!Packs.resolve(cmd, demo).includes("{"), cmd);
    for (const p of u.presets) assert.ok(Packs.available(p, demo), p.id);
    for (const {type, id} of Packs.entitiesFor(u, demo)) assert.ok(Packs.find(demo, type, id), type + "/" + id);
  }
});

test("every step names a FortiOS command", () => {
  for (const u of Packs.packs) for (const p of u.presets) {
    const run = Lab.trace(demo, Config.validate(demo), Packs.resolveFlow(p, demo));
    for (const s of run.steps) assert.ok(s.check?.cmd && s.check.on, u.id + "/" + p.id + "/" + s.id);
  }
});

test("rejects broken configs with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => Config.validate(cfg), re); };
  assert.ok(Config.validate(demo));
  broken((c) => { c.members[1].interface = "port1"; }, /interface/);
  broken((c) => { c.members[0].cost = -1; }, /cost/);
  broken((c) => { c.lans[1].prefix = "10.10.1.0/25"; }, /overlap/);
  broken((c) => { c.endpoints[0].ip = "10.9.9.9"; }, /inside/);
  broken((c) => { c.rules[0].mode = "fastest"; }, /mode/);
  broken((c) => { c.rules[0].members = ["port9"]; }, /member/);
  broken((c) => { c.healthChecks[0].members = ["port1"]; }, /overlay/);
  broken((c) => { c.policies[0].dstintf = "virtual-wan-link"; }, /zone/);
  broken((c) => { c.rules[1].healthCheck = "nope"; }, /health/);
  broken((c) => { c.healthChecks[0].thresholds.latency = "x"; }, /threshold/);
  broken((c) => { c.members[0].measured.loss = 101; }, /measured/);
});
