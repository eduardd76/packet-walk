"use strict";
// Juniper SRX dialect of the Firewall pack: configuration, NAT and policy lookups, and the golden traces (each a row of the README's Juniper SRX table).
const test = require("node:test");
const assert = require("node:assert/strict");
const FirewallConfig = require("./config.js");
const SrxLab = require("./srx.js");

const demo = FirewallConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => SrxLab.trace(cfg, SrxLab.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const ip = (s) => Object.fromEntries(s.packet.find((l) => l.id === "ip").fields);
const FIRST = ["ingress", "session", "screen", "static-nat", "dnat", "route", "zone", "policy", "reverse-static", "snat", "setup", "egress", "deliver"];
const FAST = ["ingress", "session", "screen", "nat", "egress", "deliver"];
const TO_POLICY = FIRST.slice(0, 8);
const rejects = (mutate, re) => { const cfg = clone(); mutate(cfg.srx, cfg); assert.throws(() => SrxLab.validate(cfg), re); };

// ---- Configuration ----
test("the sample's srx section validates, and a lab without it still validates for the other vendors", () => {
  const index = SrxLab.validate(demo);
  assert.equal(index.zoneOf("outside"), "untrust");
  assert.equal(index.srxIfs.get("dmz"), "ge-0/0/2.0");
  const cfg = clone(); delete cfg.srx;
  assert.doesNotThrow(() => FirewallConfig.validate(cfg));
  assert.throws(() => SrxLab.validate(cfg), /needs an srx section/);
});

test("srx validation rejects broken references", () => {
  rejects((S) => { S.zones[0].interfaces.push("lan9"); }, /interface lan9 does not exist/);
  rejects((S) => { S.zones[1].interfaces.push("inside"); }, /interface inside is in two zones/);
  rejects((S) => { S.zones[0].screen = "nope"; }, /screen nope does not exist/);
  rejects((S) => { S.nat.destination[0].to = {zone: "dmz"}; }, /srx\.nat\.destination rule-set from-untrust: a destination rule-set has from only\./);
  rejects((S) => { S.nat.static[0].to = {zone: "dmz"}; }, /a static rule-set has from only/);
  rejects((S) => { S.nat.source[0].from = {zone: "nowhere"}; }, /zone nowhere does not exist/);
  rejects((S) => { S.addresses[1].value = "172.16.1.300"; }, /srx\.addresses WEB1/);
  rejects((S) => { S.policies[1].destination = ["WEB2"]; }, /inbound-web1: destination names address-book entries/);
  rejects((S) => { S.policies[0].application = ["junos-telnetx"]; }, /names applications that exist/);
  rejects((S) => { S.nat.proxyArp[0].address = "198.51.100.10/32"; }, /must be inside the subnet of outside/);
  rejects((S) => { S.nat.destination[0].rules[0].then.pool = "none"; }, /then pool names a pool/);
  rejects((S) => { S.interfaces.inside = "eth0"; }, /logical interface/);
  rejects((S) => { S.nat.source.push({id: "again", from: {zone: "trust"}, to: {zone: "untrust"}, rules: [{id: "again-out", match: {source: "0.0.0.0/0"}, then: "interface"}]}); },
    /srx\.nat\.source rule-sets trust-to-untrust and again have the same from and to context/);
});

// ---- Lookups ----
test("natLookup: an interface-scoped rule-set beats a zone one, and rules are checked in order", () => {
  const cfg = clone();
  cfg.srx.nat.source.push({id: "if-out", from: {interface: "inside"}, to: {interface: "outside"}, rules: [{id: "if-rule", match: {source: "0.0.0.0/0"}, then: "interface"}]});
  const index = SrxLab.validate(cfg);
  const ctx = {fromIf: "inside", fromZone: "trust", toIf: "outside", toZone: "untrust", src: "10.1.1.10", dport: 443};
  assert.equal(SrxLab.natLookup("source", index, {...ctx, dst: "198.51.100.20"}).ruleSet.id, "if-out", "interface/interface before zone/zone");
  const base = SrxLab.validate(demo);
  assert.equal(SrxLab.natLookup("source", base, {...ctx, dst: "192.168.50.10"}).rule.id, "vpn-no-nat", "the first rule in order");
  assert.equal(SrxLab.natLookup("source", base, {...ctx, dst: "198.51.100.20"}).rule.id, "trust-out");
  assert.equal(SrxLab.natLookup("destination", base, {fromIf: "outside", fromZone: "untrust", dst: "203.0.113.10", dport: 443}).rule.id, "web1-dnat");
  assert.equal(SrxLab.natLookup("destination", base, {fromIf: "inside", fromZone: "trust", dst: "203.0.113.10", dport: 443}), null, "from zone untrust only");
  assert.equal(SrxLab.natLookup("reverse-static", base, {toIf: "outside", toZone: "untrust", src: "172.16.1.10"}).rule.id, "web1");
});

test("policyLookup: zone-pair before global before the default policy; intra-zone has no implicit permit", () => {
  const index = SrxLab.validate(demo);
  assert.equal(SrxLab.policyLookup(index, "untrust", "dmz", "198.51.100.20", "172.16.1.10", "TCP", 443).policy.name, "inbound-web1");
  const g = SrxLab.policyLookup(index, "trust", "dmz", "10.1.1.10", "172.16.1.10", "TCP", 22);
  assert.equal(g.scope, "global"); assert.equal(g.policy.name, "admin-ssh-to-dmz");
  const d = SrxLab.policyLookup(index, "trust", "trust", "10.1.1.10", "10.1.1.20", "TCP", 443);
  assert.deepEqual([d.scope, d.permits], ["default", false]);
  const cfg = clone(); cfg.srx.policies.push({from: "trust", to: "dmz", name: "deny-ssh", source: ["any"], destination: ["any"], application: ["junos-ssh"], then: "deny"});
  const z = SrxLab.policyLookup(SrxLab.validate(cfg), "trust", "dmz", "10.1.1.10", "172.16.1.10", "TCP", 22);
  assert.deepEqual([z.scope, z.policy.name, z.permits], ["zone", "deny-ssh", false], "a zone-pair deny wins over the global permit");
});

// ---- First path ----
test("PC-1 → Internet: the 13 first-path blocks, policy on the original source, interface source NAT after it", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), FIRST);
  assert.equal(fact(step(run, "policy"), "Policy"), "trust-to-internet");
  for (const id of ["ingress", "dnat", "route", "zone", "policy", "reverse-static"]) assert.equal(ip(step(run, id)).src, "10.1.1.10", id + " sees the original source");
  assert.deepEqual(ip(step(run, "snat")), {src: "203.0.113.1", dst: "198.51.100.20"}, "the egress interface address from snat on");
  assert.ok(step(run, "snat").packet.find((l) => l.id === "l4").approx.includes("ports"), "the NAT port is illustrative");
  assert.equal(fact(step(run, "snat"), "Rule"), "trust-to-untrust / trust-out");
  assert.equal(fact(step(run, "zone"), "To-zone"), "untrust");
  assert.equal(step(run, "egress").packet[0].fields[0][1], "50:00:00:01:00:00", "Junos MACs in colon form");
  assert.match(step(run, "egress").check.why, /^\S+ 203\.0\.113\.254 ge-0\/0\/0\.0/);
  assert.match(step(run, "setup").check.why, /Timeout: 20,/, "the first packet gets the TCP initial timeout");
  assert.match(step(run, "ingress").check.cmd, /^set security flow traceoptions file flow-trace · set security flow traceoptions flag basic-datapath · set security flow traceoptions packet-filter F1 source-prefix 10\.1\.1\.10\/32 destination-prefix 198\.51\.100\.20\/32/);
  assert.match(step(run, "ingress").check.cmd, /show log flow-trace$/);
  assert.match(step(run, "route").check.cmd, /^show route 198\.51\.100\.20 table inet\.0$/);
  assert.match(step(run, "setup").check.why, /In: 10\.1\.1\.10\/51000 --> 198\.51\.100\.20\/443;tcp.*Out: 198\.51\.100\.20\/443 --> 203\.0\.113\.1\/\d+;tcp/);
  for (const s of run.steps) assert.equal(s.check.on, "SRX-1");
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2], "legs split at reverse-static");
});

test("ge-0/0/0.0 down: no route, dropped at the route lookup", () => {
  const run = trace({source: "pc1", destination: "inet1", unavailableSpine: "outside"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), FIRST.slice(0, 6));
  assert.ok(step(run, "route").drop);
});

test("Internet → 203.0.113.10:443: destination NAT before the route, to-zone dmz from the translated address, policy on the real address", () => {
  const run = trace({source: "inet1", destination: "web1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), FIRST);
  assert.deepEqual(ip(step(run, "ingress")), {src: "198.51.100.20", dst: "203.0.113.10"});
  assert.deepEqual(ip(step(run, "dnat")), {src: "198.51.100.20", dst: "172.16.1.10"});
  assert.equal(fact(step(run, "dnat"), "Rule"), "from-untrust / web1-dnat");
  assert.equal(fact(step(run, "route"), "Egress"), "ge-0/0/2.0");
  assert.equal(fact(step(run, "zone"), "To-zone"), "dmz");
  assert.equal(fact(step(run, "policy"), "Policy"), "inbound-web1");
  assert.equal(fact(step(run, "policy"), "Destination"), "172.16.1.10 (translated)");
  assert.equal(step(run, "policy").check.cmd, "show security match-policies from-zone untrust to-zone dmz source-ip 198.51.100.20 destination-ip 172.16.1.10 source-port 51000 destination-port 443 protocol tcp");
  assert.match(step(run, "zone").check.why, /policy search from zone untrust-> zone dmz/);
  assert.equal(fact(step(run, "snat"), "Rule"), "None");
});

test("Internet → Web-1 on port 80: default-policy deny-all", () => {
  const run = trace({source: "inet1", destination: "web1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), TO_POLICY);
  assert.equal(fact(step(run, "policy"), "Policy"), "default-policy (deny-all)");
  assert.ok(step(run, "policy").drop);
  assert.equal(run.stopText, "Denied by default-policy deny-all");
});

test("policy on the public address: default-policy, and the detail says to name the translated address", () => {
  const run = trace({source: "inet1", destination: "web1", publicIp: true});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Policy"), "default-policy (deny-all)");
  assert.match(step(run, "policy").detail, /inbound-web1 names WEB1-PUBLIC.*must name the translated \(real\) address/);
});

test("static NAT active, inbound: static NAT hits, destination NAT skipped", () => {
  const run = trace({source: "inet1", destination: "web1", staticEnabled: true});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "static-nat"), "Rule"), "web1-static / web1");
  assert.deepEqual(ip(step(run, "static-nat")), {src: "198.51.100.20", dst: "172.16.1.10"});
  assert.equal(fact(step(run, "dnat"), "Rule"), "Skipped: static NAT matched");
  assert.equal(fact(step(run, "policy"), "Policy"), "inbound-web1");
});

test("static NAT active, Web-1 → Internet: reverse static gives 203.0.113.10, source NAT skipped", () => {
  const run = trace({source: "web1", destination: "inet1", staticEnabled: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ip(step(run, "reverse-static")), {src: "203.0.113.10", dst: "198.51.100.20"});
  assert.equal(fact(step(run, "snat"), "Rule"), "Skipped: reverse static matched");
  assert.deepEqual(ip(step(run, "deliver")), {src: "203.0.113.10", dst: "198.51.100.20"});
});

test("Web-1 → Internet without static NAT: the dmz-to-untrust interface rule gives 203.0.113.1", () => {
  const run = trace({source: "web1", destination: "inet1"});
  assert.equal(fact(step(run, "reverse-static"), "Rule"), "None (web1-static inactive)");
  assert.equal(fact(step(run, "snat"), "Rule"), "dmz-to-untrust / dmz-out");
  assert.equal(ip(step(run, "deliver")).src, "203.0.113.1");
});

test("PC-1 → VPN partner: vpn-no-nat (source-nat off) comes first, the source is unchanged", () => {
  const run = trace({source: "pc1", destination: "vpn1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "snat"), "Rule"), "trust-to-untrust / vpn-no-nat");
  assert.equal(ip(step(run, "deliver")).src, "10.1.1.10");
});

test("policy order: global SSH permit, HTTPS to the default policy, dmz → trust to the default policy", () => {
  const ssh = trace({source: "pc1", destination: "web1", dstPort: 22});
  assert.equal(ssh.outcome, "deliver");
  assert.equal(fact(step(ssh, "policy"), "Policy"), "admin-ssh-to-dmz");
  assert.equal(fact(step(ssh, "policy"), "Scope"), "Global");
  assert.match(step(ssh, "policy").check.why, /From zones: trust · To zones: dmz/);
  const https = trace({source: "pc1", destination: "web1", dstPort: 443});
  assert.equal(https.outcome, "deny"); assert.equal(fact(step(https, "policy"), "Scope"), "Default policy");
  const back = trace({source: "web1", destination: "pc1", dstPort: 443});
  assert.equal(back.outcome, "deny"); assert.equal(fact(step(back, "policy"), "Policy"), "default-policy (deny-all)");
});

test("replies take the fast path: the Out wing reverses the translation, no policy", () => {
  const web = trace({source: "web1", destination: "inet1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(web.outcome, "deliver");
  assert.deepEqual(ids(web), FAST);
  assert.deepEqual(ip(step(web, "nat")), {src: "203.0.113.10", dst: "198.51.100.20"});
  assert.equal(fact(step(web, "session"), "Policy"), "Not checked (session)");
  const pc = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true});
  assert.deepEqual(ids(pc), FAST);
  assert.equal(ip(step(pc, "ingress")).dst, "203.0.113.1");
  assert.deepEqual(ip(step(pc, "nat")), {src: "198.51.100.20", dst: "10.1.1.10"});
  assert.deepEqual(pc.steps.map((s) => s.leg), [1, 1, 1, 2, 2, 2], "legs split at nat");
});

test("asymmetric, a permitted flow: NAT, route and policy run first, then first pak not syn at session creation", () => {
  const run = trace({source: "pc1", destination: "inet1", asymmetric: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), FIRST.slice(0, 11));
  assert.ok(!step(run, "session").drop, "the session miss does not drop by itself");
  assert.equal(fact(step(run, "policy"), "Policy"), "trust-to-internet");
  assert.ok(step(run, "setup").drop);
  assert.match(step(run, "setup").check.why, /first pak not syn/);
  assert.match(step(run, "setup").detail, /set security flow tcp-session no-syn-check/);
  assert.equal(run.stopText, "Dropped: first packet not SYN");
});

test("asymmetric return with no permitting policy: the default policy decides before any SYN check", () => {
  const run = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, asymmetric: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), TO_POLICY);
  assert.equal(fact(step(run, "policy"), "Policy"), "default-policy (deny-all)");
});

// ---- Screens, proxy-ARP, traffic to the SRX ----
test("spoofed source on ge-0/0/0.0: the ip spoofing screen drops it; without the screen it reaches the policy", () => {
  const run = trace({source: "pc1", destination: "web1", spoof: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "screen"]);
  assert.ok(step(run, "screen").drop);
  assert.equal(fact(step(run, "ingress"), "Interface"), "ge-0/0/0.0");
  assert.equal(step(run, "screen").check.cmd, "show security screen statistics zone untrust");
  assert.match(step(run, "screen").detail, /no reverse path check unless rpf-check or the ip spoofing screen is configured/);
  const cfg = clone(); delete cfg.srx.zones[2].screen;
  const open = traceOn(cfg, {source: "pc1", destination: "web1", spoof: true});
  assert.ok(ids(open).includes("policy"), "no screen, no reverse path check");
});

test("proxy-ARP removed: the inbound packet never arrives; interface source NAT is unaffected", () => {
  const run = trace({source: "inet1", destination: "web1", noProxyArp: true});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "stop"]);
  assert.equal(step(run, "stop").check.cmd, "show security nat proxy-arp");
  assert.match(step(run, "ingress").detail, /upstream router .*ARP request for 203\.0\.113\.10/);
  assert.equal(trace({source: "pc1", destination: "inet1", noProxyArp: true}).outcome, "deliver");
});

test("traffic to the SRX itself is explained (host-inbound-traffic), not walked", () => {
  const run = trace({source: "inet1", destination: "ext", externalIp: "203.0.113.1", protocol: "ICMP"});
  assert.equal(run.outcome, "unsupported");
  assert.equal(step(run, "stop").check.cmd, "show configuration security zones security-zone untrust host-inbound-traffic");
  assert.match(step(run, "stop").check.why, /system-services \{ ping; \}/);
  assert.match(step(run, "stop").detail, /host-inbound-traffic/);
  assert.equal(run.nodes.app.label, "SRX-1 · Routing Engine");
});
