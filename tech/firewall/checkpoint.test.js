"use strict";
// Check Point dialect of the Firewall pack: configuration, automatic NAT rules, policy layers and NAT lookups, and the golden
// traces (each a row of the README's Check Point table).
const test = require("node:test");
const assert = require("node:assert/strict");
const FirewallConfig = require("./config.js");
const CheckpointLab = require("./checkpoint.js");

const demo = FirewallConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => CheckpointLab.trace(cfg, CheckpointLab.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const ip = (s) => Object.fromEntries(s.packet.find((l) => l.id === "ip").fields);
const FIRST = ["ingress", "securexl", "antispoof", "conn", "policy", "policy-2", "nat", "dnat", "route", "outbound", "snat", "offload", "egress", "deliver"];
const FAST = ["ingress", "securexl", "nat", "egress", "deliver"];
const TEMPLATE = ["ingress", "securexl", "egress", "deliver"];
const rejects = (mutate, re) => { const cfg = clone(); mutate(cfg.checkpoint, cfg); assert.throws(() => CheckpointLab.validate(cfg), re); };

// ---- Configuration ----
test("the sample's checkpoint section validates, and a lab without it still validates for the other vendors", () => {
  const index = CheckpointLab.validate(demo);
  assert.equal(index.cpIfs.get("outside"), "eth0");
  assert.deepEqual(index.ordered, ["Network", "Egress-Control"]);
  assert.equal(index.topologyOf("inside").leadsTo, "specific");
  const cfg = clone(); delete cfg.checkpoint;
  assert.doesNotThrow(() => FirewallConfig.validate(cfg));
  assert.throws(() => CheckpointLab.validate(cfg), /needs a checkpoint section/);
});

test("checkpoint validation rejects broken references", () => {
  rejects((C) => { C.interfaces.lan9 = "eth9"; }, /checkpoint\.interfaces: interface lan9 does not exist/);
  rejects((C) => { C.topology.lan9 = {leadsTo: "external"}; }, /checkpoint\.topology: interface lan9 does not exist/);
  rejects((C) => { C.antiSpoofing.lan9 = "prevent"; }, /checkpoint\.antiSpoofing: interface lan9 does not exist/);
  rejects((C) => { C.interfaces.inside = "ge-0/0/1.0"; }, /Gaia name/);
  rejects((C) => { C.topology.inside = {leadsTo: "specific"}; }, /specific needs objects/);
  rejects((C) => { C.objects[2].value = "172.16.1.300"; }, /checkpoint\.objects Web-1: a host holds one address/);
  rejects((C) => { C.objects[5].nat = {method: "hide", behind: "gateway"}; }, /the gateway object has no automatic NAT/);
  rejects((C) => { C.layers[0].rules[1].destination = ["VPN-NETS"]; }, /checkpoint\.layers Network rule 2: destination names objects that exist/);
  rejects((C) => { C.layers[0].rules[4].service = ["gopher"]; }, /rule 5: service names services that exist/);
  rejects((C) => { C.layers[0].rules[2].action = {inline: "DMZ-Inlin"}; }, /checkpoint\.layers Network rule 3: inline layer DMZ-Inlin does not exist/);
  rejects((C) => { C.layers[0].rules[2].action = {inline: "Egress-Control"}; }, /inline layer Egress-Control does not exist/);
  rejects((C) => { C.layers[1].rules[0].action = {inline: "DMZ-Inline"}; }, /inline layer DMZ-Inline is already used by Network rule 3/);
  rejects((C) => { C.layers[0].rules[1].no = 1; }, /Duplicate rule number in layer Network: 1/);
  rejects((C) => { C.nat.manual[0].original.destination = "VPN-NETS"; }, /checkpoint\.nat\.manual rule 1: the original source, destination and service/);
  rejects((C) => { C.proxyArp.push({address: "198.51.100.10", interface: "outside", real: "203.0.113.1"}); }, /must be inside the subnet of outside/);
  rejects((C) => { C.layers[1].implicitCleanup = "allow"; }, /implicitCleanup is drop or accept/);
});

test("autoNat: manual top, automatic static before hide, hide pairs X → X first", () => {
  const rules = CheckpointLab.validate(demo).natRules;
  assert.deepEqual(rules.map((r) => [r.no, r.kind, r.auto ?? null, r.original.source, r.original.destination]), [
    [1, "manual-top", null, "LAN-NET", "VPN-NET"],
    [2, "manual-top", null, "LAN-NET", "DMZ-NET"],
    [3, "static", "Web-1", "Web-1", "Any"],
    [4, "static", "Web-1", "Any", "Web-1"],
    [5, "hide", "LAN-NET", "LAN-NET", "LAN-NET"],
    [6, "hide", "LAN-NET", "LAN-NET", "Any"],
    [7, "hide", "DMZ-NET", "DMZ-NET", "DMZ-NET"],
    [8, "hide", "DMZ-NET", "DMZ-NET", "Any"]]);
  assert.equal(rules[3].validDst, true, "the destination rule matches the valid address");
  assert.equal(rules[5].translated.source.method, "hide");
  assert.equal(rules[4].translated.source, "original", "X → X = Original");
});

// ---- Lookups ----
const pk = (src, dst, dport, protocol = "TCP", toGateway = false) => ({src, dst, protocol, dport, toGateway});
test("policyLookup: first match per layer, inline cleanup is final", () => {
  const index = CheckpointLab.validate(demo);
  const a = CheckpointLab.policyLookup(index, "Network", pk("10.1.1.10", "172.16.1.10", 80));
  assert.deepEqual([a.path, a.action, a.cleanup], [["3", "3.3"], "drop", "explicit"], "rule 5 would accept, but is never reached");
  assert.deepEqual(CheckpointLab.policyLookup(index, "Network", pk("10.1.1.10", "172.16.1.10", 22)).path, ["3", "3.2"]);
  const pub = CheckpointLab.policyLookup(index, "Network", pk("198.51.100.20", "203.0.113.10", 443));
  assert.deepEqual([pub.path, pub.action], [["3", "3.1"], "accept"], "Web-1 (automatic static NAT) matches its valid address");
  const d = CheckpointLab.policyLookup(index, "Network", pk("172.16.1.10", "10.1.1.10", 443));
  assert.deepEqual([d.path, d.action, d.rule.name], [["4"], "drop", "DMZ to LAN"]);
});

test("policyAll: a drop in any ordered layer drops", () => {
  const index = CheckpointLab.validate(demo);
  const http = CheckpointLab.policyAll(index, pk("172.16.1.10", "198.51.100.20", 80));
  assert.deepEqual(http.map((m) => [m.layer, m.path[0], m.action]), [["Network", "6", "accept"], ["Egress-Control", "1", "drop"]]);
  const https = CheckpointLab.policyAll(index, pk("172.16.1.10", "198.51.100.20", 443));
  assert.deepEqual(https.map((m) => m.action), ["accept", "accept"]);
  const first = CheckpointLab.policyAll(index, pk("172.16.1.10", "10.1.1.10", 443));
  assert.equal(first.length, 1, "a drop in the first layer stops the lookup");
});

test("traffic to the gateway: implied rules first, then the stealth rule", () => {
  const index = CheckpointLab.validate(demo);
  const m = CheckpointLab.policyLookup(index, "Network", pk("198.51.100.20", "203.0.113.1", 0, "ICMP", true));
  assert.deepEqual(m.tried, [{name: "Accept control connections", position: "first", match: false}]);
  assert.deepEqual([m.path, m.action, m.rule.name], [["1"], "drop", "Stealth"]);
  const cpd = CheckpointLab.policyLookup(index, "Network", pk("198.51.100.20", "203.0.113.1", 18191, "TCP", true));
  assert.equal(cpd.implied, "Accept control connections", "the implied rule at position First comes before the stealth rule");
});

test("natLookup: manual before automatic, static before hide", () => {
  const index = CheckpointLab.validate(demo), no = (r) => r?.no;
  const n = (src, dst) => CheckpointLab.natLookup(index, pk(src, dst, 443));
  const vpn = n("10.1.1.10", "192.168.50.10");
  assert.deepEqual([no(vpn.source), no(vpn.destination), vpn.manual], [1, 1, true], "manual 1 = Original decides both sides");
  assert.equal(no(n("10.1.1.10", "172.16.1.10").source), 2);
  assert.equal(no(n("10.1.1.10", "198.51.100.20").source), 6);
  assert.equal(no(n("172.16.1.10", "198.51.100.20").source), 3, "automatic static beats hide 8");
  const inb = n("198.51.100.20", "203.0.113.10");
  assert.deepEqual([no(inb.destination), inb.source], [4, undefined]);
});

// ---- First packet: the firewall path ----
test("PC-1 → Internet: firewall path, policy on the original packet, hide NAT between o and O", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), FIRST);
  assert.equal(run.dialect, "checkpoint");
  assert.equal(fact(step(run, "policy"), "Rule"), "5 LAN web out");
  assert.equal(fact(step(run, "policy-2"), "Rule"), "2 Cleanup");
  assert.equal(fact(step(run, "policy-2"), "Action"), "Accept");
  assert.equal(fact(step(run, "nat"), "Rule"), "6 (automatic hide)");
  assert.equal(ip(step(run, "dnat")).dst, "198.51.100.20");
  assert.equal(ip(step(run, "outbound")).src, "10.1.1.10", "o still shows the original source");
  assert.equal(ip(step(run, "snat")).src, "203.0.113.1", "hide behind the egress interface");
  assert.ok(step(run, "snat").packet.find((l) => l.id === "l4").approx.includes("ports"), "the hide port is illustrative");
  assert.match(step(run, "ingress").check.cmd, /^fw monitor -F "10\.1\.1\.10,0,198\.51\.100\.20,443,6"/);
  assert.match(step(run, "ingress").check.cmd, /-F "203\.0\.113\.1,0,198\.51\.100\.20,443,6" -F "198\.51\.100\.20,443,10\.1\.1\.10,0,6" -F "198\.51\.100\.20,443,203\.0\.113\.1,0,6"$/, "the post-NAT reply filter too");
  assert.match(step(run, "securexl").check.why, /Accept Templates : disabled by Firewall · Layer Network disables template offloads from rule #3/);
  assert.match(step(run, "securexl").detail, /SecureXL hands it to the kernel, where i is captured/);
  assert.equal(fact(step(run, "offload"), "Template"), "None", "rule 5 is below the inline layer at rule 3");
  assert.equal(step(run, "deliver").check.cmd, step(run, "ingress").check.cmd, "the delivery check is the fw monitor O line");
  assert.match(step(run, "deliver").check.why, /eth0:O\[60\]: 203\.0\.113\.1 -> 198\.51\.100\.20/);
  assert.match(step(run, "ingress").check.why, /eth1:i\[60\]: 10\.1\.1\.10 -> 198\.51\.100\.20 \(TCP\)/);
  assert.match(step(run, "snat").check.why, /eth0:O\[60\]: 203\.0\.113\.1 -> 198\.51\.100\.20/);
  assert.equal(step(run, "policy").check.on, "SmartConsole");
  assert.equal(step(run, "nat").check.on, "SmartConsole");
  assert.equal(step(run, "route").check.on, "CP-GW");
  assert.equal(step(run, "route").check.cmd, "show route (clish) · ip route get 198.51.100.20 (expert)");
  for (const s of run.steps) assert.ok(["CP-GW", "SmartConsole"].includes(s.check.on), s.id);
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 2, 2, 2, 2], "legs split at outbound");
  assert.deepEqual(run.legs.map((l) => l.label), ["Inbound eth1", "Outbound eth0"]);
  for (const id of ["i", "I", "o", "O"]) assert.ok(run.steps.some((s) => fact(s, "fw monitor") === id), "inspection point " + id);
});

test("eth0 down: i and I but no o, dropped at routing", () => {
  const run = trace({source: "pc1", destination: "inet1", unavailableSpine: "outside"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), FIRST.slice(0, 9));
  assert.ok(step(run, "route").drop);
  assert.match(step(run, "route").detail, /fw monitor shows i and I/);
});

test("Internet → 203.0.113.10:443: destination NAT on the client side, before routing", () => {
  const run = trace({source: "inet1", destination: "web1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), FIRST);
  assert.equal(ip(step(run, "nat")).dst, "203.0.113.10", "unchanged before dnat");
  assert.equal(ip(step(run, "policy")).dst, "203.0.113.10", "the rule base sees the original packet");
  assert.equal(ip(step(run, "dnat")).dst, "172.16.1.10");
  assert.equal(fact(step(run, "dnat"), "fw monitor"), "I");
  assert.equal(fact(step(run, "route"), "Egress"), "eth2");
  assert.match(step(run, "route").detail, /no host route/);
  assert.equal(fact(step(run, "policy"), "Path"), "3 → 3.1");
  assert.equal(fact(step(run, "policy"), "Rule"), "3.1 Web published");
  assert.equal(fact(step(run, "nat"), "Rule"), "4 (automatic static)");
  assert.equal(fact(step(run, "snat"), "Source"), "None (no source rule)");
  assert.equal(fact(step(run, "ingress"), "ARP"), "Automatic ARP configuration", "automatic NAT needs no manual proxy ARP");
  assert.match(step(run, "dnat").check.why, /eth0:I\[60\]: 198\.51\.100\.20 -> 172\.16\.1\.10/);
});

test("Internet → Web-1:80: the inline cleanup drops", () => {
  const run = trace({source: "inet1", destination: "web1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), FIRST.slice(0, 5));
  assert.ok(step(run, "policy").drop);
  assert.equal(fact(step(run, "policy"), "Rule"), "3.3 Inline cleanup");
  assert.match(step(run, "policy").check.cmd, /fw ctl zdebug \+ drop/);
  assert.match(step(run, "policy").check.why, /Reason: Rulebase drop - on layer "Network" rule 3\.3 \(≈/);
  assert.match(step(run, "policy").detail, /parent layer's later rules are never reached/);
});

test("PC-1 → VPN partner: manual rule 1 keeps the source", () => {
  const run = trace({source: "pc1", destination: "vpn1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "nat"), "Rule"), "1 (manual)");
  assert.equal(fact(step(run, "policy"), "Rule"), "2 VPN partner");
  assert.equal(ip(step(run, "deliver")).src, "10.1.1.10");
});

test("Web-1 → Internet: automatic static beats hide, 203.0.113.10", () => {
  const run = trace({source: "web1", destination: "inet1"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "nat"), "Rule"), "3 (automatic static)");
  assert.equal(ip(step(run, "snat")).src, "203.0.113.10");
  assert.ok(!step(run, "snat").packet.find((l) => l.id === "l4").approx, "static NAT keeps the port");
});

test("PC-1 → Web-1 TCP/22 through the inline layer, no NAT (manual 2)", () => {
  const run = trace({source: "pc1", destination: "web1", dstPort: 22});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "policy"), "Path"), "3 → 3.2");
  assert.equal(fact(step(run, "nat"), "Rule"), "2 (manual)");
  assert.deepEqual(ip(step(run, "deliver")), {src: "10.1.1.10", dst: "172.16.1.10"});
});

test("PC-1 → Web-1 TCP/80: inline cleanup, rule 5 never reached", () => {
  const run = trace({source: "pc1", destination: "web1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Rule"), "3.3 Inline cleanup");
});

test("Web-1 → Internet TCP/80: Egress-Control drops after Network accepts", () => {
  const run = trace({source: "web1", destination: "inet1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), FIRST.slice(0, 6));
  assert.ok(!step(run, "policy").drop);
  assert.equal(fact(step(run, "policy"), "Rule"), "6 DMZ web out");
  assert.ok(step(run, "policy-2").drop);
  assert.equal(fact(step(run, "policy-2"), "Rule"), "1 No clear-text web from DMZ");
  assert.equal(run.stopText, "Dropped by layer Egress-Control rule 1 (No clear-text web from DMZ)");
  assert.match(step(run, "policy-2").check.why, /Reason: Rulebase drop - on layer "Egress-Control" rule 1 /);
});

test("Web-1 → PC-1: rule 4 DMZ to LAN", () => {
  const run = trace({source: "web1", destination: "pc1"});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Rule"), "4 DMZ to LAN");
});

test("every MAC is in colon form", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  const all = JSON.stringify([run.steps, run.packet]);
  assert.doesNotMatch(all, /[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}/);
  assert.equal(step(run, "egress").check.cmd, "arp -an | grep 203.0.113.254");
  assert.equal(step(run, "egress").packet[0].fields[0][1], "50:00:00:01:00:00");
});

// ---- Implied rules and traffic to the gateway ----
test("Internet → 203.0.113.1 ICMP: the stealth rule drops it; implied rules are checked at their positions", () => {
  const run = trace({source: "inet1", destination: "ext", externalIp: "203.0.113.1", protocol: "ICMP"});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "securexl", "antispoof", "conn", "policy"]);
  assert.ok(step(run, "policy").drop);
  assert.equal(fact(step(run, "policy"), "Implied"), "Accept control connections (First): no match");
  assert.equal(fact(step(run, "policy"), "Rule"), "1 Stealth");
  assert.equal(run.host, "CP-GW");
  assert.equal(run.nodes.app.label, "CP-GW · local");
  assert.match(step(run, "policy").detail, /Traffic to the gateway itself is decided by this rule base/);
});

// ---- SecureXL paths, state, anti-spoofing, proxy ARP ----
test("replies take the accelerated path: SecureXL reverses the translation, no rule", () => {
  const web = trace({source: "web1", destination: "inet1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(web.outcome, "deliver");
  assert.deepEqual(ids(web), FAST);
  assert.equal(step(web, "securexl").badge.text, "✓ accelerated");
  assert.deepEqual(ip(step(web, "nat")), {src: "203.0.113.10", dst: "198.51.100.20"});
  assert.equal(step(web, "securexl").check.cmd, "fwaccel conns | grep 172.16.1.10");
  const pc = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true});
  assert.deepEqual(ids(pc), FAST);
  assert.equal(ip(step(pc, "ingress")).dst, "203.0.113.1");
  assert.ok(step(pc, "ingress").packet.find((l) => l.id === "l4").approx.includes("ports"), "the hide port ≈");
  assert.deepEqual(ip(step(pc, "nat")), {src: "198.51.100.20", dst: "10.1.1.10"});
  assert.deepEqual(pc.steps.map((s) => s.leg), [1, 1, 2, 2, 2], "legs split at nat");
});

test("accept template: the first packet of a similar connection is created by SecureXL", () => {
  const run = trace({source: "pc1", destination: "vpn1", template: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), TEMPLATE);
  assert.equal(fact(step(run, "securexl"), "Template"), "hit (rule 2)");
  assert.match(step(run, "securexl").check.why, /Layer Network disables template offloads from rule #3 · NAT Templates : enabled/);
  assert.equal(fact(step(trace({source: "pc1", destination: "vpn1"}), "offload"), "Template"), "Created (rule 2) ≈", "rule 2 is above the inline layer");
  const hide = trace({source: "pc1", destination: "inet1", template: true});
  assert.deepEqual(ids(hide), FIRST, "rule 5 is below the inline layer at rule 3, which disables template offloads: firewall path");
  // A translated connection above the inline layer is templated (NAT templates): put LAN → Internet web at rule 2.
  const cfg = clone(); cfg.checkpoint.layers[0].rules[1] = {no: 2, name: "LAN web out", source: ["LAN-NET"], destination: ["Any"], service: ["https"], action: "accept"};
  const nat = traceOn(cfg, {source: "pc1", destination: "inet1", template: true});
  assert.deepEqual(ids(nat), ["ingress", "securexl", "nat", "egress", "deliver"]);
  assert.equal(ip(step(nat, "nat")).src, "203.0.113.1");
});

test("asymmetric: TCP out of state, dropped by the first-packet state checks before the rule base", () => {
  for (const flow of [{source: "pc1", destination: "inet1", asymmetric: true}, {source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, asymmetric: true}]) {
    const run = trace(flow);
    assert.equal(run.outcome, "deny");
    assert.deepEqual(ids(run), FIRST.slice(0, 4), "no policy step");
    assert.ok(step(run, "conn").drop);
    assert.equal(fact(step(run, "conn"), "TCP flags"), "ACK (not SYN)");
    assert.match(step(run, "conn").check.why, /^fw_log_drop_ex: Packet proto=6 \S+ -> \S+ dropped by fw_first_packet_state_checks Reason: First packet isn't SYN;/);
    assert.match(step(run, "conn").check.why, /TCP packet out of state: First packet isn't SYN; tcp_flags: ACK/);
    assert.match(step(run, "conn").detail, /Drop out of state TCP packets on \(the default\)/);
    assert.equal(run.stopText, "Dropped: TCP packet out of state (First packet isn't SYN)");
  }
});

test("spoofed source on eth0: anti-spoofing from the topology drops it; with anti-spoofing off it reaches the policy", () => {
  const run = trace({source: "pc1", destination: "web1", spoof: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "securexl", "antispoof"]);
  assert.ok(step(run, "antispoof").drop);
  assert.equal(fact(step(run, "antispoof"), "Leads To"), "Internet (External)");
  assert.equal(step(run, "antispoof").check.on, "CP-GW");
  assert.match(step(run, "antispoof").detail, /not a route lookup/);
  const cfg = clone(); cfg.checkpoint.antiSpoofing.outside = "off";
  const open = traceOn(cfg, {source: "pc1", destination: "web1", spoof: true});
  assert.ok(ids(open).includes("policy"));
  const ok = trace({source: "pc1", destination: "inet1"});
  assert.equal(step(ok, "antispoof").check.on, "SmartConsole");
});

test("manual NAT: no proxy ARP → never arrives; with it, the rule must name the original address", () => {
  const none = trace({source: "inet1", destination: "web1", manualNat: true});
  assert.equal(none.outcome, "unreachable");
  assert.deepEqual(ids(none), ["ingress", "stop"]);
  assert.match(step(none, "stop").check.cmd, /^show arp proxy all/);
  assert.match(step(none, "stop").check.why, /· save config/);
  const real = trace({source: "inet1", destination: "web1", manualNat: true, proxyArpAdded: true});
  assert.equal(real.outcome, "deny");
  assert.equal(fact(step(real, "policy"), "Rule"), "7 Cleanup");
  assert.equal(fact(step(real, "ingress"), "ARP"), "Proxy ARP entry (Gaia)");
  assert.match(step(real, "policy").detail, /must name the object of the original address, Web-1-Public/);
  const pub = trace({source: "inet1", destination: "web1", manualNat: true, proxyArpAdded: true, publicInRule: true});
  assert.equal(pub.outcome, "deliver");
  assert.equal(fact(step(pub, "policy"), "Path"), "3 → 3.1");
  assert.equal(fact(step(pub, "nat"), "Rule"), "4 (manual)");
  assert.equal(ip(step(pub, "dnat")).dst, "172.16.1.10");
});
