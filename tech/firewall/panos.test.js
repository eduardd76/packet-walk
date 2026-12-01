"use strict";
// Golden traces for the Firewall pack in Palo Alto PAN-OS mode. Each test is a row of the README's PAN-OS table.
const test = require("node:test");
const assert = require("node:assert/strict");
const FirewallConfig = require("./config.js");
const PanosLab = require("./panos.js");

const demo = FirewallConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => PanosLab.trace(cfg, PanosLab.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const ip = (s) => Object.fromEntries(s.packet.find((l) => l.id === "ip").fields);
const SLOW = ["ingress", "session", "route", "nat-lookup", "policy", "setup", "app-id", "nat", "egress", "deliver"];
const FAST = ["ingress", "session", "nat", "egress", "deliver"];

test("trust → Internet: route to untrust, NAT rule trust-dipp, rule trust-to-internet, source translated only at egress", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), SLOW, "PAN-OS packet flow");
  assert.equal(fact(step(run, "route"), "Destination zone (pre-NAT)"), "untrust");
  assert.equal(fact(step(run, "nat-lookup"), "Rule"), "trust-dipp (rule 3)");
  assert.equal(fact(step(run, "policy"), "Rule"), "trust-to-internet (rule 1)");
  assert.equal(fact(step(run, "app-id"), "Application"), "ssl");
  for (const id of ["nat-lookup", "policy", "setup", "app-id"]) assert.deepEqual(ip(step(run, id)), {src: "10.1.1.10", dst: "198.51.100.20"}, id + " sees the original source");
  assert.deepEqual(ip(step(run, "nat")), {src: "203.0.113.1", dst: "198.51.100.20"}, "DIPP to the ethernet1/1 address, applied at egress");
  assert.ok(step(run, "nat").packet.find((l) => l.id === "l4").approx.includes("ports"), "the DIPP port is illustrative");
  assert.equal(step(run, "egress").packet[0].fields[0][1], "50:00:00:01:00:00", "MACs in colon form");
  assert.equal(step(run, "nat-lookup").check.cmd, "test nat-policy-match from trust to untrust source 10.1.1.10 destination 198.51.100.20 destination-port 443 protocol 6");
  assert.equal(step(run, "policy").check.cmd, "test security-policy-match from trust to untrust source 10.1.1.10 destination 198.51.100.20 protocol 6 destination-port 443");
  assert.equal(step(run, "ingress").check.on, "PA-1");
  assert.equal(run.nodes.web.port, "ethernet1/2 · 10.1.1.1 · zone trust");
});

test("ethernet1/1 down: no route, dropped at the forwarding lookup", () => {
  const run = trace({source: "pc1", destination: "inet1", unavailableSpine: "outside"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "session", "route"]);
  assert.ok(step(run, "route").drop);
});

test("Internet → Web-1: NAT rule untrust → untrust (pre-NAT zone), security rule untrust → dmz on the pre-NAT address", () => {
  const run = trace({source: "inet1", destination: "web1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), SLOW);
  assert.deepEqual(ip(step(run, "ingress")), {src: "198.51.100.20", dst: "203.0.113.10"}, "the client uses the public address");
  assert.equal(fact(step(run, "nat-lookup"), "Matched on"), "untrust → untrust, 198.51.100.20 → 203.0.113.10");
  assert.equal(fact(step(run, "nat-lookup"), "Post-NAT zone"), "dmz");
  assert.equal(fact(step(run, "policy"), "Zones (post-NAT)"), "untrust → dmz");
  assert.equal(fact(step(run, "policy"), "Addresses (pre-NAT)"), "198.51.100.20 → 203.0.113.10");
  assert.equal(fact(step(run, "policy"), "Rule"), "inbound-web1 (rule 2)");
  assert.deepEqual(ip(step(run, "app-id")), {src: "198.51.100.20", dst: "203.0.113.10"}, "no translation before egress");
  assert.deepEqual(ip(step(run, "nat")), {src: "198.51.100.20", dst: "172.16.1.10"}, "destination NAT applied at egress");
  assert.equal(step(run, "policy").check.cmd, "test security-policy-match from untrust to dmz source 198.51.100.20 destination 203.0.113.10 protocol 6 destination-port 443");
  assert.equal(step(run, "nat-lookup").check.cmd, "test nat-policy-match from untrust to untrust source 198.51.100.20 destination 203.0.113.10 destination-port 443 protocol 6");
  assert.equal(run.nodes.app.port, "ethernet1/3 · 172.16.1.1 · zone dmz");
});

test("Internet → Web-1 on port 80: web-browsing's default port is not ssl's, interzone-default denies", () => {
  const run = trace({source: "inet1", destination: "web1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "route", "nat-lookup", "policy"]);
  assert.equal(fact(step(run, "policy"), "Rule"), "interzone-default");
  assert.ok(step(run, "policy").drop);
});

test("security rule written on the post-NAT address: never matches, explained", () => {
  const run = trace({source: "inet1", destination: "web1", postNatIp: true});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Rule"), "interzone-default");
  assert.match(step(run, "policy").detail, /names 172\.16\.1\.10, the post-NAT address.*must name 203\.0\.113\.10/);
});

test("security rule with destination zone untrust: the pre-NAT zone, never matches, explained", () => {
  const run = trace({source: "inet1", destination: "web1", preNatZone: true});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Rule"), "interzone-default");
  assert.match(step(run, "policy").detail, /destination zone untrust, the pre-NAT zone.*post-NAT zone: dmz/);
});

test("VPN partner: vpn-no-nat above trust-dipp keeps the real source; the Internet still gets DIPP", () => {
  const vpn = trace({source: "pc1", destination: "vpn1"});
  assert.equal(vpn.outcome, "deliver");
  assert.equal(fact(step(vpn, "nat-lookup"), "Rule"), "vpn-no-nat (rule 1)");
  assert.deepEqual(ip(step(vpn, "deliver")), {src: "10.1.1.10", dst: "192.168.50.10"});
  assert.deepEqual(ip(step(trace({source: "pc1", destination: "inet1"}), "deliver")).src, "203.0.113.1");
});

test("App-ID: ssh on port 443 passes the first lookup, then is denied when the application is known", () => {
  const run = trace({source: "pc1", destination: "inet1", app: "ssh"});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "route", "nat-lookup", "policy", "setup", "app-id"]);
  assert.equal(fact(step(run, "policy"), "Rule"), "trust-to-internet (rule 1)", "before App-ID the port is enough");
  assert.equal(fact(step(run, "app-id"), "Rule"), "interzone-default");
  assert.ok(step(run, "app-id").drop);
  assert.match(step(run, "app-id").check.why, /application ssh returns interzone-default/);
});

test("replies match the session: fast path, reverse NAT on egress", () => {
  const web = trace({source: "web1", destination: "inet1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(web.outcome, "deliver");
  assert.deepEqual(ids(web), FAST);
  assert.deepEqual(ip(step(web, "nat")), {src: "203.0.113.10", dst: "198.51.100.20"}, "the source goes back to the public address");
  const pc = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true});
  assert.deepEqual(ip(step(pc, "ingress")), {src: "198.51.100.20", dst: "203.0.113.1"});
  assert.deepEqual(ip(step(pc, "nat")), {src: "198.51.100.20", dst: "10.1.1.10"});
  assert.equal(fact(step(pc, "session"), "Security policy"), "Not checked (session)");
});

test("asymmetric return: no session, TCP non-SYN first packet dropped before any policy", () => {
  const run = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, asymmetric: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "stop"]);
  assert.equal(fact(step(run, "stop"), "Counter"), "flow_tcp_non_syn_drop");
  assert.match(step(run, "stop").check.why, /flow_tcp_non_syn_drop/);
});

test("PAN-OS validation checks the panos section; ASA validation ignores it", () => {
  const bad = clone(); bad.panos.security[0].from = ["inside-zone"];
  assert.throws(() => PanosLab.validate(bad), /names zones that exist/);
  assert.doesNotThrow(() => FirewallConfig.validate(bad));
  const noZone = clone(); noZone.panos.zones[1].interfaces = [];
  assert.throws(() => PanosLab.validate(noZone), /Interface dmz \(ethernet1\/3\) needs a zone/);
  const noSection = clone(); delete noSection.panos;
  assert.throws(() => PanosLab.validate(noSection), /needs a panos section/);
  const badNat = clone(); badNat.panos.nat[1].destinationTranslation = "NOPE";
  assert.throws(() => PanosLab.validate(badNat), /destination translation is a host address object/);
});

// ---- PCNSE review ----
const ports = (s) => s.packet.find((l) => l.id === "l4").fields.find(([k]) => k === "ports")[1];
test("DIPP picks its own source port (≈), and the reply arrives on that port", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  assert.equal(ports(step(run, "nat")), "3986 → 443", "PAN-OS DIPP does not preserve the source port");
  assert.match(fact(step(run, "setup"), "s2c"), /203\.0\.113\.1:3986 ≈$/);
  assert.match(step(run, "nat").detail, /DIPP does not preserve the source port/);
  const reply = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true});
  assert.deepEqual(ip(step(reply, "ingress")), {src: "198.51.100.20", dst: "203.0.113.1"});
  assert.equal(ports(step(reply, "ingress")), "443 → 3986");
  assert.ok(reply.packet.find((l) => l.id === "l4").approx.includes("ports"));
  assert.equal(ports(step(reply, "nat")), "443 → 51000", "reverse NAT restores the real port");
});

test("default rules do not log; App-ID deny leaves the session in DISCARD; counters and routing commands", () => {
  const deny = trace({source: "inet1", destination: "web1", postNatIp: true});
  assert.match(step(deny, "policy").check.why, /no traffic log by default: interzone-default does not log unless you override it with Log at Session End/);
  const ssh = trace({source: "pc1", destination: "inet1", app: "ssh"});
  assert.match(step(ssh, "app-id").check.why, /DISCARD/);
  const asym = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, asymmetric: true});
  assert.match(step(asym, "stop").check.why, /Packets dropped: non-SYN TCP without session match/);
  assert.match(step(asym, "session").check.why, /Packets dropped: non-SYN TCP without session match/);
  const run = trace({source: "pc1", destination: "inet1"});
  assert.match(step(run, "setup").check.why, /state ACTIVE \(the session is installed; the state does not wait for the handshake\)/);
  assert.match(step(run, "route").check.why, /show advanced-routing route destination .*test advanced-routing fib-lookup logical-router default ip/);
  assert.match(step(run, "nat-lookup").detail, /source-translation dynamic-ip-and-port interface-address interface ethernet1\/1/);
});
