"use strict";
// Golden traces for the Firewall pack in Fortinet FortiOS mode. Each test is a row of the README's FortiOS table.
const test = require("node:test");
const assert = require("node:assert/strict");
const FirewallConfig = require("./config.js");
const FortiosLab = require("./fortios.js");

const demo = FirewallConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => FortiosLab.trace(cfg, FortiosLab.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const ip = (s) => Object.fromEntries(s.packet.find((l) => l.id === "ip").fields);
const ports = (s) => s.packet.find((l) => l.id === "l4").fields.find(([k]) => k === "ports")[1];
const SLOW = ["ingress", "session", "dnat", "route", "policy", "setup", "snat", "egress", "deliver"];
const FAST = ["ingress", "session", "nat", "egress", "deliver"];

test("inside → Internet: no VIP, route via port3, policy 1 accepts with policy NAT to the port3 address", () => {
  const run = trace({source: "pc1", destination: "inet1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), SLOW, "the diagnose debug flow order");
  assert.equal(fact(step(run, "dnat"), "VIP"), "None");
  assert.equal(fact(step(run, "route"), "Route"), "0.0.0.0/0 via 203.0.113.254");
  assert.equal(fact(step(run, "route"), "Egress"), "port3");
  assert.equal(fact(step(run, "route"), "Reverse path"), "10.1.1.10 via port1 ✓");
  assert.equal(fact(step(run, "policy"), "Policy"), "1 (LAN-to-Internet)");
  for (const id of ["dnat", "route", "policy", "setup"]) assert.deepEqual(ip(step(run, id)), {src: "10.1.1.10", dst: "198.51.100.20"}, id + " sees the real source");
  assert.deepEqual(ip(step(run, "snat")), {src: "203.0.113.1", dst: "198.51.100.20"}, "policy NAT: the outgoing interface address");
  assert.ok(step(run, "snat").packet.find((l) => l.id === "l4").approx.includes("ports"), "the NAT port is illustrative");
  assert.equal(step(run, "egress").packet[0].fields[0][1], "50:00:00:01:00:00", "MACs in colon form");
  assert.equal(step(run, "ingress").check.on, "FG-1");
  assert.match(step(run, "ingress").check.cmd, /^diagnose debug flow filter addr 10\.1\.1\.10/);
  assert.match(step(run, "ingress").check.why, /received a packet\(proto=6, 10\.1\.1\.10:51000->198\.51\.100\.20:443\).* from port1/);
  assert.match(step(run, "route").check.cmd, /^get router info routing-table details 198\.51\.100\.20/);
  assert.match(step(run, "route").check.why, /find a route: flag=00000000 gw-203\.0\.113\.254 via port3/);
  assert.match(step(run, "policy").check.why, /Allowed by Policy-1: SNAT/);
  assert.match(step(run, "snat").check.why, /SNAT 10\.1\.1\.10->203\.0\.113\.1:\d+/);
  assert.match(step(run, "snat").detail, /set fixedport enable on the policy keeps the original source port/);
  assert.equal(run.nodes.web.port, "port1 · 10.1.1.1");
});

test("port3 down: no route, dropped at the route lookup", () => {
  const run = trace({source: "pc1", destination: "inet1", unavailableSpine: "outside"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "session", "dnat", "route"]);
  assert.ok(step(run, "route").drop);
});

test("Internet → Web-1 via the VIP: DNAT before the route lookup, route on 172.16.1.10, policy names WEB1-VIP", () => {
  const run = trace({source: "inet1", destination: "web1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), SLOW);
  assert.deepEqual(ip(step(run, "ingress")), {src: "198.51.100.20", dst: "203.0.113.10"}, "the client uses the VIP's external address");
  assert.equal(fact(step(run, "dnat"), "VIP"), "WEB1-VIP (203.0.113.10 → 172.16.1.10)");
  assert.deepEqual(ip(step(run, "dnat")), {src: "198.51.100.20", dst: "172.16.1.10"}, "the destination is translated before routing");
  assert.match(step(run, "dnat").check.why, /find DNAT: IP-172\.16\.1\.10, port-443/);
  assert.match(step(run, "dnat").check.cmd, /^show firewall vip WEB1-VIP/);
  assert.equal(fact(step(run, "route"), "Egress"), "port2");
  assert.match(step(run, "route").check.why, /find a route: flag=\S+ gw-172\.16\.1\.10 via port2/);
  assert.equal(fact(step(run, "policy"), "Policy"), "2 (Internet-to-Web1)");
  assert.equal(fact(step(run, "policy"), "Destination"), "WEB1-VIP (DNAT'd to 172.16.1.10)");
  assert.deepEqual(ip(step(run, "snat")), {src: "198.51.100.20", dst: "172.16.1.10"}, "policy 2 has nat disable");
  assert.equal(run.nodes.app.port, "port2 · 172.16.1.1");
});

test("Internet → Web-1 on port 80: no policy has HTTP, implicit deny (policy 0)", () => {
  const run = trace({source: "inet1", destination: "web1", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "dnat", "route", "policy"]);
  assert.equal(fact(step(run, "policy"), "Policy"), "0 (implicit deny)");
  assert.ok(step(run, "policy").drop);
  assert.match(step(run, "policy").check.why, /Denied by forward policy check \(policy 0\)/);
  assert.equal(run.stopText, "Denied by forward policy check (policy 0)");
});

test("policy written on the real server address: DNAT'd traffic does not match it, policy 0, match-vip explained", () => {
  const run = trace({source: "inet1", destination: "web1", realIp: true});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Policy"), "0 (implicit deny)");
  assert.match(step(run, "policy").detail, /Policy 2 names WEB1-REAL \(172\.16\.1\.10\), the real server address.*must name the VIP WEB1-VIP/);
  assert.match(step(run, "policy").detail, /match-vip/);
  assert.match(step(run, "policy").check.cmd, /^diagnose debug flow filter addr 198\.51\.100\.20/, "VIP flows: the debug flow trace is the main proof");
  assert.match(step(run, "policy").check.why, /Denied by forward policy check \(policy 0\).*diagnose firewall iprope lookup 198\.51\.100\.20 51000 203\.0\.113\.10 443 6 port3 \(≈/);
});

test("no policy from dmz to inside: implicit deny (policy 0)", () => {
  const run = trace({source: "web1", destination: "pc1"});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Policy"), "0 (implicit deny)");
  assert.equal(fact(step(run, "policy"), "Interfaces"), "port2 → port1");
});

test("replies match the session: fast path, reverse NAT", () => {
  const web = trace({source: "web1", destination: "inet1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(web.outcome, "deliver");
  assert.deepEqual(ids(web), FAST);
  assert.deepEqual(ip(step(web, "nat")), {src: "203.0.113.10", dst: "198.51.100.20"}, "the source goes back to the VIP address");
  assert.match(step(web, "session").check.why, /Find an existing session, id-[0-9a-f]{8}, reply direction/);
  const forward = trace({source: "pc1", destination: "inet1"});
  const natPort = ports(step(forward, "snat")).split(" → ")[0];
  const pc = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, reply: true});
  assert.deepEqual(ip(step(pc, "ingress")), {src: "198.51.100.20", dst: "203.0.113.1"});
  assert.equal(ports(step(pc, "ingress")), "443 → " + natPort, "the reply comes back to the translated port");
  assert.deepEqual(ip(step(pc, "nat")), {src: "198.51.100.20", dst: "10.1.1.10"});
  assert.equal(ports(step(pc, "nat")), "443 → 51000");
  assert.equal(fact(step(pc, "session"), "Policy"), "Not checked (session)");
});

test("asymmetric return: no session and not a SYN, dropped before any policy", () => {
  const run = trace({source: "inet1", destination: "pc1", srcPort: 443, dstPort: 51000, asymmetric: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "stop"]);
  assert.match(step(run, "stop").check.why, /no session matched/);
  const narrow = /a narrower exception is set tcp-session-without-syn all on the one policy \(with config system settings · set tcp-session-without-syn enable\)/;
  assert.match(step(run, "stop").detail, narrow);
  assert.match(step(run, "stop").check.why, narrow);
});

test("first packet on another interface: the reverse path check fails", () => {
  const run = trace({source: "pc1", destination: "inet1", rpf: true});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress", "session", "dnat", "route"]);
  assert.equal(fact(step(run, "ingress"), "Interface"), "port2");
  assert.equal(fact(step(run, "route"), "Reverse path"), "10.1.1.10 via port1, not port2 ✕");
  assert.ok(step(run, "route").drop);
  assert.match(step(run, "route").check.why, /reverse path check fail, drop/);
  assert.equal(run.stopText, "Dropped: reverse path check fail");
  assert.match(step(run, "route").detail, /\(config system settings · set strict-src-check enable makes it strict: only the best route counts; set src-check disable on the interface turns it off there\.\)/);
});

test("central NAT mode: SNAT from the central SNAT table; the policy names the real address, not the VIP", () => {
  const out = trace({source: "pc1", destination: "inet1", centralNat: true});
  assert.equal(out.outcome, "deliver");
  assert.equal(fact(step(out, "snat"), "Rule"), "central-snat-map 1");
  assert.deepEqual(ip(step(out, "snat")), {src: "203.0.113.1", dst: "198.51.100.20"});
  const real = trace({source: "inet1", destination: "web1", centralNat: true, realIp: true});
  assert.equal(real.outcome, "deliver");
  assert.equal(fact(step(real, "policy"), "Policy"), "2 (Internet-to-Web1)");
  assert.equal(fact(step(real, "policy"), "Destination"), "WEB1-REAL (172.16.1.10)");
  const pub = trace({source: "inet1", destination: "web1", centralNat: true, publicIp: true});
  assert.equal(pub.outcome, "deny");
  assert.equal(fact(step(pub, "policy"), "Policy"), "0 (implicit deny)");
  assert.ok(step(pub, "policy").detail.includes("In central NAT mode a policy cannot name a VIP: FortiOS rejects the VIP in dstaddr, and set central-nat enable is refused while any policy still references one. "+
    "The VIP (central DNAT) applies on its own, and the policy must name the real address 172.16.1.10; any other dstaddr leaves the flow to policy 0."));
});

test("notes: an accept policy with dstaddr all matches VIP traffic in 7.x (≈); VIP use cases verify with the debug flow first", () => {
  assert.ok(FortiosLab.ui.notes.join(" ").includes("An accept policy with dstaddr all also matches VIP-translated traffic in current 7.x releases (≈); the twin's walk uses the VIP object, the usual design."));
  for (const id of ["vip", "real-ip"]) assert.match(FortiosLab.useCases.packs.find((u) => u.id === id).verify[0], /^diagnose debug flow/);
  const central = FortiosLab.useCases.packs.find((u) => u.id === "central");
  assert.ok(!central.presets.some((p) => p.flow.centralNat && !p.flow.realIp && !p.flow.publicIp && p.flow.destination === "web1"), "no preset keeps the VIP in a policy under central NAT");
});

test("FortiOS validation checks the fortios section; the other vendors ignore it", () => {
  const bad = clone(); bad.fortios.policies[0].srcintf = ["port9"];
  assert.throws(() => FortiosLab.validate(bad), /names interfaces that exist/);
  assert.doesNotThrow(() => FirewallConfig.validate(bad));
  const badVip = clone(); badVip.fortios.vips[0].mappedip = "nope";
  assert.throws(() => FortiosLab.validate(badVip), /mappedip/);
  const noSection = clone(); delete noSection.fortios;
  assert.throws(() => FortiosLab.validate(noSection), /needs a fortios section/);
  const badSvc = clone(); badSvc.fortios.policies[1].service = ["GOPHER"];
  assert.throws(() => FortiosLab.validate(badSvc), /service/);
});
