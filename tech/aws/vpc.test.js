"use strict";
// The Inside-the-VPC flavor: golden walks, each a row of the README's "Inside the VPC" table, and the reserved-address rule.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const Lab = require("./model.js");

const index = validate(demo);
const trace = (flow) => Lab.trace(demo, index, {flavor: "vpc", protocol: "TCP", dstPort: 443, srcPort: 51000, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const layer = (s, id) => Object.fromEntries(s.packet.find((l) => l.id === id)?.fields ?? []);
const DOTTED = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/i;
const EQ = "On-prem equivalent";

// What every walk of this flavor promises: AWS CLI on every step (the Internet's too: it is seen from the account), an
// On-prem equivalent, a flow-log line on every drop, Reachability Analyzer on the first AWS step, no dotted MAC.
function contract(run, name) {
  for (const s of run.steps) {
    assert.equal(s.check.on, "AWS CLI", name + "/" + s.id);
    assert.match(s.check.cmd, /^aws /, name + "/" + s.id);
    assert.ok(s.check.why, name + "/" + s.id + " why");
    assert.ok(fact(s, EQ), name + "/" + s.id + " has an On-prem equivalent");
    if (s.drop) assert.ok(fact(s, "Flow log"), name + "/" + s.id + " has a Flow log line");
  }
  const first = run.steps.find((s) => s.at !== "inet");
  assert.match(first.check.cmd, /aws ec2 create-network-insights-path .* · aws ec2 start-network-insights-analysis/, name + ": Reachability Analyzer first");
  assert.doesNotMatch(JSON.stringify(run.steps), DOTTED, name + ": MACs in colon form");
  assert.doesNotMatch(JSON.stringify(run.steps), /route reflector/i);
}

test("igw-in: Internet → Web-1 through the internet gateway's 1:1 NAT (R20)", () => {
  const run = trace({source: "client1", destination: "web1"});
  contract(run, "igw-in");
  assert.deepEqual(ids(run), ["ingress", "igw-nat", "vpc-route", "nacl-in", "sg-in", "deliver"]);
  assert.deepEqual(run.steps.map((s) => s.at), ["inet", "igw1", "vpc-app", "vpc-app", "vpc-app", "vpc-app"]);
  assert.equal(run.outcome, "deliver");
  assert.equal(layer({packet: run.packet}, "ip").dst, "203.0.113.20");
  assert.equal(fact(step(run, "igw-nat"), "Translation"), "destination 203.0.113.20 → 10.20.10.20 (one-to-one)");
  assert.equal(layer(step(run, "igw-nat"), "ip").dst, "10.20.10.20");
  assert.match(fact(step(run, "igw-nat"), "MSS"), /1460.*ICMP type 3 code 4/);
  assert.match(step(run, "igw-nat").check.cmd, /--source igw-0c11a2b3c4d5e6f70 .*--destination i-0a63b2c3d4e5f6a70 /);
  assert.match(step(run, "ingress").check.cmd, /describe-network-interfaces --filters Name=association\.public-ip,Values=203\.0\.113\.20/);
  assert.equal(fact(step(run, "nacl-in"), "Rule"), "100");
  assert.match(fact(step(run, "sg-in"), "Rule"), /sg-web: tcp 443 from 0\.0\.0\.0\/0/);
  assert.match(step(run, "vpc-route").check.cmd, /association\.gateway-id,Values=igw-0c11a2b3c4d5e6f70/);
  assert.equal(layer(step(run, "deliver"), "eth").dst, "02:1a:2b:3c:4d:20");
  assert.equal(run.nodes.web.shape, "cloud");
});

test("igw-out: Web-1's reply leaves with its public address", () => {
  const run = trace({source: "web1", destination: "client1", srcPort: 443, dstPort: 51000, reply: true});
  contract(run, "igw-out");
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "vpc-route", "igw-nat", "deliver"]);
  assert.equal(fact(step(run, "sg-out"), "Rule"), "tracked connection (response to an allowed flow)");
  assert.equal(fact(step(run, "vpc-route"), "Route"), "0.0.0.0/0 → igw1 (static)");
  assert.equal(fact(step(run, "igw-nat"), "Translation"), "source 10.20.10.20 → 203.0.113.20 (one-to-one)");
  assert.equal(layer(step(run, "deliver"), "ip").src, "203.0.113.20");
  assert.equal(step(run, "deliver").at, "inet");
  assert.equal(run.outcome, "deliver");
});

test("natgw: App-1 → the Internet: the NAT gateway translates to its private address, the IGW to its Elastic IP (R21)", () => {
  const run = trace({source: "app1", destination: "client1"});
  contract(run, "natgw");
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "vpc-route", "nacl-in", "natgw", "vpc-route-2", "nacl-out-2", "igw-nat", "deliver"]);
  assert.deepEqual(run.steps.map((s) => s.at), ["vpc-app", "vpc-app", "vpc-app", "vpc-app", "vpc-app", "nat-a", "vpc-app", "vpc-app", "igw1", "inet"]);
  assert.equal(fact(step(run, "vpc-route"), "Route"), "0.0.0.0/0 → nat-a (static)");
  assert.match(fact(step(run, "nacl-in"), "NACL"), /acl-pub/);
  assert.match(fact(step(run, "natgw"), "Translation"), /^source 10\.20\.1\.10:51000 → 10\.20\.10\.50:\d+ \(≈ port from 1024-65535\)$/);
  assert.match(fact(step(run, "natgw"), "Security group"), /none/);
  assert.equal(layer(step(run, "natgw"), "ip").src, "10.20.10.50");
  assert.ok(step(run, "natgw").packet.find((l) => l.id === "l4").approx.includes("ports"));
  assert.match(step(run, "natgw").check.cmd, /aws ec2 describe-nat-gateways --nat-gateway-ids nat-0a21b2c3d4e5f6a70/);
  assert.match(fact(step(run, "natgw"), "Two views"), /NAT gateway guide describes this as translation to the Elastic IP.*flow logs record/);
  // The far end's MSS caps segments; PMTUD needs ICMP type 3 code 4 (the internet gateway path is 1500).
  assert.match(fact(step(run, "igw-nat"), "MSS"), /1460.*ICMP type 3 code 4/);
  assert.equal(fact(step(run, "vpc-route-2"), "Route"), "0.0.0.0/0 → igw1 (static)");
  assert.equal(fact(step(run, "igw-nat"), "Translation"), "source 10.20.10.50 → 203.0.113.40 (the NAT gateway's Elastic IP)");
  assert.equal(layer(step(run, "deliver"), "ip").src, "203.0.113.40");
  assert.equal(run.outcome, "deliver");
});

test("natgw-in: a new connection from the Internet to the NAT gateway's Elastic IP is dropped", () => {
  const run = trace({source: "client1", destination: "nat-a"});
  contract(run, "natgw-in");
  assert.deepEqual(ids(run), ["ingress", "igw-nat", "vpc-route", "nacl-in", "stop"]);
  assert.equal(step(run, "stop").at, "nat-a");
  assert.equal(step(run, "stop").drop, true);
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "igw-nat"), "Translation"), "destination 203.0.113.40 → 10.20.10.50 (the NAT gateway's private address)");
  assert.match(step(run, "stop").detail, /unsolicited/);
  assert.match(fact(step(run, "stop"), "Flow log"), /eni-0d71a2b3c4d5e6f70 192\.0\.2\.7 10\.20\.10\.50 51000 443 6 .*ACCEPT OK/);
  assert.match(fact(step(run, "stop"), "Source"), /repost\.aws\/knowledge-center\/vpc-analyze-inbound-traffic-nat-gateway/);
  // The knowledge-center way to confirm it: a Logs Insights query over the flow logs.
  assert.match(step(run, "stop").check.cmd, /^aws logs start-query .*dstAddr like '10\.20\.10\.50' and srcAddr like '192\.0\.2\.7'/);
  // Reachability Analyzer has no NAT gateway destination and does not model "no unsolicited inbound": ≈.
  const ra = step(run, "igw-nat").check;
  assert.equal(ra.approx, true);
  assert.match(ra.why, /not a supported destination/);
});

test("natgw-idle: after 350 seconds idle the NAT gateway answers with RST (R21)", () => {
  const run = trace({source: "app1", destination: "client1", idle: true});
  contract(run, "natgw-idle");
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "vpc-route", "nacl-in", "natgw"]);
  const s = step(run, "natgw");
  assert.equal(s.drop, true);
  assert.equal(run.outcome, "deny");
  assert.match(s.detail, /350 seconds/);
  assert.match(s.detail, /RST/);
  assert.match(s.check.cmd, /--metric-name IdleTimeoutCount/);
  // The metric counts the connection going idle; the RST is a real packet NAT-A → App-1 that flow logs can show.
  assert.doesNotMatch(JSON.stringify(s), /appear only in|counted only in/);
  assert.match(s.detail + fact(s, "Flow log"), /IdleTimeoutCount rose when the connection went idle/);
  assert.match(fact(s, "Flow log"), /NAT-A 10\.20\.10\.50 → App-1 10\.20\.1\.10 \(TCP flags 4 if logged\)/);
  assert.doesNotMatch(JSON.stringify(require("./flavors.js").get("vpc").notes), /appear only in|counted only in/);
  assert.equal(layer({packet: run.packet}, "l4").flags, "ACK");
});

test("no-public-ip: App-3's subnet routes 0/0 to the IGW, but App-3 has no public address (≈ 10)", () => {
  const run = trace({source: "app3", destination: "client1"});
  contract(run, "no-public-ip");
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "vpc-route", "igw-nat"]);
  assert.equal(fact(step(run, "vpc-route"), "Route"), "0.0.0.0/0 → igw1 (static)");
  const s = step(run, "igw-nat");
  assert.equal(s.drop, true);
  assert.match(s.detail, /≈/);
  assert.match(s.detail, /Reachability Analyzer flags the missing public IP/);
  assert.equal(run.outcome, "unreachable");
});

test("web-app and app-db: security groups that reference security groups", () => {
  const wa = trace({source: "web1", destination: "app1", dstPort: 8080});
  contract(wa, "web-app");
  assert.deepEqual(ids(wa), ["ingress", "sg-out", "nacl-out", "vpc-route", "nacl-in", "sg-in", "deliver"]);
  assert.match(fact(step(wa, "nacl-out"), "NACL"), /acl-pub/);
  assert.equal(fact(step(wa, "nacl-in"), "Rule"), "110");
  assert.match(fact(step(wa, "sg-in"), "Rule"), /sg-app: tcp 8080 from sg-web/);
  assert.equal(fact(step(wa, "vpc-route"), "Route"), "10.20.0.0/16 → local");
  assert.equal(wa.outcome, "deliver");
  const ad = trace({source: "app1", destination: "db1", dstPort: 5432});
  contract(ad, "app-db");
  assert.match(fact(step(ad, "sg-in"), "Rule"), /sg-db: tcp 5432 from sg-app/);
  assert.equal(ad.outcome, "deliver");
});

test("web-db: DB-1 accepts only members of sg-app", () => {
  const run = trace({source: "web1", destination: "db1", dstPort: 5432});
  contract(run, "web-db");
  const s = step(run, "sg-in");
  assert.equal(s.drop, true);
  assert.equal(run.outcome, "deny");
  assert.match(fact(s, "Flow log"), /^2 111122223333 eni-0d64a2b3c4d5e6f70 10\.20\.10\.20 10\.20\.20\.10 51000 5432 6 .*REJECT OK/);
});

test("nacl-deny-first: rule 90 deny beats rule 100 allow (R13)", () => {
  const run = trace({source: "scan1", destination: "web1"});
  contract(run, "nacl-deny-first");
  assert.deepEqual(ids(run), ["ingress", "igw-nat", "vpc-route", "nacl-in"]);
  const s = step(run, "nacl-in");
  assert.equal(s.drop, true);
  assert.equal(fact(s, "Rule"), "90");
  assert.equal(fact(s, "Evaluated"), "90");
  // The flow log names the private address: the record is on Web-1's ENI, after the IGW translated it.
  assert.match(fact(s, "Flow log"), /eni-0d63a2b3c4d5e6f70 192\.0\.2\.66 10\.20\.10\.20 51000 443 6 .*REJECT OK/);
  assert.equal(run.outcome, "deny");
});

test("same-subnet: no NACL step between two instances of one subnet (R14)", () => {
  const run = trace({source: "app1", destination: "app2"});
  contract(run, "same-subnet");
  assert.deepEqual(ids(run), ["ingress", "arp", "sg-out", "sg-in", "deliver"]);
  assert.match(step(run, "arp").detail, /≈/);
  assert.match(step(run, "arp").detail, /evaluate the rules when traffic enters and leaves the subnet, not as it is routed within a subnet/);
  assert.equal(layer(step(run, "arp"), "eth").dst, "02:1a:2b:3c:4d:62");
  assert.match(fact(step(run, "sg-in"), "Rule"), /sg-app: tcp 443 from sg-app/);
  assert.equal(run.outcome, "deliver");
});

test("nva / nva-off: the source/destination check on NVA-1 (R22)", () => {
  const on = trace({source: "app1", destination: "ext", externalIp: "172.16.5.5"});
  contract(on, "nva");
  assert.deepEqual(ids(on), ["ingress", "sg-out", "nacl-out", "vpc-route", "srcdst"]);
  assert.equal(fact(step(on, "vpc-route"), "Route"), "172.16.0.0/16 → nva1 (static)");
  const s = step(on, "srcdst");
  assert.equal(s.drop, true);
  assert.match(s.check.cmd, /aws ec2 describe-network-interfaces --network-interface-ids eni-0d66a2b3c4d5e6f70/);
  assert.match(s.check.why, /SourceDestCheck true/);
  assert.match(fact(s, "Flow log"), /may not appear in flow logs at all/);
  assert.doesNotMatch(fact(s, "Flow log"), /REJECT/);
  assert.equal(on.outcome, "deny");
  const off = trace({source: "app1", destination: "ext", externalIp: "172.16.5.5", srcDestOff: true});
  contract(off, "nva-off");
  assert.deepEqual(ids(off), ["ingress", "sg-out", "nacl-out", "vpc-route", "nacl-in", "sg-in", "deliver"]);
  assert.equal(off.outcome, "deliver");
  assert.match(off.host, /NVA-1/);
  assert.equal(layer(step(off, "deliver"), "ip").dst, "172.16.5.5");
});

test("reserved subnet addresses are rejected with the reason (R19), for instances and the NAT gateway", () => {
  const clone = () => JSON.parse(JSON.stringify(demo));
  const at = (ip, re) => { const c = clone(); c.instances.find((i) => i.id === "web1").ip = ip; assert.throws(() => validate(c), re); };
  at("10.20.10.1", /10\.20\.10\.1 is reserved for the VPC router/);
  at("10.20.10.2", /reserved for the Amazon-provided DNS/);
  at("10.20.10.3", /reserved by AWS for future use/);
  at("10.20.10.0", /the network address/);
  at("10.20.10.255", /broadcast/);
  const c = clone(); c.natGateways[0].ip = "10.20.10.1";
  assert.throws(() => validate(c), /NAT gateway NAT-A: 10\.20\.10\.1 is reserved for the VPC router/);
  const d = clone(); d.instances.find((i) => i.id === "web1").publicIp = "203.0.113.40";
  assert.throws(() => validate(d), /203\.0\.113\.40 is used twice/);
});

test("the Hybrid walks are not touched by the Inside-the-VPC objects", () => {
  const run = Lab.trace(demo, index, {flavor: "hybrid", source: "srv1", destination: "app1", protocol: "TCP", srcPort: 51000, dstPort: 443});
  assert.equal(run.outcome, "deliver");
  assert.ok(!run.nodes.igw1 && !run.nodes["nat-a"], "no Inside-the-VPC nodes in a Hybrid walk");
  // Route candidates print their origin the same way in both flavors.
  const out = Lab.trace(demo, index, {flavor: "hybrid", source: "app1", destination: "srv1", protocol: "TCP", srcPort: 51000, dstPort: 443});
  assert.equal(fact(step(out, "vpc-route"), "Candidates"), "10.10.0.0/16 → tgw1 (static) · 0.0.0.0/0 → nat-a (static)");
});

test("Internet hosts use a documentation range no on-prem interface is in", () => {
  assert.deepEqual(demo.internet.hosts.map((h) => h.ip), ["192.0.2.7", "192.0.2.66"]);
  const c = JSON.parse(JSON.stringify(demo));
  c.internet.hosts[0].ip = "198.51.100.7";
  assert.throws(() => validate(c), /internet host client1: 198\.51\.100\.7 is inside FW-1 Gi0\/0\/2 \(198\.51\.100\.10\/24\)/);
});
