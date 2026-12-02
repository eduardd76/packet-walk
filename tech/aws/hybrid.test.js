"use strict";
// The Hybrid flavor (DX · VPN · TGW): golden walks, each a row of the README's Hybrid table.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const Lab = require("./model.js");

const index = validate(demo);
const trace = (flow) => Lab.trace(demo, index, {flavor: "hybrid", protocol: "TCP", dstPort: 443, srcPort: 51000, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const layer = (s, id) => Object.fromEntries(s.packet.find((l) => l.id === id)?.fields ?? []);
const DX_IN = ["ingress", "fw", "handoff", "transit", "tgw-in", "tgw-route", "vpc-route", "nacl-in", "sg-in", "deliver"];
const DX_OUT = ["ingress", "sg-out", "nacl-out", "vpc-route", "tgw-in", "tgw-route", "transit", "edge-in", "fw", "core", "deliver"];
const ONPREM = new Set(["core1", "fw1", "ce1"]);
const reply = {source: "app1", destination: "srv1", srcPort: 443, dstPort: 51000, reply: true};
const DOTTED = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/i;

test("dx: App-Srv-1 → App-1 over Direct Connect and TGW-1", () => {
  const run = trace({source: "srv1", destination: "app1"});
  assert.deepEqual(ids(run), DX_IN);
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "dx");
  assert.deepEqual(run.steps.map((s) => s.at), ["core1", "fw1", "ce1", "dx", "tgw1", "tgw1", "vpc-app", "vpc-app", "vpc-app", "vpc-app"]);
  assert.equal(fact(step(run, "tgw-in"), "Route table"), "rt-onprem");
  assert.match(fact(step(run, "tgw-route"), "Route"), /10\.20\.0\.0\/16 → att-vpc-app \(propagated\)/);
  assert.equal(fact(step(run, "nacl-in"), "Rule"), "100");
  assert.match(fact(step(run, "nacl-in"), "TGW subnet NACL"), /acl-tgw outbound rule 100 allow/);
  assert.match(fact(step(run, "sg-in"), "Rule"), /sg-app: tcp 443 from 10\.10\.0\.0\/16/);
  assert.match(step(run, "tgw-in").check.cmd, /aws ec2 create-network-insights-path --source tgw-attach-0e02a1b2c3d4e5f60 .*--destination i-0a61b2c3d4e5f6a70 .*· aws ec2 start-network-insights-analysis/);
  assert.match(step(run, "tgw-in").check.why, /AWS side/);
  for (const s of run.steps.filter((s) => !ONPREM.has(s.at))) {
    assert.ok(fact(s, "On-prem equivalent"), s.id + " has an On-prem equivalent");
    assert.equal(s.check.on, "AWS CLI", s.id);
  }
  for (const s of run.steps.filter((s) => ONPREM.has(s.at))) assert.ok(["Core-1", "FW-1", "CE-1"].includes(s.check.on), s.id);
  assert.ok(!run.steps.some((s) => s.at.startsWith("dxgw")), "the DXGW is never on the data path (R9)");
  assert.deepEqual(run.links.find(([a, b]) => a === "dx" && b === "dxgw1")?.[2], {kind: "control", label: "BGP · route reflector"});
  assert.match(fact(step(run, "transit"), "DXGW"), /DXGW-Hub .*never on the data path/);
  assert.equal(run.nodes.dxgw1.type, "Controller");
  assert.equal(run.nodes.vgw1.compact, true);
  assert.deepEqual(run.legs.map((l) => l.label), ["On-prem", "Direct Connect", "AWS"]);
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 1, 2, 3, 3, 3, 3, 3, 3]);
});

test("dx-reply: App-1 → App-Srv-1, the reply in the same connection", () => {
  const run = trace(reply);
  assert.deepEqual(ids(run), DX_OUT);
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "sg-out").facts.find(([k]) => k === "Rule")[1], "tracked connection (response to an allowed flow)");
  assert.equal(fact(step(run, "nacl-out"), "Rule"), "100");
  const tr = step(run, "tgw-route");
  assert.match(fact(tr, "Candidates"), /10\.10\.0\.0\/16 → att-dxgw \(Direct Connect gateway\).*10\.10\.0\.0\/16 → att-vpn \(Site-to-Site VPN\)/);
  assert.match(fact(tr, "Route"), /10\.10\.0\.0\/16 → att-dxgw/);
  assert.match(fact(tr, "Why"), /static, then prefix list, then Direct Connect gateway, then Site-to-Site VPN/);
  assert.equal(tr.badge.text, "DXGW wins over VPN");
  assert.equal(fact(step(run, "fw"), "Session"), "hit (INSIDE-AWS-DX)");
  assert.equal(step(run, "edge-in").at, "ce1");
  assert.match(step(run, "ingress").check.cmd, /--source i-0a61b2c3d4e5f6a70 --destination-ip 10\.10\.20\.15/);
  assert.deepEqual(run.legs.map((l) => l.label), ["AWS", "Direct Connect", "On-prem"]);
});

test("aws-new: App-1 opens a new connection to App-Srv-1", () => {
  const run = trace({source: "app1", destination: "srv1"});
  assert.deepEqual(ids(run), DX_OUT);
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "fw"), "Zone pair"), "AWS-DX-INSIDE");
  assert.match(fact(step(run, "fw"), "Policy"), /^inspect tcp 443/);
  assert.equal(fact(step(run, "fw"), "Session"), "created (AWS-DX-INSIDE)");
  assert.notEqual(fact(step(run, "sg-out"), "Rule"), "tracked connection (response to an allowed flow)");
});

test("x-ray: the VIF's 802.1Q tag on the wire, gone inside AWS, the ENI MAC at delivery; MSS clamped by the TGW (≈)", () => {
  const run = trace({source: "srv1", destination: "app1"});
  assert.deepEqual(run.packet.map((l) => l.id), ["eth", "ip", "l4"]);
  assert.deepEqual(step(run, "handoff").packet.map((l) => l.id), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(layer(step(run, "handoff"), "dot1q").VLAN, "801");
  assert.deepEqual(step(run, "transit").packet.map((l) => l.id), ["ip", "l4"]);
  assert.equal(layer(step(run, "deliver"), "eth").dst, "02:1a:2b:3c:4d:61");
  assert.equal(layer(step(run, "deliver"), "eth").src, "VPC router MAC");
  const back = trace(reply);
  assert.equal(layer(step(back, "ingress"), "l4").MSS, "8961");
  assert.equal(layer(step(back, "tgw-route"), "l4").MSS, "8460");
  assert.ok(step(back, "tgw-route").packet.find((l) => l.id === "l4").approx.includes("MSS"));
  assert.deepEqual(step(back, "transit").packet.map((l) => l.id), ["eth", "dot1q", "ip", "l4"]);
  assert.deepEqual(step(back, "edge-in").packet.map((l) => l.id), ["eth", "ip", "l4"]);
  assert.equal(layer(step(back, "deliver"), "eth").dst, "00:50:56:0a:14:0f");
  for (const r of [run, back]) for (const s of r.steps) for (const l of s.packet) for (const [, v] of l.fields) assert.ok(!DOTTED.test(v), s.id + " " + l.id + ": " + v);
});
