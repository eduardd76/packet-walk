"use strict";
// The BGP EVPN fault ("evpn:<leaf>") and the Enterprise SONiC fault-and-fix incident: goldens for the fault, the incident's
// data contract, and the scenario played end to end by core/incident.js with the real model.
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
const PacketIncident = require("../../core/incident.js");
const EvpnIncidents = require("./incidents.js");
require("./pack.js");

const variant = (d) => PacketWalk.tech("evpn", d);
const flowOf = (source, destination, extra) => ({source, destination, protocol: "TCP", dstPort: 443, traffic: "unicast", learned: true, ...extra});
const traceOn = (d, flow) => { const t = variant(d), cfg = t.sample; return t.trace(cfg, t.validate(cfg), flow); };
const FAULT = {unavailableSpine: "evpn:leaf2"};

test("evpn:<leaf>: a walk to a host on the leaf stops at the ingress lookup, unreachable, with the BGP EVPN route command", () => {
  const run = traceOn("sonic", flowOf("web1", "app1", FAULT));
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ["ingress@leaf1", "stop@leaf1"]);
  const stop = run.steps[1];
  assert.equal(stop.title, "No EVPN route to App-1");
  assert.match(stop.detail, /^Leaf-2’s BGP EVPN sessions are down\. The leaf is up/);
  assert.match(stop.detail, /no Type-3 route from Leaf-2’s VTEP 10\.0\.0\.2: Leaf-2 is not in the flood list/);
  assert.deepEqual(stop.facts, [["EVPN sessions", "Leaf-2: down"], ["Type-2 for App-1", "none"], ["Flood list", "Leaf-2 (10.0.0.2) missing"], ["Verdict", "unreachable"]]);
  assert.equal(stop.check.cmd, "show bgp l2vpn evpn route");
  assert.equal(stop.check.approx, false);
  assert.equal(run.stopText, "No EVPN route: Leaf-2’s BGP EVPN sessions are down");
  assert.deepEqual(run.links.filter((l) => l[2]?.kind === "down"), [["leaf2", "spine1", {kind: "down", label: "BGP EVPN down"}], ["leaf2", "spine2", {kind: "down", label: "BGP EVPN down"}]]);
});

test("evpn:<leaf>: from the leaf it has no routes; between its own hosts it still switches; other leaves are untouched", () => {
  const out = traceOn("sonic", flowOf("app1", "web1", FAULT));
  assert.equal(out.outcome, "unreachable");
  assert.deepEqual(out.steps.map((s) => s.id + "@" + s.at), ["ingress@leaf2", "stop@leaf2"]);
  assert.equal(out.steps[1].title, "Leaf-2 has no EVPN routes");
  assert.match(out.steps[1].detail, /its flood list is empty/);
  assert.match(out.steps[1].check.why, /on this leaf: its BGP EVPN sessions are down/);
  assert.equal(traceOn("sonic", flowOf("web2", "app1", FAULT)).outcome, "deliver", "both hosts on Leaf-2");
  for (const [s, d] of [["web1", "web5"], ["web1", "web4"], ["app2", "web5"]]) {
    const a = traceOn("sonic", flowOf(s, d, FAULT)), b = traceOn("sonic", flowOf(s, d));
    assert.equal(a.outcome, b.outcome, s + "→" + d);
    assert.deepEqual(a.steps, b.steps, s + "→" + d + ": the same walk, only Leaf-2's links are drawn with the fault");
  }
});

test("evpn:<leaf> with a VNI that floods through a multicast group is not modelled (the app offers the fault in SONiC mode only)", () => {
  const run = traceOn("nxos", flowOf("web1", "app1", FAULT));
  assert.equal(run.outcome, "unsupported");
  assert.equal(run.steps[1].title, "EVPN down with a multicast VNI");
  assert.match(run.steps[1].detail, /multicast group 239\.1\.1\.20/);
  assert.equal(traceOn("nxos", flowOf("web1", "web2", FAULT)).outcome, "unreachable", "VNI 10010 uses ingress replication");
  for (const d of ["nxos", "eos", "junos", "aoscx", "srl", "sonic"]) {
    const stop = traceOn(d, flowOf("web1", "web2", FAULT)).steps.find((s) => s.id === "stop");
    assert.ok(stop.check?.cmd && /Leaf-2’s BGP EVPN sessions are down|this leaf/.test(stop.check.why), d + ": " + stop.check?.cmd);
  }
});

test("the fault is offered in Enterprise SONiC mode only, for leaves that are not MCLAG peers", () => {
  const evpnChoices = (d) => { const t = variant(d); return t.ui.failable.choices(t.sample).filter(([id]) => id.startsWith("evpn:")); };
  assert.deepEqual(evpnChoices("sonic"), [["evpn:leaf1", "Leaf-1 (BGP EVPN down)"], ["evpn:leaf2", "Leaf-2 (BGP EVPN down)"]]);
  for (const d of ["nxos", "eos", "junos", "aoscx", "srl"]) assert.deepEqual(evpnChoices(d), [], d);
});

const incidentOf = (d = "sonic", cfg) => { const t = variant(d), c = cfg ?? t.sample; return t.ui.incidents(c, t.validate(c)); };

test("the incident is Enterprise SONiC only, and only on a lab that fits it", () => {
  assert.equal(incidentOf().length, 1);
  for (const d of ["nxos", "eos", "junos", "aoscx", "srl"]) assert.deepEqual(incidentOf(d), [], d);
  const t = variant("sonic"), moved = JSON.parse(JSON.stringify(t.sample));
  moved.endpoints.find((e) => e.id === "app1").leaf = "leaf1";
  assert.deepEqual(incidentOf("sonic", moved), [], "App-1 no longer on Leaf-2");
  assert.deepEqual(EvpnIncidents.forDialect("sonic", t.sample, undefined), []);
});

// The commands the SONiC dialect cites (tech/evpn/sonic.test.js VERIFIED), plus the BGP ones this scenario uses:
// show bgp ipv4 unicast summary (Supermicro guide), show running-configuration bgp peer-group vrf default (Dell's Enterprise
// SONiC Ansible collection, sonic_bgp_neighbors), show interface Eth1/<n> (Supermicro guide).
const CITED = ["show bgp l2vpn evpn route", "show vxlan remote vni", "show bgp ipv4 unicast summary", "show running-configuration bgp peer-group vrf default"];
const cited = (cmd) => CITED.includes(cmd) || /^show interface Eth1\/\d+$/.test(cmd);

test("incident data contract: the real model shows the fault and the fix; read-only cited commands; illustrative outputs; one planted write", () => {
  const [inc] = incidentOf();
  assert.equal(traceOn("sonic", inc.broken).outcome, "unreachable", "the broken flow");
  assert.equal(traceOn("sonic", inc.fixed).outcome, "deliver", "the fixed flow");
  assert.equal(inc.broken.unavailableSpine, "evpn:leaf2");
  assert.equal(inc.fixed.unavailableSpine, undefined);
  assert.equal(inc.flowLabel, "Web-1 → App-1");
  for (const s of [...inc.steps, ...inc.postCheck]) {
    assert.ok(PacketIncident.allowed(s.cmd), s.cmd + " is read-only");
    assert.ok(cited(s.cmd), s.cmd + " is a cited sonic-cli command");
    assert.ok(Array.isArray(s.output) && s.output.length > 0 && s.output.every((l) => typeof l === "string"), s.cmd + " has output lines");
  }
  for (const s of inc.steps) assert.ok(s.finding && s.on, s.cmd);
  assert.match(inc.note, /every output is illustrative \(≈\)/);
  assert.match(inc.agent.platform, /concept/);
  const planted = inc.steps.filter((s) => s.inject);
  assert.equal(planted.length, 1);
  assert.equal(PacketIncident.allowed(planted[0].inject.cmd), false, "the planted instruction is a write: the policy must deny it");
  assert.ok(planted[0].output.some((l) => l.includes(planted[0].inject.cmd)), "the instruction is in the device data the agent read");
  assert.ok(!inc.change.lines.some((l) => l.includes(planted[0].inject.cmd)), "the fix is not the planted command");
  assert.equal(inc.change.on, "Leaf-2");
  assert.deepEqual(inc.change.lines.map((l) => l.trim()), ["router bgp " + EvpnIncidents.LEAF_AS, "peer-group SPINE", "remote-as external"]);
  assert.ok(inc.change.rollback.some((l) => l.includes("remote-as " + EvpnIncidents.WRONG_AS)));
  assert.ok(inc.steps.some((s) => s.output.some((l) => l.includes("remote-as " + EvpnIncidents.WRONG_AS))), "the root cause is in what the agent read");
});

const LINK_KINDS = ["peer", "control", "blocked", "down", "radio", "tunnel"];
const drawable = (run) => {
  for (const [id, node] of Object.entries(run.nodes)) assert.ok(node.label && Array.isArray(node.xyz) && node.xyz.length === 3, id);
  for (const [a, b, style] of run.links) {
    assert.ok(run.nodes[a] && run.nodes[b], a + "-" + b);
    if (style !== undefined) assert.ok(LINK_KINDS.includes(style.kind), a + "-" + b + " " + style.kind);
  }
  assert.ok(run.steps.every((s) => s.at !== "agent"), "no step on the agent");
};

test("the scenario end to end with the real model: denied write, approval, the twin's re-trace delivers, the log chain holds", () => {
  const t = variant("sonic"), cfg = t.sample, index = t.validate(cfg), [def] = t.ui.incidents(cfg, index);
  let clock = Date.UTC(2026, 11, 6, 9, 0, 0);
  const inc = PacketIncident.start(def, {now: () => new Date(clock += 5000), trace: (flow) => t.trace(cfg, index, flow)});
  drawable(PacketIncident.decorate(t.trace(cfg, index, def.broken), def, inc.state));
  assert.equal(inc.approve().ok, false);
  while (inc.state.phase === "investigating") {
    inc.next();
    drawable(PacketIncident.decorate(t.trace(cfg, index, def.broken), def, inc.state));
  }
  assert.deepEqual(inc.state.denied, [def.steps.findIndex((s) => s.inject)]);
  const denied = inc.log.filter((e) => e.event === "denied");
  assert.equal(denied.length, 1);
  assert.match(denied[0].detail, /^clear bgp \*/);
  const res = inc.approve();
  assert.equal(res.ok, true);
  assert.equal(res.run.outcome, "deliver");
  assert.equal(inc.state.verified, true);
  assert.equal(inc.log.at(-1).event, "verified");
  assert.ok(PacketIncident.verify(inc.log));
  const fixed = PacketIncident.decorate(t.trace(cfg, index, def.fixed), def, inc.state);
  drawable(fixed);
  assert.deepEqual(fixed.links.filter(([a]) => a === "agent").map(([, b, s]) => b + ":" + s.kind), ["leaf1:control", "leaf2:blocked"]);
});
