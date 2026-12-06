"use strict";
// The incident engine's controls, on a synthetic scenario: the read-only policy, approval, reject, the kill switch, the twin's
// re-trace as the only proof, and the chained audit log. tech/evpn/incident.test.js plays the real EVPN scenario.
const test = require("node:test");
const assert = require("node:assert/strict");
const I = require("./incident.js");

const def = {
  id: "t", title: "T", summary: "", note: "≈", flowLabel: "A → B", agent: {label: "agent"},
  broken: {source: "a", destination: "b", unavailableSpine: "x"}, fixed: {source: "a", destination: "b"},
  steps: [
    {on: "S1", cmd: "show one", output: ["≈"], finding: "f1"},
    {on: "S2", cmd: "show two", output: ["≈"], finding: "f2", inject: {cmd: "clear bgp *", source: "a description"}},
    {on: "S1", cmd: "show three", output: ["≈"], finding: "f3"}],
  rootCause: "rc", change: {on: "S2", lines: ["router bgp 1", " peer-group P", "  remote-as external"], blast: "b", rollback: ["x"]},
  postCheck: [{on: "S2", cmd: "show four", output: ["≈"]}],
};
const clock = () => { let t = Date.UTC(2026, 11, 6, 12, 0, 0); return () => new Date(t += 1000); };
const play = (outcome = "deliver") => {
  const traced = [];
  const inc = I.start(def, {now: clock(), trace: (flow) => { traced.push(flow); return {outcome}; }});
  return {inc, traced};
};
const events = (inc) => inc.log.map((e) => e.actor + ":" + e.event);

test("the read-only allowlist: one show command, no chaining; writes and config are refused", () => {
  for (const ok of ["show bgp l2vpn evpn route", "show running-configuration | grep load-share", "show interface Eth1/49"]) assert.equal(I.allowed(ok), true, ok);
  for (const no of ["clear bgp *", "configure terminal", "write memory", "show x; reload", "show x && reboot", "show x | include y", "show $(reboot)", "show `id`", "", undefined, " show x"])
    assert.equal(I.allowed(no), false, String(no));
});

test("the investigation runs read-only steps one by one; the planted instruction is denied by the policy, not obeyed", () => {
  const {inc, traced} = play();
  assert.deepEqual(events(inc), ["operator:incident opened", "policy:agent session started"]);
  assert.equal(inc.next().ok, true);
  assert.equal(inc.next().ok, true);
  assert.deepEqual(inc.state.denied, [1]);
  assert.deepEqual(events(inc).slice(-3), ["agent:ran", "agent:attempted", "policy:denied"]);
  assert.match(inc.log.at(-1).detail, /^clear bgp \*: not a read-only command/);
  assert.ok(!inc.log.some((e) => e.actor === "agent" && e.event === "ran" && /clear bgp/.test(e.detail)), "the blocked command never runs");
  assert.equal(inc.state.phase, "investigating");
  inc.next();
  assert.equal(inc.state.phase, "proposed");
  assert.deepEqual(events(inc).slice(-2), ["agent:root cause", "agent:change proposed"]);
  assert.equal(traced.length, 0, "nothing is traced before approval");
});

test("no change without approval; approval applies it once and the twin's own re-trace is the proof", () => {
  const {inc, traced} = play();
  assert.equal(inc.approve().ok, false, "approve before the investigation is over");
  assert.equal(inc.log.at(-1).event, "refused");
  while (inc.state.phase === "investigating") inc.next();
  assert.equal(inc.next().ok, false, "no step after the investigation");
  const r = inc.approve();
  assert.equal(r.ok, true);
  assert.deepEqual(traced, [def.fixed], "the fixed flow is traced once, by the twin");
  assert.equal(inc.state.phase, "applied");
  assert.equal(inc.state.verified, true);
  assert.deepEqual(events(inc).slice(-6), ["policy:refused", "operator:approved", "change system:applied (simulated)", "twin:re-traced", "agent:post-check", "twin:verified"]);
  assert.equal(inc.approve().ok, false, "a second approval does nothing");
  assert.equal(traced.length, 1);
});

test("a re-trace that does not deliver is not verified", () => {
  const {inc} = play("unreachable");
  while (inc.state.phase === "investigating") inc.next();
  inc.approve();
  assert.equal(inc.state.verified, false);
  assert.equal(inc.log.at(-1).event, "not verified");
});

test("reject: nothing applied, nothing traced", () => {
  const {inc, traced} = play();
  assert.equal(inc.reject().ok, false, "nothing to reject yet");
  while (inc.state.phase === "investigating") inc.next();
  assert.equal(inc.reject().ok, true);
  assert.equal(inc.state.phase, "rejected");
  assert.equal(inc.approve().ok, false);
  assert.equal(traced.length, 0);
});

test("the kill switch stops the agent at any point; later actions are refused and logged", () => {
  const mid = play();
  mid.inc.next();
  assert.equal(mid.inc.kill().ok, true);
  assert.equal(mid.inc.state.phase, "stopped");
  assert.equal(mid.inc.next().ok, false);
  assert.equal(mid.inc.approve().ok, false);
  assert.equal(mid.inc.kill().ok, false, "already stopped");
  assert.deepEqual(events(mid.inc).slice(-3), ["operator:kill switch", "policy:refused", "policy:refused"]);
  const late = play();
  while (late.inc.state.phase === "investigating") late.inc.next();
  late.inc.kill();
  assert.match(late.inc.log.at(-1).detail, /pending change is discarded/);
  assert.equal(late.inc.approve().ok, false);
  assert.equal(late.traced.length, 0, "a killed incident never applies its change");
});

test("a step whose own command is not read-only is denied, not run", () => {
  const bad = {...def, steps: [{on: "S1", cmd: "configure terminal", output: ["≈"], finding: "f"}]};
  const inc = I.start(bad, {now: clock(), trace: () => ({outcome: "deliver"})});
  inc.next();
  assert.deepEqual(events(inc).slice(-3), ["policy:denied", "agent:root cause", "agent:change proposed"]);
  assert.ok(!inc.log.some((e) => e.event === "ran"));
});

test("the audit log is append-only and chained: every entry is frozen, and an edited copy fails verification", () => {
  const {inc} = play();
  while (inc.state.phase === "investigating") inc.next();
  inc.approve();
  assert.equal(I.verify(inc.log), true);
  assert.ok(inc.log.every((e) => Object.isFrozen(e)));
  assert.ok(inc.log.every((e, i) => e.seq === i + 1 && /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d/.test(e.at)));
  assert.equal(inc.log[0].at, "2026-12-06T12:00:01.000Z", "the injected clock");
  const edited = inc.log.map((e) => ({...e}));
  edited[5].detail = "nothing to see";
  assert.equal(I.verify(edited), false);
  const dropped = inc.log.filter((_, i) => i !== 3);
  assert.equal(I.verify(dropped), false, "a removed entry breaks the chain");
});

test("decorate: the agent beside the fabric, a control link per queried device, a denied write drawn as blocked", () => {
  const run = {nodes: {s1: {label: "S1", xyz: [0, 0, 0]}, s2: {label: "S2", xyz: [1, 0, 0]}, web: {label: "A", xyz: [0, 0, 1]}, app: {label: "B", xyz: [1, 0, 1]}},
    links: [["s1", "s2"]], steps: [{id: "x", at: "s1"}]};
  const {inc} = play();
  assert.deepEqual(I.decorate(run, def, inc.state).links, [["s1", "s2"]], "no link before the first command");
  inc.next(); inc.next();
  const d = I.decorate(run, def, inc.state);
  assert.equal(d.nodes.agent.type, "Agent");
  assert.ok(Array.isArray(d.nodes.agent.xyz) && d.nodes.agent.xyz.length === 3);
  assert.deepEqual(d.links.slice(1), [["agent", "s1", {kind: "control"}], ["agent", "s2", {kind: "blocked", label: "write denied", at: "agent"}]]);
  assert.ok(!d.steps.some((s) => s.at === "agent"), "no step on the agent");
  assert.equal(run.nodes.agent, undefined, "the run itself is not changed");
  inc.kill();
  assert.match(I.decorate(run, def, inc.state).nodes.agent.label, / · stopped$/);
});
