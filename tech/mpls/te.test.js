"use strict";
// Golden traces for the MPLS SR-TE + TI-LFA flavor. Each of the first tests is a row of the README's SR-TE table.
const test = require("node:test");
const assert = require("node:assert/strict");
const Te = require("./te.js");
const MplsConfig = require("./config.js");
const MplsLab = require("./model.js");
const MplsPacks = require("./packs.js");

const demo = MplsConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => MplsLab.trace(cfg, MplsConfig.validate(cfg), {protocol: "TCP", dstPort: 443, flavor: "te", ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const where = (run) => run.steps.map((s) => s.id + "@" + s.at);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, id, key) => layer(s, id)?.fields.find(([k]) => k === key)?.[1];
const labels = (s) => s.packet.filter((l) => l.group === "MPLS label stack").map((l) => l.fields.find(([k]) => k === "label")[1]);
const kit = MplsPacks.forFlavor("te");

// ---- README table ----
test("B1 → B2-voice (color 100): steered into AVOID-P1, PE1 uses its own adjacency to P2, P2 pops 16004", () => {
  const run = trace({source: "hb1", destination: "hb2v"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "steer@pe1", "impose@pe1", "penultimate@p2", "vpn-label@pe2", "egress-lookup@pe2", "deliver@pe2"]);
  assert.equal(fact(step(run, "lookup"), "Color"), "100");
  assert.equal(fact(step(run, "steer"), "SR policy"), "AVOID-P1 · color 100 · endpoint 10.0.0.4");
  assert.equal(fact(step(run, "steer"), "Segment list"), "Adj PE1→P2 24101 ≈ | 16004 (PE2)");
  assert.equal(step(run, "steer").check.cmd, "show segment-routing traffic-eng policy color 100 endpoint ipv4 10.0.0.4");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24007"], "the first SID is PE1's own adjacency: it picks the interface and is not pushed");
  assert.deepEqual(labels(step(run, "penultimate")), ["24007"]);
  assert.deepEqual(labels(step(run, "vpn-label")), []);
  assert.ok(!run.steps.some((s) => s.at === "p1"), "the policy avoids P1");
  assert.equal(run.steering, "SR policy AVOID-P1 (color 100)");
});

test("B1 → B2 (no color): the same PEs, the IGP shortest path through P1", () => {
  const run = trace({source: "hb1", destination: "hb2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "vpn-label@pe2", "egress-lookup@pe2", "deliver@pe2"]);
  assert.equal(fact(step(run, "lookup"), "Color"), "None");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24007"]);
  assert.equal(run.steering, "IGP shortest path");
});

test("A1 → A3 (color 200): a policy reaches PE3, which has no prefix-SID, with an adjacency SID; the stack shrinks hop by hop", () => {
  const run = trace({source: "ha1", destination: "ha3"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "steer@pe1", "impose@pe1", "swap-1@p1", "pop-1@p2", "pop-2@p3", "vpn-label@pe3", "deliver@pe3"]);
  assert.deepEqual(labels(step(run, "impose")), ["16006", "24101", "24006"]);
  assert.deepEqual(labels(step(run, "swap-1")), ["16006", "24101", "24006"]);
  assert.deepEqual(labels(step(run, "pop-1")), ["24101", "24006"], "P2 pops P3's node SID (PHP)");
  assert.deepEqual(labels(step(run, "pop-2")), ["24006"], "P3 pops its own adjacency SID and sends on the link to PE3");
  assert.ok(layer(step(run, "impose"), "seg2").approx.includes("label"), "adjacency SIDs are illustrative");
  assert.ok(!layer(step(run, "impose"), "seg1").approx.includes("label"), "node SIDs are exact");
});

test("TI-LFA link protection, P1–P2 down: PLR P1 pushes the repair list (PE1, then the PE1–P2 adjacency) over 16004", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "repair@p1", "pop-1@pe1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24006"]);
  const repair = step(run, "repair");
  assert.deepEqual(labels(repair), ["24101", "16004", "24006"], "16001 is popped by P1 itself (PE1 is its neighbour): the adjacency label goes on top of 16004");
  assert.equal(fact(repair, "PLR"), "P1");
  assert.equal(fact(repair, "Protects"), "Link P1–P2");
  assert.equal(fact(repair, "Post-convergence path"), "P1 → PE1 → P2 → PE2");
  assert.equal(fact(repair, "Repair list"), "16001 (PE1, popped here) | Adj PE1→P2 24101 ≈");
  assert.equal(repair.check.cmd, "show isis fast-reroute 10.0.0.4/32 detail");
  assert.equal(repair.check.on, "P1");
  assert.deepEqual(labels(step(run, "pop-1")), ["16004", "24006"], "PE1 pops its own adjacency SID and sends on the PE1–P2 link");
  assert.deepEqual(labels(step(run, "penultimate")), ["24006"]);
  assert.ok(run.links.some(([a, b, s]) => a === "p1" && b === "p2" && s?.kind === "down" && s.label === "P1–P2 down"));
  assert.ok(!run.links.some(([a, b, s]) => a === "p1" && b === "p2" && !s));
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 1, 1, 2, 2, 2, 2, 2]);
  assert.equal(run.legs.length, 2);
});

test("TI-LFA node protection, P1 down: PLR PE1 has a node-protecting LFA via P2, no repair labels", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "p1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "repair@pe1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
  const repair = step(run, "repair");
  assert.equal(fact(repair, "PLR"), "PE1");
  assert.equal(fact(repair, "Protects"), "Node P1");
  assert.equal(fact(repair, "Post-convergence path"), "PE1 → P2 → PE2");
  assert.equal(fact(repair, "Repair list"), "None (the original label alone)");
  assert.match(repair.detail, /loop-free alternate/);
  assert.equal(repair.check.approx, true);
  assert.ok(!/P node|Q node/.test(repair.check.why));
  assert.deepEqual(labels(repair), ["16004", "24006"]);
  assert.equal(run.unavailableSpine, "p1");
});

test("After convergence, P1–P2 down: the new shortest path PE1 → P2 → PE2, no repair labels", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2", converged: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
  assert.equal(fact(step(run, "resolve"), "IGP path"), "PE1 → P2 → PE2 · metric 40");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24006"]);
  assert.equal(run.legs, undefined);
});

test("After convergence, P1 down: the same path, plain SR", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "p1", converged: true});
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
});

test("B1 → B2-voice, link PE1–P2 down (repair phase): the headend invalidates the policy at once, IGP path via P1", () => {
  const run = trace({source: "hb1", destination: "hb2v", unavailableSpine: "link:pe1-p2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "vpn-label@pe2", "egress-lookup@pe2", "deliver@pe2"]);
  assert.match(step(run, "resolve").detail, /AVOID-P1 is down/);
  assert.match(step(run, "resolve").detail, /at once when its own first-hop link fails/);
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24007"]);
});

test("steered CEF entry: the binding SID, the VPN label imposed; PE checks say no VRF lookup", () => {
  const run = trace({source: "hb1", destination: "hb2v"});
  assert.match(step(run, "impose").check.why, /^via local-label 24200 \(SR policy color 100, endpoint 10\.0\.0\.4\), labels imposed \{24007\}/);
  const link = trace({source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"});
  assert.match(step(link, "pop-1").detail, /a labelled packet needs no VRF lookup here/);
  assert.match(step(link, "resolve").check.why, /marked \(!\)/);
  assert.match(step(link, "repair").check.why, /lists it as the backup path/);
});

// ---- Edges ----
test("failLink is accepted as a flow key too", () => {
  const run = trace({source: "ha1", destination: "ha2", failLink: ["p2", "p1"]});
  assert.equal(step(run, "repair").at, "p1");
});

test("no repair path: P2–PE2 down cuts PE2 off, P2 drops", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "link:p2-pe2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run).slice(-1), ["stop@p2"]);
  const conv = trace({source: "ha1", destination: "ha2", unavailableSpine: "link:p2-pe2", converged: true});
  assert.equal(conv.outcome, "unreachable");
  assert.equal(conv.steps.at(-1).at, "pe1");
});

test("a failure off the path changes nothing", () => {
  const run = trace({source: "ha1", destination: "ha2", unavailableSpine: "link:p3-pe3"});
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
});

test("after convergence a policy whose adjacency is down is invalid: the route falls back to the IGP path", () => {
  const run = trace({source: "hb1", destination: "hb2v", unavailableSpine: "link:pe1-p2", converged: true});
  assert.equal(run.outcome, "deliver");
  assert.ok(step(run, "resolve") && !step(run, "steer"));
  assert.match(step(run, "resolve").detail, /AVOID-P1 is down/);
});

test("without a policy for its color a colored route uses the IGP path; PE3 then has no label", () => {
  const cfg = clone();
  delete cfg.policies;
  const run = traceOn(cfg, {source: "ha1", destination: "ha3"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.steps.at(-1).id, "stop");
});

test("every step has an IOS XR command and an x-ray stack, labels ≤ 10 chars, badges ≤ 32", () => {
  for (const pack of kit.packs) for (const preset of pack.presets) {
    const run = MplsLab.trace(demo, MplsConfig.validate(demo), {...kit.resolveFlow(preset, demo), flavor: "te"});
    for (const s of run.steps) {
      assert.ok(s.check && s.check.cmd && s.check.why && s.check.on, preset.id + "/" + s.id);
      const text = JSON.stringify([s.title, s.detail, s.facts, s.check, s.badge ?? ""]);
      assert.ok(!/undefined|NaN|(?<!-)\bnull\b|\[object/.test(text), preset.id + "/" + s.id + ": " + text);
      if (s.badge) assert.ok(s.badge.text.length <= 32, s.badge.text);
      assert.ok(s.label.length <= 10, s.label);
      assert.ok(s.packet.length > 0);
    }
  }
});

// ---- Use cases ----
test("use cases: groups, outcomes, verify placeholders resolve", () => {
  const expected = {"te-steer": {voice: "deliver", plain: "deliver"}, "te-adj": {"a1-a3": "deliver"},
    "tilfa-link": {link: "deliver"}, "tilfa-node": {node: "deliver"}, "tilfa-converged": {"link-conv": "deliver", "node-conv": "deliver"}};
  assert.deepEqual(kit.packs.map((p) => p.id), Object.keys(expected));
  assert.ok(kit.packs.every((p) => ["SR-TE", "TI-LFA"].includes(p.group) && p.flavor === "te"));
  for (const pack of kit.packs) {
    assert.deepEqual(pack.presets.map((p) => p.id), Object.keys(expected[pack.id]));
    for (const preset of pack.presets) {
      assert.ok(kit.available(preset, demo), preset.id);
      const run = MplsLab.trace(demo, MplsConfig.validate(demo), {...kit.resolveFlow(preset, demo), flavor: "te"});
      assert.equal(run.outcome, expected[pack.id][preset.id], preset.id);
    }
    for (const cmd of pack.verify) assert.ok(!kit.resolve(cmd, demo).includes("{"), cmd);
    for (const {type, id} of kit.entitiesFor(pack, demo)) assert.ok(kit.find(demo, type, id), type + "/" + id);
  }
  assert.equal(kit.resolveFlow(kit.packs[3].presets[0], demo).converged, false, "TI-LFA presets default to the repair phase");
});

// ---- Validation ----
test("a lab without policies validates; steering presets are unavailable, TI-LFA ones still run", () => {
  const cfg = clone();
  delete cfg.policies;
  for (const s of cfg.sites) delete s.color;
  MplsConfig.validate(cfg);
  const steer = kit.packs.find((p) => p.id === "te-steer").presets[0];
  assert.equal(kit.available(steer, cfg), false);
  assert.equal(kit.available(kit.packs.find((p) => p.id === "tilfa-link").presets[0], cfg), true);
});

test("invalid policies and colors are rejected", () => {
  const bad = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => MplsConfig.validate(cfg), re); };
  bad((c) => { c.policies[0].segments = []; }, /at least one segment/);
  bad((c) => { c.policies[0].segments = ["px", "pe2"]; }, /px/);
  bad((c) => { c.policies[0].headend = "nope"; }, /headend/);
  bad((c) => { c.policies[0].endpoint = "p1"; }, /PE/);
  bad((c) => { c.policies[0].color = 0; }, /color/);
  bad((c) => { c.policies[0].color = "gold"; }, /color/);
  bad((c) => { c.sites[0].color = -1; }, /color/);
  bad((c) => { c.policies[0].segments = [{adj: ["pe1", "pe2"]}, "pe2"]; }, /not a link/);
  bad((c) => { c.policies[0].segments = [{adj: ["p2", "pe2"]}]; }, /starts at P2/);
  bad((c) => { c.policies[0].segments = ["p2"]; }, /ends at P2/);
  bad((c) => { c.policies[0].segments = ["pe3", "pe2"]; }, /no prefix-SID/);
  bad((c) => { c.policies[1].color = 100; c.policies[1].endpoint = "pe2"; c.policies[1].segments = ["pe2"]; }, /twice/);
  bad((c) => { c.policies = "x"; }, /policies/);
});

test("a failed link that is not a link is rejected", () => {
  const index = MplsConfig.validate(demo);
  assert.throws(() => MplsLab.trace(demo, index, {source: "ha1", destination: "ha2", flavor: "te", unavailableSpine: "link:pe1-pe3"}), /not a link/);
  assert.throws(() => MplsLab.trace(demo, index, {source: "ha1", destination: "ha2", flavor: "te", failLink: ["pe1", "pe3"]}), /not a link/);
});

test("the variant: failable lists routers and links, the converged option, notes and the flavor title", () => {
  assert.equal(Te.id, "te");
  require("./pack.js");
  const PacketWalk = require("../../core/registry.js");
  const te = PacketWalk.tech("mpls", undefined, "te");
  assert.equal(te.title, "MPLS SR-TE and TI-LFA");
  const choices = te.ui.failable.choices(demo);
  assert.ok(choices.some(([id]) => id === "p1"));
  assert.ok(choices.some(([id, label]) => id === "link:p1-p2" && label === "Link P1–P2"));
  assert.deepEqual(te.ui.options.map((o) => [o.key, o.default]), [["converged", false]]);
  assert.match(te.ui.notes.join(" "), /Flex-Algo/);
  const run = te.trace(demo, te.validate(demo), te.useCases.resolveFlow(te.useCases.packs[3].presets[0], demo));
  assert.ok(te.ui.flowFacts(run).some(([k, v]) => k === "Phase" && /TI-LFA repair/.test(v)));
});
