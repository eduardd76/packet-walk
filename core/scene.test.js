"use strict";
// The scene draws branches: a replicated copy starts at the step it left from (step.from), is handed to step.to,
// and a dropped branch stays red while the others are delivered. Drawn on a recording 2D context, no browser.
const test = require("node:test");
const assert = require("node:assert/strict");
globalThis.PacketWalk = require("./registry.js");
globalThis.devicePixelRatio = 1;
const createScene = require("./scene.js");
const branchFixture = require("./branch-fixture.js");

// Every canvas call as text; line strokes as {color, from, to} in screen pixels.
function draw(run, step, phase = 1) {
  const calls = [], strokes = [];
  let path = [], style = {};
  const ctx = new Proxy({}, {
    get: (_, k) => k === "measureText" ? (s) => ({width: String(s).length * 6}) : (...a) => {
      calls.push([k, ...a]);
      if (k === "beginPath") path = [];
      if (k === "moveTo" || k === "lineTo") path.push(a);
      if (k === "stroke" && path.length === 2) strokes.push({color: style.strokeStyle, from: path[0], to: path[1]});
    },
    set: (_, k, v) => { style[k] = v; calls.push([k + "=", v]); return true; },
  });
  const canvas = {getContext: () => ctx, clientWidth: 1200, clientHeight: 700, width: 0, height: 0, addEventListener() {}, getBoundingClientRect: () => ({left: 0, top: 0})};
  createScene(canvas, () => {}).draw(run, step, phase);
  return {calls, strokes};
}

test("every step of a branched run draws, at every phase", () => {
  for (const run of [branchFixture(), branchFixture({dropBranch: true})]) {
    run.revision = 1;
    run.steps.forEach((_, i) => { for (const p of [0, .5, 1]) assert.ok(draw(run, i, p).calls.length > 100); });
  }
});

test("a branch leaves the step it continues from, not the step drawn before it", () => {
  const run = branchFixture(), mint = "#7cf6c9";
  run.revision = 1;
  // The current step's path is drawn in mint: forward-2 (index 4) starts where replicate's path ends, not at deliver.
  const end = (i) => draw(run, i).strokes.filter((s) => s.color === mint).at(-1).to;
  const start = draw(run, 4).strokes.find((s) => s.color === mint).from;
  assert.deepEqual(start, end(1), "forward-2 starts at replicate's block");
  assert.notDeepEqual(start, end(3), "not at deliver's endpoint");
});

const mintSegments = (run, i) => { run.revision = 1; return draw(run, i).strokes.filter((s) => s.color === "#7cf6c9"); };

test("from changes only where a branch starts: a branch with via still crosses that node", () => {
  const run = branchFixture();
  run.steps[4].via = "r2";
  const segs = mintSegments(run, 4), start = mintSegments(branchFixture(), 1).at(-1).to;
  assert.equal(segs.length, 2, "replicate → R2 → next step");
  assert.deepEqual(segs[0].from, start, "it starts at replicate's block");
});

test("a from that names no earlier step falls back to the ordinary path rules", () => {
  const bad = branchFixture(), plain = branchFixture();
  bad.steps[4].from = "nowhere";
  delete plain.steps[4].from;
  assert.deepEqual(mintSegments(bad, 4), mintSegments(plain, 4));
});

test("a copy handed to step.to ends at that endpoint, and its port label lights up", () => {
  const run = branchFixture(), mint = "#7cf6c9";
  run.revision = 1;
  const last = draw(run, 5), ends = last.strokes.filter((s) => s.color === mint);
  assert.ok(ends.length >= 3, "deliver-2: block → front → receiver");
  const lit = last.calls.filter(([k, text]) => k === "fillText" && text === "Gi1/0/3");
  assert.ok(lit.length, "the receiver's port is labelled");
  // Labels are queued and the colour is set just before fillText: the port label of the receiving endpoint is mint.
  const i = last.calls.findIndex(([k, text]) => k === "fillText" && text === "Gi1/0/3");
  assert.equal(last.calls.slice(0, i).reverse().find(([k]) => k === "fillStyle=")[1], mint);
});

test("a dropped branch stays red after the walk moves on; a linear run has no such path", () => {
  const run = branchFixture({dropBranch: true});
  run.revision = 1;
  const last = run.steps.length - 1;
  assert.ok(draw(run, last).strokes.some((s) => s.color === "#ff9b92"), "the current dropped branch is red");
  const plain = branchFixture();
  plain.revision = 1;
  assert.ok(!draw(plain, plain.steps.length - 1).strokes.some((s) => s.color === "#b0565c"));
  run.steps.push({...run.steps[5], id: "after", from: "replicate", drop: undefined, result: undefined, to: undefined});
  assert.ok(draw(run, run.steps.length - 1).strokes.some((s) => s.color === "#b0565c"), "the earlier dropped branch keeps a dim red path");
});

test("radio and tunnel links: their own strokes and labels; a run without them has none of either", () => {
  const plain = branchFixture(), styled = branchFixture();
  plain.revision = styled.revision = 1;
  styled.links = [["web", "r1", {kind: "radio", label: "Gi1/0/1"}], ...styled.links.slice(1), ["r1", "r3", {kind: "tunnel", label: "CAPWAP 5246/5247"}]];
  const a = draw(plain, 1), b = draw(styled, 1);
  assert.ok(b.calls.some(([k]) => k === "arc"), "radio waves are arcs");
  assert.ok(b.strokes.some((s) => /rgba\(92,200,230/.test(s.color)), "radio: cyan");
  assert.ok(b.strokes.some((s) => /rgba\(178,140,255/.test(s.color)), "tunnel: violet");
  assert.ok(b.calls.some(([k, text]) => k === "fillText" && text === "CAPWAP 5246/5247"), "the tunnel is labelled");
  assert.equal(b.calls.filter(([k, text]) => k === "fillText" && text === "Gi1/0/1").length, 1, "a radio label equal to the port label is drawn once");
  assert.ok(!a.strokes.some((s) => /rgba\((92,200,230|178,140,255)/.test(s.color)), "nothing of either without them");
  assert.ok(!a.calls.some(([k]) => k === "arc"));
});

// Labels the scene places (names, tags, ports, link labels) never land on one another on the Campus Multicast and
// Wireless diagrams at the docked width; the block labels inside a chassis are fixed and left out.
function placedLabels(run, width, height) {
  const out = [];
  let font = "";
  const px = () => parseFloat(font.split(" ")[1]) || 10;
  const ctx = new Proxy({}, {
    get: (_, k) => k === "measureText" ? (s) => ({width: String(s).length * px() * .6}) : (...a) => {
      if (k === "fillText") out.push({text: a[0], x: a[1], y: a[2], w: Math.min(String(a[0]).length * px() * .6, a[3] ?? Infinity), h: px()});
    },
    set: (_, k, v) => { if (k === "font") font = v; return true; },
  });
  const canvas = {getContext: () => ctx, clientWidth: width, clientHeight: height, width: 0, height: 0, addEventListener() {}, getBoundingClientRect: () => ({left: 0, top: 0})};
  createScene(canvas, () => {}).draw(run, 0, 1);
  const blocks = new Set([...run.steps.map((s) => s.label), ...Object.values(run.nodes).flatMap((n) => n.standby ?? [])]);
  const isBlock = (t) => blocks.has(t) || (t.endsWith("…") && [...blocks].some((b) => b.startsWith(t.slice(0, -1))));
  return out.filter((o) => !isBlock(o.text));
}
const overlapping = (labels) => labels.flatMap((a, i) => labels.slice(i + 1).filter((b) =>
  a.x - a.w / 2 < b.x + b.w / 2 && b.x - b.w / 2 < a.x + a.w / 2 && a.y - a.h / 2 < b.y + b.h / 2 && b.y - b.h / 2 < a.y + a.h / 2).map((b) => a.text + " × " + b.text));

test("Campus Multicast and Wireless: no placed label covers another (ports, tags, names, link labels)", () => {
  require("../tech/campus/pack.js");
  for (const flavor of ["multicast", "wireless"]) {
    const tech = PacketWalk.tech("campus", undefined, flavor), index = tech.validate(tech.sample);
    for (const p of tech.useCases.packs.flatMap((u) => u.presets).slice(0, 4)) {
      const run = tech.trace(tech.sample, index, tech.useCases.resolveFlow(p, tech.sample));
      run.revision = 1;
      assert.deepEqual(overlapping(placedLabels(run, 1037, 300)), [], flavor + " / " + p.id);
    }
  }
});

test("an STP-blocked link with style.at puts its ⊘ label by that end's port", () => {
  require("../tech/campus/pack.js");
  const tech = PacketWalk.tech("campus", undefined, "wireless"), index = tech.validate(tech.sample);
  const run = tech.trace(tech.sample, index, tech.useCases.resolveFlow(tech.useCases.packs[0].presets[0], tech.sample));
  run.revision = 1;
  const blocked = run.links.filter(([, , st]) => st?.kind === "blocked");
  assert.ok(blocked.length === 4 && blocked.every(([a, , st]) => st.at === a), "the access end blocks");
  // The amber dashed lines, drawn from the blocking end; each ⊘ label is in the half of its line nearest that end.
  const lines = draw(run, 0).strokes.filter((x) => x.color === "rgba(240,180,92,.7)");
  const alts = placedLabels(run, 1200, 700).filter((o) => o.text.startsWith("⊘ "));
  assert.equal(alts.length, 4);
  for (const o of alts) {
    const fit = lines.map(({from: [ax, ay], to: [bx, by]}) => {
      const dx = bx - ax, dy = by - ay, t = ((o.x - ax) * dx + (o.y - ay) * dy) / (dx * dx + dy * dy);
      return {t, d: Math.abs((o.x - ax) * dy - (o.y - ay) * dx) / Math.hypot(dx, dy)};
    }).sort((p, q) => p.d - q.d)[0];
    assert.ok(fit.t < .5, o.text + " sits at t=" + fit.t.toFixed(2) + " from the blocking end");
  }
});
