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
