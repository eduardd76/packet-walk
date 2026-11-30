"use strict";
// MPLS use cases: every preset's outcome, the verify commands, the map-to-your-lab form, and a command per step.
const test = require("node:test");
const assert = require("node:assert/strict");
const MplsConfig = require("./config.js");
const MplsLab = require("./model.js");
const MplsPacks = require("./packs.js");

const demo = MplsConfig.demo;
const run = (cfg, useCase, presetId) => {
  const preset = MplsPacks.packs.find((p) => p.id === useCase).presets.find((p) => p.id === presetId);
  return MplsLab.trace(cfg, MplsConfig.validate(cfg), MplsPacks.resolveFlow(preset, cfg));
};
const allPresets = () => MplsPacks.packs.flatMap((pack) => pack.presets.map((preset) => [pack.id, preset.id]));

test("every preset traces to its expected outcome", () => {
  const expected = {l3vpn: {"a1-a2": "deliver", reply: "deliver"}, ldp: {ldp: "deliver", "ldp-broken": "unreachable"},
    "explicit-null": {php: "deliver", "exp-null": "deliver"}, rd: {"b1-b2": "deliver", "a1-c2": "unreachable"},
    rt: {typo: "unreachable", "other-way": "deliver"}, "no-sid": {"a1-a3": "unreachable"}, reroute: {"p1-down": "deliver", "pe2-down": "unreachable"}};
  assert.deepEqual(MplsPacks.packs.map((p) => p.id), Object.keys(expected));
  for (const [useCase, presets] of Object.entries(expected)) {
    assert.deepEqual(MplsPacks.packs.find((p) => p.id === useCase).presets.map((p) => p.id), Object.keys(presets));
    for (const [id, outcome] of Object.entries(presets)) assert.equal(run(demo, useCase, id).outcome, outcome, useCase + "/" + id);
  }
});

test("every step of every preset has a switch command and no missing values", () => {
  for (const [pack, id] of allPresets()) {
    const r = run(demo, pack, id);
    for (const s of r.steps) {
      assert.ok(s.check && s.check.cmd && s.check.why && s.check.on, pack + "/" + id + "/" + s.id + " has a command");
      const text = JSON.stringify([s.title, s.detail, s.facts, s.check, s.badge ?? ""]);
      assert.ok(!/undefined|NaN|(?<!-)\bnull\b|\[object/.test(text), pack + "/" + id + "/" + s.id + ": " + text);
      if (s.badge) assert.ok(s.badge.text.length <= 32, s.badge.text);
      assert.ok(s.label.length <= 10, "short block label: " + s.label);
    }
  }
});

test("every verify placeholder resolves on the demo", () => {
  for (const pack of MplsPacks.packs) for (const cmd of pack.verify) assert.ok(!MplsPacks.resolve(cmd, demo).includes("{"), cmd);
});

test("every preset is available on the demo and its form lists real entities", () => {
  for (const pack of MplsPacks.packs) {
    for (const preset of pack.presets) assert.ok(MplsPacks.available(preset, demo), preset.id);
    for (const {type, id} of MplsPacks.entitiesFor(pack, demo)) assert.ok(MplsPacks.find(demo, type, id), type + "/" + id);
  }
});

test("applyValues keeps presets valid", () => {
  const cfg = MplsPacks.applyValues(demo, [
    {type: "sites", id: "a2", key: "prefix", raw: "192.168.20.0/24"},
    {type: "hosts", id: "ha2", key: "ip", raw: "192.168.20.5"},
    {type: "routers", id: "pe2", key: "sidIndex", raw: "40"},
    {type: "vrfs", id: "c-pe1", key: "import", raw: "65000:300"}]);
  MplsConfig.validate(cfg);
  const r = run(cfg, "l3vpn", "a1-a2");
  assert.equal(r.outcome, "deliver");
  assert.equal(r.steps.find((s) => s.id === "impose").badge.text, "push 16040 | 24006");
  assert.equal(run(cfg, "rt", "typo").outcome, "deliver", "fixing the import RT fixes the VPN");
});
