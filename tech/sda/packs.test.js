"use strict";
// SD-Access use cases: every preset's outcome, the verify commands, and the map-to-your-lab form.
const test = require("node:test");
const assert = require("node:assert/strict");
const SdaConfig = require("./config.js");
const SdaLab = require("./model.js");
const SdaPacks = require("./packs.js");

const demo = SdaConfig.demo;
const run = (cfg, useCase, presetId) => {
  const preset = SdaPacks.packs.find((p) => p.id === useCase).presets.find((p) => p.id === presetId);
  return SdaLab.trace(cfg, SdaConfig.validate(cfg), SdaPacks.resolveFlow(preset, cfg));
};

test("every preset traces to its expected outcome", () => {
  const expected = {known: {https: "deliver", return: "deliver", "int-down": "deliver"}, first: {miss: "deliver"},
    policy: {ssh: "deny", contractor: "deny", local: "deliver"},
    outside: {internet: "deliver", internal: "deliver", iot: "unreachable", "border-down": "unreachable"}};
  assert.deepEqual(SdaPacks.packs.map((p) => p.id), Object.keys(expected));
  for (const [useCase, presets] of Object.entries(expected)) {
    assert.deepEqual(SdaPacks.packs.find((p) => p.id === useCase).presets.map((p) => p.id), Object.keys(presets));
    for (const [id, outcome] of Object.entries(presets)) assert.equal(run(demo, useCase, id).outcome, outcome, useCase + "/" + id);
  }
});

test("every preset step has a command, and no text says undefined, NaN or null", () => {
  for (const pack of SdaPacks.packs) for (const preset of pack.presets) {
    const r = run(demo, pack.id, preset.id);
    for (const s of r.steps) {
      assert.ok(s.check && s.check.cmd && s.check.on && s.check.why, pack.id + "/" + preset.id + "/" + s.id + " has a command");
      const text = JSON.stringify([s.label, s.title, s.detail, s.facts, s.check, s.badge ?? ""]);
      assert.ok(!/undefined|NaN|null|\[object/.test(text), pack.id + "/" + preset.id + "/" + s.id + ": " + text.match(/undefined|NaN|null|\[object/));
    }
    assert.ok(!/undefined|NaN|null/.test(JSON.stringify([r.host, r.stopText ?? "", r.deliverText ?? "", r.legs ?? ""])), pack.id + "/" + preset.id);
    for (const s of r.steps.filter((x) => x.badge)) assert.ok(s.badge.text.length <= 32, s.badge.text);
    for (const s of r.steps) assert.ok(s.label.length <= 7, "tray label too long: " + s.label);
    for (const n of Object.values(r.nodes)) for (const l of n.standby ?? []) assert.ok(l.length <= 7, "standby label too long: " + l);
  }
});

test("every verify placeholder resolves on the demo", () => {
  for (const pack of SdaPacks.packs) for (const cmd of pack.verify) assert.ok(!SdaPacks.resolve(cmd, demo).includes("{"), cmd);
});

test("every preset is available on the demo and its form lists real entities", () => {
  for (const pack of SdaPacks.packs) {
    for (const preset of pack.presets) assert.ok(SdaPacks.available(preset, demo), preset.id);
    for (const {type, id} of SdaPacks.entitiesFor(pack, demo)) assert.ok(SdaPacks.find(demo, type, id), type + "/" + id);
  }
});

test("applyValues keeps presets valid", () => {
  const cfg = SdaPacks.applyValues(demo, [
    {type: "pools", id: "servers", key: "prefix", raw: "172.20.0.0/24"},
    {type: "pools", id: "servers", key: "gateway", raw: "172.20.0.1"},
    {type: "endpoints", id: "srv1", key: "ip", raw: "172.20.0.10"},
    {type: "groups", id: "servers", key: "sgt", raw: "200"},
    {type: "vns", id: "campus", key: "instanceId", raw: "4200"}]);
  SdaConfig.validate(cfg);
  assert.equal(run(cfg, "policy", "ssh").outcome, "deny");
  assert.equal(run(cfg, "known", "https").outcome, "deliver");
  assert.equal(run(cfg, "policy", "ssh").steps.at(-1).check.cmd, "show cts role-based counters from 17 to 200");
});
