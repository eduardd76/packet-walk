"use strict";
// SD-WAN use cases: every preset's outcome, the verify commands, and the map-to-your-lab form.
const test = require("node:test");
const assert = require("node:assert/strict");
const SdwanConfig = require("./config.js");
const SdwanLab = require("./model.js");
const SdwanPacks = require("./packs.js");

const demo = SdwanConfig.demo;
const run = (cfg, useCase, presetId) => {
  const preset = SdwanPacks.packs.find((p) => p.id === useCase).presets.find((p) => p.id === presetId);
  return SdwanLab.trace(cfg, SdwanConfig.validate(cfg), SdwanPacks.resolveFlow(preset, cfg));
};

test("every preset traces to its expected outcome", () => {
  const expected = {site: {s2s: "deliver", return: "deliver", local: "deliver"}, segmentation: {cross: "unreachable", inside: "deliver"},
    policy: {ssh: "deny", https: "deliver"}, transports: {"mpls-down": "deliver", "inet-only": "deliver", restrict: "unreachable"}};
  assert.deepEqual(SdwanPacks.packs.map((p) => p.id), Object.keys(expected));
  for (const [useCase, presets] of Object.entries(expected)) {
    assert.deepEqual(SdwanPacks.packs.find((p) => p.id === useCase).presets.map((p) => p.id), Object.keys(presets));
    for (const [id, outcome] of Object.entries(presets)) assert.equal(run(demo, useCase, id).outcome, outcome, useCase + "/" + id);
  }
});

test("every verify placeholder resolves on the demo", () => {
  for (const pack of SdwanPacks.packs) for (const cmd of pack.verify) assert.ok(!SdwanPacks.resolve(cmd, demo).includes("{"), cmd);
});

test("every preset is available on the demo and its form lists real entities", () => {
  for (const pack of SdwanPacks.packs) {
    for (const preset of pack.presets) assert.ok(SdwanPacks.available(preset, demo), preset.id);
    for (const {type, id} of SdwanPacks.entitiesFor(pack, demo)) assert.ok(SdwanPacks.find(demo, type, id), type + "/" + id);
  }
});

test("applyValues keeps presets valid", () => {
  const cfg = SdwanPacks.applyValues(demo, [
    {type: "lans", id: "dc-corp", key: "prefix", raw: "172.20.0.0/24"},
    {type: "endpoints", id: "app1", key: "ip", raw: "172.20.0.10"},
    {type: "tlocs", id: "dc1-mpls", key: "preference", raw: "200"}]);
  SdwanConfig.validate(cfg);
  assert.equal(run(cfg, "policy", "ssh").outcome, "deny");
  assert.equal(run(cfg, "site", "s2s").outcome, "deliver");
});
