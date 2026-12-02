"use strict";
// A dialect's snapshot that later dialect work must not change: every preset's run and the texts the app shows.
// node tech/aifabric/baseline.js nxos > tech/aifabric/nxos-baseline.json regenerates the Cisco NX-OS one
// (or AI_BASELINE=write node --test tech/aifabric/dialect.test.js), only for an intended NX-OS change.
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

function snapshot(dialect = "nxos") {
  const tech = PacketWalk.tech("aifabric", dialect), ui = tech.ui, cfg = tech.sample, index = tech.validate(cfg);
  const runs = {};
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    const {dialect, ...run} = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
    runs[u.id + "/" + p.id] = {run, flowFacts: ui.flowFacts(run)};
  }
  const texts = {name: tech.name, title: tech.title, viewLabel: ui.viewLabel, tagline: ui.tagline, summary: ui.summary(cfg, index),
    focusTargets: ui.focusTargets(cfg), endpoints: ui.endpoints(cfg, index), failable: {label: ui.failable.label, choices: ui.failable.choices(cfg)},
    options: ui.options, traffic: ui.traffic, mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro, notes: ui.notes, links: ui.links,
    choices: ["servers", "leaves", "spines", "storage"].map((k) => ui.choices(k, cfg)),
    packs: tech.useCases.packs.map((u) => ({...u, entities: tech.useCases.entitiesFor(u, cfg),
      verify: u.verify.map((v) => tech.useCases.resolve ? tech.useCases.resolve(v, cfg) : v),
      presets: u.presets.map((p) => ({...p, label: tech.useCases.label ? tech.useCases.label(p, cfg) : p.label, available: tech.useCases.available(p, cfg),
        reason: tech.useCases.unavailableReason?.(p, cfg) ?? null}))}))};
  return JSON.parse(JSON.stringify({texts, runs}));
}
if (require.main === module) process.stdout.write(JSON.stringify(snapshot(process.argv[2] ?? "nxos"), null, 1) + "\n");
module.exports = snapshot;
