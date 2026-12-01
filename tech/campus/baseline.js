"use strict";
// A dialect's snapshot that later dialect work must not change: every preset of every flavor (run and flow facts)
// and the texts the app shows. node tech/campus/baseline.js > tech/campus/iosxe-baseline.json regenerates the Cisco
// IOS XE one (only for an intended IOS XE change); node tech/campus/baseline.js aoscx prints the AOS-CX one.
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

function snapshot(dialect = "iosxe") {
  const out = {};
  for (const [flavor] of PacketWalk.flavors("campus", dialect)) {
    const tech = PacketWalk.tech("campus", dialect, flavor), ui = tech.ui, kit = tech.useCases, cfg = tech.sample, index = tech.validate(cfg);
    for (const u of kit.packs) for (const p of u.presets) {
      const {dialect: _, ...run} = tech.trace(cfg, index, kit.resolveFlow(p, cfg));
      out[flavor + "/" + u.id + "/" + p.id] = {run, flowFacts: ui.flowFacts(run)};
    }
    out["ui/" + flavor] = {name: tech.name, title: tech.title, flavorLabel: tech.flavorLabel, flavors: tech.flavors, viewLabel: ui.viewLabel,
      tagline: ui.tagline, summary: ui.summary?.(cfg, index), focusTargets: ui.focusTargets?.(cfg), endpoints: ui.endpoints(cfg, index),
      failable: ui.failable && {label: ui.failable.label, choices: ui.failable.choices(cfg)}, options: ui.options, traffic: ui.traffic, noPorts: ui.noPorts,
      mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro, notes: ui.notes, links: ui.links, schema: kit.schema, typeLabels: kit.typeLabels,
      packs: kit.packs.map((u) => ({...u, entities: kit.entitiesFor(u, cfg), verify: u.verify.map((v) => kit.resolve(v, cfg)),
        presets: u.presets.map((p) => ({...p, label: kit.label(p, cfg), available: kit.available(p, cfg), reason: kit.unavailableReason?.(p, cfg) ?? null}))}))};
  }
  return JSON.parse(JSON.stringify(out));
}
if (require.main === module) process.stdout.write(JSON.stringify(snapshot(process.argv[2] ?? "iosxe"), null, 1) + "\n");
module.exports = snapshot;
