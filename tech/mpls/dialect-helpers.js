"use strict";
// Test helpers shared by the MPLS dialect tests (Junos, SR OS): the runs and the UI texts of a variant, the texts a
// leak list reads, packets without layer names, and where a dialect walks differently from IOS XR on purpose.
const PacketWalk = require("../../core/registry.js");

// Every preset of a variant, traced on its sample (only the available ones when asked).
const runsOf = (tech, onlyAvailable) => {
  const idx = tech.validate(tech.sample), kit = tech.useCases;
  return kit.packs.flatMap((u) => u.presets.filter((p) => !onlyAvailable || (kit.available?.(p, tech.sample) ?? true))
    .map((p) => [tech.flavor + "/" + u.id + "/" + p.id, tech.trace(tech.sample, idx, kit.resolveFlow(p, tech.sample))]));
};
// The texts a variant shows outside the walk: use cases, notes, options, labels.
const uiOf = (tech) => {
  const ui = tech.ui, idx = tech.validate(tech.sample), kit = tech.useCases;
  return {title: tech.title, tagline: ui.tagline, notes: ui.notes, links: ui.links, mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro,
    options: ui.options, failable: ui.failable && {label: ui.failable.label, choices: ui.failable.choices(tech.sample)},
    endpoints: ui.endpoints(tech.sample, idx), typeLabels: kit.typeLabels, schema: kit.schema,
    packs: kit.packs.map((u) => ({id: u.id, group: u.group, title: u.title, summary: u.summary, verify: u.verify.map((v) => kit.resolve(v, tech.sample)),
      presets: u.presets.map((p) => [p.id, p.label, kit.available?.(p, tech.sample) ?? true])}))};
};
// The editor intro may name the lab's JSON keys (autoroute, xconnects, bridgeDomains), so it is not in the list.
const uiTexts = (ui) => [ui.title, ui.tagline, ...ui.notes, ui.mapperIntro, ...(ui.links ?? []).flat(),
  ...(ui.options ?? []).flatMap((o) => [o.label, o.title]), ui.failable?.label, ...(ui.failable?.choices ?? []).map(([, l]) => l),
  ...ui.endpoints.map(([, l]) => l), ...Object.values(ui.typeLabels), ...Object.values(ui.schema).flat().map((x) => x.label),
  ...ui.packs.flatMap((u) => [u.title, u.summary, u.group, ...u.verify, ...u.presets.map(([, l]) => l)])].filter(Boolean);
const runTexts = (run) => [run.stopText, run.deliverText, run.host, run.tunnel, run.service, run.pwText, run.transport, run.steering, run.phase,
  ...Object.values(run.nodes).flatMap((n) => [n.label, n.port]), ...run.links.map((l) => l[2]?.label), ...(run.legs ?? []).map((l) => l.label),
  ...run.steps.flatMap((s) => [s.label, s.title, s.detail, s.badge?.text, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter((t) => typeof t === "string");
// Layer names are vendor words, and Junos and SR OS print MACs in colon form: compare the headers without either.
const bare = (stack) => stack.map(({name, ...layer}) => ({...layer, fields: layer.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));
// Where Junos and SR OS walk differently from IOS XR on purpose: LDP ordered control. With an LDP hole on the path
// IOS XR shows an Unlabelled hop (or an Unlabelled first hop at resolve); with ordered control the ingress has no LSP.
const orderedDiffers = (flow, xr) => Boolean(flow.ldp) && xr.steps.some((s) => s.id === "unlabelled" || s.id === "resolve" && /Unlabelled/.test(s.detail));

module.exports = {runsOf, uiOf, uiTexts, runTexts, bare, orderedDiffers, junosDiffers: orderedDiffers};
