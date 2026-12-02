"use strict";
// MAC notation per vendor: Cisco and Arista print 0050.5600.0101; Juniper, HPE Aruba, Nokia, Palo Alto, Fortinet, Check Point and NVIDIA (Cumulus Linux) print
// 00:50:56:00:01:01. Every variant of a non-Cisco, non-Arista vendor must show colon MACs everywhere the learner reads
// one: step prose and facts, the switch commands, the x-ray headers and the outcome texts.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const PacketWalk = require("./registry.js");

const techDir = path.join(__dirname, "..", "tech");
for (const dir of fs.readdirSync(techDir)) {
  const file = path.join(techDir, dir, "pack.js");
  if (fs.existsSync(file)) require(file);
}

const DOTTED = /(?<![0-9a-f]\.)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b(?!\.[0-9a-f])/i;
const DOTTED_VENDORS = new Set(["Cisco", "Arista"]);

test("net.colonMac and net.colonMacs: three dotted groups become six colon pairs; anything else is left alone", () => {
  const {colonMac, colonMacs} = PacketWalk.net;
  assert.equal(colonMac("0050.5600.0101"), "00:50:56:00:01:01");
  assert.equal(colonMac("5254.ABCD.0002"), "52:54:ab:cd:00:02");
  assert.equal(colonMac("00:50:56:00:01:01"), "00:50:56:00:01:01");
  assert.equal(colonMac("10.0.0.1"), "10.0.0.1");
  assert.equal(colonMacs("from 0050.5600.0101 to ffff.ffff.ffff"), "from 00:50:56:00:01:01 to ff:ff:ff:ff:ff:ff");
  assert.equal(colonMacs("ESI 0000.0000.0000.0000.0101 stays"), "ESI 0000.0000.0000.0000.0101 stays");
  assert.equal(colonMacs(undefined), undefined);
});

// Every string a learner reads in a run, with where it came from.
function texts(run) {
  const out = [];
  const add = (where, v) => { if (typeof v === "string") out.push([where, v]); };
  for (const k of ["deliverText", "stopText", "host"]) add(k, run[k]);
  for (const s of [{id: "arrival", packet: run.packet}, ...run.steps]) {
    for (const k of ["label", "title", "detail", "result"]) add(s.id + "." + k, s[k]);
    add(s.id + ".badge", s.badge?.text);
    for (const f of s.facts ?? []) for (const v of f) add(s.id + " fact", v);
    if (s.check) { add(s.id + " command", s.check.cmd); add(s.id + " command why", s.check.why); }
    for (const l of s.packet ?? []) for (const [k, v] of l.fields) add(s.id + " x-ray " + l.id + "." + k, v);
  }
  return out;
}

const variants = PacketWalk.techs().flatMap((t) => (t.dialects?.length ? t.dialects : [[undefined, t.name, t.vendor]]).flatMap(([d, , vendor]) =>
  (t.flavors?.length ? t.flavors.map(([f]) => f) : [undefined]).map((f) => ({tech: PacketWalk.tech(t.id, d, f), vendor,
    name: t.id + (d ? "[" + d + "]" : "") + (f ? "{" + f + "}" : "")}))));

for (const {tech, vendor, name} of variants.filter((v) => !DOTTED_VENDORS.has(v.vendor))) {
  test(name + " (" + vendor + "): no dotted MAC in prose, facts, commands or the x-ray", () => {
    const index = tech.validate(tech.sample);
    const leaks = [];
    for (const useCase of tech.useCases.packs) for (const preset of useCase.presets) {
      if (tech.useCases.unavailableReason?.(preset, tech.sample)) continue; // never walked in this dialect
      const run = tech.trace(tech.sample, index, tech.useCases.resolveFlow(preset, tech.sample));
      for (const [where, v] of texts(run)) if (DOTTED.test(v)) leaks.push(preset.id + " / " + where + ": " + v.match(DOTTED)[0]);
    }
    assert.deepEqual(leaks.slice(0, 10), [], leaks.length + " dotted MACs");
  });
  test(name + " (" + vendor + "): no dotted MAC in the summary, the endpoint list, the flow context or the verify lines", () => {
    const index = tech.validate(tech.sample), kit = tech.useCases, ui = tech.ui ?? {};
    const shown = [JSON.stringify(ui.summary?.(tech.sample, index) ?? {}), JSON.stringify(ui.endpoints?.(tech.sample, index) ?? []),
      ...kit.packs.flatMap((u) => (u.verify ?? []).map((v) => kit.resolve ? kit.resolve(v, tech.sample) : v))];
    if (ui.flowFacts) for (const u of kit.packs) for (const p of u.presets) if (!kit.unavailableReason?.(p, tech.sample))
      shown.push(JSON.stringify(ui.flowFacts(tech.trace(tech.sample, index, kit.resolveFlow(p, tech.sample)))));
    assert.deepEqual(shown.filter((t) => DOTTED.test(t)).map((t) => t.match(DOTTED)[0] + " in " + t.slice(0, 100)).slice(0, 10), []);
  });
}

test("Cisco and Arista keep the dotted form (the x-ray of an NX-OS and an EOS EVPN frame)", () => {
  for (const d of ["nxos", "eos"]) {
    const tech = PacketWalk.tech("evpn", d), preset = tech.useCases.packs.flatMap((u) => u.presets)[0];
    const run = tech.trace(tech.sample, tech.validate(tech.sample), tech.useCases.resolveFlow(preset, tech.sample));
    assert.ok(texts(run).some(([w, v]) => / x-ray eth\./.test(w) && DOTTED.test(v)), d + " x-ray is dotted");
  }
});
