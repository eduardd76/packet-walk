"use strict";
// Vendor dialects: the same model and packet in every dialect, NX-OS unchanged, and no NX-OS word in EOS.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js");

const presets = P.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p]));
const runs = (cfg, dialect) => {
  const index = C.validate(cfg);
  return presets.filter(([, p]) => P.available?.(p, cfg) ?? true).map(([id, p]) => [id, M.trace(cfg, index, {...P.resolveFlow(p, cfg), dialect})]);
};
// Words that only NX-OS uses. JSON keys (vpcPairs, vpc) never reach the run's text.
const FORBIDDEN = [/\bnve\d?\b/i, /vPC/, /anycast-gateway/, /fabric forwarding/, /l2route/, /NX-OS/, /suppression-cache/, /\bPIP\b/, /\bVIP\b/, /CFSoE/, /advertise-pip/];
const leaks = (text) => FORBIDDEN.filter((re) => re.test(text)).map(String);

const baselineFile = path.join(__dirname, "nxos-baseline.json");
test("NX-OS runs are unchanged by the dialect work", () => {
  assert.ok(fs.existsSync(baselineFile), "tech/evpn/nxos-baseline.json is the NX-OS guard; regenerate it only for an intended NX-OS change");
  const base = JSON.parse(fs.readFileSync(baselineFile, "utf8"));
  const all = runs(C.demo, "nxos");
  // Every baseline run still exists; presets added later (ESI multihoming) have their own goldens.
  assert.deepEqual(Object.keys(base).filter((id) => !all.some(([k]) => k === id)), [], "baseline presets still run");
  for (const [id, run] of all.filter(([k]) => k in base)) {
    const {dialect, ...rest} = run;
    assert.deepEqual(JSON.parse(JSON.stringify(rest)), base[id], id);
  }
});

test("EOS runs have the same steps, outcome and packets as NX-OS", () => {
  const nx = new Map(runs(C.demo, "nxos"));
  for (const [id, run] of runs(C.demo, "eos")) {
    const ref = nx.get(id);
    assert.equal(run.dialect, "eos");
    assert.equal(run.outcome, ref.outcome, id);
    assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at), id);
    assert.deepEqual(run.steps.map((s) => s.packet), ref.steps.map((s) => s.packet), id);
  }
});

test("every EOS step has a command, and no command or explanation uses an NX-OS word", () => {
  for (const [id, run] of runs(C.demo, "eos")) for (const s of run.steps) {
    assert.ok(s.check?.cmd, id + " " + s.id + " has a command");
    assert.deepEqual(leaks(s.check.cmd + " " + s.check.why), [], id + " " + s.id + ": " + s.check.cmd + " · " + s.check.why);
  }
});

// The demo, and a 2-leaf lab without vPC pairs, so both the paired and the plain sentences are checked.
const plain = (() => {
  const cfg = JSON.parse(JSON.stringify(C.demo));
  delete cfg.vpcPairs;
  for (const ep of cfg.endpoints) delete ep.vpc;
  return cfg;
})();
for (const [name, cfg] of [["demo", C.demo], ["no MLAG pairs", (() => { try { C.validate(plain); return plain; } catch { return null; } })()]]) {
  test("EOS step text never uses an NX-OS word (" + name + ")", { skip: !cfg }, () => {
    for (const [id, run] of runs(cfg, "eos")) {
      const texts = [run.stopText, run.deliverText, run.host,
        ...Object.values(run.nodes).flatMap((n) => [n.label, n.port]),
        ...run.links.map((l) => l[2]?.label),
        ...run.steps.flatMap((s) => [s.label, s.title, s.detail, ...s.facts.flat().map(String)])].filter(Boolean);
      for (const t of texts) assert.deepEqual(leaks(t), [], id + ": " + t);
    }
  });
}

// The pack's own texts (use cases, notes, labels) in each vendor variant.
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
test("the EVPN pack offers Cisco NX-OS, Arista EOS, Juniper Junos, HPE Aruba AOS-CX, Nokia SR Linux and Edgecore Enterprise SONiC, NX-OS first", () => {
  assert.deepEqual(PacketWalk.dialects("evpn").map(([d]) => d), ["nxos", "eos", "junos", "aoscx", "srl", "sonic"]);
  assert.deepEqual(PacketWalk.vendorsOf("evpn"), ["Cisco", "Arista", "Juniper", "HPE Aruba", "Nokia", "Edgecore"]);
  assert.equal(PacketWalk.tech("evpn").dialect, "nxos");
  assert.equal(PacketWalk.tech("evpn", "eos").trace(C.demo, C.validate(C.demo), {source:"web1", destination:"web2"}).dialect, "eos");
});
test("EOS use cases, labels and notes never use an NX-OS word", () => {
  const eos = PacketWalk.tech("evpn", "eos"), ui = eos.ui, index = C.validate(C.demo);
  const texts = [ui.tagline, ui.mapperIntro, ui.failable.label, ...ui.notes,
    ...ui.endpoints(C.demo, index).map(([, l]) => l), ...ui.failable.choices(C.demo).map(([, l]) => l),
    ...ui.topology.leafFields.map((f) => f.label), ...ui.topology.importers.flatMap((i) => [i.label, i.help, i.placeholder]),
    ...Object.values(eos.useCases.typeLabels), ...Object.values(eos.useCases.schema).flat().map((f) => f.label),
    ...eos.useCases.packs.flatMap((u) => [u.title, u.summary, u.group, ...u.verify, ...u.presets.map((p) => p.label)])];
  for (const t of texts) assert.deepEqual(leaks(t), [], t);
  // The editor intro names JSON keys (vpcPairs, vpc: true); only its prose is checked.
  assert.deepEqual(leaks(ui.editorIntro.replace(/vpcPairs|vpc: true/g, "")), [], ui.editorIntro);
});
test("NX-OS and EOS variants share the same use cases, presets and storage", () => {
  const nx = PacketWalk.tech("evpn", "nxos"), eos = PacketWalk.tech("evpn", "eos");
  assert.equal(nx.id, eos.id);
  assert.deepEqual(eos.useCases.packs.map((u) => u.id + ":" + u.presets.map((p) => p.id)), nx.useCases.packs.map((u) => u.id + ":" + u.presets.map((p) => p.id)));
  assert.equal(nx.sample, eos.sample);
});
test("EOS verify commands name ports the EOS way once placeholders are filled", () => {
  const kit = PacketWalk.tech("evpn", "eos").useCases;
  const lines = kit.packs.flatMap((u) => u.verify.map((v) => kit.resolve(v, C.demo)));
  for (const l of lines) assert.doesNotMatch(l, /\bEth\d|\bPo\d/, l);
  assert.ok(lines.some((l) => /Ethernet5/.test(l)));
});
test("an unknown dialect is not a reason to drop the saved one: tech() falls back without changing dialects()", () => {
  assert.equal(PacketWalk.tech("evpn", "EOS").dialect, "nxos");
});
