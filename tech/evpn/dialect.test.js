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
test("NX-OS runs are unchanged by the dialect work", { skip: !fs.existsSync(baselineFile) }, () => {
  const base = JSON.parse(fs.readFileSync(baselineFile, "utf8"));
  for (const [id, run] of runs(C.demo, "nxos")) {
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
