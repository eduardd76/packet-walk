"use strict";
// AI Fabric use cases: every preset resolves and runs, every step has a command, and the README table matches row by row.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const C = require("./config.js");
const L = require("./model.js");
const P = require("./packs.js");

const demo = C.demo, index = C.validate(demo);
const run = (p) => L.trace(demo, index, P.resolveFlow(p, demo));
const presets = P.packs.flatMap((u) => u.presets.map((p) => [u.id, p]));

test("the use cases and presets are the Spec's 24 plus policy-driven DLB and BTH QP hashing, in its order and grouping", () => {
  assert.deepEqual(P.packs.map((u) => [u.id, u.presets.map((p) => p.id)]), [
    ["rails", ["rail-local", "same-rail-su", "cross-spine", "cross-pxn", "pxn-local"]],
    ["ecn", ["incast", "ecn-below", "ecn-kmax"]],
    ["lb", ["hot-uplink", "hot-uplink-dlb-nogap", "hot-uplink-dlb", "hot-uplink-spray", "spray-supernic", "selective-spray", "high-entropy", "entropy", "pinning"]],
    ["pfc", ["pfc-victim", "pfc-spread", "pfc-other-spine", "storm"]],
    ["lossless", ["dscp-24", "dscp-24-drop", "crc"]],
    ["failures", ["spine-down", "storage-tc3"]]]);
});

test("every preset step has a command on a switch or a host, and an x-ray stack", () => {
  const switches = new Set([...demo.leaves, ...demo.spines].map((d) => d.name));
  for (const [u, p] of presets) for (const s of run(p).steps) {
    const where = u + "/" + p.id + "/" + s.id;
    assert.ok(s.check?.cmd && s.check.on && s.check.why, where);
    assert.ok(switches.has(s.check.on) || /\(host\)$/.test(s.check.on), where + ": " + s.check.on);
    if (switches.has(s.check.on)) assert.match(s.check.cmd, /^show /, where);
    assert.ok(s.packet?.length, where);
  }
});

test("every verify placeholder resolves, every preset is available and its entities exist", () => {
  for (const u of P.packs) {
    for (const cmd of u.verify) assert.ok(!/\{[a-z]+\.[^}]+\}/.test(P.resolve(cmd, demo)), cmd);
    for (const p of u.presets) assert.ok(P.available(p, demo), p.id);
    for (const {type, id} of P.entitiesFor(u, demo)) assert.ok(P.find(demo, type, id), type + "/" + id);
  }
  const noStates = {...JSON.parse(JSON.stringify(demo)), states: []};
  assert.equal(P.available(P.packs[1].presets[0], noStates), false);
});

test("the mapping form renames by ID and the presets keep working", () => {
  const mapped = P.applyValues(demo, [{type: "leaves", id: "su2-r5", key: "name", raw: "Pod2-R5"}, {type: "spines", id: "s2", key: "name", raw: "Core-2"}]);
  const r = L.trace(mapped, C.validate(mapped), P.resolveFlow(P.packs[1].presets[0], mapped));
  assert.equal(r.outcome, "deliver");
  assert.equal(r.nodes["su2-r5"].label, "Pod2-R5");
});

test("the README's AI Fabric table lists the presets in order with their outcome and steps", () => {
  const readme = fs.readFileSync(path.join(__dirname, "..", "..", "README.md"), "utf8");
  const section = readme.split(/^## /m).find((s) => s.startsWith("AI Fabric"));
  assert.ok(section, "README has a ## AI Fabric section");
  const rows = section.split("\n").filter((l) => /^\| [^-]/.test(l)).slice(1).map((l) => l.split("|").slice(1, -1).map((c) => c.trim()));
  assert.equal(rows.length, presets.length);
  rows.forEach(([who, , result, steps], i) => {
    const [u, p] = presets[i], r = run(p);
    assert.equal(who, r.source.name + " → " + r.destination.name, "row " + (i + 1));
    if (r.outcome === "deliver") assert.match(result, /[Dd]elivered/, "row " + (i + 1));
    else assert.match(result, /[Dd]ropped|[Dd]iscarded/, "row " + (i + 1) + " " + u + "/" + p.id);
    assert.equal(steps.replace(/`/g, ""), r.steps.map((s) => s.id).join(", "), "row " + (i + 1) + " " + u + "/" + p.id);
  });
});
