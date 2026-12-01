"use strict";
// DMVPN use cases: every preset resolves, has the outcome of its README row, and every step names an IOS XE command.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const Config = require("./config.js");
const Lab = require("./model.js");
const Packs = require("./packs.js");

const demo = Config.demo;
const run = (p) => Lab.trace(demo, Config.validate(demo), Packs.resolveFlow(p, demo));
const presets = Packs.packs.flatMap((u) => u.presets.map((p) => [u.id, p]));
const ids = (r) => r.steps.map((s) => s.id);

const expected = {
  "hub-spoke/to-dc": "deliver", "hub-spoke/from-dc": "deliver",
  "phase3/first": "deliver", "phase3/shortcut": "deliver",
  "phase2/first": "deliver", "phase2/resolved": "deliver", "phase2/summary": "deliver",
  "failures/not-registered": "unreachable", "failures/ike-hub": "unreachable", "failures/ike-spokes": "deliver", "failures/mtu": "unreachable",
};

test("the use cases are Hub and spoke ×2, Phase 3 ×2, Phase 2 ×3, Failures ×4, each with its outcome", () => {
  assert.deepEqual(Packs.packs.map((u) => [u.id, u.presets.length]), [["hub-spoke", 2], ["phase3", 2], ["phase2", 3], ["failures", 4]]);
  for (const [u, p] of presets) assert.equal(run(p).outcome, expected[u + "/" + p.id], u + "/" + p.id);
});

test("every preset step has an IOS XE command and an x-ray stack", () => {
  for (const [u, p] of presets) for (const s of run(p).steps) {
    assert.ok(s.check?.cmd && s.check.on && s.check.why, u + "/" + p.id + "/" + s.id);
    assert.match(s.check.cmd, /^(show|ping|debug) /, u + "/" + p.id + "/" + s.id);
    assert.ok(s.packet?.length, u + "/" + p.id + "/" + s.id);
  }
});

test("the MTU preset is a ping of 1500 bytes with df-bit (traffic type), dropped at encap", () => {
  const r = run(Packs.packs.find((u) => u.id === "failures").presets.find((p) => p.id === "mtu"));
  assert.deepEqual(ids(r), ["ingress", "lookup", "nhrp", "encap"]);
  assert.equal(r.protocol, "ICMP");
  assert.equal(r.steps.at(-1).drop, true);
  const nodf = Lab.trace(demo, Config.validate(demo), {source: "pc1", destination: "server1", traffic: "ping"});
  assert.equal(nodf.outcome, "deliver");
});

test("every verify placeholder resolves, every preset is available and its entities exist", () => {
  for (const u of Packs.packs) {
    for (const cmd of u.verify) assert.ok(!Packs.resolve(cmd, demo).includes("{"), cmd);
    for (const p of u.presets) assert.ok(Packs.available(p, demo), p.id);
    for (const {type, id} of Packs.entitiesFor(u, demo)) assert.ok(Packs.find(demo, type, id), type + "/" + id);
  }
  const noSpoke2 = JSON.parse(JSON.stringify(demo)); noSpoke2.routers[2].id = "branch2"; noSpoke2.lans[2].router = "branch2";
  assert.equal(Packs.available(Packs.packs[3].presets[0], noSpoke2), false);
});

test("the mapping form edits values by ID and the presets keep working", () => {
  const mapped = Packs.applyValues(demo, [{type: "endpoints", id: "pc2", key: "ip", raw: "192.168.2.50"}, {type: "routers", id: "spoke2", key: "name", raw: "Branch-B"}]);
  const r = Lab.trace(mapped, Config.validate(mapped), Packs.resolveFlow(Packs.packs[1].presets[0], mapped));
  assert.equal(r.outcome, "deliver");
  assert.equal(r.steps.at(-1).at, "spoke2");
  assert.match(r.steps.find((s) => s.id === "hub").badge.text, /Spoke-1/);
});

test("the README's DMVPN table lists the presets in order with their outcome", () => {
  const readme = fs.readFileSync(path.join(__dirname, "..", "..", "README.md"), "utf8");
  const section = readme.split(/^## /m).find((s) => s.startsWith("DMVPN"));
  assert.ok(section, "README has a ## DMVPN section");
  const rows = section.split("\n").filter((l) => /^\| [^-]/.test(l)).slice(1).map((l) => l.split("|").slice(1, -1).map((c) => c.trim()));
  assert.equal(rows.length, presets.length);
  rows.forEach(([who, , result], i) => {
    const [u, p] = presets[i], r = run(p);
    assert.equal(who, r.source.name + " → " + r.destination.name, "row " + (i + 1));
    if (r.outcome === "deliver") assert.match(result, /[Dd]elivered/, "row " + (i + 1));
    else assert.match(result, /[Dd]ropped/, "row " + (i + 1) + " " + u + "/" + p.id);
  });
});
