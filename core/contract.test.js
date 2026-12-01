"use strict";
// The core contract every technology pack must meet. It discovers tech/*/pack.js on its own, so a new
// pack is tested the moment it is added: every use-case trace must produce a run the scene and app can draw.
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

// The styled links the scene draws ([a, b, {kind, label}]): see docs/TECH-PACK.md.
const LINK_KINDS = ["peer", "control", "blocked", "down", "radio", "tunnel"];

// What the scene and the app need from any run. Branches (optional): step.from names an earlier step
// (the copy leaves that step's node), step.to an Endpoint linked to the step's node (the copy is handed to it),
// step.result the result line for that step.
function sceneContract(run) {
  assert.ok(["deliver", "deny", "unreachable", "unsupported"].includes(run.outcome), "outcome " + run.outcome);
  assert.ok(run.nodes.web && run.nodes.app, "the source and destination nodes are named web and app");
  for (const [id, node] of Object.entries(run.nodes)) {
    assert.ok(node.label && Array.isArray(node.xyz) && node.xyz.length === 3, id + " needs a label and xyz");
  }
  for (const [a, b, style] of run.links) {
    assert.ok(run.nodes[a] && run.nodes[b], "link " + a + "-" + b + " uses known nodes");
    if (style !== undefined) assert.ok(LINK_KINDS.includes(style?.kind), "link " + a + "-" + b + ": kind " + style?.kind + " is one of " + LINK_KINDS.join(", "));
  }
  assert.ok(run.steps.length > 0);
  assert.equal(new Set(run.steps.map((s) => s.id)).size, run.steps.length, "step IDs are unique");
  run.steps.forEach((s, i) => {
    assert.ok(run.nodes[s.at], s.id + " happens on a known node");
    if (s.to !== undefined) for (const [no, why] of [[s.id === "ingress", "ingress"], [s.id === "transit", "transit"], [s.via !== undefined, "a via step"]])
      assert.ok(!no, s.id + ": no to on " + why + " (its path does not end on its own node)");
    assert.ok(s.label && s.title && s.detail && Array.isArray(s.facts), s.id + " has label, title, detail, facts");
    if (s.id === "transit") assert.ok(run.nodes[run.spine], "transit needs run.spine");
    if (s.from !== undefined) assert.ok(run.steps.slice(0, i).some((p) => p.id === s.from), s.id + ": from " + s.from + " names an earlier step");
    if (s.to !== undefined) {
      assert.equal(run.nodes[s.to]?.type, "Endpoint", s.id + ": to " + s.to + " is an Endpoint node");
      assert.ok(run.links.some(([a, b]) => (a === s.to && b === s.at) || (b === s.to && a === s.at)), s.id + ": to " + s.to + " is linked to " + s.at);
    }
    if (s.result !== undefined) assert.ok(typeof s.result === "string" && s.result.trim().length > 0, s.id + ": result is a non-empty string");
  });
}

// A replicated packet: one copy goes on to "app", others branch off the router that copied it (core/branch-fixture.js).
const branchFixture = require("./branch-fixture.js");
test("a run with branches meets the scene contract", () => {
  sceneContract(branchFixture());
  sceneContract(branchFixture({dropBranch: true}));
});
test("the contract rejects broken branches", () => {
  const broken = (change) => { const run = branchFixture(); change(run.steps); return run; };
  assert.throws(() => sceneContract(broken((s) => { s[4].from = "deliver-2"; })), /names an earlier step/);
  assert.throws(() => sceneContract(broken((s) => { s[4].from = "nowhere"; })), /names an earlier step/);
  assert.throws(() => sceneContract(broken((s) => { s[5].to = "r2"; })), /is an Endpoint/);
  assert.throws(() => sceneContract(broken((s) => { s[5].to = "app"; })), /is linked to r3/);
  assert.throws(() => sceneContract(broken((s) => { s[5].result = " "; })), /result is a non-empty string/);
  // to is drawn only after steps whose path ends on their own node: never on ingress, transit or a via step.
  assert.throws(() => sceneContract(broken((s) => { s[4].to = "rcv-b"; s[4].via = "r2"; })), /no to on a via step/);
  assert.throws(() => sceneContract(broken((s) => { s[0].to = "web"; })), /no to on ingress/);
  assert.throws(() => sceneContract(broken((s) => { s[4].id = "transit"; s[4].to = "rcv-b"; })), /no to on transit/);
  assert.doesNotThrow(() => sceneContract(broken((s) => { s[4].from = undefined; s[5].result = undefined; s[5].to = undefined; })), "undefined fields are absent");
});
test("styled links: a known kind between known nodes", () => {
  const run = branchFixture();
  const withLink = (link) => ({...run, links: [...run.links, link]});
  const [a, b] = run.links[0];
  for (const kind of LINK_KINDS) assert.doesNotThrow(() => sceneContract(withLink([a, b, {kind, label: "x"}])), kind);
  assert.throws(() => sceneContract(withLink([a, b, {kind: "wormhole"}])), /kind wormhole is one of/);
  assert.throws(() => sceneContract(withLink([a, b, {label: "no kind"}])), /kind undefined/);
  assert.throws(() => sceneContract(withLink([a, "nowhere", {kind: "tunnel"}])), /uses known nodes/);
});
test("prior follows the branch: the second copy continues from the replicating step", () => {
  const run = branchFixture();
  assert.deepEqual(run.steps.map((_, i) => PacketWalk.prior(run, i)), [-1, 0, 1, 2, 1, 4]);
});

test("every technology pack names its vendor (the header lists vendors first)", () => {
  for (const t of PacketWalk.techs()) assert.ok(PacketWalk.vendorsOf(t.id).length, t.id + " needs vendor (or a vendor per dialect)");
});

test("at least one technology pack is registered", () => {
  assert.ok(PacketWalk.techs().length >= 1);
});

test("the registry rejects incomplete and duplicate packs", () => {
  assert.throws(() => PacketWalk.registerTech({id: "broken"}), /missing: name, sample, validate, trace, useCases/);
  const first = PacketWalk.techs()[0];
  assert.throws(() => PacketWalk.registerTech(first), /registered twice/);
});

test("the Clos layout places every device apart, centred on zero", () => {
  const layout = PacketWalk.layout.clos(["a", "b", "c"], ["x", "y"]);
  assert.deepEqual(layout.b, [0, .6, .1]);
  assert.equal(layout.a[0], -layout.c[0]);
  assert.equal(new Set(Object.values(layout).map((p) => p.join())).size, 5);
});

// Every dialect (vendor) and every flavor variant of a pack meets the same contract.
const variants = PacketWalk.techs().flatMap((t) => (t.dialects?.length ? t.dialects.map(([d]) => d) : [undefined]).flatMap((d) =>
  (t.flavors?.length ? t.flavors.map(([f]) => f) : [undefined]).map((f) => [PacketWalk.tech(t.id, d, f), t.id + (d ? "[" + d + "]" : "") + (f ? "{" + f + "}" : "")])));
for (const [tech, name] of variants) {
  const ui = tech.ui ?? {};
  test(name + ": the sample validates and every UI hook it declares works on it", () => {
    const index = tech.validate(tech.sample);
    assert.ok(Array.isArray(ui.endpoints(tech.sample, index)) && ui.endpoints(tech.sample, index).length >= 2);
    if (ui.summary) assert.ok(typeof ui.summary(tech.sample, index).title === "string");
    if (ui.focusTargets) assert.ok(ui.focusTargets(tech.sample).every(([id, name]) => id && name));
    if (ui.failable) assert.ok(Array.isArray(ui.failable.choices(tech.sample)));
  });

  // "Map to your lab": every entity a use case lists has a form (schema), a type label and a sample item (its legend is
  // the item's name, or its ID when it has none).
  test(name + ": every mapper entity has a schema, a type label and a sample item", () => {
    const kit = tech.useCases;
    for (const useCase of kit.packs) for (const {type, id} of kit.entitiesFor(useCase, tech.sample)) {
      const where = useCase.id + " · " + type + "/" + id;
      assert.ok(Array.isArray(kit.schema?.[type]), where + ": schema[" + type + "] is a list of fields");
      assert.ok(typeof kit.typeLabels?.[type] === "string" && kit.typeLabels[type], where + ": typeLabels[" + type + "]");
      const item = kit.find(tech.sample, type, id);
      assert.ok(item, where + ": a sample item");
      assert.ok(String(item.name ?? id).trim(), where + ": a legend (name or ID)");
    }
  });

  for (const useCase of tech.useCases.packs) {
    for (const preset of useCase.presets) {
      test(name + " / " + useCase.id + " / " + preset.id + ": the run meets the scene contract", () => {
        const index = tech.validate(tech.sample);
        sceneContract(tech.trace(tech.sample, index, tech.useCases.resolveFlow(preset, tech.sample)));
      });
      test(name + " / " + useCase.id + " / " + preset.id + ": every step has a packet for the x-ray", () => {
        const index = tech.validate(tech.sample);
        const run = tech.trace(tech.sample, index, tech.useCases.resolveFlow(preset, tech.sample));
        for (const [where, stack] of [["arrival", run.packet], ...run.steps.map((s) => [s.id, s.packet])]) {
          assert.ok(Array.isArray(stack) && stack.length > 0, where + " needs a non-empty packet");
          assert.equal(new Set(stack.map((l) => l.id)).size, stack.length, where + ": layer IDs are unique");
          for (const l of stack) {
            assert.ok(l.id && l.name && l.group && Array.isArray(l.fields), where + ": layer " + l.id + " needs id, name, group, fields");
            const keys = l.fields.map(([k]) => k);
            assert.equal(new Set(keys).size, keys.length, where + ": field keys of " + l.id + " are unique");
            for (const [k, v] of l.fields) assert.ok(typeof v === "string" && v.length > 0 && !/undefined|NaN|null|\[object/.test(v), where + ": " + l.id + "." + k + " is a non-empty string");
            for (const k of [...(l.read ?? []), ...(l.approx ?? []), ...(l.desc ?? [])]) assert.ok(keys.includes(k), where + ": " + l.id + " flags unknown field " + k);
          }
        }
      });
    }
  }
}
