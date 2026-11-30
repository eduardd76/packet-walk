"use strict";
// Large fabrics: the layout, the topology helpers behind the Switches dialog, and every pack's runs on a
// 12-leaf, 4-spine fabric (built with the pack's own ui.topology hooks).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const PacketWalk = require("./registry.js");
const {layout, topology, net} = PacketWalk;

const techDir = path.join(__dirname, "..", "tech");
for (const dir of fs.readdirSync(techDir)) {
  const file = path.join(techDir, dir, "pack.js");
  if (fs.existsSync(file)) require(file);
}

const ids = (prefix, n, start = 1) => Array.from({length: n}, (_, i) => prefix + (start + i));

test("a 2-leaf, 2-spine fabric keeps its coordinates, with or without a focus", () => {
  const expected = {l101: [-4.8, .6, .1], l102: [4.8, .6, .1], s201: [-3.3, 3.1, -2.9], s202: [3.3, 3.1, -2.9]};
  for (const focus of [undefined, ["l101"], ["l101", "l102"]]) {
    const plan = layout.fabric(["l101", "l102"], ["s201", "s202"], focus);
    assert.deepEqual(plan.xyz, expected);
    assert.equal(plan.compact.size, 0);
  }
  assert.deepEqual(layout.clos(["l101", "l102"], ["s201", "s202"]), expected);
});

test("the 3-leaf ACI sample (Leaf 103 is the service leaf) keeps its coordinates", () => {
  assert.deepEqual(layout.fabric(["l101", "l102", "l103"], ["s201", "s202"]).xyz,
    {l101: [-9.6, .6, .1], l102: [0, .6, .1], l103: [9.6, .6, .1], s201: [-3.3, 3.1, -2.9], s202: [3.3, 3.1, -2.9]});
});

// Footprints (half width in x, half depth in z) as core/scene.js draws them.
const footprint = (compact, leaf) => leaf ? (compact ? [.98, .42] : [2.62, 1.36]) : [1.04, .47];
function assertNoOverlap(plan, leafIds, spineIds, what) {
  const boxes = [...leafIds.map((id) => [id, plan.xyz[id], footprint(plan.compact.has(id), true)]),
    ...spineIds.map((id) => [id, plan.xyz[id], footprint(false, false)])];
  for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) {
    const [a, [ax, ay, az], [aw, ad]] = boxes[i], [b, [bx, by, bz], [bw, bd]] = boxes[j];
    if (ay !== by) continue; // spines float above the leaves
    const apart = Math.abs(ax - bx) >= aw + bw + .2 || Math.abs(az - bz) >= ad + bd + .2;
    assert.ok(apart, what + ": " + a + " and " + b + " overlap");
  }
  // Every spine sits behind every leaf, so links and labels never cross a leaf chassis in the default view.
  const backOfLeaves = Math.min(...leafIds.map((id) => plan.xyz[id][2] - footprint(plan.compact.has(id), true)[1]));
  for (const id of spineIds) assert.ok(plan.xyz[id][2] + .47 < backOfLeaves, what + ": " + id + " is behind the leaves");
}

test("no two devices overlap for 1 to 24 leaves and 1 to 8 spines, whatever the path", () => {
  for (let n = 1; n <= 24; n++) for (const m of [1, 2, 4, 8]) {
    const leaves = ids("l", n, 101), spines = ids("s", m, 201);
    for (const focus of [undefined, [leaves[0]], [leaves[0], leaves[n - 1]], [leaves[1], leaves[n >> 1], leaves[n - 1]]]) {
      const plan = layout.fabric(leaves, spines, focus?.filter(Boolean));
      assert.equal(Object.keys(plan.xyz).length, n + m);
      assertNoOverlap(plan, leaves, spines, n + " leaves, " + m + " spines, focus " + (focus ?? "none"));
    }
  }
});

test("large fabrics keep the path leaves open in front and draw the others compact behind", () => {
  const leaves = ids("l", 24, 101), spines = ids("s", 8, 201);
  const plan = layout.fabric(leaves, spines, ["l103", "l122"]);
  assert.equal(plan.compact.size, 22);
  assert.ok(!plan.compact.has("l103") && !plan.compact.has("l122"));
  assert.deepEqual([plan.xyz.l103, plan.xyz.l122], [[-4.8, .6, .1], [4.8, .6, .1]]);
  for (const id of plan.compact) assert.ok(plan.xyz[id][2] < -2, id + " is behind the open row");
  // At most three compact rows, so 24 leaves stay readable (the old single row was 220 units wide).
  const xs = leaves.map((id) => plan.xyz[id][0]);
  assert.ok(Math.max(...xs) - Math.min(...xs) <= 20, "leaf rows are at most 20 units wide");
  assert.equal(new Set([...plan.compact].map((id) => plan.xyz[id][2])).size, 3);
  // Up to four leaves stay one open row, as before.
  assert.equal(layout.fabric(ids("l", 4), ["s1"], ["l1"]).compact.size, 0);
});

test("topology.next keeps the prefix and numbering, and skips values in use", () => {
  assert.equal(topology.next(["l101", "l102"], "l"), "l103");
  assert.equal(topology.next(["Leaf 101", "Leaf 102"], "Leaf "), "Leaf 103");
  assert.equal(topology.next(["leaf1", "leaf2"], "leaf"), "leaf3");
  assert.equal(topology.next(["leaf09"], "leaf"), "leaf10");
  assert.equal(topology.next(["sw-07", "sw-03"], "sw-"), "sw-08");
  assert.equal(topology.next(["core", "edge"], "Spine "), "Spine 3");
  assert.equal(topology.next([], "s"), "s1");
});

test("net.nextIp and net.nextMac pick the next free address in the same subnet", () => {
  assert.equal(net.nextIp(["192.0.2.101", "192.0.2.102"]), "192.0.2.103");
  assert.equal(net.nextIp(["10.0.0.1", "10.0.0.3", "10.0.0.2"]), "10.0.0.4");
  assert.equal(net.nextIp(["10.0.0.254"]), "10.0.0.253", "stays inside the /24, below the top");
  assert.equal(net.nextIp([]), "10.0.0.1");
  assert.equal(net.nextMac(["5254.0001.0001", "5254.0002.00ff"]), "5254.0002.0100");
  assert.equal(net.nextMac([]), "0200.0000.0001");
});

test("leafUsers and applyTopology move what pointed at a removed leaf and drop its links", () => {
  const cfg = {leaves: [{id: "a"}, {id: "b"}], spines: [{id: "x"}], links: [["a", "x"], ["b", "x"]],
    endpoints: [{id: "e1", name: "E1", leaf: "a"}, {id: "e2", name: "E2", leaf: "b"}], outs: [{id: "o", leaf: "a"}]};
  const refs = [{list: "endpoints", key: "leaf", label: "endpoint"}, {list: "outs", key: "leaf", label: "L3Out"}];
  assert.deepEqual(topology.leafUsers(cfg, refs, (leaf) => leaf === "a").map((u) => u.id), ["e1", "o"]);
  const next = topology.applyTopology(cfg, {leaves: [{id: "b"}], spines: cfg.spines, links: cfg.links}, refs, {a: "b"});
  assert.deepEqual(next.links, [["b", "x"]]);
  assert.deepEqual(next.endpoints.map((e) => e.leaf), ["b", "b"]);
  assert.equal(next.outs[0].leaf, "b");
  assert.equal(cfg.endpoints[0].leaf, "a", "the input config is not changed");
  assert.deepEqual(topology.fullMesh(["a", "b"], ["x", "y"]), [["a", "x"], ["a", "y"], ["b", "x"], ["b", "y"]]);
});

// Grow a pack's sample with its own topology hooks: leaves added up to `leaves`, spines up to `spines`.
function grow(tech, leaves, spines) {
  const t = tech.ui.topology;
  let cfg = JSON.parse(JSON.stringify(tech.sample));
  while (cfg.spines.length < spines) {
    const s = t.newSpine(cfg);
    cfg = {...cfg, spines: [...cfg.spines, s], links: [...cfg.links, ...cfg.leaves.map((l) => [l.id, s.id])]};
  }
  while (cfg.leaves.length < leaves) {
    const l = t.newLeaf(cfg);
    cfg = {...cfg, leaves: [...cfg.leaves, l], links: [...cfg.links, ...cfg.spines.map((s) => [l.id, s.id])]};
  }
  return cfg;
}

for (const tech of PacketWalk.techs()) {
  const t = tech.ui?.topology;
  if (!t) continue;

  test(tech.id + ": 24 leaves and 8 spines validate; 25 leaves or 9 spines do not", () => {
    tech.validate(grow(tech, 24, 8));
    assert.throws(() => tech.validate(grow(tech, 25, 2)), /1–24 entries in leaves \(found 25\)/);
    assert.throws(() => tech.validate(grow(tech, 2, 9)), /1–8 entries in spines \(found 9\)/);
    assert.equal(t.limits.leaves, 24);
    assert.equal(t.limits.spines, 8);
  });

  test(tech.id + ": new switches get the next free ID, name and addresses", () => {
    const cfg = grow(tech, 5, 3);
    assert.equal(new Set(cfg.leaves.map((l) => l.id)).size, 5);
    assert.equal(new Set(cfg.leaves.map((l) => l.name)).size, 5);
    for (const field of t.leafFields) assert.equal(new Set(cfg.leaves.map((l) => l[field.key])).size, 5, field.key + " is unique");
    tech.validate(cfg);
  });

  test(tech.id + ": on a 12-leaf, 4-spine fabric every preset draws the path leaves open, the rest compact", () => {
    // Move everything from the sample's second leaf to the 12th leaf, so traces cross far-apart leaves.
    const big = grow(tech, 12, 4), last = big.leaves[11].id, second = tech.sample.leaves[1].id;
    const cfg = topology.applyTopology(big, big, t.leafRefs, {[second]: last});
    const index = tech.validate(cfg);
    let crossing = 0;
    for (const useCase of tech.useCases.packs) for (const preset of useCase.presets) {
      if (!tech.useCases.available(preset, cfg)) continue;
      const run = tech.trace(cfg, index, tech.useCases.resolveFlow(preset, cfg));
      // Open leaves only: other devices (e.g. a firewall) may be drawn open too.
      const leaves = new Set(cfg.leaves.map((l) => l.id));
      const open = Object.entries(run.nodes).filter(([id, n]) => n.pipeline && leaves.has(id)).map(([id]) => id);
      assert.ok(open.length >= 1 && open.length <= 3, preset.id + ": 1–3 open leaves, got " + open.length);
      for (const s of run.steps) assert.ok(!run.nodes[s.at].compact, preset.id + ": step " + s.id + " is on a compact leaf");
      for (const [a, b] of run.links) assert.ok(run.nodes[a] && run.nodes[b], preset.id + ": link " + a + "-" + b);
      for (const end of ["web", "app"]) {
        const leaf = run.links.find(([a]) => a === end)[1];
        assert.ok(!run.nodes[leaf].compact, preset.id + ": " + end + " hangs off an open leaf");
      }
      if (open.includes(last) && open.length > 1) crossing++;
    }
    assert.ok(crossing > 0, "some traces cross to the far leaf");
  });
}
