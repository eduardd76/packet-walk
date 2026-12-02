"use strict";
// AI Fabric golden traces: one test per README row (rails and PXN, ECN/CNP, load balancing, PFC, losses, failures).
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");
const L = require("./model.js");
const {PORTS} = require("./packs.js");

const demo = C.demo, index = C.validate(demo);
const tr = (flow, cfg = demo) => L.trace(cfg, cfg === demo ? index : C.validate(cfg), {pxn: true, ...flow});
const ids = (r) => r.steps.map((s) => s.id);
const step = (r, id) => r.steps.find((s) => s.id === id);

test("rail-local: A·GPU3 → B·GPU3 crosses one switch, qos-group 3", () => {
  const r = tr({source: "a-g3", destination: "b-g3"});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "queue", "deliver"]);
  assert.deepEqual(["ingress", "classify", "lookup", "queue", "deliver"].map((i) => step(r, i).at), ["a-nic3", "su1-r3", "su1-r3", "su1-r3", "b-nic3"]);
  assert.ok(step(r, "classify").facts.some(([k, v]) => k === "Class" && /qos-group 3/.test(v)));
  assert.equal(r.nodes.web.label, "A·GPU3");
  assert.equal(r.host, "B·GPU3");
  assert.ok(r.links.some(([a, b]) => a === "web" && b === "a-nic3"));
  assert.ok(r.links.some(([a, b]) => a === "app" && b === "b-nic3"));
});

test("same rail across SUs: leaf → spine → leaf, the spine the source port hashes to", () => {
  const r = tr({source: "a-g3", destination: "c-g3", srcPort: PORTS.a3c3.s2});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "transit").at, "s2");
  assert.equal(r.spine, "s2");
  assert.equal(step(r, "queue").at, "su2-r3");
});

test("cross-rail without PXN goes through the spine from the source GPU's own rail", () => {
  const r = tr({source: "a-g3", destination: "d-g5", pxn: false});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "ingress").at, "a-nic3");
  assert.equal(step(r, "classify").at, "su1-r3");
  assert.equal(step(r, "queue").at, "su2-r5");
  assert.equal(step(r, "deliver").at, "d-nic5");
});

test("cross-rail with PXN: NVLink to the GPU on the destination's rail, then that rail", () => {
  const r = tr({source: "a-g3", destination: "d-g5"});
  assert.deepEqual(ids(r), ["ingress", "post", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "ingress").at, "a-nvsw");
  assert.equal(step(r, "post").at, "a-nic5");
  assert.equal(step(r, "post").hop, true);
  assert.equal(step(r, "classify").at, "su1-r5");
  assert.equal(r.nodes["a-nvsw"].type, "NVSwitch");
  assert.ok(!r.nodes["a-nic3"], "the GPU's own NIC is not used");
});

test("PXN to a GPU on the same SU is rail-local after NVLink: one switch", () => {
  const r = tr({source: "a-g3", destination: "b-g5"});
  assert.deepEqual(ids(r), ["ingress", "post", "classify", "lookup", "queue", "deliver"]);
  assert.ok(r.steps.filter((s) => /^su/.test(s.at)).every((s) => s.at === "su1-r5"));
});

test("Spine-2 down: the same flow takes another bucket, Spine-2's links drawn down", () => {
  const r = tr({source: "a-g3", destination: "c-g3", srcPort: PORTS.a3c3.s2, unavailableSpine: "down:s2"});
  assert.equal(r.outcome, "deliver");
  assert.notEqual(step(r, "transit").at, "s2");
  assert.equal(r.unavailableSpine, "s2");
  assert.ok(r.links.filter(([a, b]) => a === "s2" || b === "s2").every(([, , k]) => k?.kind === "down"));
});

test("every spine down: no uplink, dropped at lookup, unreachable", () => {
  const cfg = JSON.parse(JSON.stringify(demo));
  cfg.spines = [cfg.spines[1]]; cfg.links = cfg.links.filter((k) => k.spine === "s2");
  cfg.loadBalancing.pins = []; cfg.states = cfg.states.filter((s) => !["pfc-1", "pfc-3", "hot-uplink", "gap"].includes(s.id));
  const r = tr({source: "a-g3", destination: "c-g3", unavailableSpine: "down:s2"}, cfg);
  assert.equal(r.outcome, "unreachable");
  assert.equal(r.steps.at(-1).id, "lookup");
  assert.equal(r.steps.at(-1).drop, true);
});

test("16 leaves: only the leaves the walk uses are open; no step on a compact node", () => {
  for (const r of [tr({source: "a-g3", destination: "c-g3"}), tr({source: "a-g3", destination: "d-g5"}), tr({source: "a-g3", destination: "b-g3"})]) {
    const open = Object.entries(r.nodes).filter(([, n]) => n.type === "Leaf" && !n.compact).map(([id]) => id);
    assert.ok(open.length >= 1 && open.length <= 3, open.join());
    for (const s of r.steps) assert.ok(!r.nodes[s.at].compact, s.id);
    assert.equal(Object.values(r.nodes).filter((n) => n.type === "Leaf").length, 16);
  }
});

test("not a fabric path: GPUs in the same server talk over NVLink", () => {
  const r = tr({source: "a-g3", destination: "a-g5"});
  assert.equal(r.outcome, "unsupported");
});
