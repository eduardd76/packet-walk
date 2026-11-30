"use strict";
// ACI switch editor hooks: smart defaults and the APIC topSystem / fabricLink import.
const test = require("node:test");
const assert = require("node:assert/strict");
const Core = require("../../core/registry.js");
const Config = require("./config.js");
const Topo = require("./topology.js");

const sys = (id, name, role, address) => ({topSystem: {attributes: {id: String(id), name, role, address, dn: "topology/pod-1/node-" + id + "/sys"}}});
const link = (n1, n2) => ({fabricLink: {attributes: {n1: String(n1), n2: String(n2), s1: "1", p1: "49", s2: "1", p2: String(n1 - 100)}}});
// What /api/class/topSystem.json returns (trimmed): 3 leaves, 2 spines, 1 controller.
const topSystem = {totalCount: "6", imdata: [sys(1, "apic1", "controller", "10.0.0.1"), sys(101, "leaf-101", "leaf", "10.0.72.64"),
  sys(102, "leaf-102", "leaf", "10.0.72.65"), sys(103, "leaf-103", "leaf", "10.0.72.66"),
  sys(201, "spine-201", "spine", "10.0.72.96"), sys(202, "spine-202", "spine", "10.0.72.97")]};
// Leaf 103 is cabled to spine 201 only; two parallel links between 101 and 201 count once.
const fabricLink = {totalCount: "6", imdata: [link(101, 201), link(101, 201), link(101, 202), link(102, 201), link(102, 202), link(201, 103)]};

test("new ACI switches continue the sample's numbering", () => {
  assert.deepEqual(Topo.newLeaf(Config.demo), {id: "l104", name: "Leaf 104", tep: "192.0.2.104"});
  assert.deepEqual(Topo.newSpine(Config.demo), {id: "s203", name: "Spine 203"});
});

test("APIC import: topSystem and fabricLink build leaves with TEPs, spines and the real links", () => {
  const r = Topo.parseApic(JSON.stringify(topSystem) + "\n" + JSON.stringify(fabricLink), Config.demo);
  assert.deepEqual(r.leaves, [{id: "l101", name: "leaf-101", tep: "10.0.72.64"}, {id: "l102", name: "leaf-102", tep: "10.0.72.65"},
    {id: "l103", name: "leaf-103", tep: "10.0.72.66"}]);
  assert.deepEqual(r.spines, [{id: "s201", name: "spine-201"}, {id: "s202", name: "spine-202"}]);
  assert.deepEqual(r.links, [["l101", "s201"], ["l101", "s202"], ["l102", "s201"], ["l102", "s202"], ["l103", "s201"]]);
  assert.match(r.notes[0], /3 leaves and 2 spines \(1 controller ignored\)/);
  // The sample's tenants and endpoints keep working: node IDs 101/102 map onto l101/l102.
  const cfg = Core.topology.applyTopology(Config.demo, r, [{list: "endpoints", key: "leaf"}, {list: "l3outs", key: "leaf"}]);
  Config.validate(cfg);
  assert.equal(cfg.endpoints.length, Config.demo.endpoints.length);
});

test("APIC import without fabricLink links every leaf to every spine; moquery arrays work too", () => {
  const r = Topo.parseApic(JSON.stringify(topSystem.imdata), Config.demo);
  assert.equal(r.links.length, 6);
  assert.match(r.notes[1], /every leaf is linked to every spine/);
});

test("APIC import keeps the ID of a switch that already exists under the same name or TEP", () => {
  const cfg = {...Config.demo, leaves: [{id: "border", name: "leaf-101", tep: "192.0.2.1"}, {id: "compute", name: "Compute", tep: "10.0.72.65"}]};
  const r = Topo.parseApic(JSON.stringify(topSystem), cfg);
  assert.deepEqual(r.leaves.map((l) => l.id), ["border", "compute", "l103"]);
});

test("APIC import reports endpoints on leaves the import does not contain", () => {
  const only = {imdata: [sys(103, "leaf-103", "leaf", "10.0.72.66"), sys(201, "spine-201", "spine", "10.0.72.96")]};
  const r = Topo.parseApic(JSON.stringify(only), Config.demo);
  const ids = new Set(r.leaves.map((l) => l.id));
  const orphans = Core.topology.leafUsers(Config.demo, [{list: "endpoints", key: "leaf", label: "endpoint"}, {list: "l3outs", key: "leaf", label: "L3Out"}],
    (leaf) => !ids.has(leaf));
  // Leaf 103 is in the import, so only the hosts on 101 and 102 are orphans; the L3Out on 103 is not.
  assert.equal(orphans.length, Config.demo.endpoints.filter((e) => e.leaf !== "l103").length);
  assert.ok(!orphans.some((o) => o.label === "L3Out"));
});

test("APIC import explains bad input", () => {
  assert.throws(() => Topo.parseApic("", Config.demo), /Paste the JSON output/);
  assert.throws(() => Topo.parseApic("hello", Config.demo), /Found 0 leaves and 0 spines/);
  assert.throws(() => Topo.parseApic(JSON.stringify({imdata: [sys(101, "leaf-101", "leaf", "0.0.0.0"), sys(201, "s", "spine", "")]}), Config.demo), /no TEP address/);
  const many = {imdata: [...Array.from({length: 25}, (_, i) => sys(101 + i, "leaf-" + (101 + i), "leaf", "10.0.1." + (i + 1))), sys(201, "spine-201", "spine", "10.0.2.1")]};
  assert.throws(() => Topo.parseApic(JSON.stringify(many), Config.demo), /25 leaves; Packet Walk draws up to 24/);
  assert.throws(() => Topo.parseApic("x".repeat(524289), Config.demo), /512 KB/);
});

test("APIC import keeps the role of a leaf it matches (Leaf 103 stays the service leaf)", () => {
  const only = {imdata: [sys(101, "Leaf 101", "leaf", "192.0.2.101"), sys(103, "Leaf 103", "leaf", "192.0.2.103"), sys(201, "spine-201", "spine", "10.0.72.96")]};
  const r = Topo.parseApic(JSON.stringify(only), Config.demo);
  assert.equal(r.leaves.find((l) => l.id === "l103").role, "service");
  assert.equal(r.leaves.find((l) => l.id === "l101").role, undefined);
});
