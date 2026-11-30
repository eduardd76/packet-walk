"use strict";
const test=require("node:test"), assert=require("node:assert/strict");
const Core=require("./registry.js");

test("dropIndex: an explicit drop marker wins over the policy step", () => {
  assert.equal(Core.dropIndex({outcome:"deny",steps:[{id:"ingress"},{id:"policy"},{id:"firewall",drop:true}]}),2);
});
test("dropIndex: without a marker, a denied run drops on its first policy step", () => {
  assert.equal(Core.dropIndex({outcome:"deny",steps:[{id:"ingress"},{id:"policy"}]}),1);
});
test("dropIndex: a delivered run has no drop", () => {
  assert.equal(Core.dropIndex({outcome:"deliver",steps:[{id:"ingress"},{id:"policy"},{id:"deliver"}]}),-1);
});

test("leaf references can point inside a nested list (within)", () => {
  const cfg = {leaves: [{id: "a"}, {id: "b"}], spines: [{id: "s"}], links: [["a", "s"], ["b", "s"]],
    firewalls: [{id: "fw", name: "FW", interfaces: [{id: "in", leaf: "b"}, {id: "out"}]}]};
  const refs = [{list: "firewalls", within: "interfaces", key: "leaf", label: "firewall interface"}];
  const users = Core.topology.leafUsers(cfg, refs, (leaf) => leaf === "b");
  assert.deepEqual(users.map((u) => [u.id, u.name, u.leaf]), [["fw/in", "FW in", "b"]]);
  const next = Core.topology.applyTopology(cfg, {leaves: [{id: "a"}], spines: [{id: "s"}], links: [["a", "s"]]}, refs, {b: "a"});
  assert.equal(next.firewalls[0].interfaces[0].leaf, "a");
  assert.equal(next.firewalls[0].interfaces[1].leaf, undefined);
});

test("legColor: a run's own leg colour wins, else cyan then violet; no leg, no colour", () => {
  assert.equal(Core.legColor({legs:[{label:"a",color:"#123456"}]},1),"#123456");
  assert.equal(Core.legColor({legs:[{label:"a"},{label:"b"}]},2),"#b28cff");
  assert.equal(Core.legColor({},1),"#5cc8e6");
  assert.equal(Core.legColor({legs:[{label:"a"}]},undefined),null);
});
test("legColor: legs past the third still get a colour, so the strip and the scene agree", () => {
  assert.equal(Core.legColor({},4),"#7fb8a8");
});
