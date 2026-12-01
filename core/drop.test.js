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

// The inspector's result line (core/app.js): resultLine(run, i) → {text, bad}; bad lines are drawn red.
const n = (label) => ({label});
const base = {host:"Host B",nodes:{r1:n("R1"),r2:n("R2"),b:n("Receiver B")}};
test("resultLine: a linear run reads as before (evaluating, permitted, delivered, dropped, stop)", () => {
  const run = {...base,outcome:"deliver",steps:[{id:"ingress",at:"r1"},{id:"policy",at:"r1"},{id:"deliver",at:"r2"}]};
  assert.deepEqual(run.steps.map((_,i)=>Core.resultLine(run,i)),
    [{text:"Evaluating flow",bad:false},{text:"Permitted",bad:false},{text:"Delivered to Host B",bad:false}]);
  assert.deepEqual(Core.resultLine({...run,deliverText:"Gateway replied"},2),{text:"Gateway replied",bad:false});
  const denied = {...base,outcome:"deny",steps:[{id:"ingress",at:"r1"},{id:"policy",at:"r1"}]};
  assert.deepEqual(Core.resultLine(denied,1),{text:"Dropped on R1",bad:true});
  const stop = {...base,outcome:"unreachable",steps:[{id:"stop",at:"r1"}]};
  assert.deepEqual(Core.resultLine(stop,0),{text:"No fabric path",bad:true});
  assert.deepEqual(Core.resultLine({...stop,outcome:"unsupported"},0),{text:"Unsupported path",bad:true});
  assert.deepEqual(Core.resultLine({...stop,stopText:"Left via L3Out"},0),{text:"Left via L3Out",bad:true});
});
test("resultLine: several drops each read as dropped; step.result wins, also on the last step", () => {
  const run = {...base,outcome:"deliver",steps:[{id:"replicate",at:"r1"},{id:"cut",at:"r1",drop:true},{id:"deliver",at:"r2"},
    {id:"copy-2",at:"r2",from:"replicate",to:"b"},{id:"copy-3",at:"r2",from:"replicate",drop:true,result:"TTL below threshold 16"}]};
  assert.deepEqual(Core.resultLine(run,1),{text:"Dropped on R1",bad:true});
  assert.deepEqual(Core.resultLine(run,3),{text:"Delivered to Receiver B",bad:false});
  assert.deepEqual(Core.resultLine(run,4),{text:"TTL below threshold 16",bad:true});
  run.steps[3].result = "Delivered to PC-C";
  assert.deepEqual(Core.resultLine(run,3),{text:"Delivered to PC-C",bad:false});
  run.steps[2].to = "b";
  assert.deepEqual(Core.resultLine(run,2),{text:"Delivered to Receiver B",bad:false},"deliver with to names to, not run.host");
});
