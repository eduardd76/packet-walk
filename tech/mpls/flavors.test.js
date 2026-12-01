"use strict";
// The MPLS flavor hook: a flavor registered in MplsFlavors gets its own walk, validation, use cases and variant.
const test = require("node:test");
const assert = require("node:assert/strict");
const Flavors = require("./flavors.js");
const calls = [];
Flavors.add({id:"fx", label:"Fixture", title:"Fixture walk",
  trace:(cfg, index, flow) => { calls.push(flow); return {fixture:true, flavor:flow.flavor}; },
  validate:(cfg, index) => { if (cfg.fxBad) throw new Error("fx says no"); index.fx = true; },
  packs:[{id:"fx-pack", group:"Fixture", title:"Fixture", summary:"s", verify:[], presets:[{id:"fx1", label:"One", flow:{source:"ha1", destination:"ha2"}}]}],
  notes:["fixture note"]});
const PacketWalk = require("../../core/registry.js");
const C = require("./config.js"), M = require("./model.js");
require("./pack.js");

test("the flavor's trace receives the walk, and the default walk is untouched", () => {
  const index = C.validate(C.demo);
  assert.deepEqual(M.trace(C.demo, index, {source:"ha1", destination:"ha2", flavor:"fx"}), {fixture:true, flavor:"fx"});
  assert.equal(M.trace(C.demo, index, {source:"ha1", destination:"ha2"}).outcome, "deliver");
  assert.throws(() => M.trace(C.demo, index, {source:"ha1", destination:"ha2", flavor:"nope"}), /Unknown MPLS flavor/);
});
test("the flavor's validation runs after the base checks", () => {
  assert.equal(C.validate(C.demo).fx, true);
  assert.throws(() => C.validate({...C.demo, fxBad:true}), /fx says no/);
});
test("the pack lists the flavor; its variant has its own title, use cases and notes and the same lab", () => {
  assert.deepEqual(PacketWalk.flavors("mpls")[0], ["l3vpn", "L3VPN + SR"]);
  assert.ok(PacketWalk.flavors("mpls").some(([id]) => id === "fx"));
  const fx = PacketWalk.tech("mpls", undefined, "fx"), l3 = PacketWalk.tech("mpls");
  assert.equal(fx.flavor, "fx"); assert.equal(fx.title, "Fixture walk"); assert.deepEqual(fx.ui.notes, ["fixture note"]);
  assert.deepEqual(fx.useCases.packs.map((p) => p.id), ["fx-pack"]);
  assert.equal(fx.sample, l3.sample);
  assert.equal(l3.flavor, "l3vpn");
  assert.ok(l3.useCases.packs.every((p) => p.flavor === "l3vpn"));
  fx.trace(C.demo, C.validate(C.demo), {source:"ha1", destination:"ha2"});
  assert.equal(calls.at(-1).flavor, "fx");
});
