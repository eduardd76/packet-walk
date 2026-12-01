"use strict";
// The campus skeleton: a flavor brings its sample keys, validation, walk and use cases; the pack composes them.
const test = require("node:test");
const assert = require("node:assert/strict");
const Flavors = require("./flavors.js");
if (!Flavors.get("fx")) Flavors.add({id:"fx", label:"Fixture", title:"Fixture walk", sample:{fxThing:[1]},
  validate:(cfg, index) => { if (!Array.isArray(cfg.fxThing)) throw new Error("fxThing is a list."); index.fx = true; },
  trace:(cfg, index, flow) => ({flavor:flow.flavor}), packs:[{id:"p", group:"G", title:"T", summary:"S", verify:[], presets:[{id:"a", label:"A", flow:{source:"x", destination:"y"}}]}],
  endpoints:() => [["x","X"],["y","Y"]], notes:["n"]});
const C = require("./config.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

test("the sample merges every flavor's keys and validate runs each flavor's checks", () => {
  assert.deepEqual(C.demo.fxThing, [1]);
  assert.equal(C.validate(C.demo).fx, true);
  assert.throws(() => C.validate({...C.demo, fxThing:"no"}), /fxThing is a list/);
  assert.throws(() => C.validate({...C.demo, version:2}), /version 1/);
});
test("the pack lists the flavors and each variant walks its own flavor", () => {
  assert.ok(PacketWalk.flavors("campus").some(([id]) => id === "fx"));
  const fx = PacketWalk.tech("campus", undefined, "fx");
  assert.equal(fx.name, "Campus"); assert.equal(fx.flavorLabel, "Fixture");
  assert.deepEqual(fx.trace(C.demo, C.validate(C.demo), {source:"x", destination:"y"}), {flavor:"fx"});
  assert.deepEqual(fx.useCases.packs.map((p) => p.id), ["p"]);
});
