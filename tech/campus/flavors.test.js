"use strict";
// The campus skeleton: a flavor brings its sample keys, validation, walk and use cases; the pack composes them.
const test = require("node:test");
const assert = require("node:assert/strict");
const Flavors = require("./flavors.js");
// A flavor declares where its lab names interfaces (ports) and may bring a block per dialect (aoscx:{…}).
if (!Flavors.get("fx")) Flavors.add({id:"fx", label:"Fixture", title:"Fixture walk", sample:{fxThing:[1], fxPorts:[{dev:"x", name:"Gi1/0/7"}]},
  validate:(cfg, index) => { if (!Array.isArray(cfg.fxThing)) throw new Error("fxThing is a list."); index.fx = true; },
  trace:(cfg, index, flow) => ({flavor:flow.flavor, ...(flow.dialect ? {dialect:flow.dialect, port:cfg.fxPorts[0].name, fx:index.fx} : {})}),
  ports:[["fxPorts","name","dev"]],
  packs:[{id:"p", group:"G", title:"T", summary:"S", verify:["show {fxThing}"], presets:[{id:"a", label:"A", flow:{source:"x", destination:"y"}}, {id:"b", label:"B", flow:{source:"y", destination:"x"}}]}],
  endpoints:() => [["x","X"],["y","Y"]], notes:["n"], options:[{key:"o", label:"O"}],
  aoscx:{label:"Fixture (CX)", title:"Fixture in AOS-CX", notes:["cx"], options:[], packs:{p:{title:"T in CX", verify:["show cx"]}},
    unavailable:{b:"Not on AOS-CX."}, typeLabels:{fxPorts:"Port"}}});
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
  assert.deepEqual(fx.trace(C.demo, C.validate(C.demo), {source:"x", destination:"y"}), {flavor:"fx", dialect:"iosxe", port:"Gi1/0/7", fx:true});
  assert.deepEqual(fx.useCases.packs.map((p) => p.id), ["p"]);
});
test("a flavor sees flow.dialect and, in AOS-CX, the lab with AOS-CX interface names", () => {
  const cx = PacketWalk.tech("campus", "aoscx", "fx");
  assert.deepEqual(cx.trace(C.demo, C.validate(C.demo), {source:"x", destination:"y"}), {flavor:"fx", dialect:"aoscx", port:"1/1/7", fx:true});
  assert.equal(C.demo.fxPorts[0].name, "Gi1/0/7", "the lab keeps its names");
});
test("a flavor's dialect block relabels the flavor, its texts and use cases, and may make presets unavailable", () => {
  const xe = PacketWalk.tech("campus", "iosxe", "fx"), cx = PacketWalk.tech("campus", "aoscx", "fx");
  assert.equal(cx.flavorLabel, "Fixture (CX)"); assert.equal(cx.title, "Fixture in AOS-CX");
  assert.ok(PacketWalk.flavors("campus", "aoscx").some(([id, label]) => id === "fx" && label === "Fixture (CX)"));
  assert.ok(PacketWalk.flavors("campus", "iosxe").some(([id, label]) => id === "fx" && label === "Fixture"));
  assert.deepEqual(cx.ui.notes, ["cx"]); assert.deepEqual(cx.ui.options, []); assert.deepEqual(xe.ui.notes, ["n"]);
  assert.equal(cx.useCases.packs[0].title, "T in CX"); assert.deepEqual(cx.useCases.packs[0].verify, ["show cx"]); assert.equal(cx.useCases.packs[0].summary, "S");
  assert.equal(xe.useCases.packs[0].title, "T");
  const [a, b] = cx.useCases.packs[0].presets;
  assert.equal(cx.useCases.available(a, C.demo), true); assert.equal(cx.useCases.available(b, C.demo), false);
  assert.equal(cx.useCases.unavailableReason(b, C.demo), "Not on AOS-CX."); assert.equal(cx.useCases.unavailableReason(a, C.demo), null);
  assert.equal(xe.useCases.available(b, C.demo), true);
  assert.equal(cx.useCases.typeLabels.fxPorts, "Port");
});
