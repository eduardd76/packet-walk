"use strict";
// The campus skeleton: a flavor brings its sample keys, validation, walk and use cases; the pack composes them.
const test = require("node:test");
const assert = require("node:assert/strict");
const Flavors = require("./flavors.js");
// A flavor declares where its lab names interfaces (ports) and may bring a block per dialect (aoscx:{…}).
if (!Flavors.get("fx")) Flavors.add({id:"fx", label:"Fixture", title:"Fixture walk", sample:{fxThing:[1], fxPorts:[{id:"p1", dev:"x", name:"Gi1/0/7"}], fxBoxes:[{id:"b1", dev:"x", ifs:[{name:"Te1/1/2"}]}]},
  validate:(cfg, index) => { if (!Array.isArray(cfg.fxThing)) throw new Error("fxThing is a list."); index.fx = true; },
  trace:(cfg, index, flow) => ({flavor:flow.flavor, ...(flow.dialect ? {dialect:flow.dialect, port:cfg.fxPorts[0].name, fx:index.fx} : {})}),
  ports:[["fxPorts","name","dev"], (cfg) => (cfg.fxBoxes ?? []).flatMap((b) => b.ifs.map((i) => [i, "name", b.dev]))],
  packs:[{id:"p", group:"G", title:"T", summary:"S", verify:["show {fxThing}"], presets:[{id:"a", label:"A", flow:{source:"x", destination:"y"}}, {id:"b", label:"B", flow:{source:"y", destination:"x"}}]}],
  endpoints:() => [["x","X"],["y","Y"]], notes:["n"], options:[{key:"o", label:"O"}],
  aoscx:{label:"Fixture (CX)", title:"Fixture in AOS-CX", notes:["cx"], options:[], packs:{p:{title:"T in CX", verify:["show cx"]}},
    unavailable:{b:"Not on AOS-CX."}, typeLabels:{fxPorts:"Port"}}});
// fy: its validate rejects AOS-CX names, so its renamed part fails revalidation (it keeps its names, the others do not).
if (!Flavors.get("fy")) Flavors.add({id:"fy", label:"Strict", sample:{fyPorts:[{dev:"y", name:"Gi1/0/9"}]},
  validate:(cfg) => { if (!(cfg.fyPorts ?? []).every((p) => /^Gi/.test(p.name))) throw new Error("fy wants Gi names."); },
  trace:(cfg) => ({port:cfg.fyPorts[0].name}), ports:[["fyPorts","name","dev"]],
  packs:[{id:"q", group:"G", title:"T", summary:"S", verify:[], presets:[{id:"c", label:"C", flow:{source:"x", destination:"y"}}]}], endpoints:() => [["x","X"],["y","Y"]]});
// fz: the whole flavor is unavailable on AOS-CX (one reason string): never renamed, every preset unavailable.
if (!Flavors.get("fz")) Flavors.add({id:"fz", label:"Later", sample:{fzPorts:[{dev:"z", name:"Gi1/0/3"}]},
  validate:(cfg) => { if ((cfg.fzPorts ?? []).some((p) => !/^Gi/.test(p.name))) throw new Error("fz renamed."); },
  trace:(cfg) => ({port:cfg.fzPorts[0].name}), ports:[["fzPorts","name","dev"]], aoscx:{unavailable:"Not walked on AOS-CX yet."},
  packs:[{id:"r", group:"G", title:"T", summary:"S", verify:[], presets:[{id:"d", label:"D", flow:{source:"x", destination:"y"}}]}], endpoints:() => [["x","X"],["y","Y"]]});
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

test("renaming is per flavor: accessor ports for nested lists, a failing flavor keeps its names alone, an unavailable flavor is skipped", () => {
  const D = require("./dialects.js"), lab = D.labFor("aoscx", C.demo, C.validate(C.demo)).cfg;
  assert.equal(lab.fxPorts[0].name, "1/1/7");
  assert.equal(lab.fxBoxes[0].ifs[0].name, "1/1/50", "the accessor form reaches nested interface lists");
  assert.equal(lab.fyPorts[0].name, "Gi1/0/9", "fy's renamed part does not validate: fy keeps its names");
  assert.equal(lab.fzPorts[0].name, "Gi1/0/3", "fz is unavailable on AOS-CX: not renamed");
  assert.equal(lab.hosts.find((h) => h.id === "pc1").port, "1/1/5", "switching is renamed whatever fy and fz do");
  assert.equal(lab.rlinks[0].aIf, "1/1/49");
  assert.deepEqual(D.labFor("nope", C.demo).cfg, C.demo, "a dialect without names keeps the lab");
  const fz = PacketWalk.tech("campus", "aoscx", "fz"), d = fz.useCases.packs[0].presets[0];
  assert.equal(fz.useCases.available(d, C.demo), false);
  assert.equal(fz.useCases.unavailableReason(d, C.demo), "Not walked on AOS-CX yet.");
  assert.equal(PacketWalk.tech("campus", "iosxe", "fz").useCases.available(d, C.demo), true);
});
test("ui.choices reads the lab as the dialect names it", () => {
  assert.deepEqual(PacketWalk.tech("campus", "aoscx", "fx").ui.choices("fxPorts", C.demo), [["p1", "1/1/7"]]);
  assert.deepEqual(PacketWalk.tech("campus", "aoscx", "fx").ui.choices("hosts", C.demo)[0], ["pc1", "PC-1"]);
});
