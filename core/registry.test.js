"use strict";
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("./registry.js");

const base = {id:"dialect-fixture",name:"Fixture",sample:{},validate:()=>({}),trace:()=>({}),useCases:{packs:[]},
  dialects:[["a","Vendor A"],["b","Vendor B"]]};
base.forDialect = (d) => ({...base, variant:d});
PacketWalk.registerTech(base);

test("tech(id, dialect) returns the pack's variant for that dialect", () => {
  assert.equal(PacketWalk.tech("dialect-fixture","b").variant, "b");
});
test("an unknown or absent dialect falls back to the pack's first dialect", () => {
  assert.equal(PacketWalk.tech("dialect-fixture","zz").variant, "a");
  assert.equal(PacketWalk.tech("dialect-fixture").variant, "a");
});
test("a pack without dialects is returned as is, whatever dialect is asked for", () => {
  const plain = PacketWalk.techs().find((t) => !t.dialects) ?? PacketWalk.registerTech({...base, id:"plain-fixture", dialects:undefined, forDialect:undefined});
  assert.equal(PacketWalk.tech(plain.id, "b"), plain);
  assert.deepEqual(PacketWalk.dialects(plain.id), []);
  assert.deepEqual(PacketWalk.dialects("dialect-fixture"), [["a","Vendor A"],["b","Vendor B"]]);
});

// Vendor first: a pack names its vendor (or one per dialect); the header lists vendors, then that vendor's technologies.
const viaVendor = {id:"vendor-fixture",name:"Two vendors",sample:{},validate:()=>({}),trace:()=>({}),useCases:{packs:[]},
  dialects:[["x1","Acme X1","Acme"],["z9","Zeta Z9","Zeta"]]};
viaVendor.forDialect = (d) => ({...viaVendor, dialect:d});
PacketWalk.registerTech(viaVendor);
PacketWalk.registerTech({id:"acme-only",name:"Acme only",vendor:"Acme",sample:{},validate:()=>({}),trace:()=>({}),useCases:{packs:[]}});

test("vendorsOf reads the dialects' vendors, else the pack's vendor", () => {
  assert.deepEqual(PacketWalk.vendorsOf("vendor-fixture"), ["Acme","Zeta"]);
  assert.deepEqual(PacketWalk.vendorsOf("acme-only"), ["Acme"]);
});
test("techsFor lists only the technologies a vendor has", () => {
  assert.deepEqual(PacketWalk.techsFor("Zeta").map((t) => t.id), ["vendor-fixture"]);
  assert.ok(PacketWalk.techsFor("Acme").some((t) => t.id === "acme-only"));
});
test("dialectFor picks the dialect of a vendor; vendorOfDialect maps a dialect back", () => {
  assert.equal(PacketWalk.dialectFor("vendor-fixture","Zeta"), "z9");
  assert.equal(PacketWalk.dialectFor("vendor-fixture","Nobody"), undefined);
  assert.equal(PacketWalk.vendorOfDialect("z9"), "Zeta");
  assert.equal(PacketWalk.vendorOfDialect("zeta"), "Zeta", "a vendor name, any case, maps to itself");
  assert.equal(PacketWalk.vendorOfDialect("junos"), undefined);
});
test("vendors() lists every vendor once, in registration order", () => {
  const v = PacketWalk.vendors();
  assert.ok(v.indexOf("Acme") < v.indexOf("Zeta"));
  assert.equal(new Set(v).size, v.length);
});

// Flavors: one technology, several walks over the same lab (MPLS: L3VPN, SR-TE, RSVP-TE, L2VPN).
const flavored = {id:"flavor-fixture",name:"Flavored",vendor:"Acme",sample:{},validate:()=>({}),trace:()=>({}),useCases:{packs:[]},
  flavors:[["f1","First"],["f2","Second"]]};
flavored.forFlavor = (f) => ({...flavored, flavor:f});
PacketWalk.registerTech(flavored);
test("tech(id, dialect, flavor) returns the flavor variant, falling back to the first flavor", () => {
  assert.equal(PacketWalk.tech("flavor-fixture", undefined, "f2").flavor, "f2");
  assert.equal(PacketWalk.tech("flavor-fixture", undefined, "nope").flavor, "f1");
  assert.equal(PacketWalk.tech("flavor-fixture").flavor, "f1");
  assert.deepEqual(PacketWalk.flavors("flavor-fixture"), [["f1","First"],["f2","Second"]]);
  assert.deepEqual(PacketWalk.flavors("acme-only"), []);
  assert.equal(PacketWalk.tech("acme-only", undefined, "f2").id, "acme-only");
});

// Flavor labels per dialect: a pack with dialects and flavors may name a flavor differently for each vendor.
const both = {id:"dialect-flavor-fixture",name:"Both",sample:{},validate:()=>({}),trace:()=>({}),useCases:{packs:[]},
  dialects:[["c1","Cee One","Cee"],["d1","Dee One","Dee"]]};
const bothVariant = (d) => ({...both, dialect:d, flavors:[["s","Switching ("+(d === "d1" ? "VRRP" : "HSRP")+")"],["r","Routing"]], forFlavor:(f) => ({...both, dialect:d, flavor:f})});
PacketWalk.registerTech({...bothVariant("c1"), forDialect:bothVariant});
test("flavors(id, dialect) reads the labels of that dialect's variant; without a dialect, the registered pack's", () => {
  assert.deepEqual(PacketWalk.flavors("dialect-flavor-fixture", "d1"), [["s","Switching (VRRP)"],["r","Routing"]]);
  assert.deepEqual(PacketWalk.flavors("dialect-flavor-fixture", "c1"), [["s","Switching (HSRP)"],["r","Routing"]]);
  assert.deepEqual(PacketWalk.flavors("dialect-flavor-fixture"), [["s","Switching (HSRP)"],["r","Routing"]]);
  assert.deepEqual(PacketWalk.flavors("dialect-flavor-fixture", "zz"), [["s","Switching (HSRP)"],["r","Routing"]], "an unknown dialect: the registered labels");
  assert.deepEqual(PacketWalk.flavors("flavor-fixture", "d1"), [["f1","First"],["f2","Second"]], "a pack without dialects ignores the dialect");
  assert.deepEqual(PacketWalk.flavors("nothing-here", "d1"), []);
});

test("a vendor name matches without spaces (?vendor=paloalto)", () => {
  PacketWalk.registerTech({id:"space-fixture",name:"S",vendor:"Palo Fixture",sample:{},validate:()=>({}),trace:()=>({}),useCases:{packs:[]}});
  assert.equal(PacketWalk.vendorOfDialect("palofixture"), "Palo Fixture");
  assert.equal(PacketWalk.vendorOfDialect("Palo Fixture"), "Palo Fixture");
  assert.equal(PacketWalk.vendorOfDialect("fixture"), "Palo Fixture", "one word of a multi-word vendor name");
});

// Branching steps: a step may continue from an earlier step (step.from) instead of the one before it.
const linear = {steps:[{id:"ingress"},{id:"policy"},{id:"deliver"}]};
const branched = {steps:[{id:"ingress"},{id:"replicate"},{id:"deliver"},{id:"copy-2",from:"replicate"},{id:"late",from:"nowhere"},{id:"ahead",from:"later"},{id:"later"}]};
test("prior(run, i) is the step before on a linear run, -1 for the first", () => {
  assert.deepEqual(linear.steps.map((_, i) => PacketWalk.prior(linear, i)), [-1, 0, 1]);
});
test("prior(run, i) is the step a branch continues from", () => {
  assert.equal(PacketWalk.prior(branched, 3), 1, "copy-2 leaves replicate");
  assert.equal(PacketWalk.prior(branched, 2), 1, "a step without from continues from the one before");
});
test("prior(run, i) ignores a from that names no earlier step", () => {
  assert.equal(PacketWalk.prior(branched, 4), 3, "unknown from → i-1");
  assert.equal(PacketWalk.prior(branched, 5), 4, "a later step is not a valid from → i-1");
});

test("useCaseKit: a type may be a path to a nested list (mcast/sources); find, applyValues and resolve follow it", () => {
  const kit = PacketWalk.useCaseKit({schema:{"m/xs":[{key:"ip",label:"IP",type:"text"}], ys:[{key:"n",label:"N",type:"int"}]}, typeLabels:{"m/xs":"X", ys:"Y"},
    packs:[], resolveFlow:(p) => p.flow});
  const cfg = {m:{xs:[{id:"a", ip:"10.0.0.1"}]}, ys:[{id:"b", n:1}]};
  assert.equal(kit.find(cfg, "m/xs", "a").ip, "10.0.0.1");
  assert.equal(kit.find(cfg, "ys", "b").n, 1);
  assert.equal(kit.find(cfg, "m/zz", "a"), undefined);
  assert.equal(kit.applyValues(cfg, [{type:"m/xs", id:"a", key:"ip", raw:"10.0.0.9"}]).m.xs[0].ip, "10.0.0.9");
  assert.equal(kit.resolve("{m/xs.a.ip} {ys.b.n}", cfg), "10.0.0.1 1");
});
