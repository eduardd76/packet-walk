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
