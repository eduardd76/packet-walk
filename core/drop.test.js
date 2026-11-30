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
