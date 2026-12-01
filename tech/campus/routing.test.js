"use strict";
// Campus Routing (OSPF · BGP) goldens: the chosen route at every router, its AD/metric, what it beat, and each hop.
const test = require("node:test");
const assert = require("node:assert/strict");
const R = require("./routing.js");
const C = require("./config.js");
const S = JSON.parse(JSON.stringify(R.sample));
const cfg = {version:1, name:"CAMPUS-1", ...S};
const walk = (source, destination, extra={}) => R.trace(cfg, C.validate({...C.demo, ...S}), {protocol:"TCP", dstPort:443, ...extra, source, destination});
const path = (run) => run.hops.map((h) => h.router);
const route = (run, i) => run.hops[i].route;
const facts = (run, id) => run.steps.find((s) => s.id === id).facts.map(([k, v]) => k + ": " + v).join(" | ");

test("the sample validates", () => { assert.ok(C.validate(C.demo).routing); });

test("intra-area by cost with ECMP: PC-A → PC-B via Core-1 (Core-2 equal), the direct link loses", () => {
  const run = walk("pc-a", "pc-b");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(path(run), ["dist1", "core1", "dist2"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).prefix, route(run, 0).ad, route(run, 0).metric], ["O", "10.1.20.0/24", 110, 21]);
  assert.deepEqual(run.hops[0].ecmp, ["Core-1", "Core-2"]);
  assert.match(facts(run, "lookup"), /Dist-2.*31/);
  assert.match(run.steps.find((s) => s.id === "forward").check.cmd, /show ip cef exact-route 10\.1\.10\.10 10\.1\.20\.10/);
  assert.deepEqual(run.steps.at(-1).packet.find((l) => l.id === "ip").fields.find(([k]) => k === "TTL"), ["TTL", "61"]);
});

test("inter-area via the ABR: PC-B → App server, Type-3 from Core-1 (21) beats Core-2 (26)", () => {
  const run = walk("pc-b", "srv-app");
  assert.deepEqual(path(run), ["dist2", "core1", "dc1"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).metric], ["O IA", 21]);
  assert.match(facts(run, "lookup"), /Core-2.*26/);
  assert.deepEqual([route(run, 1).code, route(run, 1).metric], ["O", 11]);
  assert.equal(route(run, 2).code, "C");
});

test("E1 beats E2: PC-A → Partner app via Edge-2 (E1 35) although Edge-1's E2 is 20", () => {
  const run = walk("pc-a", "partner-app");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(path(run), ["dist1", "core2", "edge2"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).prefix, route(run, 0).metric], ["O E1", "172.20.0.0/16", 35]);
  assert.match(facts(run, "lookup"), /E2.*Edge-1.*20/);
  assert.deepEqual([route(run, 2).code, route(run, 2).ad], ["S", 1]);
  assert.equal(run.steps.at(-1).at, "partner");
});

test("longest match beats AD: PC-A → DB server uses O IA /24 [110/21], not S 10.2.0.0/16 [1/0]", () => {
  const run = walk("pc-a", "srv-db");
  assert.deepEqual(path(run), ["dist1", "core1", "dc1"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).prefix, route(run, 0).ad], ["O IA", "10.2.20.0/24", 110]);
  assert.match(facts(run, "lookup"), /S 10\.2\.0\.0\/16.*less specific/);
});

test("static beats OSPF by AD: PC-B → DB server via Core-2, OSPF [110/21] via Core-1 not installed", () => {
  const run = walk("pc-b", "srv-db");
  assert.deepEqual(path(run), ["dist2", "core2", "dc1"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).ad, route(run, 0).metric], ["S", 1, 0]);
  assert.match(facts(run, "lookup"), /O IA 10\.2\.20\.0\/24 \[110\/21\].*not installed/);
  assert.deepEqual([route(run, 1).code, route(run, 1).metric], ["O", 16]);
});

test("BGP local-pref beats AS-path: Edge-1 sends Web B to Edge-2 (LP 200), Edge-2 to ISP-B", () => {
  const run = walk("pc-a", "web-b");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(path(run), ["dist1", "core1", "edge1", "edge2"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).prefix, route(run, 0).metric], ["O*E2", "0.0.0.0/0", 1]);
  assert.deepEqual([route(run, 2).code, route(run, 2).ad], ["B", 200]);
  assert.equal(run.hops[2].decided, "local-pref");
  assert.match(facts(run, "bestpath-3"), /64501 64510/);
  assert.equal(run.hops[3].decided, "local-pref");
  assert.deepEqual([route(run, 3).code, route(run, 3).ad], ["B", 20]);
  assert.equal(run.steps.at(-1).at, "isp-b");
  assert.ok(run.steps.some((s) => s.id === "resolve-3"));
});

test("AS-path, then MED: Edge-1 prefers Edge-2's ISP-A path (MED 10 < 50); Edge-2 drops ISP-B on AS-path", () => {
  const run = walk("pc-a", "cdn");
  assert.deepEqual(path(run), ["dist1", "core1", "edge1", "edge2"]);
  assert.equal(run.hops[2].decided, "med");
  assert.equal(run.hops[3].decided, "as-path");
  assert.equal(run.steps.at(-1).at, "isp-a");
});

test("eBGP over iBGP: SaaS leaves Edge-1 to ISP-A directly", () => {
  const run = walk("pc-a", "saas");
  assert.deepEqual(path(run), ["dist1", "core1", "edge1"]);
  assert.equal(run.hops[2].decided, "ebgp");
  assert.deepEqual([route(run, 2).code, route(run, 2).ad], ["B", 20]);
  assert.equal(run.steps.at(-1).at, "isp-a");
});

test("unreachable next hop: without next-hop-self the iBGP paths are inaccessible", () => {
  const lost = walk("pc-a", "web-b", {noNextHopSelf:true});
  assert.equal(lost.outcome, "deliver");
  assert.deepEqual(path(lost), ["dist1", "core1", "edge1"]);
  assert.match(facts(lost, "bestpath-3"), /192\.0\.2\.5.*inaccessible/);
  assert.equal(lost.steps.at(-1).at, "isp-a");
  const drop = walk("pc-a", "status", {noNextHopSelf:true});
  assert.equal(drop.outcome, "unreachable");
  assert.equal(drop.steps.at(-1).id, "stop");
  assert.equal(drop.steps.at(-1).at, "edge1");
  const fine = walk("pc-a", "status");
  assert.equal(fine.outcome, "deliver");
  assert.equal(fine.steps.at(-1).at, "isp-b");
});

test("a link goes down: OSPF reroutes PC-A → App via Core-2 (26) and draws the link down", () => {
  const run = walk("pc-a", "srv-app", {unavailableSpine:"link:core1-dc1"});
  assert.deepEqual(path(run), ["dist1", "core2", "dc1"]);
  assert.deepEqual([route(run, 0).code, route(run, 0).metric], ["O IA", 26]);
  assert.ok(run.links.some(([a, b, s]) => a === "core1" && b === "dc1" && s?.kind === "down"));
});

test("Edge-1–Edge-2 down: the iBGP next hop resolves through Core-1, which has only the default back to Edge-1: a loop", () => {
  const run = walk("pc-a", "web-b", {unavailableSpine:"link:edge1-edge2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(path(run), ["dist1", "core1", "edge1", "core1"]);
  assert.equal(route(run, 2).code, "B");
  assert.match(run.steps.at(-1).title, /loop/i);
});

test("every step carries an IOS XE command", () => {
  for (const [s, d, o] of [["pc-a", "web-b"], ["pc-a", "status", {noNextHopSelf:true}], ["pc-b", "srv-db"]])
    for (const step of walk(s, d, o).steps) assert.ok(step.check?.cmd && step.check.on, step.id);
});

test("validation", () => {
  const bad = (change, re) => { const c = JSON.parse(JSON.stringify(cfg)); change(c); assert.throws(() => R.validate(c, {}), re); };
  bad((c) => { c.rlinks[0].b = "nope"; }, /unknown router nope/);
  bad((c) => { c.rlinks.push({id:"x", a:"dist1", b:"dist2", area:2, cost:10, subnet:"10.9.9.0/30", aIf:"Gi1", bIf:"Gi1"}); }, /Dist-1 has interfaces in areas 1 and 2.*not an ABR/);
  bad((c) => { c.bgpPeers[0].peer = "192.0.2.99"; }, /BGP peer .*192\.0\.2\.99/);
  bad((c) => { c.bgpPeers[1].peer = "10.255.0.99"; }, /BGP peer .*10\.255\.0\.99/);
  bad((c) => { c.routers[1].rid = c.routers[0].rid; }, /Duplicate router ID 10\.255\.0\.1/);
});
