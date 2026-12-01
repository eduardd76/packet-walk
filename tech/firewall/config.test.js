"use strict";
// Firewall pack: the sample ASA and the validation rules.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const clone = () => JSON.parse(JSON.stringify(demo));

test("the demo validates", () => {
  const index = validate(demo);
  assert.equal(index.interfaces.size, 3);
  assert.equal(index.hosts.size, 4);
  assert.equal(index.subnets.get("dmz").length, 24);
});

test("rejects broken configs with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => validate(cfg), re); };
  broken((c) => { c.interfaces[1].ip = "10.1.1.2/24"; }, /overlapping subnets/);
  broken((c) => { c.interfaces[0].level = 101; }, /security-level/);
  broken((c) => { c.interfaces[0].ip = "10.1.1.1"; }, /prefix length/);
  broken((c) => { c.interfaces[1].id = "inside"; }, /Duplicate interfaces ID/);
  broken((c) => { c.routes[0].nextHop = "10.9.9.9"; }, /next hop/);
  broken((c) => { c.routes[0].interface = "wan"; }, /does not exist/);
  broken((c) => { c.hosts[0].ip = "172.16.1.20"; }, /not reachable through inside \(the firewall reaches it through dmz\)/);
  broken((c) => { c.hosts[1].ip = c.hosts[0].ip; c.hosts[1].interface = "inside"; }, /Duplicate host address/);
  broken((c) => { c.accessGroups[0].acl = "nope"; }, /ACL nope does not exist/);
  broken((c) => { c.accessGroups.push({acl: "outside_in_mapped", interface: "outside"}); }, /one inbound ACL per interface/);
  broken((c) => { c.accessLists[0].entries[0].dst = "obj-nope"; }, /src and dst/);
  broken((c) => { c.accessLists[0].entries[0].protocol = "ip"; }, /port/);
  broken((c) => { c.nat[1].object = "nope"; }, /object nope does not exist/);
  broken((c) => { c.nat[1].mapped = "INSIDE-NET"; }, /same size/);
  broken((c) => { c.nat[0].source.mapped = "VPN-NET"; }, /route-lookup is only allowed on identity NAT/);
  broken((c) => { c.nat[0].realIf = "lan"; }, /interface names/);
  broken((c) => { c.nat[2].section = 4; }, /section/);
  broken((c) => { c.objects.push({id: "outside_in", type: "host", value: "1.1.1.1"}); }, /object or ACL name/);
  broken((c) => { c.mistakenAcl.acl = "nope"; }, /mistakenAcl/);
});

test("a host behind a route on its interface is valid", () => {
  const cfg = clone();
  cfg.routes.push({id: "lab", prefix: "10.50.0.0/16", interface: "inside", nextHop: "10.1.1.254"});
  cfg.hosts.push({id: "lab1", name: "Lab-1", interface: "inside", ip: "10.50.1.1"});
  assert.ok(validate(cfg));
  cfg.hosts.at(-1).interface = "outside";
  assert.throws(() => validate(cfg), /through inside/);
});
