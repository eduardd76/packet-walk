"use strict";
// EVPN switch editor hooks: smart defaults (VTEP, router MAC) and the "show nve peers" import.
const test = require("node:test");
const assert = require("node:assert/strict");
const Config = require("./config.js");
const Topo = require("./topology.js");
// The two-leaf fabric without the vPC pair (Leaf-3/4), so the numbering and import tests stay about the import.
const base = (({vpcPairs, ...rest}) => ({...rest, leaves: rest.leaves.slice(0, 2), links: rest.links.filter(([l]) => l === "leaf1" || l === "leaf2"),
  endpoints: rest.endpoints.filter((e) => e.leaf === "leaf1" || e.leaf === "leaf2")}))(Config.demo);

test("new EVPN leaves get the next leaf ID, VTEP and router MAC", () => {
  assert.deepEqual(Topo.newLeaf(base), {id: "leaf3", name: "Leaf-3", vtep: "10.0.0.3", rmac: "5254.0003.0003"});
  assert.deepEqual(Topo.newSpine(base), {id: "spine3", name: "Spine-3"});
});

test("the router MAC follows the lab's pattern, or else the next MAC", () => {
  assert.equal(Topo.nextRmac(["5254.0001.0001", "5254.0007.0007"]), "5254.0008.0008");
  assert.equal(Topo.nextRmac(["5254.0001.0001", "5254.0002.0002", "5254.0003.0003"]), "5254.0004.0004");
  assert.equal(Topo.nextRmac(["00aa.bb00.0001", "00aa.bb00.0002"]), "00aa.bb00.0003");
  assert.equal(Topo.nextRmac([]), "5254.0001.0001");
});

const output = `
Interface Peer-IP                                 State LearnType Uptime   Router-Mac
--------- --------------------------------------  ----- --------- -------- -----------------
nve1      10.0.0.2                                Up    CP        01:15:09 5254.0002.0009
nve1      10.0.0.3                                Up    CP        01:15:09 5254.0003.0003
nve1      10.0.0.4                                Down  CP        0.000000 n/a
`;

test("show nve peers adds unknown VTEPs as leaves linked to every spine", () => {
  const r = Topo.parseNvePeers(output, base);
  assert.deepEqual(r.leaves.map((l) => [l.id, l.vtep, l.rmac]), [["leaf1", "10.0.0.1", "5254.0001.0001"], ["leaf2", "10.0.0.2", "5254.0002.0009"],
    ["leaf3", "10.0.0.3", "5254.0003.0003"], ["leaf4", "10.0.0.4", "5254.0003.0004"]]);  // leaf2 no longer fits the pattern: next MAC
  assert.equal(r.links.length, 8);
  assert.deepEqual(r.spines, base.spines);
  assert.match(r.notes[0], /3 peers: 2 new leaves .*1 router MAC updated; 1 not Up/);
  Config.validate({...base, ...r});
});

test("show nve peers explains bad input", () => {
  assert.throws(() => Topo.parseNvePeers("", base), /show nve peers/);
  assert.throws(() => Topo.parseNvePeers("Interface Peer-IP State\n", base), /No peers found/);
  const many = Array.from({length: 23}, (_, i) => "nve1  10.0.1." + (i + 1) + "  Up  CP  01:00:00 n/a").join("\n");
  assert.throws(() => Topo.parseNvePeers(many, base), /25 leaves; Packet Walk draws up to 24/);
});

const eosOutput = "Remote VTEPS for Vxlan1:\n\nVTEP            Tunnel Type(s)\n--------------- --------------\n10.0.0.2        unicast, flood\n10.0.0.9        unicast, flood\n\nTotal number of remote VTEPS:  2\n";
test("EOS show vxlan vtep adds unknown VTEPs as leaves linked to every spine", () => {
  const r = Topo.parseVxlanVtep(eosOutput, base);
  const added = r.leaves.slice(base.leaves.length);
  assert.deepEqual(added.map((l) => l.vtep), ["10.0.0.9"]);
  assert.ok(added[0].rmac, "a new leaf gets a router MAC (the output has none)");
  assert.ok(r.links.some(([a]) => a === added[0].id));
  assert.match(r.notes.join(" "), /router MAC/i);
});
test("EOS show vxlan vtep explains bad input, including NX-OS output", () => {
  assert.throws(() => Topo.parseVxlanVtep("", base), /show vxlan vtep/);
  assert.throws(() => Topo.parseVxlanVtep("nve1      10.0.0.3         Up    CP        01:15:09 5254.0003.0003", base), /No VTEPs found/);
  assert.throws(() => Topo.parseVxlanVtep("garbage\nmore", base), /No VTEPs found/);
});
test("EOS show vxlan vtep also reads the 4.2x format (Learned Via, MAC Address Learning columns)", () => {
  const text = "Remote VTEPS for Vxlan1:\n\nVTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n-------------- ------------------- -------------------------- --------------\n10.0.0.2       control plane       control plane              unicast, flood\n10.0.0.8       control plane       control plane              unicast, flood\n";
  const r = Topo.parseVxlanVtep(text, base);
  assert.deepEqual(r.leaves.slice(base.leaves.length).map((l) => l.vtep), ["10.0.0.8"]);
});
test("an MLAG or vPC pair's shared VTEP in the output is not added as a leaf", () => {
  const eos = "VTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n10.0.0.2       control plane       control plane              unicast, flood\n10.0.0.34      control plane       control plane              unicast, flood\n";
  const r = Topo.parseVxlanVtep(eos, Config.demo);
  assert.equal(r.leaves.length, Config.demo.leaves.length);
  assert.match(r.notes.join(" "), /10\.0\.0\.34 is the shared VTEP of pair Leaf-3\/4/);
  const nx = "nve1      10.0.0.34        Up    CP        01:15:09 5254.0003.0003";
  assert.equal(Topo.parseNvePeers(nx, Config.demo).leaves.length, Config.demo.leaves.length);
});
