"use strict";
// Tests for the use-case packs: every preset must run on the sample, and the mapping form must round-trip.
const test = require("node:test");
const assert = require("node:assert/strict");
const TwinConfig = require("./config.js");
const AciLab = require("./model.js");
const TwinPacks = require("./packs.js");

const demo = TwinConfig.demo;
const index = TwinConfig.validate(demo);
const pack = (id) => TwinPacks.packs.find((p) => p.id === id);

test("pack and preset IDs are unique", () => {
  const packIds = TwinPacks.packs.map((p) => p.id);
  const presetIds = TwinPacks.packs.flatMap((p) => p.presets.map((s) => s.id));
  assert.equal(new Set(packIds).size, packIds.length);
  assert.equal(new Set(presetIds).size, presetIds.length);
});

test("every preset is available on the sample and produces a trace", () => {
  for (const p of TwinPacks.packs) for (const preset of p.presets) {
    assert.ok(TwinPacks.available(preset, demo), preset.id);
    const run = AciLab.trace(demo, index, TwinPacks.resolveFlow(preset, demo));
    assert.ok(run.steps.length > 0, preset.id);
    assert.notEqual(run.outcome, "unsupported", preset.id);
  }
});

test("every verify command resolves all placeholders on the sample", () => {
  for (const p of TwinPacks.packs) for (const command of p.verify) {
    assert.doesNotMatch(TwinPacks.resolve(command, demo), /\{[^}]+\}/, p.id + ": " + command);
  }
});

test("a pack's form lists exactly the objects its traces use", () => {
  const keys = TwinPacks.entitiesFor(pack("bridging"), demo).map(({type, id}) => type + "/" + id);
  assert.deepEqual(keys, ["endpoints/web01", "endpoints/web02", "epgs/web", "bds/web", "vrfs/prod", "leaves/l101", "leaves/l102"]);
  const routing = TwinPacks.entitiesFor(pack("routing"), demo).map(({type, id}) => type + "/" + id);
  assert.ok(routing.includes("contracts/web-orders") && routing.includes("contracts/report-orders"));
  assert.ok(!routing.includes("contracts/admin-web"), "contracts between EPGs outside the pack are not listed");
});

test("mapped values are applied, coerced, and still validate", () => {
  const next = TwinPacks.applyValues(demo, [
    {type: "endpoints", id: "web01", key: "ip", raw: " 198.51.100.77 "},
    {type: "endpoints", id: "web01", key: "vlan", raw: "1110"},
    {type: "contracts", id: "web-orders", key: "ports", raw: "443, 8443"},
    {type: "epgs", id: "web", key: "isolated", raw: false},
    {type: "bds", id: "web", key: "gipo", raw: ""},
  ]);
  const web01 = TwinPacks.find(next, "endpoints", "web01");
  assert.equal(web01.ip, "198.51.100.77");
  assert.equal(web01.vlan, 1110);
  assert.deepEqual(TwinPacks.find(next, "contracts", "web-orders").ports, [443, 8443]);
  assert.equal("gipo" in TwinPacks.find(next, "bds", "web"), false, "a cleared optional field is removed");
  assert.equal(TwinPacks.find(demo, "endpoints", "web01").ip, "198.51.100.10", "the original config is not modified");
  TwinConfig.validate(next);
  const run = AciLab.trace(next, TwinConfig.validate(next), {source: "web01", destination: "api01", protocol: "TCP", dstPort: 443});
  assert.equal(run.outcome, "deliver", "the remapped contract port is used by the trace");
});

test("bad form input is rejected with a message naming the object and field", () => {
  assert.throws(() => TwinPacks.applyValues(demo, [{type: "endpoints", id: "web01", key: "vlan", raw: "ten"}]),
    /Endpoint Web-01 · Access VLAN needs a whole number/);
  assert.throws(() => TwinPacks.applyValues(demo, [{type: "contracts", id: "web-orders", key: "ports", raw: "443;x"}]),
    /Contract Web-to-Orders · Destination ports/);
});

test("presets whose endpoints are missing are reported as unavailable", () => {
  const trimmed = {...demo, endpoints: demo.endpoints.filter((ep) => ep.id !== "bil02")};
  assert.equal(TwinPacks.available(pack("flooding").presets[0], trimmed), false);
});

test("verify commands use the learner's mapped values", () => {
  const next = TwinPacks.applyValues(demo, [{type: "endpoints", id: "api01", key: "ip", raw: "203.0.113.99"}]);
  assert.equal(TwinPacks.resolve("show endpoint ip {endpoints.api01.ip}", next), "show endpoint ip 203.0.113.99");
});

test("preset ports follow the contract, so permit and deny stay true after remapping", () => {
  const routing = pack("routing");
  const [permit, deny] = routing.presets;
  assert.equal(TwinPacks.label(permit, demo), "Permit TCP/8443");
  assert.equal(TwinPacks.label(deny, demo), "Deny TCP/22");
  // A lab whose Web-to-Orders contract is HTTPS and SSH: permit uses 443, deny must avoid 22.
  const lab = TwinPacks.applyValues(demo, [{type: "contracts", id: "web-orders", key: "ports", raw: "443, 22"}]);
  const labIndex = TwinConfig.validate(lab);
  assert.equal(TwinPacks.label(permit, lab), "Permit TCP/443");
  assert.equal(TwinPacks.label(deny, lab), "Deny TCP/23");
  assert.equal(AciLab.trace(lab, labIndex, TwinPacks.resolveFlow(permit, lab)).outcome, "deliver");
  assert.equal(AciLab.trace(lab, labIndex, TwinPacks.resolveFlow(deny, lab)).outcome, "deny");
});

test("every preset's named outcome holds on the sample", () => {
  const expect = {permit: "deliver", deny: "deny", reports: "deliver", alternate: "deliver", proxy: "deliver", "egress-deny": "deny",
    "local-bd": "deliver", "local-routed": "deliver", "local-epg": "deliver", bridge: "deliver",
    "l3out-out": "deliver", "l3out-partner": "deliver", "l3out-blocked": "deny",
    reply: "deliver", "provider-opens": "deny", "no-reverse": "deny", vzany: "deliver", preferred: "deliver", "preferred-out": "deny"};
  for (const p of TwinPacks.packs) for (const preset of p.presets) if (expect[preset.id]) {
    assert.equal(AciLab.trace(demo, index, TwinPacks.resolveFlow(preset, demo)).outcome, expect[preset.id], preset.id);
  }
});

test("a preset that names a missing contract is unavailable", () => {
  const noContract = {...demo, contracts: demo.contracts.filter((c) => c.id !== "web-orders")};
  assert.equal(TwinPacks.available(pack("routing").presets[0], noContract), false);
});

test("L3Out presets follow a learner's mapped subnets and keep their outcomes", () => {
  const lab = TwinPacks.applyValues(demo, [
    {type: "externalEpgs", id: "partner", key: "subnets", raw: "10.20.0.0/16"},
    {type: "l3outs", id: "wan", key: "routes", raw: "0.0.0.0/0, 10.20.0.0/16"},
  ]);
  // The perimeter firewall's rule names the partner range too: a learner who maps the partner updates it as well.
  lab.firewalls.find((f) => f.id === "fw-edge").rules.find((r) => r.name === "partner-to-web").src = "10.20.0.0/16";
  const labIndex = TwinConfig.validate(lab);
  const l3out = pack("l3out");
  const partner = l3out.presets.find((p) => p.id === "l3out-partner");
  assert.equal(TwinPacks.resolveFlow(partner, lab).externalIp, "10.20.0.15");
  for (const [id, outcome] of [["l3out-out", "deliver"], ["l3out-partner", "deliver"], ["l3out-blocked", "deny"]]) {
    const preset = l3out.presets.find((p) => p.id === id);
    assert.equal(AciLab.trace(lab, labIndex, TwinPacks.resolveFlow(preset, lab)).outcome, outcome, id);
  }
});

test("the L3Out form lists every external EPG in the VRF, since they compete in longest-prefix matching", () => {
  const keys = TwinPacks.entitiesFor(pack("l3out"), demo).map(({type, id}) => type + "/" + id);
  for (const key of ["externalEpgs/internet", "externalEpgs/partner", "l3outs/wan", "contracts/web-internet", "contracts/partner-web"]) {
    assert.ok(keys.includes(key), key);
  }
});

test("list fields are split, and an emptied optional VLAN is removed", () => {
  const next = TwinPacks.applyValues(demo, [
    {type: "l3outs", id: "wan", key: "routes", raw: "0.0.0.0/0  198.19.0.0/16"},
    {type: "l3outs", id: "wan", key: "vlan", raw: ""},
  ]);
  assert.deepEqual(TwinPacks.find(next, "l3outs", "wan").routes, ["0.0.0.0/0", "198.19.0.0/16"]);
  assert.equal("vlan" in TwinPacks.find(next, "l3outs", "wan"), false);
  TwinConfig.validate(next);
});

test("reply presets use the contract port as source port and follow a remapped contract", () => {
  const reply = pack("contracts").presets.find((p) => p.id === "reply");
  assert.deepEqual(TwinPacks.resolveFlow(reply, demo), {traffic: "unicast", source: "api01", destination: "web01", protocol: "TCP", srcPort: 8443, dstPort: 51000});
  const lab = TwinPacks.applyValues(demo, [{type: "contracts", id: "web-orders", key: "ports", raw: "443"}]);
  assert.equal(TwinPacks.resolveFlow(reply, lab).srcPort, 443);
  assert.equal(AciLab.trace(lab, TwinConfig.validate(lab), TwinPacks.resolveFlow(reply, lab)).outcome, "deliver");
});

test("the contracts form lists the vzAny contract next to its provider", () => {
  const keys = TwinPacks.entitiesFor(pack("contracts"), demo).map(({type, id}) => type + "/" + id);
  assert.ok(keys.includes("contracts/any-metrics"));
});

test("an unticked 'Policy enforced' box is the only way the form turns enforcement off", () => {
  const field = TwinPacks.schema.vrfs.find((f) => f.key === "enforced");
  assert.equal(field.default, true, "a VRF without the field shows as enforced");
  const next = TwinPacks.applyValues(demo, [{type: "vrfs", id: "prod", key: "enforced", raw: false}]);
  const run = AciLab.trace(next, TwinConfig.validate(next), {source: "web01", destination: "api01", protocol: "TCP", dstPort: 22});
  assert.equal(run.outcome, "deliver");
});

test("every step of every preset carries a switch command for that step's switch", () => {
  const index=TwinConfig.validate(demo);
  for (const pack of TwinPacks.packs) for (const preset of pack.presets) {
    const run=AciLab.trace(demo,index,TwinPacks.resolveFlow(preset,demo));
    for (const step of run.steps) {
      assert.ok(step.check&&step.check.cmd&&step.check.why,pack.id+" / "+preset.label+" / "+step.id+" has no command");
      assert.ok(step.check.on==="APIC"||step.check.on===run.nodes[step.at].label,pack.id+" / "+step.id+" runs on the wrong switch");
    }
  }
});

test("policy commands follow the zoning rule that decided the flow", () => {
  const index=TwinConfig.validate(demo), policy=(flow)=>AciLab.trace(demo,index,flow).steps.find((s)=>s.id==="policy").check.cmd;
  assert.equal(policy({source:"web01",destination:"api01",protocol:"TCP",dstPort:8443}),"show zoning-rule scope 2600010 src-epg 16385 dst-epg 16386");
  assert.match(policy({source:"web01",destination:"api01",protocol:"TCP",dstPort:22}),/packet-log deny/);
  assert.equal(policy({source:"bil01",destination:"api01",protocol:"TCP",dstPort:9100}),"show zoning-rule scope 2600010 dst-epg 16386");
  const proxy=AciLab.trace(demo,index,{source:"web01",destination:"api01",protocol:"TCP",dstPort:8443,learned:false}).steps.find((s)=>s.id==="transit");
  assert.equal(proxy.check.cmd,"show coop internal info ip-db key 2600010 203.0.113.20");
});

test("firewall use cases: every preset is available and has the outcome it names", () => {
  const expect = {"fw-hairpin": "deliver", "fw-drop": "deny", "fw-same-subnet": "deliver", "fw-reply": "deliver", "fw-no-session": "deny", "fw-three-leaves": "deliver",
    "edge-out": "deliver", "edge-fw-drop": "deny", "edge-contract-drop": "deny", "edge-partner-in": "deliver", "edge-contract-in": "deny"};
  const fwPacks = TwinPacks.packs.filter((p) => p.id === "fw-gateway" || p.id === "fw-perimeter");
  assert.deepEqual(fwPacks.map((p) => p.id), ["fw-gateway", "fw-perimeter"]);
  const ids = fwPacks.flatMap((p) => p.presets.map((x) => x.id));
  assert.deepEqual(ids.sort(), Object.keys(expect).sort());
  for (const p of fwPacks) for (const preset of p.presets) {
    assert.ok(TwinPacks.available(preset, demo), preset.id + " is available");
    assert.equal(AciLab.trace(demo, index, TwinPacks.resolveFlow(preset, demo)).outcome, expect[preset.id], preset.id);
  }
});

test("firewall use cases: the map-to-your-lab form lists the firewall", () => {
  const gw = TwinPacks.entitiesFor(pack("fw-gateway"), demo).filter((e) => e.type === "firewalls").map((e) => e.id);
  assert.deepEqual(gw, ["fw-int"]);
  const edge = TwinPacks.entitiesFor(pack("fw-perimeter"), demo).filter((e) => e.type === "firewalls").map((e) => e.id);
  assert.deepEqual(edge, ["fw-edge"]);
});

test("a pack's form lists only the leaves its objects sit on (the service leaf only where it is used)", () => {
  const leaves = (id) => TwinPacks.entitiesFor(pack(id), demo).filter((e) => e.type === "leaves").map((e) => e.id);
  for (const id of ["l3out", "fw-gateway", "fw-perimeter"]) assert.ok(leaves(id).includes("l103"), id);
  for (const id of ["routing", "bridging", "contracts"]) assert.ok(!leaves(id).includes("l103"), id);
});
