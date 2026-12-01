"use strict";
// Campus vendor dialects: Cisco IOS XE output pinned to a baseline (every preset of every flavor and the texts the app
// shows). Regenerate it (node tech/campus/baseline.js > tech/campus/iosxe-baseline.json) only for an intended IOS XE change.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const snapshot = require("./baseline.js");

test("IOS XE output (every preset of every flavor, and the texts the app shows) is unchanged by the dialect work", () => {
  const base = JSON.parse(fs.readFileSync(path.join(__dirname, "iosxe-baseline.json"), "utf8")), now = snapshot("iosxe");
  assert.deepEqual(Object.keys(now), Object.keys(base));
  for (const k of Object.keys(base)) assert.deepEqual(now[k], base[k], k);
});

const PacketWalk = require("../../core/registry.js");
const D = require("./dialects.js");
const C = require("./config.js");
require("./pack.js");

test("the Campus pack offers Cisco IOS XE and HPE Aruba AOS-CX, IOS XE first, and every flavor in both", () => {
  assert.deepEqual(PacketWalk.dialects("campus"), [["iosxe","Cisco IOS XE","Cisco"],["aoscx","HPE Aruba AOS-CX","HPE Aruba"]]);
  assert.deepEqual(PacketWalk.vendorsOf("campus"), ["Cisco","HPE Aruba"]);
  assert.ok(PacketWalk.techsFor("HPE Aruba").some((t) => t.id === "campus"));
  assert.equal(PacketWalk.dialectFor("campus","HPE Aruba"), "aoscx");
  assert.equal(PacketWalk.vendorOfDialect("aoscx"), "HPE Aruba");
  assert.equal(PacketWalk.vendorOfDialect("hpearuba"), "HPE Aruba");
  assert.equal(PacketWalk.tech("campus").dialect, "iosxe");
  for (const [f] of PacketWalk.flavors("campus")) {
    const cx = PacketWalk.tech("campus","aoscx",f), xe = PacketWalk.tech("campus","iosxe",f);
    assert.equal(cx.dialect, "aoscx"); assert.equal(cx.flavor, f);
    assert.equal(cx.sample, xe.sample);
    assert.deepEqual(cx.flavors.map(([id]) => id), xe.flavors.map(([id]) => id));
    assert.deepEqual(PacketWalk.flavors("campus","aoscx"), cx.flavors, "flavor labels come from the AOS-CX variant");
  }
  assert.equal(PacketWalk.tech("campus","aoscx","routing").flavor, "routing");
});

test("cxPort: Catalyst and router names → AOS-CX member/slot/port, LAG, VLAN and loopback interfaces", () => {
  const table = [["Gi1/0/5","1/1/5"],["GigabitEthernet1/0/5","1/1/5"],["Te1/0/24","1/1/24"],["Te1/1/1","1/1/49"],["Te2/1/2","2/1/50"],
    ["Gi0/0/0","1/1/1"],["Gi0/0/3","1/1/4"],["Po10","lag10"],["Port-channel10","lag10"],["Vlan10","vlan10"],["Loopback0","loopback0"],
    ["Null0","Null0"],["Gi0/1","Gi0/1"],["Te1/2/1","Te1/2/1"],["mgmt","mgmt"],[undefined,undefined]];
  for (const [xe, cx] of table) assert.equal(D.cxPort(xe), cx, String(xe));
  assert.equal(D.cxMac("show mac 70d3.7901.0001"), "show mac 70:d3:79:01:00:01");
});

test("labFor renames the interfaces every flavor declares, on a revalidated copy; the lab itself is untouched", () => {
  const cfg = JSON.parse(JSON.stringify(C.demo)), index = C.validate(cfg);
  assert.deepEqual(D.labFor("iosxe", cfg, index), {cfg, index});
  const lab = D.labFor("aoscx", cfg, index);
  assert.notEqual(lab.cfg, cfg);
  assert.equal(D.labFor("aoscx", cfg, index), lab, "cached per lab");
  assert.equal(lab.cfg.hosts.find((h) => h.id === "pc1").port, "1/1/5");
  assert.equal(lab.cfg.trunks.find((t) => t.id === "acc1-dist1").aPort, "1/1/49");
  assert.equal(lab.cfg.rlinks.find((l) => l.id === "core1-edge1").bIf, "1/1/1");
  assert.equal(lab.cfg.networks.find((n) => n.id === "users-10").interface, "vlan10");
  assert.equal(lab.cfg.extLinks.find((x) => x.id === "e2-isp-a").interface, "1/1/5");
  assert.equal(lab.index.switching.hosts.get("pc1").port, "1/1/5");
  assert.equal(cfg.hosts.find((h) => h.id === "pc1").port, "Gi1/0/5");
});

test("two names that become one on a switch: the first keeps it, the later one takes the next free port; no Cisco name shows", () => {
  const cfg = JSON.parse(JSON.stringify(C.demo));
  cfg.trunks.find((t) => t.id === "acc1-dist1").aPort = "Te1/0/5";   // Acc-1: Te1/0/5 and PC-1's Gi1/0/5 are both 1/1/5
  const index = C.validate(cfg), lab = D.labFor("aoscx", cfg, index);
  assert.equal(lab.cfg.trunks.find((t) => t.id === "acc1-dist1").aPort, "1/1/5");
  assert.equal(lab.cfg.hosts.find((h) => h.id === "pc1").port, "1/1/51", "Acc-1 uses 1/1/5, 1/1/49 and 1/1/50: the next free is 51");
  assert.equal(lab.cfg.hosts.find((h) => h.id === "pc2").port, "1/1/6", "other switches are untouched by the collision");
  assert.equal(lab.cfg.rlinks.find((l) => l.id === "dist1-core1").aIf, "1/1/49", "other flavors are renamed as usual");
  const tech = PacketWalk.tech("campus","aoscx","switching"), run = tech.trace(cfg, index, {source:"pc1", destination:"pc2"});
  assert.equal(run.steps[0].title, "Access port 1/1/51 · VLAN 10");
  assert.doesNotMatch(JSON.stringify(run.steps.map(({title, detail, facts, check}) => [title, detail, facts, check])), /\b(Gi|Te)\d/);
  // The same original used twice on one device is one port, not a collision.
  const one = {ports:[["xs","p","d"]]}, x = {xs:[{d:"a",p:"Gi1/0/5"},{d:"a",p:"Gi1/0/5"},{d:"a",p:"Te1/0/5"},{d:"b",p:"Te1/0/5"}]};
  D.renameFlavor(one, x, D.cxPort);
  assert.deepEqual(x.xs.map((i) => i.p), ["1/1/5","1/1/5","1/1/6","1/1/5"]);
});

test("an AOS-CX walk runs on the renamed lab; resolved verify lines and endpoints use AOS-CX names", () => {
  const tech = PacketWalk.tech("campus","aoscx","switching"), cfg = tech.sample, index = tech.validate(cfg);
  const run = tech.trace(cfg, index, tech.useCases.resolveFlow(tech.useCases.packs[0].presets[0], cfg));
  assert.match(run.nodes.web.port, /^1\/1\/5 /);
  assert.equal(tech.useCases.resolve("{hosts.pc1.port} {trunks.acc1-dist1.aPort}", cfg), "1/1/5 1/1/49");
  assert.equal(PacketWalk.tech("campus","iosxe","switching").useCases.resolve("{hosts.pc1.port}", cfg), "Gi1/0/5");
  assert.ok(tech.ui.failable.choices(cfg).some(([, label]) => /1\/1\/49/.test(label)));
});
