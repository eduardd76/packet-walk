"use strict";
// Campus · Switching (VLAN · STP · HSRP): golden walks over the sample (the README's Campus › Switching table) and validation.
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
const SW = require("./switching.js");
const C = require("./config.js");
require("./pack.js");

const tech = PacketWalk.tech("campus", undefined, "switching");
const cfg = C.demo, index = C.validate(cfg);
const walk = (flow) => tech.trace(cfg, index, {protocol:"TCP", dstPort:443, ...flow});
const ids = (run) => run.steps.map((s) => s.id + "@" + s.at);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (run, id, key) => step(run, id)?.facts.find(([k]) => k === key)?.[1];
const styled = (run, kind) => run.links.filter((l) => l[2]?.kind === kind).map(([a, b, s]) => a + "-" + b + " " + s.label).sort();
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, id, key) => layer(s, id)?.fields.find(([k]) => k === key)?.[1];
const clone = () => JSON.parse(JSON.stringify(cfg));
const pc1pc2 = {source:"pc1", destination:"pc2"};

test("the switching flavor is the campus default and its sample validates", () => {
  assert.equal(PacketWalk.tech("campus").flavor, "switching");
  assert.equal(tech.flavorLabel, "Switching (VLAN · STP · HSRP)");
  assert.deepEqual(cfg.switches.map((s) => s.name), ["Dist-1", "Dist-2", "Acc-1", "Acc-2"]);
  assert.ok(index.switching.hosts.has("pc1"));
});

test("Rapid PVST+: per-VLAN root by priority + VLAN ID, then MAC; root ports and alternates", () => {
  const v10 = SW.lib.stp(cfg, index.switching, 10, {}), v20 = SW.lib.stp(cfg, index.switching, 20, {}), v30 = SW.lib.stp(cfg, index.switching, 30, {});
  assert.equal(v10.comp.get("acc1"), "dist1");
  assert.equal(v10.prio("dist1"), 24586);
  assert.equal(v20.comp.get("acc1"), "dist2");
  assert.equal(v20.prio("dist2"), 24596);
  // VLAN 30 has no priority set: every bridge is 32768 + 30, the lowest MAC (Dist-1) wins; Acc-2 carries no VLAN 30 trunk.
  assert.equal(v30.comp.get("dist2"), "dist1");
  assert.equal(v30.comp.get("acc2"), "acc2");
  assert.equal(v10.rp.get("acc1").port, "Te1/1/1");
  assert.equal(v10.rp.get("dist2").port, "Te1/0/24");
  assert.deepEqual(v10.roles.get("acc1-dist2"), {dist2:"Desg", acc1:"Altn"});
  assert.deepEqual(v10.roles.get("acc2-dist2"), {dist2:"Desg", acc2:"Altn"});
  assert.deepEqual(v20.roles.get("acc1-dist1"), {dist1:"Desg", acc1:"Altn"});
  assert.equal(v20.rp.get("dist1").port, "Te1/0/24");
});

test("PC-1 → PC-2: same VLAN, along VLAN 10's tree through the root Dist-1", () => {
  const run = walk(pc1pc2);
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@acc1", "stp@acc1", "lookup@acc1", "trunk@acc1", "mac-2@dist1", "mac-3@acc2", "deliver@acc2"]);
  assert.equal(fact(run, "stp", "Root bridge"), "Dist-1 · 24586 · 70d3.7901.0001");
  assert.equal(fact(run, "stp", "Root port"), "Te1/1/1 → Dist-1 (cost 2)");
  assert.equal(fact(run, "stp", "Alternate (BLK)"), "Te1/1/2 → Dist-2");
  assert.deepEqual(styled(run, "blocked"), ["acc1-dist2 VLAN 10 alternate", "acc2-dist2 VLAN 10 alternate"]);
  assert.equal(step(run, "mac-2").check.cmd, "show spanning-tree root");
  assert.equal(step(run, "lookup").check.cmd, "show mac address-table address a4c3.f001.0012");
  assert.equal(step(run, "trunk").check.cmd, "show interfaces trunk");
  // 802.1Q on trunks only: tagged after Acc-1's trunk step, untagged on the access ports.
  assert.equal(layer(run.steps[0], "dot1q"), undefined);
  assert.equal(field(step(run, "trunk"), "dot1q", "VLAN"), "10");
  assert.equal(field(step(run, "mac-3"), "dot1q", "VLAN"), "10");
  assert.equal(layer(step(run, "deliver"), "dot1q"), undefined);
  assert.equal(field(step(run, "deliver"), "eth", "dst"), "a4c3.f001.0012");
  assert.ok(run.steps.slice(1).every((s, i) => Boolean(s.hop) === (s.at !== run.steps[i].at)));
});

test("PC-2 → PC-1: Acc-2's Dist-2 uplink is the alternate for VLAN 10", () => {
  const run = walk({source:"pc2", destination:"pc1"});
  assert.deepEqual(ids(run), ["ingress@acc2", "stp@acc2", "lookup@acc2", "trunk@acc2", "mac-2@dist1", "mac-3@acc1", "deliver@acc1"]);
  assert.equal(fact(run, "stp", "Alternate (BLK)"), "Te1/1/2 → Dist-2");
});

test("PC-3 → PC-1: VLAN 30 is not allowed on Acc-2's trunks, so its ARP for the gateway goes nowhere", () => {
  const run = walk({source:"pc3", destination:"pc1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress@acc2", "stp@acc2", "lookup@acc2", "stop@acc2"]);
  assert.ok(step(run, "stop").drop);
  assert.equal(step(run, "stop").check.cmd, "show interfaces trunk");
  assert.equal(fact(run, "stop", "Te1/1/1 → Dist-1"), "VLAN 30 not allowed (allowed 10,20)");
  assert.match(fact(run, "stp", "Root bridge"), /^Acc-2 · 32798/);
  assert.equal(field(step(run, "lookup"), "eth", "dst"), "ffff.ffff.ffff");
  assert.equal(field(step(run, "lookup"), "arp", "target"), "10.1.30.1");
});

test("Acc-1–Dist-1 fails: the alternate becomes the root port at once (RSTP), 30 s with 802.1D timers", () => {
  const run = walk({...pc1pc2, unavailableSpine:"link:acc1-dist1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@acc1", "stp@acc1", "lookup@acc1", "trunk@acc1", "mac-2@dist2", "mac-3@dist1", "mac-4@acc2", "deliver@acc2"]);
  assert.equal(fact(run, "stp", "Root port"), "Te1/1/2 → Dist-2 (cost 4)");
  assert.match(fact(run, "stp", "Convergence"), /^< 1 s/);
  assert.equal(step(run, "stp").check.cmd, "show spanning-tree interface Te1/1/2 detail");
  assert.deepEqual(styled(run, "down"), ["acc1-dist1 Te1/1/1 down"]);
  assert.deepEqual(styled(run, "blocked"), ["acc2-dist2 VLAN 10 alternate"]);
  const legacy = walk({...pc1pc2, unavailableSpine:"link:acc1-dist1", legacyStp:true});
  assert.match(fact(legacy, "stp", "Convergence"), /^≈ 30 s/);
  assert.deepEqual(ids(legacy), ids(run));
});

test("review fixes: 802.1D wording, IOS port names, standby output, Dist-1's trunks drawn down", () => {
  const legacy = walk({...pc1pc2, unavailableSpine:"link:acc1-dist1", legacyStp:true});
  assert.match(step(legacy, "stp").detail, /^PVST\+ \(802\.1D\) runs one tree per VLAN\./);
  assert.match(step(legacy, "stp").detail, /A TCN goes to the root/);
  assert.match(step(walk(pc1pc2), "stp").detail, /^Rapid PVST\+ runs one tree per VLAN\./);
  assert.match(step(walk(pc1pc2), "stp").detail, /both advertise root path cost 2; sender bridge ID 28682 < 32778/);
  assert.match(step(walk({...pc1pc2, unavailableSpine:"link:acc1-dist1"}), "stp").check.why, /^Port \d+ \(TenGigabitEthernet1\/1\/2\) of VLAN0010 is root forwarding/);
  assert.match(step(walk(pc1pc2), "trunk").check.why, /Vlans allowed and active in management domain/);
  assert.equal(step(walk({source:"prn1", destination:"pc1"}), "mac-2").check.why, "Vl20 20 100 P Standby, Active 10.1.20.2, Standby local, Virtual IP 10.1.20.1.");
  const down = walk({...pc1pc2, unavailableSpine:"dist1"});
  assert.deepEqual(styled(down, "down"), ["acc1-dist1 Dist-1 down", "acc2-dist1 Dist-1 down", "dist1-dist2 Dist-1 down"]);
  assert.match(step(walk({source:"pc1", destination:"prn1", unavailableSpine:"dist1"}), "gateway").detail, /standby 10 preempt delay minimum/);
});

test("Dist-1 fails: VLAN 10's root moves to Dist-2 (the secondary, 28682)", () => {
  const run = walk({...pc1pc2, unavailableSpine:"dist1"});
  assert.equal(run.unavailableSpine, "dist1");
  assert.deepEqual(ids(run), ["ingress@acc1", "stp@acc1", "lookup@acc1", "trunk@acc1", "mac-2@dist2", "mac-3@acc2", "deliver@acc2"]);
  assert.equal(fact(run, "stp", "Root bridge"), "Dist-2 · 28682 · 70d3.7901.0002");
  assert.deepEqual(styled(run, "blocked"), []);
  assert.ok(!run.nodes.dist1.pipeline);
  assert.match(walk({...pc1pc2, unavailableSpine:"dist1", legacyStp:true}).steps[1].facts.find(([k]) => k === "Convergence")[1], /^≈ 30 s/);
});

test("PC-1 → Printer-1: routed by the HSRP active Dist-1, then down VLAN 20's tree through the root Dist-2", () => {
  const run = walk({source:"pc1", destination:"prn1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@acc1", "stp@acc1", "lookup@acc1", "trunk@acc1", "gateway@dist1", "route@dist1", "rewrite@dist1",
    "stp-2@dist1", "mac-2@dist1", "mac-3@dist2", "mac-4@acc2", "deliver@acc2"]);
  assert.equal(field(run.steps[0], "eth", "dst"), "0000.0c9f.f00a");
  assert.equal(fact(run, "gateway", "Active"), "Dist-1 · priority 110, preempt");
  assert.equal(fact(run, "gateway", "Standby"), "Dist-2 · priority 100");
  assert.equal(step(run, "gateway").check.cmd, "show standby vlan 10");
  assert.equal(step(run, "route").check.cmd, "show ip route connected");
  assert.equal(step(run, "rewrite").check.cmd, "show ip arp 10.1.20.50");
  const rw = step(run, "rewrite");
  assert.equal(field(rw, "eth", "src"), "70d3.7901.0001");
  assert.equal(field(rw, "eth", "dst"), "a4c3.f001.0021");
  assert.equal(field(rw, "ip", "TTL"), "63");
  assert.equal(field(rw, "dot1q", "VLAN"), "20");
  assert.equal(fact(run, "stp-2", "Root port"), "Te1/0/24 → Dist-2 (cost 2)");
  assert.equal(fact(run, "stp-2", "Alternate (BLK)"), "none");
  assert.deepEqual(styled(run, "blocked"), ["acc1-dist1 VLAN 20 alternate", "acc1-dist2 VLAN 10 alternate", "acc2-dist1 VLAN 20 alternate", "acc2-dist2 VLAN 10 alternate"]);
  assert.deepEqual(run.legs.map((l) => l.label.split(" · ")[0]), ["VLAN 10", "VLAN 20"]);
});

test("Printer-1 → PC-1: STP root (Dist-2) ≠ HSRP active (Dist-1), so the frame crosses the interlink to reach its gateway", () => {
  const run = walk({source:"prn1", destination:"pc1"});
  assert.deepEqual(ids(run), ["ingress@acc2", "stp@acc2", "lookup@acc2", "trunk@acc2", "mac-2@dist2", "gateway@dist1", "route@dist1", "rewrite@dist1",
    "stp-2@dist1", "mac-3@dist1", "mac-4@acc1", "deliver@acc1"]);
  assert.equal(step(run, "mac-2").check.cmd, "show standby brief");
  assert.equal(fact(run, "mac-2", "HSRP"), "Standby for group 20 · does not own 0000.0c9f.f014");
  assert.equal(fact(run, "lookup", "MAC table"), "VLAN 20 · 0000.0c9f.f014 → Te1/1/2");
});

test("Dist-1 fails: Dist-2 takes over HSRP after the hold time (10 s default, 3 s with timers 1 3)", () => {
  const run = walk({source:"pc1", destination:"prn1", unavailableSpine:"dist1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@acc1", "stp@acc1", "lookup@acc1", "trunk@acc1", "gateway@dist2", "route@dist2", "rewrite@dist2",
    "stp-2@dist2", "mac-2@dist2", "mac-3@acc2", "deliver@acc2"]);
  assert.equal(fact(run, "gateway", "Active"), "Dist-2 · priority 100, preempt");
  assert.equal(fact(run, "gateway", "Failover"), "≈ 10 s (hold time; hello 3 s)");
  assert.equal(field(step(run, "rewrite"), "eth", "src"), "70d3.7901.0002");
  const back = walk({source:"prn1", destination:"pc1", unavailableSpine:"dist1"});
  assert.equal(fact(back, "gateway", "Failover"), "≈ 3 s (hold time; hello 1 s)");
  assert.deepEqual(ids(back), ["ingress@acc2", "stp@acc2", "lookup@acc2", "trunk@acc2", "gateway@dist2", "route@dist2", "rewrite@dist2",
    "stp-2@dist2", "mac-2@dist2", "mac-3@acc1", "deliver@acc1"]);
});

test("every step of every switching preset has an IOS XE command and a packet", () => {
  for (const pack of tech.useCases.packs) for (const preset of pack.presets) {
    const run = tech.trace(cfg, index, tech.useCases.resolveFlow(preset, cfg));
    for (const s of run.steps) {
      assert.ok(s.check && s.check.on && /^show /.test(s.check.cmd) && s.check.why, pack.id + "/" + preset.id + "/" + s.id + " needs a command");
      assert.ok(Array.isArray(s.packet) && s.packet.length, s.id + " needs a packet");
    }
    assert.ok(tech.useCases.available(preset, cfg), preset.id + " is available on the sample");
  }
});

test("validation: unknown trunk end, VLAN missing on the access switch, duplicate MAC, HSRP without an SVI", () => {
  let c = clone(); c.trunks[0].b = "dist9";
  assert.throws(() => C.validate(c), /Trunk acc1-dist1: dist9 is not a switch/);
  c = clone(); c.switches.find((s) => s.id === "acc2").vlans = "10,20";
  assert.throws(() => C.validate(c), /PC-3: VLAN 30 is not in Acc-2's VLAN database/);
  c = clone(); c.hosts[1].mac = c.hosts[0].mac;
  assert.throws(() => C.validate(c), /Duplicate MAC a4c3\.f001\.0011/);
  c = clone(); c.svis = c.svis.filter((s) => s.vlan !== 30);
  assert.throws(() => C.validate(c), /HSRP group 30 on VLAN 30: no switch has an SVI \(interface Vlan30\)/);
  c = clone(); c.stp[0].priority = 24000;
  assert.throws(() => C.validate(c), /multiple of 4096/);
  c = clone(); c.trunks[0].allowed = "10,abc";
  assert.throws(() => C.validate(c), /allowed VLAN list/);
  c = clone(); c.hosts[0].ip = "10.1.20.11";
  assert.throws(() => C.validate(c), /PC-1: 10\.1\.20\.11 is not in VLAN 10's subnet/);
  assert.throws(() => walk({...pc1pc2, unavailableSpine:"link:nope"}), /not a trunk/);
});

test("traceFrom: a hand-off on a trunk port (Dist-1 Te1/0/10, VLAN 10 tagged) walks to Printer-1 through the HSRP active", () => {
  const arrival = [{id:"eth", name:"Ethernet", group:"Original packet", fields:[["src","8c85.9001.0001"],["dst","0000.0c9f.f00a"]]},
    {id:"dot1q", name:"802.1Q", group:"Original packet", fields:[["VLAN","10"]]},
    {id:"ip", name:"IP", group:"Original packet", fields:[["src","10.1.10.101"],["dst","10.1.20.50"],["TTL","64"]]},
    {id:"l4", name:"TCP", group:"Original packet", fields:[["ports","51000 → 443"]]}];
  const att = {switch:"dist1", port:"Te1/0/10", vlan:10, name:"WLC-1", mac:"8c85.9001.0001", ip:"10.1.10.101", trunk:{native:99}};
  const up = SW.traceFrom(cfg, index, {protocol:"TCP", dstPort:443, destination:"prn1"}, {...att, as:"source", arrival});
  assert.equal(up.outcome, "deliver");
  assert.deepEqual(up.steps.map((s) => s.id + "@" + s.at), ["ingress@dist1","stp@dist1","gateway@dist1","route@dist1","rewrite@dist1","stp-2@dist1","mac-2@dist1","mac-3@dist2","mac-4@acc2","deliver@acc2"]);
  assert.equal(up.steps[0].title, "Trunk Te1/0/10 · VLAN 10 (tagged)");
  assert.equal(up.steps[0].check.cmd, "show interfaces Te1/0/10 trunk");
  assert.deepEqual(up.packet, arrival, "the handed-over stack is the arrival");
  const down = SW.traceFrom(cfg, index, {protocol:"TCP", dstPort:443, source:"prn1"}, {...att, as:"destination"});
  assert.equal(down.steps.at(-1).title, "Out Te1/0/10 tagged VLAN 10 to WLC-1");
  assert.deepEqual(down.steps.at(-1).packet.map((l) => l.id), ["eth","dot1q","ip","l4"]);
  assert.ok(!index.switching.hosts.has("@source") && !index.switching.hosts.has("@destination"), "the lab's index is untouched");
});
