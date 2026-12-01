"use strict";
// Campus · Switching in HPE Aruba AOS-CX: the IOS XE walks step for step, RPVST+ and VRRP words and commands, AOS-CX
// interface names and colon MACs, and no Cisco (or other vendor) word anywhere in the AOS-CX texts.
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const xe = PacketWalk.tech("campus", "iosxe", "switching"), cx = PacketWalk.tech("campus", "aoscx", "switching");
const cfg = cx.sample, index = cx.validate(cfg), kit = cx.useCases;
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p]));
const run = (tech, p) => tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
const byId = Object.fromEntries(presets);
const step = (r, id) => r.steps.find((s) => s.id === id);
const fact = (r, id, key) => step(r, id)?.facts.find(([k]) => k === key)?.[1];
const ids = (r) => r.steps.map((s) => s.id + "@" + s.at);

// Another vendor's word in AOS-CX text (Global Constraints of the AOS-CX plan).
const LEAK = [/\bnve\b/, /\bvPC\b/, /\bVIP\b/, /\bPIP\b/, /anycast-gateway/, /fabric forwarding/, /l2route/, /suppression-cache/, /CFSoE/, /advertise-pip/,
  /Vxlan1/, /\bMLAG\b/, /ip address virtual/, /virtual-router/, /Ethernet\d/, /Port-Channel/i, /show vxlan/,
  /lo0\.0/, /irb\.\d/, /xe-0\//, /\bae\d/, /show ethernet-switching/, /show route table/,
  /HSRP/, /standby/i, /0000\.0c9f/, /show ip bgp/, /show ip cef/, /show ip ospf database/, /show mac address-table/, /show ip arp/, /show interfaces/,
  /\bGi\d/, /\bTe\d/, /GigabitEthernet/, /\bVlan\d/, /Null0/, /Loopback0/, /IOS XE/, /Catalyst/, /\bO IA\b/, /\bO E[12]\b/, /\bVl\d/, /switchport/, /Rapid PVST/];
const leaks = (where, value) => {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  for (const re of LEAK) assert.doesNotMatch(text, re, where);
};
// The texts of a run (not its packets or node keys).
const runTexts = (r) => ({steps: r.steps.map(({id, label, title, detail, facts, check, badge}) => ({id, label, title, detail, facts, check, badge})),
  nodes: Object.values(r.nodes).map(({label, port, tag}) => [label, port, tag]), links: r.links.map((l) => l[2]?.label ?? ""),
  context: r.context, stopText: r.stopText, legs: r.legs});

test("the AOS-CX switching flavor is labelled VRRP and its notes name MSTP and VSX + active-gateway", () => {
  assert.equal(cx.flavorLabel, "Switching (VLAN · STP · VRRP)");
  assert.equal(xe.flavorLabel, "Switching (VLAN · STP · HSRP)");
  assert.ok(PacketWalk.flavors("campus", "aoscx").some(([id, label]) => id === "switching" && label === "Switching (VLAN · STP · VRRP)"));
  const notes = cx.ui.notes.join(" ");
  assert.match(notes, /AOS-CX runs MSTP by default/);
  assert.match(notes, /spanning-tree mode rpvst/);
  assert.match(notes, /VSX pair/); assert.match(notes, /active-gateway/);
  assert.match(notes, /priority 6 is 24576/);
  assert.match(notes, /vrrp 10 address-family ipv4, version 3, address 10\.1\.10\.1 primary/);
  assert.match(notes, /spanning-tree vlan 10,20,30/);
  assert.match(notes, /spanning-tree port-type admin-edge/); assert.doesNotMatch(notes, /admin-edge-port/);
  assert.match(notes, /10G = 2000 ≈/);
  assert.match(step(run(cx, byId["stp-roles/pc2-pc1"]), "stp").detail, /spanning-tree mode rpvst, spanning-tree vlan 10,20,30;/);
});

test("every available AOS-CX preset walks the IOS XE steps (ID, switch, outcome) with an AOS-CX command on every step", () => {
  for (const [name, p] of presets) {
    if (!kit.available(p, cfg)) continue;
    const a = run(cx, p), b = run(xe, p);
    assert.equal(a.outcome, b.outcome, name);
    assert.deepEqual(ids(a), ids(b), name);
    for (const s of a.steps) assert.ok(s.check?.cmd && s.check.on && typeof s.check.why === "string", name + " " + s.id);
  }
});

test("packets equal IOS XE in colon form except the gateway frames' destination MAC: the VRRP virtual MAC 00:00:5e:00:01:XX", () => {
  const colon = PacketWalk.net.colonMac;
  const swap = (r, from, to) => JSON.parse(PacketWalk.net.colonMacs(JSON.stringify([r.packet, r.steps.map((s) => s.packet)])).split(from).join(to));
  for (const [name, p] of presets) {
    if (!kit.available(p, cfg)) continue;
    const a = run(cx, p), b = run(xe, p), host = index.switching.hosts.get(p.flow.source), g = cfg.hsrp.find((x) => x.vlan === host.vlan);
    const routed = host.vlan !== index.switching.hosts.get(p.flow.destination).vlan;
    const vrrp = colon("0000.5e00.01" + g.group.toString(16).padStart(2, "0")), hsrp = colon("0000.0c9f.f" + g.group.toString(16).padStart(3, "0"));
    if (routed && a.outcome === "deliver") {
      assert.equal(a.packet.find((l) => l.id === "eth").fields.find(([k]) => k === "dst")[1], vrrp, name);
      assert.ok(!JSON.stringify(a.steps.map((s) => s.packet)).includes(hsrp), name);
    }
    assert.deepEqual(swap(a, vrrp, hsrp), swap(b, "§", "§"), name);
  }
});

test("fhrp-active: Dist-1 is the VRRP master (priority 110), show vrrp detail, virtual MAC in colon form", () => {
  const r = run(cx, byId["fhrp-active/pc1-prn1"]), gw = step(r, "gateway");
  assert.equal(gw.label, "VRRP master");
  assert.equal(gw.at, "dist1");
  assert.equal(fact(r, "gateway", "Master"), "Dist-1 · priority 110, preempt");
  assert.equal(fact(r, "gateway", "Backup"), "Dist-2 · priority 100");
  assert.equal(fact(r, "gateway", "Virtual MAC"), "00:00:5e:00:01:0a (VRRP v3, VRID 10)");
  assert.equal(gw.check.cmd, "show vrrp detail");
  assert.equal(gw.badge.text, "VRRP master · VRID 10");
  assert.equal(step(r, "lookup").check.cmd, "show mac-address-table address 00:00:5e:00:01:0a");
  assert.equal(step(r, "trunk").check.cmd, "show interface 1/1/49");
  assert.match(step(r, "trunk").detail, /vlan trunk native 999, vlan trunk allowed 10,20,30/);
  assert.equal(step(r, "route").check.cmd, "show ip route 10.1.20.0/24");
  assert.equal(step(r, "rewrite").check.cmd, "show arp");
  assert.equal(step(r, "deliver").check.cmd, "show vlan port 1/1/10");
  assert.equal(r.nodes.dist1.tag, "root V10 · master V10");
  assert.deepEqual(r.nodes.dist1.standby, ["VRRP", "Route", "ARP", "MAC lookup"]);
});

test("fhrp-misaligned: Dist-2 is only the VRRP backup and bridges toward the master", () => {
  const r = run(cx, byId["fhrp-misaligned/prn1-pc1"]), b = step(r, "mac-2");
  assert.equal(b.at, "dist2"); assert.equal(b.label, "VRRP backup");
  assert.equal(b.title, "Backup: bridge toward the master");
  assert.equal(b.check.cmd, "show vrrp brief");
  assert.equal(fact(r, "mac-2", "VRRP"), "Backup for VRID 20 · does not own 00:00:5e:00:01:14");
  assert.match(b.detail, /crosses the aggregation interlink/);
});

test("fhrp-failover: the master down interval (3 × advertisement interval + skew), never a hold time", () => {
  for (const id of ["fhrp-failover/pc1-prn1-down", "fhrp-failover/prn1-pc1-down"]) {
    const r = run(cx, byId[id]);
    assert.equal(fact(r, "gateway", "Failover"), "≈ 3.61 s (master down interval: 3 × 1 s + skew 0.61 s)", id);
    assert.equal(fact(r, "gateway", "Master"), "Dist-2 · priority 100, preempt", id);
    assert.deepEqual(r.context.find(([k]) => k === "VRRP failover"), ["VRRP failover", "≈ 3.61 s (master down interval)"], id);
    assert.doesNotMatch(JSON.stringify(runTexts(r)), /hold/, id);
  }
  // A lab hello of 3 s is a 3 s advertisement interval: 3 × 3 + (256 − 100) × 3 / 256 = 10.83 s.
  const lab = JSON.parse(JSON.stringify(cfg)); lab.hsrp.find((g) => g.id === "g10").hello = 3;
  const r = cx.trace(lab, cx.validate(lab), cx.useCases.resolveFlow(byId["fhrp-failover/pc1-prn1-down"], lab));
  assert.equal(fact(r, "gateway", "Failover"), "≈ 10.83 s (master down interval: 3 × 3 s + skew 1.83 s)");
});

test("RPVST+: the priority is shown as the 0–15 multiplier AOS-CX configures (24576 → 6)", () => {
  const r = run(cx, byId["fhrp-misaligned/prn1-pc1"]);
  assert.equal(fact(r, "stp", "Root priority"), "spanning-tree vlan 20 priority 6 (6 × 4096 = 24576)");
  assert.equal(fact(r, "stp", "Root bridge"), "Dist-2 · 24596 · 70:d3:79:01:00:02");
  assert.equal(step(r, "stp").check.cmd, "show spanning-tree vlan 20");
  assert.doesNotMatch(JSON.stringify(runTexts(r)), /spanning-tree vlan \d+ priority (1[6-9]|[2-9]\d|\d{3,})/, "never a bridge priority where AOS-CX takes the 0–15 multiplier");
  const v30 = run(cx, byId["vlan-allowed/pc3-pc1"]);
  assert.equal(fact(v30, "stp", "Root priority"), "default priority 8 (8 × 4096 = 32768)");
  assert.match(step(v30, "stop").detail, /vlan trunk allowed 30 \(on AOS-CX this adds/);
  assert.equal(step(v30, "stop").check.cmd, "show interface 1/1/49");
  const up = run(cx, byId["stp-uplink/rstp"]);
  assert.match(fact(up, "stp", "Convergence"), /RPVST\+/);
});

test("the 802.1D preset is unavailable on AOS-CX with its reason, and the legacy option is gone", () => {
  const legacy = byId["stp-uplink/legacy"];
  assert.equal(kit.available(legacy, cfg), false);
  assert.match(kit.unavailableReason(legacy, cfg), /AOS-CX runs MSTP \(the default\) or RPVST\+, not 802\.1D/);
  assert.equal(kit.unavailableReason(byId["stp-uplink/rstp"], cfg), null);
  assert.deepEqual(cx.ui.options, []);
  assert.equal(xe.useCases.available(legacy, cfg), true);
  assert.equal(xe.ui.options[0].key, "legacyStp");
});

test("AOS-CX names: 1/1/x ports, colon MACs in prose, facts, commands and the x-ray", () => {
  const dotted = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/;
  for (const [name, p] of presets) {
    if (!kit.available(p, cfg)) continue;
    const r = run(cx, p);
    assert.doesNotMatch(JSON.stringify(runTexts(r)), dotted, name);
    assert.doesNotMatch(JSON.stringify([r.packet, r.steps.map((s) => s.packet)]), dotted, name);
    assert.match(r.nodes.web.port, /^1\/1\/\d+ · VLAN/, name);
  }
  for (const u of kit.packs) for (const v of u.verify) assert.doesNotMatch(kit.resolve(v, cfg), dotted, u.id);
  assert.equal(kit.resolve("{hosts.pc2.mac} {hosts.pc1.port} {trunks.acc1-dist1.aPort}", cfg), "a4:c3:f0:01:00:12 1/1/5 1/1/49");
});

test("no other vendor's word in AOS-CX run texts, use cases, notes, verify lines, labels or the mapping form", () => {
  for (const [name, p] of presets) if (kit.available(p, cfg)) leaks(name, runTexts(run(cx, p)));
  leaks("fail", runTexts(cx.trace(cfg, index, {source:"pc1", destination:"pc2", unavailableSpine:"acc1"})));
  const ui = cx.ui;
  leaks("ui", {title: cx.title, label: cx.flavorLabel, tagline: ui.tagline, notes: ui.notes, links: ui.links, options: ui.options,
    mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro, summary: ui.summary(cfg, index), endpoints: ui.endpoints(cfg, index),
    failable: [ui.failable.label, ui.failable.choices(cfg)], focus: ui.focusTargets(cfg), typeLabels: kit.typeLabels,
    schema: Object.values(kit.schema).flat().map((f) => f.label)});
  for (const u of kit.packs) leaks(u.id, {title: u.title, summary: u.summary, group: u.group, verify: u.verify.map((v) => kit.resolve(v, cfg)),
    presets: u.presets.map((p) => [kit.label(p, cfg), kit.unavailableReason(p, cfg)])});
});
