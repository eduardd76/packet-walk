"use strict";
// Campus · Routing in HPE Aruba AOS-CX: the IOS XE walks step for step and packet for packet (no model branch), AOS-CX
// words (route types, dotted areas, nullroute, loopback0, 1/1/x, vlan10) and commands, and no other vendor's word.
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const xe = PacketWalk.tech("campus", "iosxe", "routing"), cx = PacketWalk.tech("campus", "aoscx", "routing");
const cfg = cx.sample, index = cx.validate(cfg), kit = cx.useCases;
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p]));
const byId = Object.fromEntries(presets);
const run = (tech, p, lab = cfg) => tech.trace(lab, tech.validate(lab), tech.useCases.resolveFlow(p, lab));
const step = (r, id) => r.steps.find((s) => s.id === id);
const fact = (r, id, key) => step(r, id)?.facts.find(([k]) => k === key)?.[1];
const ids = (r) => r.steps.map((s) => s.id + "@" + s.at);
const runTexts = (r) => ({steps: r.steps.map(({id, label, title, detail, facts, check, badge}) => ({id, label, title, detail, facts, check, badge})),
  nodes: Object.values(r.nodes).map(({label, port, tag}) => [label, port, tag]), links: r.links.map((l) => l[2]?.label ?? ""),
  stopText: r.stopText, deliverText: r.deliverText, pathText: r.pathText, failure: r.failure});
const LEAK = [/\bnve\b/, /\bvPC\b/, /\bVIP\b/, /\bPIP\b/, /anycast-gateway/, /fabric forwarding/, /l2route/, /suppression-cache/, /CFSoE/, /advertise-pip/,
  /Vxlan1/, /\bMLAG\b/, /ip address virtual/, /virtual-router/, /Ethernet\d/, /Port-Channel/i, /show vxlan/,
  /lo0\.0/, /irb\.\d/, /xe-0\//, /\bae\d/, /show ethernet-switching/, /show route table/,
  /HSRP/, /standby/i, /0000\.0c9f/, /show ip bgp/, /show ip cef/, /show ip ospf database/, /show mac address-table/, /show ip arp/, /show interfaces/,
  /\bGi\d/, /\bTe\d/, /GigabitEthernet/, /\bVlan\d/, /Null0/, /Loopback0/, /IOS XE/, /Catalyst/, /\bO IA\b/, /\bO E[12]\b/, /\bO\*/, /\bCEF\b/,
  /Routing Descriptor/, /Known via/, /% Network not in table/, /\bE[12] (route|loses)/];
const leaks = (where, value) => { const text = JSON.stringify(value); for (const re of LEAK) assert.doesNotMatch(text, re, where); };

test("the routing flavor keeps its label in AOS-CX; the notes say the distances equal IOS XE's", () => {
  assert.equal(cx.flavorLabel, "Routing (OSPF · BGP)");
  assert.ok(PacketWalk.flavors("campus", "aoscx").some(([id, label]) => id === "routing" && label === "Routing (OSPF · BGP)"));
  const notes = cx.ui.notes.join(" ");
  assert.match(notes, /connected 0, static 1, eBGP 20, OSPF 110, iBGP 200/);
  assert.match(notes, /router ospf 1, area 0\.0\.0\.1, ip ospf 1 area 0\.0\.0\.1/);
  assert.match(notes, /nullroute/);
});

test("every AOS-CX preset equals IOS XE step for step, outcome and packet (MACs in colon form), with an AOS-CX command on every step", () => {
  const colon = (stack) => stack && stack.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));
  for (const [name, p] of presets) {
    const a = run(cx, p), b = run(xe, p);
    assert.equal(a.outcome, b.outcome, name);
    assert.deepEqual(ids(a), ids(b), name);
    assert.deepEqual(JSON.parse(JSON.stringify([a.packet, a.steps.map((s) => s.packet)])), JSON.parse(JSON.stringify([colon(b.packet), b.steps.map((s) => colon(s.packet))])), name);
    assert.deepEqual(a.hops, b.hops, name);
    for (const s of a.steps) assert.ok(s.check?.cmd && s.check.on && typeof s.check.why === "string", name + " " + s.id);
  }
});

test("route types in AOS-CX words, AOS-CX interface names, dotted areas", () => {
  const inter = run(cx, byId["inter/b-app"]);
  assert.equal(step(inter, "lookup").title, "Look up 10.2.10.10: OSPF inter-area 10.2.10.0/24");
  assert.equal(fact(inter, "lookup", "Chosen"), "10.2.10.0/24 [110/21] OSPF inter-area via 10.0.0.10 (Core-1, 1/1/49)");
  assert.equal(step(inter, "lookup").check.cmd, "show ip route 10.2.10.10");
  assert.match(step(inter, "lookup").detail, /into area 0\.0\.0\.1 as a Type-3 summary/);
  assert.equal(step(inter, "ingress").title, "Arrive on vlan20 of Dist-2");
  assert.equal(step(inter, "ingress").check.cmd, "show arp");
  assert.equal(inter.nodes.core1.tag, "ABR 0.0.0.0 + 0.0.0.1");
  assert.equal(inter.nodes.web.port, "vlan20 · 10.1.20.1");
  const ext = run(cx, byId["external/a-partner"]);
  assert.equal(step(ext, "lookup").title, "Look up 172.20.5.10: OSPF external type 1 172.20.0.0/16");
  assert.equal(step(ext, "lookup").check.cmd, "show ip route 172.20.5.10");
  assert.equal(fact(ext, "lookup", "Type 2 from Edge-1"), "metric 20, forward cost 20 · type 2 loses to any type 1");
  assert.equal(fact(ext, "lookup-3", "Not installed"), "OSPF external type 2 172.20.0.0/16 [110/20] · not installed: AD 110 > 1");
  const intra = run(cx, byId["intra/a-b"]);
  assert.match(fact(intra, "lookup", "ECMP"), /the switch hashes each flow onto one/);
  assert.equal(step(intra, "forward").check.cmd, "show ip route 10.1.20.0/24");
});

test("BGP: show bgp ipv4 unicast, the same best-path facts, recursive next hop by show ip route", () => {
  const xr = run(xe, byId["bgp-lp/a-web"]), r = run(cx, byId["bgp-lp/a-web"]);
  assert.equal(step(r, "bestpath-3").check.cmd, "show bgp ipv4 unicast 203.0.113.0/24");
  assert.equal(step(r, "bestpath-3").check.why, "2 path(s) for 203.0.113.0/24; best: AS path 64502 64520 64510 from 10.255.0.7. AS path 64501 64510, next hop 192.0.2.1, local preference 100 | AS path 64502 64520 64510, next hop 10.255.0.7, local preference 200");
  assert.doesNotMatch(JSON.stringify(presets.map(([, p]) => run(cx, p).steps.map((s) => s.check.why))), /Paths: \(|available, best #/);
  assert.ok(kit.packs.find((u) => u.id === "external").verify.some((v) => /redistribute static route-map .*set metric-type type-1/.test(v)));
  assert.match(cx.ui.notes.join(" "), /set metric-type type-1/);
  assert.deepEqual(step(r, "bestpath-3").facts, step(xr, "bestpath-3").facts);
  assert.equal(step(r, "lookup-3").title, "Look up 203.0.113.10: iBGP 203.0.113.0/24");
  assert.equal(step(r, "resolve-3").check.cmd, "show ip route 10.255.0.7");
  const nh = run(cx, byId["bgp-nh/no-nhs-status"]);
  assert.equal(step(nh, "stop").check.cmd, "show bgp ipv4 unicast 198.18.20.0/24");
  const loop = run(cx, byId["failure/edge-link"]);
  assert.equal(step(loop, "stop").check.cmd, "traceroute 203.0.113.10 source 10.1.10.1");
});

test("a discard static is a nullroute in AOS-CX", () => {
  const lab = JSON.parse(JSON.stringify(cfg));
  lab.statics.find((s) => s.id === "d1-dc-summary").nextHop = "Null0";
  lab.statics.find((s) => s.id === "d1-dc-summary").prefix = "10.2.10.0/24";
  const r = cx.trace(lab, cx.validate(lab), kit.resolveFlow({flow:{source:"pc-a", destination:"srv-app"}}, lab));
  assert.equal(r.outcome, "unreachable");
  assert.equal(step(r, "stop").label, "nullroute");
  assert.match(step(r, "stop").detail, /ip route 10\.2\.10\.0\/24 nullroute/);
  assert.equal(fact(r, "lookup", "Chosen"), "10.2.10.0/24 [1/0] static, nullroute (discard)");
  leaks("nullroute", runTexts(r));
});

test("colon MACs in prose, facts, commands and the x-ray", () => {
  const dotted = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/;
  for (const [name, p] of presets) assert.doesNotMatch(JSON.stringify(runTexts(run(cx, p))), dotted, name);
  const r = run(cx, byId["intra/a-b"]);
  assert.equal(step(r, "deliver").facts.find(([k]) => k === "Host")[1], "PC-B · 10.1.20.10 · 00:50:56:a1:20:10");
  assert.equal(r.packet.find((l) => l.id === "eth").fields[0][1], "00:50:56:a1:10:10");
  assert.equal(cfg.rhosts.find((h) => h.id === "pc-a").mac, "0050.56a1.1010", "the lab keeps its values");
});

test("no other vendor's word in AOS-CX run texts, use cases, notes, verify lines, labels or the mapping form", () => {
  for (const [name, p] of presets) leaks(name, runTexts(run(cx, p)));
  leaks("down router", runTexts(cx.trace(cfg, index, kit.resolveFlow({flow:{source:"pc-a", destination:"srv-app", unavailableSpine:"core1"}}, cfg))));
  const ui = cx.ui;
  leaks("ui", {title: cx.title, label: cx.flavorLabel, tagline: ui.tagline, notes: ui.notes, links: ui.links, options: ui.options,
    mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro, summary: ui.summary(cfg, index), endpoints: ui.endpoints(cfg, index),
    failable: [ui.failable.label, ui.failable.choices(cfg)], typeLabels: kit.typeLabels, schema: Object.values(kit.schema).flat().map((f) => f.label),
    flowFacts: presets.map(([, p]) => ui.flowFacts(run(cx, p)))});
  for (const u of kit.packs) leaks(u.id, {title: u.title, summary: u.summary, group: u.group, verify: u.verify.map((v) => kit.resolve(v, cfg)),
    presets: u.presets.map((p) => kit.label(p, cfg))});
});
