"use strict";
// MPLS in Juniper Junos: the same lab, presets and steps as IOS XR, Junos words and one Junos operational command
// per step (MX, Junos 23.x), no IOS XR, EOS or NX-OS word, and the one place Junos behaves differently on purpose:
// LDP ordered control (a hole in LDP leaves no inet.3 route at the ingress PE, so the walk stops there).
const test = require("node:test");
const {describe} = test;
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
require("../evpn/pack.js");
const C = require("./config.js");
const D = require("./dialects.js");

const FLAVORS = PacketWalk.flavors("mpls").map(([f]) => f);
const variant = (dialect, flavor) => PacketWalk.tech("mpls", dialect, flavor);
const index = C.validate(C.demo);
const clone = (cfg) => JSON.parse(JSON.stringify(cfg));
const runsOf = (tech, onlyAvailable) => {
  const idx = tech.validate(tech.sample), kit = tech.useCases;
  return kit.packs.flatMap((u) => u.presets.filter((p) => !onlyAvailable || (kit.available?.(p, tech.sample) ?? true))
    .map((p) => [tech.flavor + "/" + u.id + "/" + p.id, tech.trace(tech.sample, idx, kit.resolveFlow(p, tech.sample))]));
};
const uiOf = (tech) => {
  const ui = tech.ui, idx = tech.validate(tech.sample), kit = tech.useCases;
  return {title: tech.title, tagline: ui.tagline, notes: ui.notes, links: ui.links, mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro,
    options: ui.options, failable: ui.failable && {label: ui.failable.label, choices: ui.failable.choices(tech.sample)},
    endpoints: ui.endpoints(tech.sample, idx), typeLabels: kit.typeLabels, schema: kit.schema,
    packs: kit.packs.map((u) => ({id: u.id, group: u.group, title: u.title, summary: u.summary, verify: u.verify.map((v) => kit.resolve(v, tech.sample)),
      presets: u.presets.map((p) => [p.id, p.label, kit.available?.(p, tech.sample) ?? true])}))};
};
const uiTexts = (ui) => [ui.title, ui.tagline, ...ui.notes, ui.mapperIntro, ...(ui.links ?? []).flat(),
  ...(ui.options ?? []).flatMap((o) => [o.label, o.title]), ui.failable?.label, ...(ui.failable?.choices ?? []).map(([, l]) => l),
  ...ui.endpoints.map(([, l]) => l), ...Object.values(ui.typeLabels), ...Object.values(ui.schema).flat().map((x) => x.label),
  ...ui.packs.flatMap((u) => [u.title, u.summary, u.group, ...u.verify, ...u.presets.map(([, l]) => l)])].filter(Boolean);

// Words that only IOS XR, Arista EOS or NX-OS use, and the marker a missing Junos text leaves. The editor intro may
// name the lab's JSON keys (autoroute, xconnects, bridgeDomains), so it is not checked.
const FORBIDDEN_JUNOS = [/show mpls forwarding/, /show cef/, /show bgp vpnv4/, /show route vrf/, /show l2vpn/, /l2vpn xconnect/, /show isis fast-reroute/,
  /show segment-routing/, /show mpls traffic-eng/, /show running-config/, /IOS XR/, /IOS XE/, /\bIOS\b/, /GigabitEthernet/, /\bGi\d/, /TenGigE/, /HundredGigE/,
  /Bundle-Ether/, /tunnel-te/, /path-option/, /Exp-Null-v4/, /ImplNull|ImpNull/, /Unlabelled|No Label/, /sr-prefer/, /autoroute announce/, /\bAutoroute\b/,
  /bridge group/i, /\bpw-id\b/, /Loopback0/, /vrf forwarding/,
  /\bEOS\b/, /Arista/, /show mpls lfib/, /show patch panel/, /show bgp vpn-ipv4/, /show ip route/, /\bEthernet\d/, /Port-Channel/, /tunnel-RIB/, /\bTE\d+\b/,
  /show traffic-engineering/, /show isis segment-routing/, /show isis ti-lfa/,
  /NX-OS/, /\[junos\?\]/, /undefined/];
const leaks = (text) => FORBIDDEN_JUNOS.filter((re) => re.test(text)).map(String);
const runTexts = (run) => [run.stopText, run.deliverText, run.host, run.tunnel, run.service, run.pwText, run.transport, run.steering, run.phase,
  ...Object.values(run.nodes).flatMap((n) => [n.label, n.port]), ...run.links.map((l) => l[2]?.label), ...(run.legs ?? []).map((l) => l.label),
  ...run.steps.flatMap((s) => [s.label, s.title, s.detail, s.badge?.text, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter((t) => typeof t === "string");

// Where Junos walks differently from IOS XR on purpose: LDP ordered control. With an LDP hole on the path IOS XR
// shows an Unlabelled hop (or an Unlabelled first hop at resolve); Junos has no inet.3 route at all.
const junosDiffers = (flow, xr) => Boolean(flow.ldp) && xr.steps.some((s) => s.id === "unlabelled" || s.id === "resolve" && /Unlabelled/.test(s.detail));
const bare = (stack) => stack.map(({name, ...layer}) => layer);
const sameAsXr = (flavor) => {
  const xr = new Map(runsOf(variant("iosxr", flavor), false));
  const jn = runsOf(variant("junos", flavor), true);
  assert.ok(jn.length > 0, flavor);
  for (const [id, run] of jn) {
    const ref = xr.get(id), flow = variant("junos", flavor).useCases;
    assert.ok(ref, id);
    const p = flow.packs.flatMap((u) => u.presets).find((x) => id.endsWith("/" + x.id));
    if (junosDiffers(flow.resolveFlow(p, C.demo), ref)) continue;
    assert.equal(run.outcome, ref.outcome, id);
    assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at), id);
    assert.deepEqual(bare(run.packet), bare(ref.packet), id);
    assert.deepEqual(run.steps.map((s) => bare(s.packet)), ref.steps.map((s) => bare(s.packet)), id);
  }
};
const noLeaks = (flavor) => {
  for (const [id, run] of runsOf(variant("junos", flavor), false)) {
    for (const s of run.steps) assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
    for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], id + ": " + t);
  }
  for (const t of uiTexts(uiOf(variant("junos", flavor)))) assert.deepEqual(leaks(t), [], flavor + ": " + t);
};
const jn = (flavor, flow, cfg = C.demo) => variant("junos", flavor).trace(cfg, cfg === C.demo ? index : C.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const xr = (flavor, flow, cfg = C.demo) => variant("iosxr", flavor).trace(cfg, cfg === C.demo ? index : C.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const all = (run) => runTexts(run).join("\n");

describe("Junos plumbing", () => {
  test("the MPLS pack offers IOS XR, EOS and Junos (vendor Juniper), and every flavor in Junos", () => {
    assert.deepEqual(PacketWalk.dialects("mpls").map(([d]) => d), ["iosxr", "eos", "junos"]);
    assert.deepEqual(PacketWalk.dialects("mpls").find(([d]) => d === "junos"), ["junos", "Juniper Junos", "Juniper"]);
    assert.deepEqual(PacketWalk.vendorsOf("mpls"), ["Cisco", "Arista", "Juniper"]);
    const ids = PacketWalk.techsFor("Juniper").map((t) => t.id);
    assert.ok(ids.includes("evpn") && ids.includes("mpls"));
    assert.equal(PacketWalk.dialectFor("mpls", "Juniper"), "junos");
    for (const f of FLAVORS) {
      const t = variant("junos", f);
      assert.equal(t.dialect, "junos");
      assert.equal(t.flavor, f);
      assert.equal(t.sample, variant("iosxr", f).sample);
      assert.deepEqual(t.flavors, variant("iosxr", f).flavors);
    }
  });
  test("Junos interface names always carry a unit; other names are kept", () => {
    const cases = [["Gi0/0/0/1", "ge-0/0/1.0"], ["Gi0/0/0/4.100", "ge-0/0/4.100"], ["GigabitEthernet0/0/1/2", "ge-0/1/2.0"], ["TenGigE0/0/0/7", "xe-0/0/7.0"],
      ["HundredGigE0/0/0/1", "et-0/0/1.0"], ["FortyGigE0/0/0/2", "et-0/0/2.0"], ["Bundle-Ether10", "ae10.0"], ["BE10.20", "ae10.20"], ["Ethernet4.100", "ge-0/0/4.100"],
      ["Ethernet3", "ge-0/0/3.0"], ["Ethernet1/2", "ge-0/1/2.0"], ["Port-Channel10", "ae10.0"], ["xe-0/0/3.0", "xe-0/0/3.0"], ["ge-0/0/3", "ge-0/0/3.0"], ["irb.100", "irb.100"]];
    for (const [a, b] of cases) assert.equal(D.junosInterface(a), b, a);
    assert.equal(D.junosPhysical("Gi0/0/0/4.100"), "ge-0/0/4");
    assert.equal(D.junosPhysical("Bundle-Ether10"), "ae10");
    assert.equal(D.junosText("on Gi0/0/0/1 and Gi0/0/0/4.100"), "on ge-0/0/1.0 and ge-0/0/4.100");
  });
  test("Junos names an LSP after its head and tail, with a suffix when two share both", () => {
    assert.deepEqual(C.demo.tunnels.map((t) => D.junosLsp(t, C.demo)), ["PE1-to-PE2", "PE1-to-PE3"]);
    const cfg = clone(C.demo);
    cfg.tunnels.push({...cfg.tunnels[0], id: "te3", name: "tunnel-te3"});
    assert.deepEqual(cfg.tunnels.map((t) => D.junosLsp(t, cfg)), ["PE1-to-PE2", "PE1-to-PE3", "PE1-to-PE2-2"]);
    const mapped = D.junosConfig(C.demo);
    assert.deepEqual(mapped.tunnels.map((t) => t.name), ["PE1-to-PE2", "PE1-to-PE3"]);
    assert.equal(mapped.sites[0].interface, "ge-0/0/1.0");
    assert.equal(mapped.xconnects[0].a.interface, "ge-0/0/4.100");
    assert.equal(mapped.xconnects[1].a.interface, "ge-0/0/5.0");
    assert.equal(C.demo.sites[0].interface, "Gi0/0/0/1", "the lab itself is untouched");
    const lab = D.labFor("junos", C.demo, index);
    assert.equal(lab.cfg.sites[0].interface, "ge-0/0/1.0");
    assert.equal(D.labFor("junos", C.demo, index), lab, "validated once per lab");
    assert.notEqual(D.labFor("eos", C.demo, index).cfg, lab.cfg);
  });
  test("picker: IOS XR and EOS pick as before; a missing Junos text is a marker", () => {
    assert.equal(D.picker("iosxr")("x", "e", "j"), "x");
    assert.equal(D.picker("eos")("x", "e", "j"), "e");
    assert.equal(D.picker("junos")("x", "e", "j"), "j");
    assert.equal(D.picker("junos")("x", "e"), "[junos?]");
    assert.equal(D.picker(undefined)("x", "e"), "x");
  });
});

describe("Junos L3VPN + SR", () => { test.todo("goldens, parity and leak tests"); });
describe("Junos SR-TE + TI-LFA", () => { test.todo("goldens, parity and leak tests"); });
describe("Junos RSVP-TE + FRR", () => { test.todo("goldens, parity and leak tests"); });
describe("Junos L2VPN", () => { test.todo("goldens, parity and leak tests"); });
