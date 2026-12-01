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
  // Junos words after the JNCIE-SP review: inet-vpn and targets, not VPNv4 and RT; instances, not bridge domains; the TI-LFA view.
  /VPNv4/, /\bRTs? \d/, /\bbridge domain\b/, /show isis backup label-switched-path/, /\)\.[A-Z]/,
  /NX-OS/, /\[junos\?\]/, /undefined/];
const leaks = (text) => FORBIDDEN_JUNOS.filter((re) => re.test(text)).map(String);
const runTexts = (run) => [run.stopText, run.deliverText, run.host, run.tunnel, run.service, run.pwText, run.transport, run.steering, run.phase,
  ...Object.values(run.nodes).flatMap((n) => [n.label, n.port]), ...run.links.map((l) => l[2]?.label), ...(run.legs ?? []).map((l) => l.label),
  ...run.steps.flatMap((s) => [s.label, s.title, s.detail, s.badge?.text, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter((t) => typeof t === "string");

// Where Junos walks differently from IOS XR on purpose: LDP ordered control. With an LDP hole on the path IOS XR
// shows an Unlabelled hop (or an Unlabelled first hop at resolve); Junos has no inet.3 route at all.
const junosDiffers = (flow, xr) => Boolean(flow.ldp) && xr.steps.some((s) => s.id === "unlabelled" || s.id === "resolve" && /Unlabelled/.test(s.detail));
// Layer names are Junos words, and Junos prints MACs in colon form: compare the headers without either.
const bare = (stack) => stack.map(({name, ...layer}) => ({...layer, fields: layer.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));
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
  for (const t of uiTexts(uiOf(variant("junos", flavor)))) {
    assert.deepEqual(leaks(t), [], flavor + ": " + t);
    assert.doesNotMatch(t, /\{[a-zA-Z]+\.[\w.-]+\}/, flavor + ": an unresolved placeholder in " + t);
  }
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

describe("Junos L3VPN + SR", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets) except the LDP ordered-control walk", () => sameAsXr("l3vpn"));
  test("every step has a Junos command, and no Junos text uses another vendor's word", () => noLeaks("l3vpn"));
  test("A1 → A2: the VRF is a routing instance, the VPN route resolves its protocol next hop in inet.3 (L-ISIS), two labels pushed", () => {
    const r = jn("l3vpn", {source: "ha1", destination: "ha2"});
    assert.equal(r.nodes.web.port, "ge-0/0/1.0 · CUST-A");
    assert.equal(step(r, "ingress").check.cmd, "show route instance CUST-A detail");
    assert.equal(step(r, "ingress").check.on, "PE1");
    const lookup = step(r, "lookup").check;
    assert.equal(lookup.cmd, "show route table CUST-A.inet.0 172.16.2.10 detail");
    assert.match(lookup.why, /Protocol next hop 10\.0\.0\.4/);
    assert.match(lookup.why, /bgp\.l3vpn\.0/);
    assert.match(lookup.why, /inet\.3/);
    const resolve = step(r, "resolve").check;
    assert.equal(resolve.cmd, "show route table inet.3 10.0.0.4/32");
    assert.match(resolve.why, /L-ISIS\/14/);
    assert.match(resolve.why, /srgb start-label 16000/);
    assert.equal(step(r, "impose").check.cmd, "show route forwarding-table vpn CUST-A destination 172.16.2.10 extensive");
    assert.match(step(r, "impose").check.why, /Push 24006, Push 16004\(top\)/);
    assert.equal(step(r, "swap-1").check.cmd, "show route table mpls.0 label 16004");
    assert.equal(step(r, "swap-1").check.on, "P1");
    assert.match(step(r, "penultimate").check.why, /16004\(S=0\)/);
    const vpn = step(r, "vpn-label").check;
    assert.equal(vpn.cmd, "show route table mpls.0 label 24006");
    assert.match(vpn.why, /per-next-hop/);
    assert.match(vpn.why, /ge-0\/0\/1\.0/);
    assert.equal(step(r, "deliver").check.cmd, "show arp vpn CUST-A");
  });
  test("LDP: an LDP route in inet.3 (LDP/9 over L-ISIS/14), show ldp database for the binding", () => {
    const r = jn("l3vpn", {source: "ha1", destination: "ha2", ldp: true});
    const resolve = step(r, "resolve");
    assert.equal(resolve.check.cmd, "show route table inet.3 10.0.0.4/32");
    assert.match(resolve.check.why, /LDP\/9/);
    assert.match(resolve.check.why, /show ldp database/);
    assert.match(resolve.detail, /LDP \(9\) over L-ISIS \(14\)/);
  });
  test("CUST-B uses vrf-table-label: the label points at an lsi interface, then an IP lookup", () => {
    const r = jn("l3vpn", {source: "hb1", destination: "hb2"});
    assert.match(step(r, "vpn-label").check.why, /vrf-table-label/);
    assert.match(step(r, "vpn-label").check.why, /\blsi\b/);
    assert.equal(step(r, "egress-lookup").check.cmd, "show route table CUST-B.inet.0 172.16.2.10");
  });
  test("explicit-null names the Junos knobs and swaps to 0 at the penultimate hop", () => {
    const r = jn("l3vpn", {source: "ha1", destination: "ha2", explicitNull: true});
    assert.match(all(r), /source-packet-routing explicit-null/);
    assert.match(step(r, "penultimate").check.why, /Swap 0/);
    const ldp = jn("l3vpn", {source: "ha1", destination: "ha2", explicitNull: true, ldp: true});
    assert.match(all(ldp), /protocols ldp explicit-null/);
  });
  test("no prefix-SID and PE2 down: the VPN route is hidden (Unusable next hop), never installed and dropped by a P router", () => {
    const a3 = jn("l3vpn", {source: "ha1", destination: "ha3"});
    assert.deepEqual(a3.steps.map((s) => s.id + "@" + s.at), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "stop@pe1"]);
    assert.match(step(a3, "stop").check.cmd, /^show route table bgp\.l3vpn\.0 10\.0\.0\.5:100:172\.16\.3\.0\/24 hidden extensive$/);
    assert.match(step(a3, "stop").check.why, /Unusable/);
    assert.match(step(a3, "resolve").detail, /hidden/);
    assert.doesNotMatch(all(a3), /first P drops it/);
    const down = jn("l3vpn", {source: "ha1", destination: "ha2", unavailableSpine: "pe2"});
    assert.match(step(down, "lookup").check.cmd, /bgp\.l3vpn\.0 .* hidden extensive$/);
    assert.match(step(down, "lookup").check.why, /Unusable/);
  });
  test("RT typo: no vrf-import accepts the route, so PE1 does not keep it (keep all would)", () => {
    const r = jn("l3vpn", {source: "hc1", destination: "hc2"});
    assert.match(step(r, "stop").check.why, /vrf-import/);
    assert.match(step(r, "stop").check.why, /keep all/);
    assert.match(step(r, "stop").detail, /keep all/);
  });
  test("LDP ordered control: with P3 running no LDP the walk stops at PE1, with no inet.3 route and the VPN route hidden", () => {
    const r = jn("l3vpn", {source: "ha1", destination: "ha3", ldp: true});
    assert.equal(r.outcome, "unreachable");
    assert.deepEqual(r.steps.map((s) => s.id + "@" + s.at), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "stop@pe1"]);
    assert.match(step(r, "resolve").detail, /ordered control/);
    assert.match(step(r, "resolve").detail, /inet\.3/);
    assert.match(step(r, "resolve").check.why, /ordered control/);
    assert.doesNotMatch(all(r), /Unlabelled/);
    // IOS XR is unchanged: the Unlabelled hop on P2 and the drop on P3.
    assert.deepEqual(xr("l3vpn", {source: "ha1", destination: "ha3", ldp: true}).steps.map((s) => s.id + "@" + s.at),
      ["ingress@pe1", "lookup@pe1", "resolve@pe1", "impose@pe1", "swap-1@p1", "unlabelled@p2", "stop@p3"]);
  });
  test("the notes teach the Junos defaults: per-next-hop labels, vrf-table-label, the SRGB, the label pool, no-propagate-ttl, ordered control", () => {
    const notes = variant("junos", "l3vpn").ui.notes.join(" ");
    for (const re of [/per next hop/, /vrf-table-label/, /srgb start-label 16000 index-range 8000/, /299776/, /no-propagate-ttl/, /ordered control/, /inet\.3/])
      assert.match(notes, re);
    const ldp = variant("junos", "l3vpn").ui.options.find((o) => o.key === "ldp");
    assert.match(ldp.title, /LDP \(9\) over L-ISIS \(14\)/);
  });
  test("verify lines use Junos commands and names", () => {
    const ui = uiOf(variant("junos", "l3vpn")), lines = ui.packs.flatMap((u) => u.verify);
    assert.ok(lines.some((l) => /^show route table bgp\.l3vpn\.0/.test(l)));
    assert.ok(lines.some((l) => /^show route table inet\.3/.test(l)));
    assert.ok(lines.some((l) => /ge-0\/0\/1\.0/.test(l)));
  });
});
describe("Junos SR-TE + TI-LFA", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets)", () => sameAsXr("te"));
  test("every step has a Junos command, and no Junos text uses another vendor's word", () => noLeaks("te"));
  test("voice: a colored SR-TE LSP (spring-traffic-engineering), resolved through inetcolor.0, binding SID from the static label range", () => {
    const r = jn("te", {source: "hb1", destination: "hb2v"});
    const steer = step(r, "steer").check;
    assert.equal(steer.cmd, "show spring-traffic-engineering lsp name AVOID-P1 detail");
    assert.match(steer.why, /10\.0\.0\.4-100<c>/);
    assert.match(steer.why, /color 100/);
    assert.match(steer.why, /inetcolor\.0/);
    assert.match(steer.why, /static label range/);
    assert.match(steer.why, /24200, illustrative/);
    assert.match(step(r, "steer").detail, /picks the outgoing interface/);
    assert.match(step(r, "lookup").check.why, /color:0:100/);
    assert.match(step(r, "lookup").check.why, /resolution-ribs \[inetcolor\.0 inet\.3\]/);
    assert.match(step(r, "impose").check.why, /Push 24007, Push 16004\(top\)/);
  });
  test("te-adj: P3 pops its own adjacency SID and sends on its link to PE3 (mpls.0 entry, dynamic label)", () => {
    const r = jn("te", {source: "ha1", destination: "ha3"});
    const pop = step(r, "pop-2");
    assert.equal(pop.check.cmd, "show route table mpls.0 label 24101");
    assert.match(pop.check.why, /Pop/);
    assert.match(pop.check.why, /illustrative/);
  });
  test("tilfa-link: the PLR's mpls.0 entry holds the backup next hop; the words name post-convergence-lfa and the per-packet load-balance export", () => {
    const r = jn("te", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"});
    const rp = step(r, "repair").check;
    assert.equal(rp.cmd, "show route table mpls.0 label 16004 extensive");
    assert.equal(rp.on, "P1");
    assert.match(rp.why, /weight 0xf000/);
    assert.match(rp.why, /Swap 16004, Push 24101\(top\)/);
    assert.match(rp.why, /post-convergence-lfa/);
    assert.match(rp.why, /load-balance per-packet/);
    assert.doesNotMatch(rp.why, /node-protection/);
  });
  test("tilfa-node: the headend is the PLR (inet.3 backup) and the words name node-protection", () => {
    const r = jn("te", {source: "ha1", destination: "ha2", unavailableSpine: "p1"});
    const rp = step(r, "repair").check;
    assert.equal(rp.cmd, "show route table inet.3 10.0.0.4/32 extensive");
    assert.match(rp.why, /node-protection/);
  });
  test("after convergence the resolve step points at show isis backup coverage", () => {
    const r = jn("te", {source: "ha1", destination: "ha2", unavailableSpine: "p1", converged: true});
    assert.match(step(r, "resolve").check.why, /show isis backup coverage/);
  });
  test("the notes name the Junos configuration: source-routing-path, inetcolor.0, post-convergence-lfa, use-post-convergence-lfa, the load-balance export", () => {
    const notes = variant("junos", "te").ui.notes.join(" ");
    for (const re of [/source-routing-path/, /inetcolor\.0/, /post-convergence-lfa/, /backup-spf-options use-post-convergence-lfa/, /load-balance per-packet/, /node-protection/])
      assert.match(notes, re);
    const lines = uiOf(variant("junos", "te")).packs.flatMap((u) => u.verify);
    assert.ok(lines.some((l) => /^show isis backup coverage/.test(l)));
    assert.ok(lines.some((l) => /^show spring-traffic-engineering lsp/.test(l)));
  });
});
describe("Junos RSVP-TE + FRR", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets)", () => sameAsXr("rsvp"));
  test("every step has a Junos command, and no Junos text uses another vendor's word", () => noLeaks("rsvp"));
  test("te1: the LSP PE1-to-PE2 is in inet.3 (RSVP/7) and BGP resolves over it with no knob", () => {
    const r = jn("rsvp", {source: "ha1", destination: "ha2"});
    const auto = step(r, "autoroute");
    assert.equal(auto.label, "inet.3");
    assert.equal(auto.check.cmd, "show mpls lsp ingress name PE1-to-PE2 extensive");
    assert.match(auto.check.why, /RSVP LSP PE1-to-PE2 installed in inet\.3 \(RSVP\/7\); BGP resolves 10\.0\.0\.4 over it/);
    assert.match(auto.detail, /no knob/);
    assert.equal(step(r, "swap-1").check.cmd, "show rsvp session transit detail");
    assert.match(step(r, "swap-1").check.why, /PE1-to-PE2/);
    assert.equal(r.tunnel, "PE1-to-PE2 · LSP 1");
  });
  test("autoroute: false reads as no-install-to-address and walks like IOS XR", () => {
    const cfg = clone(C.demo);
    for (const t of cfg.tunnels) t.autoroute = false;
    const flow = {source: "ha1", destination: "ha2"}, j = jn("rsvp", flow, cfg), x = xr("rsvp", flow, cfg);
    assert.equal(j.outcome, x.outcome);
    assert.deepEqual(j.steps.map((s) => s.id + "@" + s.at), x.steps.map((s) => s.id + "@" + s.at));
    assert.match(step(j, "resolve").detail, /no-install-to-address/);
    for (const t of runTexts(j)) assert.deepEqual(leaks(t), [], t);
  });
  test("frr-link: link-protection on the LSP and the PLR interface, the automatic Bypass->P2, show mpls lsp bypass; never fast-reroute in a walk", () => {
    const r = jn("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"});
    const frr = step(r, "frr");
    assert.equal(frr.check.cmd, "show mpls lsp bypass");
    assert.match(frr.check.why, /link-protection/);
    assert.match(frr.check.why, /protocols rsvp interface/);
    assert.match(all(r), /Bypass->P2 ≈/);
    assert.doesNotMatch(all(r), /\bfast-reroute\b/);
    // PE1-to-PE2 asks for node-link-protection and falls back to the NHOP bypass; PE1-to-PE3 asks for link-protection.
    assert.match(frr.check.why, /node-link-protection/);
    const te2 = jn("rsvp", {source: "ha1", destination: "ha3", unavailableSpine: "link:p1-p2"});
    assert.match(step(te2, "frr").check.why, /protection with link-protection/);
  });
  test("frr-node: node-link-protection and the NNHOP bypass", () => {
    const r = jn("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "p1"});
    assert.match(step(r, "frr").check.why, /node-link-protection/);
    assert.match(all(r), /Bypass->P1->P2 ≈/);
    assert.doesNotMatch(all(r), /\bfast-reroute\b/);
  });
  test("re-optimization names adaptive (shared explicit, make-before-break)", () => {
    const r = jn("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2", converged: true});
    assert.match(step(r, "autoroute").detail, /adaptive/);
  });
  test("the notes say fast-reroute is one-to-one detours, a different mechanism the twin does not walk", () => {
    const notes = variant("junos", "rsvp").ui.notes.join(" ");
    assert.match(notes, /fast-reroute[^.]*one-to-one/);
    assert.match(notes, /no-install-to-address/);
    assert.match(notes, /node-link-protection/);
    assert.match(notes, /adaptive/);
    const kit = variant("junos", "rsvp").useCases;
    assert.equal(kit.packs.find((u) => u.id === "rsvp-explicit").presets.find((p) => p.id === "te1").label, "A1 → A2 (PE1-to-PE2)");
  });
});
describe("Junos review fixes (JNCIE-SP)", () => {
  test("a route with no inet.3 entry is hidden at the lookup step too: never quoted as active in the routing instance", () => {
    const cases = [["l3vpn", {source: "ha1", destination: "ha3", ldp: true}], ["l3vpn", {source: "ha1", destination: "ha3"}],
      ["te", {source: "ha2", destination: "ha3"}]];
    for (const [f, flow] of cases) {
      const r = jn(f, flow), look = step(r, "lookup");
      assert.equal(look.check.cmd, "show route table CUST-A.inet.0 172.16.3.10 hidden detail", f + JSON.stringify(flow));
      assert.doesNotMatch(look.check.why, /\*\[BGP\/170\]/);
      assert.match(look.check.why, /Unusable/);
      assert.doesNotMatch(look.detail, /copied into|is in this VRF/);
      assert.match(look.detail, /hidden/);
    }
    // A route that resolves is still quoted as active.
    assert.match(step(jn("l3vpn", {source: "ha1", destination: "ha2"}), "lookup").check.why, /\*\[BGP\/170\]/);
  });
  test("PE2 down: an inet.0 summary or default would not help on Junos (inet.3 only)", () => {
    const r = jn("l3vpn", {source: "ha1", destination: "ha2", unavailableSpine: "pe2"});
    assert.match(step(r, "stop").detail, /inet\.3 only/);
    assert.doesNotMatch(step(r, "stop").detail, /black-hole/);
  });
  test("TI-LFA points at show isis backup spf results and show route … extensive", () => {
    const rp = step(jn("te", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"}), "repair").check.why;
    assert.match(rp, /show isis backup spf results/);
    const lines = uiOf(variant("junos", "te")).packs.flatMap((u) => u.verify).join("\n");
    assert.match(lines, /show isis backup spf results/);
    assert.match(lines, /show route 10\.0\.0\.4 extensive/);
    assert.match(variant("junos", "te").ui.notes.join(" "), /show isis backup spf results/);
  });
  test("vlan-ccc signals Ethernet VLAN (type 4) by default; the lab's untagged PW needs encapsulation-type ethernet", () => {
    const r = jn("l2vpn", {source: "e1", destination: "e2"});
    assert.match(step(r, "ingress").detail, /type 4/);
    assert.match(step(r, "ingress").check.why, /encapsulation-type ethernet/);
    assert.match(variant("junos", "l2vpn").ui.notes.join(" "), /Ethernet VLAN \(type 4\)/);
  });
  test("Junos text says inet-vpn and target:, and VPLS instance", () => {
    const a = jn("l3vpn", {source: "ha1", destination: "ha2"});
    assert.match(step(a, "lookup").detail, /target:65000:100/);
    const typo = jn("l3vpn", {source: "hc1", destination: "hc2"});
    assert.match(step(typo, "stop").detail, /target:65000:300/);
    const flood = jn("l2vpn", {source: "r1", destination: "r2", learned: false});
    assert.match(step(flood, "flood").detail, /flood\)\. Copies/);
    assert.match(step(flood, "flood").detail, /remote PE of the VPLS instance/);
  });
});

describe("Junos L2VPN", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets), VPLS included", () => sameAsXr("l2vpn"));
  test("every step has a Junos command, and no Junos text uses another vendor's word", () => noLeaks("l2vpn"));
  test("e1-e2: an l2circuit (virtual-circuit-id 100) over a vlan-ccc unit, control word on as the Junos default", () => {
    const r = jn("l2vpn", {source: "e1", destination: "e2"});
    const xc = step(r, "xconnect");
    assert.equal(xc.label, "l2circuit");
    assert.equal(xc.check.cmd, "show l2circuit connections neighbor 10.0.0.4 extensive");
    assert.match(xc.check.why, /Up/);
    assert.match(xc.check.why, /Incoming label: 24100, Outgoing label: 24200/);
    assert.match(xc.detail, /virtual-circuit-id 100/);
    assert.match(xc.detail, /on by default/);
    assert.equal(r.nodes.web.port, "ge-0/0/4.100 · dot1q 100");
    assert.match(step(r, "ingress").check.why, /encapsulation vlan-ccc/);
    assert.match(step(r, "pw-label").check.why, /L2CKT/);
  });
  test("f1-f2: a port-mode ethernet-ccc AC, and the MTU mismatch shows as MM, fixed with mtu or ignore-mtu-mismatch", () => {
    const r = jn("l2vpn", {source: "f1", destination: "f2"});
    assert.match(step(r, "ingress").check.why, /ethernet-ccc/);
    assert.equal(step(r, "ingress").check.cmd, "show configuration interfaces ge-0/0/5");
    const xc = step(r, "xconnect");
    assert.match(xc.check.why, /MM/);
    assert.match(xc.detail, /ignore-mtu-mismatch/);
  });
  test("a lab service without a control word names no-control-word", () => {
    const cfg = clone(C.demo);
    cfg.xconnects[0].controlWord = false;
    const r = jn("l2vpn", {source: "e1", destination: "e2"}, cfg);
    assert.match(all(r), /no-control-word/);
  });
  test("VPLS is available on Junos (LDP signalling, no reason), walks like IOS XR, with Junos commands and the default mesh group", () => {
    const kit = variant("junos", "l2vpn").useCases;
    for (const u of kit.packs) for (const p of u.presets) {
      assert.equal(kit.available(p, C.demo), true, u.id + "/" + p.id);
      assert.equal(kit.unavailableReason?.(p, C.demo), undefined, u.id + "/" + p.id);
    }
    const known = jn("l2vpn", {source: "r1", destination: "r2", learned: true});
    assert.equal(known.outcome, "deliver");
    assert.equal(step(known, "mac-lookup").check.cmd, "show vpls mac-table instance VPLS-RED");
    const flood = jn("l2vpn", {source: "r1", destination: "r2", learned: false});
    assert.equal(step(flood, "flood").check.cmd, "show vpls connections instance VPLS-RED");
    const arp = jn("l2vpn", {source: "r2", destination: "r1", broadcast: true});
    assert.match(step(arp, "split-horizon").detail, /mesh group/);
    assert.match(step(arp, "split-horizon").check.why, /default mesh group/);
    const hand = jn("l2vpn", {source: "r1", destination: "r2"});
    assert.equal(hand.outcome, "deliver");
  });
  test("the notes teach l2circuit, vlan-ccc and ethernet-ccc, the control word default, MM, and LDP VPLS", () => {
    const notes = variant("junos", "l2vpn").ui.notes.join(" ");
    for (const re of [/protocols l2circuit/, /vlan-ccc/, /ethernet-ccc/, /control word is on by default/, /\bMM\b/, /instance-type vpls/, /vpls-id/, /no-tunnel-services/, /mesh group/])
      assert.match(notes, re);
  });
});

// Beyond the presets: every pair of endpoints, with every failure and every option, in every flavor.
test("Junos walks off the presets (every endpoint pair, failure and option) match IOS XR step for step, except LDP ordered control, and never leak", () => {
  let n = 0, differ = 0;
  for (const f of FLAVORS) {
    const x = variant("iosxr", f), j = variant("junos", f), idx = x.validate(x.sample);
    const ends = x.ui.endpoints(x.sample, idx).map(([id]) => id);
    const fails = [undefined, ...(x.ui.failable?.choices(x.sample) ?? []).map(([id]) => id)];
    const opts = [{}, ...(x.ui.options ?? []).map((o) => ({[o.key]: !o.default}))];
    for (const source of ends) for (const destination of ends) {
      if (source === destination) continue;
      for (const unavailableSpine of fails) for (const o of opts) {
        if (unavailableSpine !== undefined && Object.keys(o).length) continue;
        const flow = {protocol: "TCP", dstPort: 443, source, destination, unavailableSpine, ...o};
        let ref;
        try { ref = x.trace(x.sample, idx, flow); } catch { continue; }
        const run = j.trace(j.sample, idx, flow), id = f + " " + JSON.stringify(flow);
        n++;
        for (const s of run.steps) assert.ok(s.check?.cmd && s.check.why, id + " " + s.id + " has a command");
        for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], id + ": " + t);
        if (junosDiffers(flow, ref)) {
          differ++;
          assert.equal(run.outcome, "unreachable", id);
          assert.deepEqual(run.steps.map((s) => s.id), ["ingress", "lookup", "resolve", "stop"], id);
          assert.ok(run.steps.every((s) => s.at === run.steps[0].at), id + ": the walk stops on the ingress PE");
          continue;
        }
        assert.equal(run.outcome, ref.outcome, id);
        assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at), id);
        assert.deepEqual(run.steps.map((s) => bare(s.packet)), ref.steps.map((s) => bare(s.packet)), id);
      }
    }
  }
  assert.ok(n > 500, n + " walks");
  assert.ok(differ > 0, "the sweep reaches the LDP ordered-control walk");
});
