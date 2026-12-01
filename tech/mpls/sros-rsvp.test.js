"use strict";
// MPLS RSVP-TE + FRR in Nokia SR OS: the same walks as IOS XR, the LSP in the tunnel table (no IGP shortcut needed),
// facility bypasses with fast-reroute frr-method facility, SR OS commands and no other vendor's word.
const test = require("node:test");
const {describe} = test;
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
const C = require("./config.js");
const {runsOf, uiOf, uiTexts, runTexts, bare, orderedDiffers} = require("./dialect-helpers.js");

const variant = (dialect, flavor) => PacketWalk.tech("mpls", dialect, flavor);
const index = C.validate(C.demo);
const clone = (cfg) => JSON.parse(JSON.stringify(cfg));

// Words that only IOS XR, Arista EOS, Juniper Junos, NX-OS or SR Linux use, and the markers a missing text leaves.
// vrf-target, vrf-import, vrf-export, route-distinguisher and "VRF" are SR OS words too.
const FORBIDDEN_SROS = [
  // IOS XR
  /show mpls forwarding/, /show cef/, /show bgp vpnv4/, /show route vrf/, /show l2vpn/, /l2vpn xconnect/, /show isis fast-reroute/,
  /show segment-routing/, /show mpls traffic-eng/, /show running-config/, /IOS XR/, /IOS XE/, /\bIOS\b/, /GigabitEthernet/, /\bGi\d/, /TenGigE/, /HundredGigE/,
  /Bundle-Ether/, /tunnel-te/, /path-option/, /Exp-Null-v4/, /ImplNull|ImpNull/, /Unlabelled|No Label/, /sr-prefer/, /autoroute announce/, /\bAutoroute\b/,
  /bridge group/i, /\bpw-id\b/, /Loopback0/, /vrf forwarding/,
  // Arista EOS
  /\bEOS\b/, /Arista/, /show mpls lfib/, /show patch panel/, /show bgp vpn-ipv4/, /show ip route/, /\bEthernet\d/, /Port-Channel/, /tunnel-RIB/, /\bTE\d+\b/,
  /show traffic-engineering/, /show isis segment-routing/, /show isis ti-lfa/,
  // Juniper Junos
  /\bJunos\b/, /Juniper/, /inet\.3/, /inet\.0/, /bgp\.l3vpn\.0/, /mpls\.0/, /inetcolor/, /\blo0\b/, /\b(?:ge|xe|et)-\d/, /\bae\d/, /routing.instance/i,
  /show route table/, /show ldp database/, /show l2circuit/, /\bl2circuit\b/, /show vpls/, /show mpls lsp/, /show spring-traffic-engineering/, /L-ISIS/,
  /post-convergence-lfa/, /no-install-to-address/, /node-link-protection/, /vlan-ccc|ethernet-ccc/, /Unusable/,
  // generic
  /VPNv4/, /\bRTs? \d/, /bridge domain/i, /\bxconnect\b/i, /pseudowire class/, /NX-OS/, /SR Linux/, /network-instance/, /\[sros\?\]/, /\[junos\?\]/, /undefined/];
const leaks = (text) => FORBIDDEN_SROS.filter((re) => re.test(text)).map(String);

const sameAsXr = (flavor) => {
  const xrRuns = new Map(runsOf(variant("iosxr", flavor), false));
  const kit = variant("sros", flavor).useCases, runs = runsOf(variant("sros", flavor), true);
  assert.ok(runs.length > 0, flavor);
  for (const [id, run] of runs) {
    const ref = xrRuns.get(id);
    assert.ok(ref, id);
    const p = kit.packs.flatMap((u) => u.presets).find((x) => id.endsWith("/" + x.id));
    if (orderedDiffers(kit.resolveFlow(p, C.demo), ref)) continue;
    assert.equal(run.outcome, ref.outcome, id);
    assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at), id);
    assert.deepEqual(bare(run.packet), bare(ref.packet), id);
    assert.deepEqual(run.steps.map((s) => bare(s.packet)), ref.steps.map((s) => bare(s.packet)), id);
  }
};
const noLeaks = (flavor) => {
  for (const [id, run] of runsOf(variant("sros", flavor), false)) {
    for (const s of run.steps) assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
    for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], id + ": " + t);
  }
  for (const t of uiTexts(uiOf(variant("sros", flavor)))) {
    assert.deepEqual(leaks(t), [], flavor + ": " + t);
    assert.doesNotMatch(t, /\{[a-zA-Z]+\.[\w.-]+\}/, flavor + ": an unresolved placeholder in " + t);
  }
};
const sr = (flavor, flow, cfg = C.demo) => variant("sros", flavor).trace(cfg, cfg === C.demo ? index : C.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const xr = (flavor, flow, cfg = C.demo) => variant("iosxr", flavor).trace(cfg, cfg === C.demo ? index : C.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const all = (run) => runTexts(run).join("\n");

describe("SR OS RSVP-TE + FRR", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets)", () => sameAsXr("rsvp"));
  test("every step has an SR OS command, and no SR OS text uses another vendor's word", () => noLeaks("rsvp"));
  test("te1: the RSVP LSP is in the tunnel table at preference 7, and the VPRN resolves over it with no IGP shortcut", () => {
    const r = sr("rsvp", {source: "ha1", destination: "ha2"}), auto = step(r, "autoroute");
    assert.equal(auto.label, "tunnel table");
    assert.equal(auto.check.cmd, "show router tunnel-table 10.0.0.4/32");
    assert.match(auto.check.why, /rsvp/);
    assert.match(auto.check.why, /Pref 7/);
    assert.match(auto.check.why, /resolution-filter .*rsvp true/);
    assert.doesNotMatch(auto.check.why, /autoroute|igp-shortcut is needed/);
    assert.equal(r.nodes.web.port, "1/1/c1/1 · vprn CUST-A");
    assert.equal(step(r, "ingress").check.cmd, "show service id 100 base");
    assert.equal(step(r, "swap-1").check.cmd, "show router rsvp session detail");
    assert.match(step(r, "swap-1").check.why, /PE1-to-PE2/);
    assert.equal(step(r, "deliver").check.cmd, "show router 100 arp");
    assert.equal(r.tunnel, "PE1-to-PE2 · LSP 1");
    for (const t of runTexts(r)) assert.doesNotMatch(t, /tunnel-te|\bTE1\b|Autoroute|no-install-to-address/, t);
  });
  test("autoroute: false reads as rsvp left out of the VPRN's resolution filter, and walks like IOS XR", () => {
    const cfg = clone(C.demo);
    cfg.tunnels[0].autoroute = false;
    const flow = {source: "ha1", destination: "ha2"}, s = sr("rsvp", flow, cfg), x = xr("rsvp", flow, cfg);
    assert.equal(s.outcome, x.outcome);
    assert.deepEqual(s.steps.map((st) => st.id + "@" + st.at), x.steps.map((st) => st.id + "@" + st.at));
    assert.match(step(s, "resolve").detail, /rsvp/);
    assert.match(step(s, "resolve").detail, /resolution-filter/);
    for (const t of runTexts(s)) assert.deepEqual(leaks(t), [], t);
  });
  test("frr-link and frr-node: facility bypass, node-protect per LSP, the dynamic bypass names", () => {
    const te2 = sr("rsvp", {source: "ha1", destination: "ha3", unavailableSpine: "link:p1-p2"}), f2 = step(te2, "frr");
    assert.equal(f2.check.cmd, "show router mpls bypass-tunnel detail");
    assert.match(f2.check.why, /frr-method facility/);
    assert.match(f2.check.why, /node-protect false/);
    assert.match(all(te2), /bypass-link10\.0\.0\.3 ≈/);
    const te1 = sr("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"});
    assert.match(step(te1, "frr").check.why, /node-protect true/);
    const node = sr("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "p1"}), fn = step(node, "frr");
    assert.equal(fn.check.cmd, "show router mpls bypass-tunnel detail");
    assert.match(fn.check.why, /frr-method facility/);
    assert.match(fn.check.why, /node-protect true/);
    assert.match(all(node), /bypass-node10\.0\.0\.2 ≈/);
    const lost = sr("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "p2"});
    assert.equal(step(lost, "stop").check.cmd, "show router mpls bypass-tunnel detail");
  });
  test("re-optimization names adaptive (make-before-break) ≈", () => {
    const r = sr("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2", converged: true});
    assert.match(step(r, "autoroute").detail, /adaptive[^.]*≈/);
  });
  test("SR OS RSVP notes and use cases", () => {
    const ui = uiOf(variant("sros", "rsvp")), notes = ui.notes.join(" ");
    for (const re of [/mpls lsp "PE1-to-PE2" type p2p-rsvp/, /frr-method facility/, /node-protect/, /one-to-one/, /tunnel table/, /resolution-filter/, /igp-shortcut/, /adaptive/])
      assert.match(notes, re);
    const lines = ui.packs.flatMap((u) => u.verify);
    assert.ok(lines.some((l) => l.startsWith('show router mpls lsp "PE1-to-PE2" path detail')));
    assert.ok(lines.some((l) => l.startsWith("show router rsvp session detail")));
    assert.ok(lines.some((l) => l.startsWith("show router mpls bypass-tunnel detail")));
    assert.ok(lines.some((l) => l.startsWith("show router tunnel-table 10.0.0.4/32")));
    assert.equal(ui.packs.find((u) => u.id === "rsvp-explicit").presets.find(([id]) => id === "te1")[1], "A1 → A2 (PE1-to-PE2)");
  });
});
