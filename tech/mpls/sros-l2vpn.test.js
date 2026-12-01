"use strict";
// MPLS L2VPN in Nokia SR OS: an Epipe with a SAP and a spoke-SDP (VPWS), a VPLS with mesh-SDPs, the same walk as IOS XR,
// SR OS words and one SR OS show command per step, no other vendor's word.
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

// Words that only IOS XR, Arista EOS, Juniper Junos, NX-OS or SR Linux use, and the markers a missing text leaves
// (the list of sros.test.js).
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

describe("SR OS L2VPN", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets), VPLS included", () => sameAsXr("l2vpn"));
  test("every step has an SR OS command, and no SR OS text uses another vendor's word", () => noLeaks("l2vpn"));
  test("e1-e2: Epipe 1100 binds SAP 1/1/c4/1:100 to spoke-sdp 4:100 over SDP 4 (sr-isis)", () => {
    const r = sr("l2vpn", {source: "e1", destination: "e2"});
    const xc = step(r, "xconnect");
    assert.equal(xc.label, "Epipe");
    assert.equal(step(r, "ingress").check.cmd, "show service id 1100 base");
    assert.match(step(r, "ingress").check.why, /sap 1\/1\/c4\/1:100/);
    assert.match(step(r, "ingress").check.why, /spoke-sdp 4:100/);
    assert.match(r.pwText, /^10\.0\.0\.4 spoke-sdp 4:100/);
    assert.equal(r.nodes.web.port, "1/1/c4/1:100 · dot1q 100");
    assert.equal(xc.check.cmd, "show service id 1100 sdp 4:100 detail");
    assert.match(xc.check.why, /show service sdp 4 detail/);
    assert.match(xc.check.why, /delivery-type mpls/);
    assert.match(xc.check.why, /sr-isis/);
    assert.match(xc.detail, /service-id 1100/);
    assert.equal(step(r, "pw-label").check.cmd, "show router ldp bindings active fec-type services");
    assert.equal(step(r, "impose").check.cmd, "show router tunnel-table 10.0.0.4/32");
    assert.equal(r.outcome, "deliver");
  });
  test("control word: off by default on SR OS, the lab's true reads as control-word configured", () => {
    const on = sr("l2vpn", {source: "e1", destination: "e2"});
    assert.match(step(on, "xconnect").detail, /control-word/);
    assert.match(step(on, "xconnect").detail, /SR OS default is no control word/);
    const cfg = clone(C.demo);
    cfg.xconnects[0].controlWord = false;
    const off = sr("l2vpn", {source: "e1", destination: "e2"}, cfg);
    assert.match(step(off, "impose").detail, /the SR OS default/);
  });
  test("mtu preset: the spoke-SDP stays down (service-mtu), steps equal IOS XR", () => {
    const r = sr("l2vpn", {source: "f1", destination: "f2"}), ref = xr("l2vpn", {source: "f1", destination: "f2"});
    assert.equal(r.outcome, "unreachable");
    assert.deepEqual(r.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at));
    assert.match(step(r, "xconnect").detail, /service-mtu/);
    assert.match(step(r, "xconnect").check.why, /ServiceMTUMismatch ≈/);
    assert.match(step(r, "stop").check.why, /service-mtu/);
    assert.match(step(r, "ingress").check.why, /sap 1\/1\/c5\/1 /);
  });
  test("every VPLS preset is available on SR OS and equal to IOS XR: mesh-SDPs, one split-horizon group", () => {
    const kit = variant("sros", "l2vpn").useCases;
    for (const u of kit.packs) for (const p of u.presets) {
      assert.equal(kit.available(p, C.demo), true, u.id + "/" + p.id);
      assert.equal(kit.unavailableReason?.(p, C.demo), undefined, u.id + "/" + p.id);
    }
    const known = sr("l2vpn", {source: "r1", destination: "r2", learned: true});
    assert.equal(known.outcome, "deliver");
    assert.equal(step(known, "mac-lookup").check.cmd, "show service id 1300 fdb detail");
    assert.match(step(known, "mac-lookup").check.why, /00:50:56:00:03:02/);
    assert.match(step(known, "mac-lookup").check.why, /sdp 4:300/);
    const flood = sr("l2vpn", {source: "r1", destination: "r2", learned: false});
    assert.equal(step(flood, "flood").check.cmd, "show service id 1300 sdp");
    assert.match(step(flood, "flood").check.why, /4:300/);
    assert.match(step(flood, "flood").check.why, /5:300/);
    const arp = sr("l2vpn", {source: "r2", destination: "r1", broadcast: true});
    assert.match(step(arp, "split-horizon").detail, /mesh-SDPs/);
    assert.match(step(arp, "split-horizon").check.why, /mesh-sdp/);
    assert.match(step(arp, "split-horizon").check.why, /one split-horizon group/);
    for (const r of [known, flood, arp]) assert.doesNotMatch(all(r), /bridge group|BG-RED/);
    const hand = sr("l2vpn", {source: "r1", destination: "r2"});
    assert.equal(hand.outcome, "deliver");
  });
  test("the notes teach Epipe, spoke-SDP and SDP, the control word default, service-mtu, VPLS mesh-SDPs and split horizon", () => {
    const notes = variant("sros", "l2vpn").ui.notes.join(" ");
    for (const re of [/Epipe/, /spoke-sdp/, /delivery-type mpls/, /control word is off by default/, /service-mtu/, /mesh-sdp/, /split-horizon group/, /≈/])
      assert.match(notes, re);
    assert.doesNotMatch(notes, /bridge group|BG-RED/);
  });
});
