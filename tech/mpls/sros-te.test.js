"use strict";
// MPLS SR-TE + TI-LFA in Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): the same walks as IOS XR, with static SR policies
// in the tunnel table (owner sr-policy), auto-bind-tunnel resolution, and TI-LFA backups in the fp-tunnel-table.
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
// (the same list as sros.test.js).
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
const step = (run, id) => run.steps.find((s) => s.id === id);
const all = (run) => runTexts(run).join("\n");

describe("SR OS SR-TE + TI-LFA", () => {
  test("every available preset walks like IOS XR (outcome, steps, packets)", () => sameAsXr("te"));
  test("every step has an SR OS command, and no SR OS text uses another vendor's word", () => noLeaks("te"));
  test("voice: the colored route resolves to static SR policy AVOID-P1, owner sr-policy in the tunnel table", () => {
    const run = sr("te", {source: "hb1", destination: "hb2v"});
    assert.equal(run.nodes.web.port, "1/1/c2/1 · vprn CUST-B");
    const steer = step(run, "steer");
    assert.equal(steer.check.cmd, "show router segment-routing sr-policies static color 100 end-point 10.0.0.4");
    assert.equal(steer.check.on, "PE1");
    assert.match(steer.check.why, /static-policy "AVOID-P1" color 100 endpoint 10\.0\.0\.4/);
    assert.match(steer.check.why, /owner sr-policy/);
    assert.match(steer.check.why, /resolution-filter .*sr-policy true/);
    assert.match(steer.check.why, /reserved label block/);
    assert.equal(step(run, "ingress").check.cmd, "show service id 200 base");
    assert.match(step(run, "ingress").check.why, /sap 1\/1\/c2\/1/);
    assert.match(step(run, "ingress").check.why, /interface "to-ce-b1"/);
    assert.match(step(run, "lookup").check.cmd, /^show router bgp routes vpn-ipv4 172\.16\.20\.0\/24/);
    assert.match(step(run, "lookup").check.why, /color:00:100/);
    assert.match(step(run, "impose").check.cmd, /^show router fp-tunnel-table 1/);
    assert.equal(step(run, "deliver").check.cmd, "show router 200 arp");
    assert.match(variant("sros", "te").ui.notes.join(" "), /p2p-sr-te/);
    assert.doesNotMatch(all(run), /routing instance|inet\.3/);
  });
  test("te-adj: P3 pops its own adjacency SID and sends on the link to PE3", () => {
    const run = sr("te", {source: "ha1", destination: "ha3"});
    assert.equal(step(run, "steer").check.cmd, "show router segment-routing sr-policies static color 200 end-point 10.0.0.5");
    const pop = run.steps.find((s) => s.at === "p3");
    assert.equal(pop.check.cmd, "show router isis adjacency detail");
    assert.match(pop.check.why, /adjacency SID/i);
    assert.match(pop.check.why, /PE3/);
    assert.equal(step(run, "pop-1").check.cmd, "show router isis prefix-sids");
  });
  test("tilfa-link: P1's backup NHLFE from the fp-tunnel-table, with the repair stack", () => {
    const run = sr("te", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"}), rep = step(run, "repair");
    assert.equal(rep.check.cmd, "show router fp-tunnel-table 1 10.0.0.4/32");
    assert.equal(rep.check.on, "P1");
    assert.match(rep.check.why, /backup/i);
    assert.match(rep.check.why, /loopfree-alternate ti-lfa/);
    assert.match(rep.check.why, /max-sr-frr-labels/);
    assert.match(rep.check.why, /repair stack \[\d+ 16004\]/);
    assert.doesNotMatch(rep.check.why, /load-balance|post-convergence|node-protection/);
  });
  test("tilfa-node names node-protection; converged presets point at lfa-coverage", () => {
    const node = step(sr("te", {source: "ha1", destination: "ha2", unavailableSpine: "p1"}), "repair");
    assert.match(node.check.why, /loopfree-alternate ti-lfa node-protection/);
    for (const u of ["link:p1-p2", "p1"]) {
      const res = step(sr("te", {source: "ha1", destination: "ha2", unavailableSpine: u, converged: true}), "resolve");
      assert.equal(res.check.cmd, "show router tunnel-table 10.0.0.4/32");
      assert.match(res.check.why, /show router isis lfa-coverage/);
    }
  });
  test("no color and no prefix-SID: no sr-isis tunnel, the VPN-IPv4 route stays unresolved", () => {
    const cfg = clone(C.demo);
    delete cfg.sites.find((s) => s.id === "a3").color;
    const run = sr("te", {source: "ha1", destination: "ha3"}, cfg);
    assert.equal(run.outcome, "unreachable");
    assert.equal(step(run, "resolve").check.cmd, "show router tunnel-table 10.0.0.5/32");
    assert.match(step(run, "stop").detail, /tunnel table/);
  });
  test("SR OS SR-TE verify lines name SR OS commands", () => {
    const ui = uiOf(variant("sros", "te"));
    for (const u of ui.packs) assert.ok(u.verify.length && u.verify.every((v) => /^show (router|service)|^admin show/.test(v)), u.id);
    assert.ok(ui.packs.find((u) => u.id === "tilfa-link").verify.some((v) => /fp-tunnel-table/.test(v)));
  });
});
