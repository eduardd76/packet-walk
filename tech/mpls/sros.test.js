"use strict";
// MPLS in Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): the same lab, presets and steps as IOS XR, SR OS words and one
// SR OS show command per step, no IOS XR, EOS, Junos, NX-OS or SR Linux word, and the one place SR OS behaves
// differently on purpose (shared with Junos): LDP ordered control, so a hole in LDP leaves PE1 with no LDP tunnel.
const test = require("node:test");
const {describe} = test;
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
const C = require("./config.js");
const D = require("./dialects.js");
const {runsOf, uiOf, uiTexts, runTexts, bare, orderedDiffers} = require("./dialect-helpers.js");

const FLAVORS = PacketWalk.flavors("mpls").map(([f]) => f);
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

describe("SR OS plumbing", () => {
  test("the MPLS pack offers IOS XR, EOS, Junos and SR OS (vendor Nokia), and every flavor in SR OS", () => {
    assert.deepEqual(PacketWalk.dialects("mpls").map(([d]) => d), ["iosxr", "eos", "junos", "sros"]);
    assert.deepEqual(PacketWalk.dialects("mpls").find(([d]) => d === "sros"), ["sros", "Nokia SR OS", "Nokia"]);
    assert.deepEqual(PacketWalk.vendorsOf("mpls"), ["Cisco", "Arista", "Juniper", "Nokia"]);
    assert.ok(PacketWalk.techsFor("Nokia").map((t) => t.id).includes("mpls"));
    assert.equal(PacketWalk.dialectFor("mpls", "Nokia"), "sros");
    assert.equal(PacketWalk.vendorOfDialect("sros"), "Nokia");
    assert.equal(PacketWalk.vendorOfDialect("nokia"), "Nokia");
    for (const f of FLAVORS) {
      const t = variant("sros", f);
      assert.equal(t.dialect, "sros");
      assert.equal(t.flavor, f);
      assert.equal(t.sample, variant("iosxr", f).sample);
      assert.deepEqual(t.flavors, variant("iosxr", f).flavors);
    }
  });
  test("picker: every dialect picks its own text; a missing SR OS text is a marker", () => {
    assert.equal(D.picker("sros")("x", "e", "j", "s"), "s");
    assert.equal(D.picker("sros")("x", "e", "j"), "[sros?]");
    assert.equal(D.picker("junos")("x", "e", "j", "s"), "j");
    assert.equal(D.picker("eos")("x", "e", "j", "s"), "e");
    assert.equal(D.picker("iosxr")("x", "e", "j", "s"), "x");
    assert.equal(D.picker("junos")("x", "e"), "[junos?]");
  });
  test("SR OS port and SAP names", () => {
    const ports = [["Gi0/0/0/1", "1/1/c1/1"], ["GigabitEthernet0/0/1/2", "1/2/c2/1"], ["TenGigE0/0/0/7", "1/1/c7/1"], ["HundredGigE0/0/0/1", "1/1/c1/1"],
      ["Ethernet3", "1/1/c3/1"], ["Ethernet1/2", "1/2/c2/1"], ["ge-0/0/3", "1/1/c3/1"], ["Bundle-Ether10", "lag-10"], ["Port-Channel10", "lag-10"], ["ae10", "lag-10"],
      ["Gi0/0/0/0", "Gi0/0/0/0"], ["irb.100", "irb.100"], ["1/2/c3/1", "1/2/c3/1"], ["lag-5", "lag-5"]];
    for (const [a, b] of ports) assert.equal(D.srosPort(a), b, a);
    const saps = [["Gi0/0/0/4.100", "1/1/c4/1:100"], ["Bundle-Ether10.20", "lag-10:20"], ["ge-0/0/4.100", "1/1/c4/1:100"], ["xe-0/0/3.0", "1/1/c3/1"], ["Gi0/0/0/5", "1/1/c5/1"], ["1/1/c4/1:100", "1/1/c4/1:100"], ["lag-10:20", "lag-10:20"]];
    for (const [a, b] of saps) assert.equal(D.srosSap(a), b, a);
    assert.equal(D.srosText("on Gi0/0/0/1 and Gi0/0/0/4.100"), "on 1/1/c1/1 and 1/1/c4/1:100");
  });
  test("SR OS service and SDP IDs on the sample", () => {
    assert.deepEqual(["a-pe1", "b-pe1", "c-pe1"].map((v) => D.srosServiceId(C.demo, "vprn", v)), [100, 200, 300]);
    assert.equal(D.srosServiceId(C.demo, "epipe", "xc100"), 1100);
    assert.equal(D.srosServiceId(C.demo, "epipe", "xc200"), 1200);
    assert.equal(D.srosServiceId(C.demo, "vpls", "red"), 1300);
    assert.equal(D.srosSdpId(C.demo, "pe1", "pe2"), 4);
    assert.equal(D.srosSdpId(C.demo, "pe1", "pe3"), 5);
    assert.equal(D.srosSdpId(C.demo, "pe2", "pe1"), 1);
    const cfg = clone(C.demo);
    cfg.routers.find((r) => r.id === "pe3").loopback = "10.0.1.4";
    assert.deepEqual([D.srosSdpId(cfg, "pe1", "pe2"), D.srosSdpId(cfg, "pe1", "pe3")], [4, 1]);
  });
  test("srosConfig renames the lab, labFor validates once", () => {
    const m = D.srosConfig(C.demo);
    assert.equal(m.sites[0].interface, "1/1/c1/1");
    assert.equal(m.xconnects[0].a.interface, "1/1/c4/1:100");
    assert.equal(m.xconnects[1].a.interface, "1/1/c5/1");
    assert.equal(m.bridgeDomains[0].acs[0].interface, "1/1/c6/1:300");
    assert.deepEqual(m.tunnels.map((t) => t.name), ["PE1-to-PE2", "PE1-to-PE3"]);
    assert.equal(C.demo.sites[0].interface, "Gi0/0/0/1", "the lab itself is untouched");
    const lab = D.labFor("sros", C.demo, index);
    assert.equal(lab.cfg.sites[0].interface, "1/1/c1/1");
    assert.equal(D.labFor("sros", C.demo, index), lab, "validated once per lab");
    assert.notEqual(D.labFor("junos", C.demo, index).cfg, lab.cfg);
    const zero = clone(C.demo);
    zero.sites.find((s) => s.id === "a1").interface = "Gi0/0/0/0";
    const kept = D.labFor("sros", zero, C.validate(zero));
    assert.equal(kept.cfg, zero, "port 0 has no SR OS connector: the lab keeps its names");
    assert.equal(kept.cfg.sites[1].interface, "Gi0/0/0/1");
  });
  test("orderedLdp: Junos and SR OS", () => {
    assert.deepEqual(["junos", "sros", "iosxr", "eos", undefined].map(D.orderedLdp), [true, true, false, false, false]);
    assert.equal(D.lspName, D.junosLsp);
  });
});

describe("SR OS L3VPN + SR", () => {
  test("every available preset walks like IOS XR except the LDP ordered-control walk", () => sameAsXr("l3vpn"));
  test("every step has an SR OS command, and no SR OS text uses another vendor's word", () => noLeaks("l3vpn"));
  test("A1 → A2: VPRN 100, auto-bind-tunnel over SR-ISIS, two labels", () => {
    const run = sr("l3vpn", {source: "ha1", destination: "ha2"});
    assert.equal(run.outcome, "deliver");
    assert.equal(run.nodes.web.port, "1/1/c1/1 · vprn CUST-A");
    const ing = step(run, "ingress").check;
    assert.equal(ing.cmd, "show service id 100 base");
    assert.match(ing.why, /sap 1\/1\/c1\/1/);
    assert.match(ing.why, /interface "to-ce-a1"/);
    const look = step(run, "lookup").check;
    assert.equal(look.cmd, "show router 100 route-table 172.16.2.0/24 extensive");
    assert.match(look.why, /10\.0\.0\.4 \(tunneled:SR-ISIS\)/);
    const res = step(run, "resolve").check;
    assert.equal(res.cmd, "show router tunnel-table 10.0.0.4/32");
    for (const re of [/isis \(0\)/, /Pref 11/, /auto-bind-tunnel resolution filter/, /resolution-filter sr-isis/, /never the route table/]) assert.match(res.why, re);
    const imp = step(run, "impose").check;
    assert.equal(imp.cmd, "show router fp-tunnel-table 1 10.0.0.4/32");
    assert.match(imp.why, /show router bgp routes vpn-ipv4/);
    const swap = step(run, "swap-1").check;
    assert.equal(swap.cmd, "show router isis prefix-sids");
    assert.match(swap.why, /ipv4-node-sid index 4/);
    assert.match(swap.why, /sr-labels start 16000/);
    const vpn = step(run, "vpn-label").check;
    assert.match(vpn.why, /label-mode next-hop/);
    assert.match(vpn.why, /SR OS's default is label-mode vrf/);
    assert.equal(step(run, "deliver").check.cmd, "show router 100 arp");
    assert.doesNotMatch(all(run), /Unlabelled|inet\.3|routing instance/);
  });
  test("B1 → B2: per-VRF label is the SR OS default", () => {
    const run = sr("l3vpn", {source: "hb1", destination: "hb2"});
    assert.match(step(run, "vpn-label").check.why, /label-mode vrf \(the SR OS default\)/);
    assert.equal(step(run, "egress-lookup").check.cmd, "show router 200 route-table 172.16.2.10");
  });
  test("A1 → A2 over LDP: LDP 9 beats SR-ISIS 11", () => {
    const run = sr("l3vpn", {source: "ha1", destination: "ha2", ldp: true});
    const res = step(run, "resolve");
    assert.equal(res.check.cmd, "show router tunnel-table 10.0.0.4/32");
    assert.match(res.check.why, /ldp/);
    assert.match(res.check.why, /Pref 9/);
    assert.equal(step(run, "swap-1").check.cmd, "show router ldp bindings active prefixes prefix 10.0.0.4/32");
    assert.match(res.detail, /LDP originates only the system address by default/);
  });
  test("ldp-broken: ordered control stops the walk at PE1", () => {
    const run = sr("l3vpn", {source: "ha1", destination: "ha3", ldp: true});
    assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ["ingress@pe1", "lookup@pe1", "resolve@pe1", "stop@pe1"]);
    assert.equal(run.outcome, "unreachable");
    const why = step(run, "resolve").check.why;
    assert.match(why, /ordered control/);
    assert.match(why, /no LDP tunnel to 10\.0\.0\.5/);
    assert.ok(xr("l3vpn", {source: "ha1", destination: "ha3", ldp: true}).steps.some((s) => s.id === "unlabelled"), "IOS XR still walks to the Unlabelled hop");
  });
  test("no-sid and pe2-down: the VPN route is unresolved", () => {
    const noSid = step(sr("l3vpn", {source: "ha1", destination: "ha3"}), "stop").check;
    assert.equal(noSid.cmd, "show router bgp routes vpn-ipv4 172.16.3.0/24 hunt");
    assert.match(noSid.why, /no tunnel/);
    const down = step(sr("l3vpn", {source: "ha1", destination: "ha2", unavailableSpine: "pe2"}), "stop").check;
    assert.equal(down.cmd, "show router bgp routes vpn-ipv4 172.16.2.0/24 hunt");
    assert.match(down.why, /next hop unreachable/);
  });
  test("rt typo: no VPRN imports target:65000:300", () => {
    const run = sr("l3vpn", {source: "hc1", destination: "hc2"}), why = step(run, "stop").check.why;
    assert.match(why, /vrf-target|vrf-import/);
    assert.match(why, /mp-bgp-keep/);
    assert.match(all(run), /target:65000:300/);
  });
  test("PHP and explicit-null words", () => {
    const php = step(sr("l3vpn", {source: "ha1", destination: "ha2"}), "penultimate").check.why;
    assert.match(php, /implicit-null-label/);
    const exp = step(sr("l3vpn", {source: "ha1", destination: "ha2", explicitNull: true}), "penultimate");
    assert.match(exp.check.why, /swaps to 0|swap to 0|label 0/);
    assert.match(exp.check.why, /real label/);
    assert.match(exp.check.why, /UHP/);
  });
  test("SR OS L3VPN notes and use cases", () => {
    const tech = variant("sros", "l3vpn"), notes = tech.ui.notes.join(" ");
    for (const re of [/auto-bind-tunnel/, /tunnel-table-pref/, /label-mode vrf/, /ordered control/, /mpls-labels sr-labels start 16000 end 23999/, /ttl-propagate vprn-local/]) assert.match(notes, re);
    const kit = tech.useCases;
    for (const u of kit.packs) {
      assert.ok(u.verify.length > 0, u.id);
      for (const v of u.verify) {
        const line = kit.resolve(v, C.demo);
        assert.doesNotMatch(line, /\{[a-zA-Z]+\.[\w.-]+\}/, line);
        assert.match(line, /^show (router|service)/, line);
      }
    }
  });
});
describe("SR OS everywhere", () => {
  // Beyond the presets: every pair of endpoints, with every failure and every option, in every flavor.
  test("SR OS walks off the presets (every endpoint pair, failure and option) match IOS XR step for step and never leak", () => {
    let n = 0;
    for (const f of FLAVORS) {
      const ref = variant("iosxr", f), tech = variant("sros", f), idx = ref.validate(ref.sample);
      const ends = ref.ui.endpoints(ref.sample, idx).map(([id]) => id);
      const fails = [undefined, ...(ref.ui.failable?.choices(ref.sample) ?? []).map(([id]) => id)];
      const opts = [{}, ...(ref.ui.options ?? []).map((o) => ({[o.key]: !o.default}))];
      for (const source of ends) for (const destination of ends) {
        if (source === destination) continue;
        for (const unavailableSpine of fails) for (const o of opts) {
          if (unavailableSpine !== undefined && Object.keys(o).length) continue;
          const flow = {protocol: "TCP", dstPort: 443, source, destination, unavailableSpine, ...o};
          let x;
          try { x = ref.trace(ref.sample, idx, flow); } catch { continue; }
          const run = tech.trace(tech.sample, idx, flow), id = f + " " + JSON.stringify(flow);
          n++;
          for (const s of run.steps) assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
          for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], id + ": " + t);
          if (orderedDiffers(flow, x)) continue;
          assert.equal(run.outcome, x.outcome, id);
          assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), x.steps.map((s) => s.id + "@" + s.at), id);
        }
      }
    }
    assert.ok(n > 500, n + " walks");
  });
  test("SR OS use cases, notes, options and labels never use another vendor's word, and no preset is unavailable", () => {
    for (const f of FLAVORS) {
      const tech = variant("sros", f), kit = tech.useCases;
      for (const t of uiTexts(uiOf(tech))) {
        assert.deepEqual(leaks(t), [], f + ": " + t);
        assert.doesNotMatch(t, /\{[a-zA-Z]+\.[\w.-]+\}/, f + ": an unresolved placeholder in " + t);
      }
      for (const u of kit.packs) for (const p of u.presets) assert.equal(kit.unavailableReason?.(p, C.demo), undefined, f + "/" + u.id + "/" + p.id);
    }
  });
});
