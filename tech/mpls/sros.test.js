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

// The one listed exception to packet parity: SR OS shows the dynamic, illustrative labels (VPN, LDP, RSVP, service,
// adjacency and binding SIDs) the SR OS way, downward from 524287 (D.srosLabels); SR labels are the same.
const xrBare = (stack) => bare(stack.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, D.srosLabels(v)])})));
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
    assert.deepEqual(bare(run.packet), xrBare(ref.packet), id);
    assert.deepEqual(run.steps.map((s) => bare(s.packet)), ref.steps.map((s) => xrBare(s.packet)), id);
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
  test("tilfa-link: P1's alternative next hop from the route table, with the repair stack", () => {
    const run = sr("te", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"}), rep = step(run, "repair");
    assert.equal(rep.check.cmd, "show router route-table 10.0.0.4/32 alternative");
    assert.equal(rep.check.on, "P1");
    assert.match(rep.check.why, /backup/i);
    assert.match(rep.check.why, /loopfree-alternate ti-lfa/);
    assert.match(rep.check.why, /max-sr-frr-labels/);
    assert.match(rep.check.why, /repair stack \[5\d{5} 16004\]/);
    assert.doesNotMatch(rep.check.why, /load-balance|post-convergence|node-protection/);
  });
  test("tilfa-node names node-protect; converged presets point at lfa-coverage", () => {
    const node = step(sr("te", {source: "ha1", destination: "ha2", unavailableSpine: "p1"}), "repair");
    assert.match(node.check.why, /loopfree-alternate ti-lfa node-protect\b/);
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
    assert.equal(step(r, "pw-label").check.cmd, "show service id 1100 sdp 1:100 detail");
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

describe("SR OS dynamic labels", () => {
  test("dynamic labels count down from 524287 (VPN, LDP, RSVP, service, adjacency and binding SIDs); SR labels stay", () => {
    assert.equal(D.srosLabels("VPN label 24006, SR 16004, 10.0.24.1"), "VPN label 524281, SR 16004, 10.0.24.1");
    const a = sr("l3vpn", {source: "ha1", destination: "ha2"});
    assert.deepEqual(step(a, "impose").packet.filter((l) => l.id === "lsp" || l.id === "vpn").map((l) => l.fields[0][1]), ["16004", "524281"]);
    for (const f of FLAVORS) for (const [id, run] of runsOf(variant("sros", f), false)) {
      for (const t of runTexts(run)) assert.doesNotMatch(t, /(?<![\d.:/])24\d{3}(?!\d)/, id + ": " + t);
      for (const s of run.steps) for (const l of s.packet) for (const [, v] of l.fields) assert.doesNotMatch(v, /^24\d{3}$/, id + " x-ray");
    }
  });
  test("one tunnel-table row in every flavor, and titles in SR OS terms", () => {
    const row = /^10\.0\.0\.4\/32 {2}Owner \S+(?: \(0\))? {2}Encap MPLS {2}TunnelId 524292 ≈ {2}Pref \d+ {2}Nexthop P1 {2}Metric \d+/;
    assert.match(step(sr("l3vpn", {source: "ha1", destination: "ha2"}), "resolve").check.why, row);
    assert.match(step(sr("te", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"}), "resolve").check.why, row);
    assert.match(step(sr("rsvp", {source: "ha1", destination: "ha2"}), "autoroute").check.why, row);
    assert.match(step(sr("l2vpn", {source: "e1", destination: "e2"}), "impose").check.why, row);
    assert.equal(step(sr("l3vpn", {source: "ha1", destination: "ha2"}), "ingress").title, "Put the packet in VPRN CUST-A");
    const e = sr("l2vpn", {source: "e1", destination: "e2"});
    assert.equal(step(e, "ingress").label, "SAP");
    assert.doesNotMatch([...e.steps.flatMap((s) => [s.label, s.title])].join(" "), /\bPW\b|\bAC\b/);
  });
});

// The blocks an idle router shows before the packet reaches it use SR OS words too (SAP, service label, VPRN lookup).
test("SR OS: the standby blocks on every router are in SR OS terms in every flavor", () => {
  const seen = new Set();
  for (const f of FLAVORS) for (const [id, run] of runsOf(variant("sros", f), false)) for (const n of Object.values(run.nodes))
    for (const t of n.standby ?? []) {
      seen.add(t);
      assert.ok(!/^AC$|\bPW\b|\bVRF\b/.test(t), id + ": " + n.label + " shows " + t);
    }
  for (const t of ["SAP", "service label", "VPRN lookup"]) assert.ok(seen.has(t), "no standby block says " + t);
});
