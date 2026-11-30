"use strict";
// Golden traces for the end-to-end walk (each test is a row of the README's "End to end" table), x-ray continuity
// across the hand-off, segment fidelity (every step is the standalone pack's own), the scene layout, validation,
// and the use-case helpers.
const test = require("node:test");
const assert = require("node:assert/strict");
const TwinConfig = require("../aci/config.js");
const AciLab = require("../aci/model.js");
const SdwanConfig = require("../sdwan/config.js");
const SdwanLab = require("../sdwan/model.js");
const E2eConfig = require("./config.js");
const E2eLab = require("./model.js");
const E2ePacks = require("./packs.js");

const demo = E2eConfig.demo;
const traceOn = (cfg, flow) => E2eLab.trace(cfg, E2eConfig.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const preset = (pack, id) => E2ePacks.packs.find((p) => p.id === pack).presets.find((p) => p.id === id);
const run = (pack, id) => E2eLab.trace(demo, E2eConfig.validate(demo), E2ePacks.resolveFlow(preset(pack, id), demo));
const step = (r, id) => r.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (r) => r.steps.map((s) => s.id);
const layer = (stack, id) => stack.find((l) => l.id === id);
const border = TwinConfig.demo.l3outs.find((o) => o.id === "wan").leaf;
const allPresets = E2ePacks.packs.flatMap((p) => p.presets.map((pr) => [p.id, pr.id]));

// ---- Goldens: the README's "End to end" table ----
test("PC-1 → Web-01 TCP/443: OMP to the DC edge, eBGP hand-off to the border leaf, permitted on Leaf 101", () => {
  const r = run("branch-web", "to-web");
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "wan-policy", "wan-lookup", "wan-encap", "wan-transit", "wan-decap", "wan-egress-lookup", "handoff",
    "l3out-in", "source-epg", "lookup", "encap", "transit", "decap", "egress-lookup", "policy", "destination-epg", "deliver"]);
  assert.equal(step(r, "ingress").at, "br1");
  assert.equal(fact(step(r, "wan-lookup"), "Route"), "198.51.100.0/24");
  assert.equal(fact(step(r, "wan-lookup"), "Learned via"), "OMP");
  assert.equal(fact(step(r, "wan-encap"), "Tunnel"), "mpls → mpls");
  assert.equal(step(r, "wan-transit").via, "mpls");
  assert.equal(fact(step(r, "wan-egress-lookup"), "Next hop"), "198.19.254.1");
  assert.equal(step(r, "handoff").at, "dc1");
  assert.equal(step(r, "handoff").badge.text, "→ Leaf 103 · VRF Prod");
  assert.equal(step(r, "l3out-in").at, border);
  assert.equal(step(r, "l3out-in").hop, true);
  assert.equal(fact(step(r, "l3out-in"), "Interface"), "Eth1/47 · VLAN 2047");
  assert.equal(fact(step(r, "l3out-in"), "Advertised"), "198.51.100.0/24 (BD-Web)");
  assert.equal(fact(step(r, "source-epg"), "External EPG"), "Branches");
  assert.equal(fact(step(r, "source-epg"), "Shorter matches"), "0.0.0.0/0 (Internet)");
  assert.equal(step(r, "policy").at, "l101");
  assert.equal(fact(step(r, "policy"), "Rule"), "Branches-to-Web");
  assert.equal(step(r, "deliver").at, "l101");
  assert.equal(r.spine, "s201");
  assert.deepEqual(r.legs.map((l) => l.label), ["WAN · SD-WAN overlay", "Data centre · ACI"]);
  assert.deepEqual([...new Set(r.steps.map((s) => s.leg))], [1, 2]);
});

test("Web-01 → PC-1 (reply 443 → 51000): Branches-to-Web's return rule on Leaf 101, L3Out-SDWAN, then the overlay", () => {
  const r = run("branch-web", "reply");
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "source-epg", "source-bd", "lookup", "classify", "policy", "encap", "transit", "decap", "egress-lookup", "handoff",
    "wan-ingress", "wan-policy", "wan-lookup", "wan-encap", "wan-transit", "wan-decap", "wan-egress-lookup", "deliver"]);
  assert.equal(fact(step(r, "policy"), "Rule"), "Branches-to-Web (reply direction)");
  assert.equal(fact(step(r, "lookup"), "Matched route"), "10.201.10.0/24");
  assert.match(fact(step(r, "lookup"), "Learned via"), /^L3Out-SDWAN/);
  assert.equal(step(r, "handoff").at, border);
  assert.equal(step(r, "handoff").badge.text, "→ DC-Edge-1 · VPN 10");
  assert.equal(step(r, "wan-ingress").at, "dc1");
  assert.equal(step(r, "wan-ingress").hop, true);
  assert.equal(fact(step(r, "wan-ingress"), "Neighbor"), "198.19.254.1 · BGP");
  assert.equal(fact(step(r, "wan-policy"), "Data policy"), "None on DC-Edge-1 (not in the site-list)");
  assert.equal(step(r, "deliver").at, "br1");
  assert.deepEqual(r.legs.map((l) => l.label), ["Data centre · ACI", "WAN · SD-WAN overlay"]);
});

test("Web-01 → PC-4: Branch-3 has only biz-internet, so DC-Edge-1 uses the biz-internet tunnel", () => {
  const r = run("inet-branch", "to-br3");
  assert.equal(r.outcome, "deliver");
  assert.equal(fact(step(r, "policy"), "Rule"), "Web-to-Branches");
  assert.equal(fact(step(r, "classify"), "Matched subnet"), "10.203.10.0/24");
  assert.equal(fact(step(r, "wan-encap"), "Tunnel"), "biz-internet → biz-internet");
  assert.equal(fact(step(r, "wan-encap"), "Outer source"), "198.18.0.100", "the moved dc1-inet TLOC");
  assert.equal(step(r, "deliver").at, "br3");
  assert.ok(!r.nodes.br3.compact && r.nodes.br1.compact && r.nodes.br2.compact);
});

test("PC-1 → Orders-01 TCP/22: accepted by the branch data policy, dropped on Leaf 102 after both domains", () => {
  const r = run("dc-drop", "ssh");
  assert.equal(r.outcome, "deny");
  assert.equal(fact(step(r, "wan-policy"), "Matched"), "No sequence → default action");
  assert.equal(fact(step(r, "wan-policy"), "Action"), "accept");
  assert.ok(r.steps.some((s) => s.id === "wan-transit") && r.steps.some((s) => s.id === "transit"), "it crosses the overlay and the fabric");
  assert.equal(r.steps.at(-1).id, "policy");
  assert.equal(r.steps.at(-1).at, "l102");
  assert.equal(r.steps.at(-1).drop, true);
  assert.equal(fact(r.steps.at(-1), "Rule"), "No matching contract");
});

test("MPLS down: the branch fails over to biz-internet; the hand-off and the fabric do not change", () => {
  const r = run("failover", "mpls-down");
  assert.equal(r.outcome, "deliver");
  assert.equal(r.unavailableSpine, "mpls", "the scene marks the transport node down");
  assert.equal(fact(step(r, "wan-encap"), "Tunnel"), "biz-internet → biz-internet");
  assert.equal(step(r, "wan-transit").via, "inet");
  const normal = run("branch-web", "to-web");
  assert.deepEqual(r.steps.slice(7).map((s) => [s.id, s.at, s.facts]), normal.steps.slice(7).map((s) => [s.id, s.at, s.facts]));
});

test("Spine 201 down: the fabric uses Spine 202; the WAN does not change", () => {
  const r = run("failover", "spine-down");
  assert.equal(r.outcome, "deliver");
  assert.equal(r.unavailableSpine, "s201");
  assert.equal(r.spine, "s202");
  assert.equal(step(r, "transit").at, "s202");
  assert.equal(fact(step(r, "wan-encap"), "Tunnel"), "mpls → mpls");
});

test("Web-01 → POS-1: VPN 20 is not handed off, so 0.0.0.0/0 leaves via L3Out-WAN and the walk stops there", () => {
  const r = run("segmentation", "pos");
  assert.equal(r.outcome, "unreachable");
  assert.equal(r.stopText, "Left via L3Out-WAN (to FW-Edge), not the SD-WAN hand-off");
  assert.deepEqual(ids(r).slice(-2), ["egress-lookup", "stop"]);
  assert.equal(step(r, "stop").at, border);
  assert.equal(fact(step(r, "egress-lookup"), "Route"), "0.0.0.0/0");
  assert.equal(fact(step(r, "classify"), "External EPG"), "Internet");
  assert.match(step(r, "stop").detail, /VPN 20/);
  assert.equal(step(r, "stop").check.cmd, "show ip route vrf MiniDC:Prod 10.201.20.11");
  assert.ok(!r.steps.some((s) => s.at === "fw-edge" || s.id.startsWith("wan-")), "nothing past the border leaf");
  assert.deepEqual(r.legs.map((l) => l.label), ["Data centre · ACI"]);
});

test("POS-1 → Web-01: Branch-1 has no route in VPN 20 for the data centre", () => {
  const r = run("segmentation", "pos-in");
  assert.equal(r.outcome, "unreachable");
  assert.deepEqual(ids(r), ["ingress", "wan-policy", "wan-lookup", "stop"]);
  assert.equal(r.stopText, "No route in VPN 20");
  assert.equal(step(r, "stop").at, "br1");
});

test("a DC-edge LAN host is not advertised to the fabric: Web-01 → App-1 leaves via L3Out-WAN", () => {
  const r = trace({source: "web01", destination: "app1"});
  assert.equal(r.outcome, "unreachable");
  assert.match(step(r, "stop").detail, /only what it learns from OMP/);
});

test("inside one domain the walk is that pack's own trace", () => {
  const index = E2eConfig.validate(demo);
  const aci = trace({source: "web01", destination: "api01", dstPort: 8443});
  assert.deepEqual(aci, AciLab.trace(index.expanded.aci, index.aci, {source: "web01", destination: "api01", protocol: "TCP", dstPort: 443 + 8000}));
  const wan = trace({source: "pc1", destination: "pc3"});
  assert.equal(wan.outcome, "deliver");
  assert.ok(wan.nodes.vsmart1);
});

// ---- One continuous packet, and every step the pack's own ----
for (const [pack, id] of allPresets) {
  test(pack + " / " + id + ": IP and L4 at the hand-off are what the next segment receives; the inner IP never changes", () => {
    const r = run(pack, id), index = E2eConfig.validate(demo);
    const ip = (stack) => layer(stack, "ip").fields, l4 = (stack) => layer(stack, "l4").fields;
    for (const s of r.steps) assert.deepEqual(ip(s.packet), ip(r.packet), s.id + ": inner IP unchanged (no NAT on this path)");
    for (const s of r.steps) assert.deepEqual(l4(s.packet), l4(r.packet), s.id + ": ports unchanged");
    if (r.segments.length < 2) return;
    const hand = step(r, "handoff"), next = r.segments[1];
    const sub = next.domain === "aci" ? AciLab.trace(index.expanded.aci, index.aci, next.flow) : SdwanLab.trace(index.expanded.sdwan, index.sdwan, next.flow);
    assert.deepEqual(ip(hand.packet), ip(sub.packet));
    assert.deepEqual(l4(hand.packet), l4(sub.packet));
    assert.deepEqual(sub.packet.map((l) => l.id), hand.packet.map((l) => l.id), "the frame on the hand-off link, L2 included");
    assert.deepEqual(layer(hand.packet, "dot1q").fields, [["VLAN", "2047"]]);
    assert.ok(!layer(r.steps[next.from + (next.domain === "aci" ? 1 : 0)].packet, "dot1q"), "the receiving side strips the sub-interface tag");
    const macs = (r) => r.steps.flatMap((s) => s.packet).filter((l) => l.id === "eth").flatMap((l) => l.fields.map(([, v]) => v));
    assert.ok(!macs(r).some((v) => /^(router MAC|BGP peer MAC|L3Out interface MAC|Gi0\/0\/4\.2047 MAC)$/.test(v)), "hand-off MACs are named by device");
    assert.ok(macs(r).includes("DC-Edge-1 Gi0/0/4.2047 MAC") && macs(r).includes("Leaf 103 L3Out MAC (Eth1/47)"));
  });

  test(pack + " / " + id + ": each segment's steps keep the standalone pack's facts, commands and headers", () => {
    const r = run(pack, id), index = E2eConfig.validate(demo);
    for (const seg of r.segments) {
      const sub = seg.domain === "aci" ? AciLab.trace(index.expanded.aci, index.aci, {...seg.flow, unavailableSpine: E2eLab.unavailable(preset(pack, id).flow.unavailableSpine).aci}) :
        SdwanLab.trace(index.expanded.sdwan, index.sdwan, {...seg.flow, unavailableSpine: E2eLab.unavailable(preset(pack, id).flow.unavailableSpine).wan});
      const names = E2eLab.macNames(index);
      r.steps.slice(seg.from, seg.to).forEach((s, k) => {
        if (s.id === "stop" && sub.steps[k]?.id !== "stop") return; // the e2e's own stop where the fabric routed it elsewhere
        assert.deepEqual(s.facts, sub.steps[k].facts, s.id + " facts");
        assert.deepEqual(s.check, sub.steps[k].check, s.id + " check");
        assert.deepEqual(s.packet, names(sub.steps[k].packet), s.id + " packet (one name per device MAC)");
        assert.equal(s.at, sub.steps[k].at, s.id + " node");
      });
    }
  });

  test(pack + " / " + id + ": no step on a compact node or the controller; no undefined, NaN or null in what the learner reads", () => {
    const r = run(pack, id);
    for (const s of r.steps) {
      assert.ok(r.nodes[s.at].pipeline || ["Transport", "Spine"].includes(r.nodes[s.at].type), s.id + " is on an open device: " + s.at);
      assert.ok(!r.nodes[s.at].compact && r.nodes[s.at].type !== "Controller", s.id + " on " + s.at);
      if (s.via) assert.ok(r.nodes[s.via], s.id + " via a known node");
      assert.ok(s.check && s.check.cmd, s.id + " has a command");
      const text = [s.label, s.title, s.detail, ...s.facts.flat().map(String), s.check.cmd, s.check.why, s.check.on, s.badge?.text ?? ""].join(" | ");
      assert.ok(!/undefined|NaN|null|\[object/.test(text), s.id + ": " + text.match(/.{0,40}(undefined|NaN|null|\[object).{0,20}/)?.[0]);
    }
    for (const n of Object.values(r.nodes)) assert.ok(!/undefined|NaN|null/.test(n.label + (n.port ?? "")), n.label);
    assert.ok(!/undefined|NaN|null/.test([r.stopText, r.deliverText, r.host].join(" ")));
    assert.ok(r.links.some(([a, b, s]) => a === border && b === "dc1" && s?.kind === "peer" && s.label === "Eth1/47 vlan-2047 ↔ Gi0/0/4.2047 · eBGP"));
  });
}

test("scene: data centre left, DC edge beside the fabric, transports raised in the middle, vSmart above, the branch right", () => {
  const r = run("branch-web", "to-web"), x = (id) => r.nodes[id].xyz[0];
  assert.ok(Math.max(x("l101"), x("l102"), x("l103")) < x("dc1") && x("dc1") < x("mpls") && x("mpls") < x("inet") && x("inet") < x("br1"));
  assert.ok(x("dc1") - x(border) > 2 * 2.62 + 2, "a clear gap between the border leaf and the DC edge");
  assert.ok(r.nodes.mpls.xyz[1] > r.nodes.dc1.xyz[1] && r.nodes.vsmart1.xyz[1] > r.nodes.mpls.xyz[1]);
  assert.ok(Math.abs(Math.min(...Object.values(r.nodes).map((n) => n.xyz[0])) + Math.max(...Object.values(r.nodes).map((n) => n.xyz[0]))) < 0.01, "centred on x = 0");
  // Hosts stand in front of and beside their device, so their labels clear the device's name.
  assert.ok(r.nodes.app.xyz[0] < x("l101") && r.nodes.app.xyz[2] > 4, "the DC host left of and in front of its leaf");
  assert.ok(r.nodes.web.xyz[0] > x("br1") && r.nodes.web.xyz[2] > 4, "the branch host right of and in front of its edge");
  assert.ok(r.links.some(([a, b, s]) => a === "br1" && b === "vsmart1" && s?.kind === "control"));
  assert.ok(!r.links.some(([a, , s]) => a === "br2" && s?.kind === "control"), "compact edges have no control link drawn");
});

test("the border leaf is read from the config: move both L3Outs to Leaf 102 and the hand-off follows", () => {
  const cfg = structuredClone(demo);
  for (const o of cfg.aci.l3outs) o.leaf = "l102";
  for (const f of cfg.aci.firewalls) for (const i of f.interfaces) if (i.leaf === border) i.leaf = "l102";
  for (const a of cfg.aci.adcs) a.leaf = "l102";
  assert.equal(E2eConfig.demo.aci.l3outs.find((o) => o.id === "sdwan").leaf, border);
  const r = traceOn(cfg, {source: "pc1", destination: "web01"});
  assert.equal(step(r, "l3out-in").at, "l102");
  assert.ok(r.links.some(([a, b, s]) => a === "l102" && b === "dc1" && s?.kind === "peer"));
});

test("failable choices are namespaced by domain and each failure reaches only its own segment", () => {
  const tech = {ui: null};
  require("./pack.js");
  const pack = require("../../core/registry.js").tech("e2e");
  tech.ui = pack.ui;
  assert.deepEqual(tech.ui.failable.choices(demo).map(([id]) => id), ["aci:s201", "aci:s202", "wan:mpls", "wan:inet", "wan:dc1", "wan:br1", "wan:br2", "wan:br3"]);
  const dcDown = trace({source: "pc1", destination: "web01", unavailableSpine: "wan:dc1"});
  assert.equal(dcDown.outcome, "unreachable");
  assert.equal(dcDown.stopText, "DC-Edge-1 is down");
  assert.equal(dcDown.unavailableSpine, "dc1");
  const both = trace({source: "web01", destination: "pc1", unavailableSpine: "aci:s202"});
  assert.equal(both.spine, "s201");
});

// ---- The combined config ----
test("the sample is built from both samples plus patches, which stay unchanged", () => {
  const index = E2eConfig.validate(demo);
  assert.equal(SdwanConfig.demo.tlocs.find((t) => t.id === "dc1-inet").ip, "203.0.113.100", "the SD-WAN sample keeps its own address");
  assert.ok(!TwinConfig.demo.l3outs.some((o) => o.id === "sdwan"), "the ACI sample has no L3Out-SDWAN");
  assert.deepEqual(demo.aci.externalEpgs.find((e) => e.id === "branches").subnets, ["10.201.10.0/24", "10.202.10.0/24", "10.203.10.0/24"]);
  assert.deepEqual(index.l3out.routes, ["10.201.10.0/24", "10.202.10.0/24", "10.203.10.0/24"], "derived: the VPN's prefixes on the other edges");
  assert.deepEqual({...index.neighbor}, {id: "handoff-dc", name: "Leaf 103 · L3Out-SDWAN", edge: "dc1", vpn: "corp", interface: "Gi0/0/4", vlan: 2047,
    ip: "198.19.254.2/30", peer: "198.19.254.1", protocol: "BGP", routes: ["198.51.100.0/24", "203.0.113.0/25"]});
  assert.deepEqual(demo.aci, JSON.parse(JSON.stringify(demo.aci)), "plain JSON, so it round-trips through the editor and storage");
});

test("validation: references, one hand-off, eBGP, advertise, no firewall peer, no overlaps, distinct endpoint IDs", () => {
  const bad = (patch, message) => { const cfg = structuredClone(demo); patch(cfg); assert.throws(() => E2eConfig.validate(cfg), message); };
  bad((c) => { c.handoffs.push({...c.handoffs[0], id: "two"}); }, /exactly one hand-off/);
  bad((c) => { c.handoffs[0].l3out = "nope"; }, /ID of an ACI L3Out/);
  bad((c) => { c.handoffs[0].edge = "nope"; }, /existing SD-WAN edge/);
  bad((c) => { c.aci.l3outs[1].protocol = "OSPF"; }, /eBGP/);
  bad((c) => { delete c.aci.l3outs[1].advertise; }, /must advertise at least one BD/);
  bad((c) => { c.aci.l3outs[1].advertise = ["zone-a"]; }, /^Error: ACI: L3Out sdwan: advertise/);
  bad((c) => { c.handoffs[0].l3out = "wan"; c.aci.l3outs[0].advertise = ["web"]; c.aci.l3outs[1].routes = ["10.201.10.0/24"]; }, /peer is a firewall/);
  bad((c) => { c.sdwan.tlocs.find((t) => t.id === "dc1-inet").ip = "203.0.113.100"; }, /TLOC dc1-inet \(203\.0\.113\.100\) is inside BD-API/);
  bad((c) => { c.sdwan.lans.find((l) => l.id === "b2-corp").prefix = "198.51.100.0/25"; c.sdwan.endpoints.find((e) => e.id === "pc3").ip = "198.51.100.11"; }, /overlaps BD-Web/);
  bad((c) => { c.aci.l3outs[1].ip = "10.201.20.1/30"; c.aci.l3outs[1].peer = "10.201.20.2"; }, /hand-off subnet 10\.201\.20\.0\/30 overlaps LAN b1-pos/);
  bad((c) => { c.sdwan.endpoints[0].id = "web01"; }, /used in both aci and sdwan/);
  bad((c) => { c.sdwan.tlocs.find((t) => t.id === "br1-inet").ip = "198.19.20.7"; }, /TLOC br1-inet \(198\.19\.20\.7\) is inside external EPG Partner/);
  bad((c) => { c.sdwan.tlocs.find((t) => t.id === "br1-inet").ip = "198.19.255.1"; }, /TLOC br1-inet \(198\.19\.255\.1\) is inside L3Out-WAN/);
  bad((c) => { c.sdwan.tlocs.find((t) => t.id === "br1-inet").ip = "10.30.2.9"; }, /TLOC br1-inet \(10\.30\.2\.9\) is inside FW-Int in-b/);
  bad((c) => { c.sdwan.tlocs.find((t) => t.id === "br1-inet").ip = "10.9.0.77"; }, /TLOC br1-inet \(10\.9\.0\.77\) is inside BD-LB/);
  bad((c) => { c.sdwan.vpns[0].vpn = 512; }, /^Error: SD-WAN: /);
  bad((c) => { delete c.sdwan; }, /aci section/);
});

// ---- Use cases: the mapping form and verify commands on a nested config ----
test("use cases: nested find, applyValues per half, resolve, and the objects each use case needs", () => {
  assert.equal(E2ePacks.find(demo, "endpoints", "pc1").name, "PC-1", "a bare type looks in both halves (the app's endpoint names)");
  assert.equal(E2ePacks.find(demo, "aci.leaves", border).name, "Leaf 103");
  const next = E2ePacks.applyValues(demo, [{type: "aci.endpoints", id: "web01", key: "ip", raw: "198.51.100.20"},
    {type: "sdwan.tlocs", id: "dc1-mpls", key: "preference", raw: ""}, {type: "handoffs", id: "dc", key: "interface", raw: "Gi0/0/5"},
    {type: "aci.l3outs", id: "sdwan", key: "advertise", raw: "web"}]);
  assert.equal(next.aci.endpoints.find((e) => e.id === "web01").ip, "198.51.100.20");
  assert.equal(next.sdwan.tlocs[0].preference, undefined);
  assert.deepEqual(next.aci.l3outs[1].advertise, ["web"]);
  assert.equal(demo.aci.endpoints[0].ip, "198.51.100.10", "the active config is not changed");
  const index = E2eConfig.validate(next);
  assert.deepEqual(index.neighbor.routes, ["198.51.100.0/24"]);
  assert.equal(index.neighbor.interface, "Gi0/0/5");
  assert.equal(traceOn(next, {source: "pc1", destination: "api01", dstPort: 8443}).stopText, "No route in VPN 10", "BD-API is no longer advertised");
  for (const pack of E2ePacks.packs) {
    for (const command of pack.verify) assert.ok(!/\{[^}]*\}/.test(E2ePacks.resolve(command, demo)), pack.id + ": " + E2ePacks.resolve(command, demo));
    const entities = E2ePacks.entitiesFor(pack, demo);
    assert.ok(entities.length > 0 && entities.every(({type, id}) => E2ePacks.find(demo, type, id) && E2ePacks.schema[type] && E2ePacks.typeLabels[type]), pack.id);
    assert.ok(entities.some(({type}) => type === "handoffs"));
    for (const p of pack.presets) assert.ok(E2ePacks.available(p, demo), p.id);
  }
  const entities = E2ePacks.entitiesFor(E2ePacks.packs[0], demo).map(({type, id}) => type + ":" + id);
  for (const want of ["aci.endpoints:web01", "aci.l3outs:sdwan", "aci.externalEpgs:branches", "aci.contracts:branches-web", "aci.leaves:" + border, "sdwan.endpoints:pc1", "sdwan.lans:b1-corp", "sdwan.vpns:corp", "sdwan.tlocs:dc1-inet"])
    assert.ok(entities.includes(want), want);
  const noSpine = structuredClone(demo);
  noSpine.aci.spines = noSpine.aci.spines.filter((s) => s.id !== "s201");
  assert.equal(E2ePacks.available(preset("failover", "spine-down"), noSpine), false);
});
