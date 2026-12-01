"use strict";
// HPE Aruba AOS-CX dialect: the same model and packets as NX-OS, AOS-CX words and commands, no other vendor's word,
// the lab's pair as a VSX pair with a logical VTEP, ESI multihoming and an underlay multicast group kept (AOS-CX has both),
// and the show interface vxlan vteps importer.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js"), Topo = require("./topology.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const demo = C.demo, index = C.validate(demo);
const clone = (cfg) => JSON.parse(JSON.stringify(cfg));
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const kit = P.forDialect("aoscx");
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p, u]));
const available = presets.filter(([, p]) => kit.available(p, demo));
const run = (p, dialect, cfg = demo) => M.trace(cfg, C.validate(cfg), {...P.resolveFlow(p, cfg), dialect});
// NX-OS packets as this vendor prints them: the same headers, MACs in colon form.
const colonPackets = (stack) => stack && stack.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));
const from0 = () => step(M.trace(demo, index, {source: "web4", destination: "web1", protocol: "TCP", dstPort: 443, dialect: "aoscx"}), "ingress");
const flow = (f) => M.trace(demo, index, {protocol: "TCP", dstPort: 443, ...f, dialect: "aoscx"});

// Words of NX-OS, Arista EOS, Juniper Junos and Cisco campus switches.
const FORBIDDEN = [/\bnve\d?\b/i, /vPC/, /\bVIP\b/, /\bPIP\b/, /NX-OS/, /anycast-gateway/, /fabric forwarding/, /l2route/, /suppression-cache/, /CFSoE/, /advertise-pip/,
  /Vxlan1/, /MLAG/, /ip address virtual/, /virtual-router/, /Ethernet\d/, /port-channel/i, /peer-link/i, /\bvPC\b/, /vsx-sync/, /show vxlan/, /\bEOS\b/, /Arista/,
  /lo0\.0/, /irb\.\d/, /xe-0\//, /\bae\d/, /show ethernet-switching/, /show route table/, /Junos/,
  /HSRP/, /\bstandby\b/, /0000\.0c9f/, /show ip bgp/, /show ip cef/, /show ip ospf database/, /show mac address-table/, /show ip arp/, /show interfaces/,
  /\bGi\d/, /\bTe\d/, /GigabitEthernet/, /\bVlan\d/, /Null0/, /Loopback0/, /IOS XE/, /Catalyst/, /\bO IA\b/, /\bEth\d/, /\bPo\d/];
const leaks = (t) => FORBIDDEN.filter((re) => re.test(t)).map(String);
const texts = (r) => [r.stopText, r.deliverText, r.host, ...Object.values(r.nodes).flatMap((n) => [n.label, n.port]),
  ...r.links.map((l) => l[2]?.label), ...r.steps.flatMap((s) => [s.label, s.title, s.detail, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter(Boolean);

test("the EVPN pack offers HPE Aruba AOS-CX, vendor HPE Aruba", () => {
  assert.deepEqual(PacketWalk.dialects("evpn").find(([d]) => d === "aoscx"), ["aoscx", "HPE Aruba AOS-CX", "HPE Aruba"]);
  assert.ok(PacketWalk.vendorsOf("evpn").includes("HPE Aruba"));
  assert.equal(PacketWalk.dialectFor("evpn", "HPE Aruba"), "aoscx");
  for (const v of ["aoscx", "hpearuba", "HPE Aruba", "aruba"]) assert.equal(PacketWalk.vendorOfDialect(v), "HPE Aruba", v);
  assert.ok(PacketWalk.techsFor("HPE Aruba").some((t) => t.id === "evpn"));
  const t = PacketWalk.tech("evpn", "aoscx");
  assert.equal(t.dialect, "aoscx");
  assert.equal(t.trace(demo, index, {source: "web1", destination: "web2"}).dialect, "aoscx");
});

test("every preset is available and equals NX-OS step for step and packet for packet (MACs in colon form), with a command on every step", () => {
  assert.equal(available.length, presets.length);
  for (const [id, p] of available) {
    const cx = run(p, "aoscx"), nx = run(p, "nxos");
    assert.equal(cx.dialect, "aoscx");
    assert.equal(cx.outcome, nx.outcome, id);
    assert.deepEqual(cx.steps.map((s) => s.id + "@" + s.at), nx.steps.map((s) => s.id + "@" + s.at), id);
    assert.deepEqual(cx.steps.map((s) => s.packet), nx.steps.map((s) => colonPackets(s.packet)), id);
    assert.deepEqual(cx.packet, colonPackets(nx.packet), id);
    for (const s of cx.steps) assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
  }
});

test("VSX: the logical VTEP is the next hop and the outer source, a single-attached host is reached across the ISL", () => {
  const LOGICAL = demo.vpcPairs[0].vip;
  const to = flow({source: "web1", destination: "web4"});
  assert.equal(fact(step(to, "encap"), "Outer destination"), LOGICAL);
  assert.equal(fact(step(to, "lookup"), "Next hop"), LOGICAL + " = logical VTEP of VSX pair Leaf-3/4");
  assert.match(step(to, "lookup").detail, /interface vxlan 1 has source ip 10\.0\.0\.34 on both members/);
  assert.match(step(to, "lookup").detail, /own loopback0 \(10\.0\.0\.3, 10\.0\.0\.4\) sources its BGP sessions/);
  assert.equal(to.nodes.app.port, "lag10 (VSX) · VLAN 10");
  const from = flow({source: "web4", destination: "web1"});
  assert.equal(fact(step(from, "encap"), "Outer source"), LOGICAL + " (logical VTEP, not loopback0 10.0.0.3)");
  assert.equal(step(from, "encap").check.cmd, "show interface vxlan 1");
  const orphan = flow({source: "web1", destination: "web5"});
  const isl = step(orphan, "peer-link");
  assert.equal(isl.title, "Cross the VSX ISL to Leaf-4");
  assert.equal(isl.label, "ISL");
  assert.equal(fact(isl, "ISL"), "lag1");
  assert.equal(step(orphan, "egress-lookup").title, "Find the port: the ISL");
  assert.equal(fact(from0(), "Hashed to"), "Leaf-3 (VSX: Leaf-3 + Leaf-4)");
  assert.match(step(to, "egress-lookup").detail, /never sends this frame across the ISL/);
  assert.match(step(to, "lookup").detail, /configured identically on both members/);
  assert.equal(isl.check.cmd, "show vsx status");
  assert.ok(orphan.links.some((l) => l[2]?.kind === "peer" && l[2].label === "ISL lag1 · logical VTEP 10.0.0.34"));
  assert.match(step(orphan, "lookup").detail, /single-attached to Leaf-4 \(a port that is not a multi-chassis LAG\)/);
  const down = flow({source: "web1", destination: "web4", unavailableSpine: "leaf3"});
  assert.equal(down.outcome, "deliver");
  assert.match(step(down, "transit").detail, /only Leaf-4 still advertises the logical VTEP 10\.0\.0\.34/);
  assert.match(step(flow({source: "web1", destination: "web4"}), "deliver").check.cmd, /^show lacp interfaces multi-chassis$/);
  // The shared system-mac is explained, not modelled.
  const routed = flow({source: "app1", destination: "web4", dstPort: 8080});
  assert.match(step(routed, "lookup").detail, /share one system-mac .*The twin shows each member’s own router MAC/);
});

test("the VSX card keeps its presets, retitled; the ESI card stays available on AOS-CX (8325 and 10000 series)", () => {
  const vpc = kit.packs.find((u) => u.id === "vpc"), esi = kit.packs.find((u) => u.id === "esi");
  assert.equal(vpc.title, "VSX with a logical VTEP");
  assert.equal(esi.title, "EVPN multihoming (ESI)");
  for (const p of [...vpc.presets, ...esi.presets]) {
    assert.equal(kit.available(p, demo), true, p.id);
    assert.equal(kit.unavailableReason?.(p, demo), undefined, p.id);
  }
  assert.equal(vpc.presets.find((p) => p.id === "vpc-orphan").label, "To a single-attached host (ISL)");
  // The sample's segment is on leaves outside the VSX pair: multihoming and VSX never share a switch.
  const pairLeaves = new Set(demo.vpcPairs.flatMap((p) => p.leaves));
  assert.ok(demo.ethernetSegments.every((es) => es.leaves.every((l) => !pairLeaves.has(l))));
});

test("ESI multihoming in AOS-CX words: the ESI as 0000.0000.0000.0000.0101, evpn-ethernet-segment on the LAG, show evpn ethernet-segment", () => {
  const alias = flow({source: "web5", destination: "web6"});
  assert.equal(alias.nodes.app.port, "lag20 · ES-1 · VLAN 10");
  assert.match(step(alias, "lookup").detail, /ESI 0000\.0000\.0000\.0000\.0101/);
  assert.equal(fact(step(alias, "lookup"), "ESI"), "0000.0000.0000.0000.0101 (type 0) (ES-1)");
  assert.match(step(alias, "deliver").detail, /interface lag20 on both leaves \(no routing, then evpn-ethernet-segment esi type-0 0000\.0000\.0000\.0000\.0101/);
  assert.match(step(alias, "deliver").detail, /excludes VSX on the same switch/);
  assert.equal(step(alias, "deliver").check.cmd, "show evpn ethernet-segment");
  const df = flow({source: "web5", destination: "web6", traffic: "arp", learned: false});
  assert.equal(step(df, "df").check.cmd, "show evpn ethernet-segment");
  const bias = flow({source: "web6", destination: "web2", traffic: "arp", learned: false});
  assert.match(step(bias, "ingress").detail, /web6|Web-6/i);
  assert.match(step(bias, "ingress").detail, /is a LAG on Ethernet segment ES-1/);
  assert.match(step(bias, "local-bias").check.why, /never sent to lag20 \(local bias\)/);
});

test("BUM: head-end replication by default, and the multicast VNI keeps its group (AOS-CX has replication-mode underlay-multicast)", () => {
  const ir = flow({source: "web1", destination: "web2", traffic: "arp", learned: false});
  assert.equal(step(ir, "lookup").check.cmd, "show interface vxlan vteps");
  assert.equal(fact(step(ir, "lookup"), "Replication"), "Ingress (head-end)");
  const mc = flow({source: "app2", destination: "app1", traffic: "arp"});
  const outer = step(mc, "encap").packet.find((l) => l.id === "outer-ip").fields.find(([k]) => k === "dst")[1];
  assert.equal(outer, "239.1.1.20");
  assert.match(step(mc, "lookup").detail, /replication-mode underlay-multicast pim-bidir under interface vxlan 1, and mcast-group flood 239\.1\.1\.20 under vni 10020/);
  assert.match(step(mc, "lookup").detail, /arp-suppression under evpn, switch-wide on AOS-CX; the twin keeps the lab’s per-VNI setting/);
  assert.equal(step(mc, "transit").check.cmd, "show ip mroute");
  assert.match(step(mc, "transit").check.why, /PIM-BIDIR/);
});

test("AOS-CX words: vlan10, interface vlan, 1/1/x ports, lag, sub-interface 1/1/49.3001, active-gateway, colon MACs", () => {
  const routed = flow({source: "web1", destination: "app1", dstPort: 8080});
  assert.equal(routed.nodes.web.port, "1/1/1 · VLAN 10");
  assert.match(step(routed, "gateway").detail, /on the interface vlan 10 and routes/);
  assert.match(step(routed, "gateway").detail, /20:20:00:00:00:aa/);
  assert.equal(step(routed, "gateway").check.cmd, "show running-config interface vlan10");
  assert.match(step(routed, "gateway").check.why, /active-gateway ip mac .* active-gateway ip 192\.168\.10\.1/);
  assert.equal(fact(step(routed, "egress-lookup"), "Next hop"), "Local, vlan20");
  assert.match(step(routed, "ingress").detail, /vni 10010 with vlan 10 under interface vxlan 1/);
  assert.equal(step(routed, "lookup").check.cmd, "show ip route 192.168.20.21 vrf TENANT1");
  assert.equal(step(routed, "transit").check.cmd, "show ip route 10.0.0.2");
  assert.equal(step(routed, "deliver").check.cmd, "show interface 1/1/2");
  const br = flow({source: "web1", destination: "web2"});
  assert.equal(step(br, "lookup").check.cmd, "show mac-address-table address 00:50:00:00:10:12");
  assert.equal(fact(step(br, "lookup"), "Points to"), "vxlan1 (remote VTEP 10.0.0.2)");
  const sup = flow({source: "web1", destination: "web2", traffic: "arp"});
  assert.equal(step(sup, "lookup").check.cmd, "show evpn mac-ip");
  const out = flow({source: "web1", destination: "ext", externalIp: "203.0.113.50"});
  assert.equal(out.nodes.app.port, "1/1/49.3001 · VLAN 3001");
  const inb = flow({source: "ext", destination: "web1", externalIp: "203.0.113.50"});
  assert.equal(step(inb, "ingress").check.cmd, "show bgp vrf TENANT1 ipv4 unicast summary");
  const dotted = /(?<![0-9a-f]\.)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b(?!\.[0-9a-f])/i;
  for (const [id, p] of available) for (const s of run(p, "aoscx").steps)
    for (const t of [s.title, s.detail, s.check.cmd, ...s.facts.flat().map(String)]) assert.doesNotMatch(t, dotted, id + " " + s.id + ": " + t);
});

test("no AOS-CX run uses another vendor's word (demo and a lab without the pair)", () => {
  const noPair = clone(demo);
  delete noPair.vpcPairs;
  for (const ep of noPair.endpoints) delete ep.vpc;
  for (const cfg of [demo, noPair]) for (const [id, p] of presets.filter(([, p]) => kit.available(p, cfg)))
    for (const t of texts(run(p, "aoscx", cfg))) assert.deepEqual(leaks(t), [], id + ": " + t);
});

test("AOS-CX use-case texts, labels, notes, importer and resolved verify commands never use another vendor's word", () => {
  const t = PacketWalk.tech("evpn", "aoscx"), ui = t.ui, uc = t.useCases;
  const list = [ui.tagline, ui.mapperIntro, ui.failable.label, ...ui.notes,
    ...ui.endpoints(demo, index).map(([, l]) => l), ...ui.failable.choices(demo).map(([, l]) => l),
    ...ui.topology.leafFields.map((f) => f.label), ...ui.topology.importers.flatMap((i) => [i.label, i.help, i.placeholder]),
    ...Object.values(uc.typeLabels), ...Object.values(uc.schema).flat().map((f) => f.label),
    ...uc.packs.flatMap((u) => [u.title, u.summary, u.group, ...u.verify.map((v) => uc.resolve(v, demo)), ...u.presets.map((p) => p.label)])];
  // Schema labels say how lab names are shown (Eth1/5 → 1/1/5): the lab's own spelling is allowed there only.
  const labels = new Set(Object.values(uc.schema).flat().map((f) => f.label));
  for (const x of list) assert.deepEqual(leaks(labels.has(x) ? x.replace(/\b(Eth1\/\d+|Po\d+)\b/g, "") : x), [], x);
  assert.deepEqual(leaks(ui.editorIntro.replace(/vpcPairs|vpc: true|Eth1\/5|Po10/g, "")), [], ui.editorIntro);
  assert.equal(uc.typeLabels.vpcPairs, "VSX pair");
  assert.ok(ui.endpoints(demo, index).some(([id, l]) => id === "web4" && /Leaf-3\/4 VSX/.test(l)));
  assert.ok(ui.failable.choices(demo).some(([id, l]) => id === "leaf3" && l === "Leaf-3 (VSX member)"));
  const lines = uc.packs.flatMap((u) => u.verify.map((v) => uc.resolve(v, demo)));
  for (const l of lines) assert.doesNotMatch(l, /\bEth\d|\bPo\d|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}/, l);
  assert.ok(lines.some((l) => /show running-config interface lag20/.test(l)));
  assert.ok(lines.some((l) => /show vsx status .*ISL lag1/.test(l)));
  assert.ok(lines.some((l) => /1\/1\/49\.3001/.test(l)));
  assert.ok(ui.notes.some((n) => /system-mac/.test(n) && /not a stack/.test(n)));
  assert.ok(ui.notes.some((n) => /mutually exclusive/.test(n)));
  assert.ok(ui.notes.some((n) => /replication-mode underlay-multicast/.test(n)));
});

test("NX-OS, EOS, Junos and AOS-CX variants share use cases, presets and storage", () => {
  const nx = PacketWalk.tech("evpn", "nxos"), cx = PacketWalk.tech("evpn", "aoscx");
  assert.equal(nx.id, cx.id);
  assert.equal(nx.sample, cx.sample);
  assert.deepEqual(cx.useCases.packs.map((u) => u.id + ":" + u.presets.map((p) => p.id)), nx.useCases.packs.map((u) => u.id + ":" + u.presets.map((p) => p.id)));
});

// ---- Importer: show interface vxlan vteps ----
const base = (({vpcPairs, ...rest}) => ({...rest, leaves: rest.leaves.slice(0, 2), links: rest.links.filter(([l]) => l === "leaf1" || l === "leaf2"),
  endpoints: rest.endpoints.filter((e) => e.leaf === "leaf1" || e.leaf === "leaf2")}))(demo);
const cxOutput = `
Source          Destination     Origin      Status          VNI      VLAN   VRF
--------------- --------------- ----------- --------------- -------- ------ --------
10.0.0.1        10.0.0.2        evpn        operational     10010    10     --
10.0.0.1        10.0.0.2        evpn        operational     50001    --     TENANT1
10.0.0.1        10.0.0.3        evpn        operational     10010    10     --
10.0.0.1        10.0.0.4        evpn        operational     10010    10     --
`;
test("the AOS-CX importer adds destination VTEPs as leaves linked to every spine, once per VTEP", () => {
  const r = Topo.parseVxlanVteps(cxOutput, base);
  assert.deepEqual(r.leaves.map((l) => [l.id, l.vtep]), [["leaf1", "10.0.0.1"], ["leaf2", "10.0.0.2"], ["leaf3", "10.0.0.3"], ["leaf4", "10.0.0.4"]]);
  assert.equal(r.links.length, 8);
  assert.deepEqual(r.spines, base.spines);
  assert.match(r.notes[0], /3 peers: 2 new leaves/);
  C.validate({...base, ...r});
});
test("the AOS-CX importer adds the source VTEP of the leaf it ran on, counts down tunnels, and never adds a VSX logical VTEP", () => {
  const r = Topo.parseVxlanVteps("10.0.0.9   10.0.0.2   evpn   operational   10010\n10.0.0.9   10.0.0.7   evpn   down   10010", base);
  assert.deepEqual(r.leaves.map((l) => l.vtep), ["10.0.0.1", "10.0.0.2", "10.0.0.7", "10.0.0.9"]);
  assert.match(r.notes[0], /1 not Up/);
  const v = Topo.parseVxlanVteps(cxOutput.replace(/10\.0\.0\.3 /, "10.0.0.34"), demo);
  assert.ok(!v.leaves.some((l) => l.vtep === "10.0.0.34"));
  assert.ok(v.notes.some((n) => /10\.0\.0\.34 is the shared VTEP/.test(n)));
});
test("the AOS-CX importer rejects NX-OS, EOS and Junos output, and garbage", () => {
  const nx = "Interface Peer-IP          State LearnType Uptime   Router-Mac\nnve1      10.0.0.3         Up    CP        01:15:09 5254.0003.0003";
  const eos = "VTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n10.0.0.3       control plane       control plane              unicast, flood";
  const junos = " RVTEP-IP         IFL-Idx   Interface    NH-Id   RVTEP-Mode\n 10.0.0.2         586       vtep.32769   1752    RNVE";
  for (const text of [nx, eos, junos, "hello world", ""]) assert.throws(() => Topo.parseVxlanVteps(text, base), /VTEPs|Paste/);
  assert.throws(() => Topo.parseVxlanVteps("x".repeat(524289), base), /512 KB/);
});
test("the AOS-CX variant imports with parseVxlanVteps", () => {
  const imp = PacketWalk.tech("evpn", "aoscx").ui.topology.importers;
  assert.equal(imp.length, 1);
  assert.equal(imp[0].parse, Topo.parseVxlanVteps);
  assert.ok(Topo.parseVxlanVteps(imp[0].placeholder, base).leaves.length > base.leaves.length);
});
