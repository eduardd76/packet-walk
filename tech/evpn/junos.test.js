"use strict";
// Juniper Junos dialect: the same model and packets as NX-OS, Junos words and commands, no Cisco or Arista word,
// the vPC/MLAG use case unavailable (Junos dual-homes with ESI-LAG), and the show ethernet-switching
// vxlan-tunnel-end-point remote importer.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js"), Topo = require("./topology.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const demo = C.demo, index = C.validate(demo);
const clone = (cfg) => JSON.parse(JSON.stringify(cfg));
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const kit = P.forDialect("junos");
const REASON = "Junos EVPN-VXLAN fabrics do not share one VTEP between two leaves (vPC/MLAG style); they dual-home hosts with EVPN multihoming (ESI-LAG), which Juniper recommends over MC-LAG. See the ESI card.";
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p, u]));
const available = presets.filter(([, p]) => kit.available(p, demo));
const run = (p, dialect, cfg = demo) => M.trace(cfg, C.validate(cfg), {...P.resolveFlow(p, cfg), dialect});
// NX-OS packets as this vendor prints them: the same headers, MACs in colon form.
const colonPackets = (stack) => stack && stack.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));

// Words only NX-OS or Arista EOS use.
const FORBIDDEN = [/\bnve\d?\b/i, /vPC/, /\bVIP\b/, /\bPIP\b/, /NX-OS/, /anycast-gateway/, /fabric forwarding/, /l2route/, /Vxlan1/, /MLAG/,
  /\bEOS\b/, /Arista/, /Ethernet\d/, /Port-Channel/, /\bVlan\d/, /show vxlan/, /show nve/, /show bgp l2vpn/, /suppression-cache/, /CFSoE/, /advertise-pip/];
const leaks = (t) => FORBIDDEN.filter((re) => re.test(t)).map(String);
const texts = (r) => [r.stopText, r.deliverText, r.host, ...Object.values(r.nodes).flatMap((n) => [n.label, n.port]),
  ...r.links.map((l) => l[2]?.label), ...r.steps.flatMap((s) => [s.label, s.title, s.detail, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter(Boolean);

test("the EVPN pack offers Juniper Junos, vendor Juniper", () => {
  assert.deepEqual(PacketWalk.dialects("evpn").find(([d]) => d === "junos"), ["junos", "Juniper Junos", "Juniper"]);
  assert.ok(PacketWalk.vendorsOf("evpn").includes("Juniper"));
  assert.equal(PacketWalk.dialectFor("evpn", "Juniper"), "junos");
  const t = PacketWalk.tech("evpn", "junos");
  assert.equal(t.dialect, "junos");
  assert.equal(t.trace(demo, index, {source: "web1", destination: "web2"}).dialect, "junos");
});

// Junos ignores the lab's shared-VTEP pair: Leaf-3 and Leaf-4 are ordinary leaves on their own lo0.0 addresses.
const SHARED = demo.vpcPairs[0].vip, OWN = new Set(demo.leaves.map((l) => l.vtep));
const outerAddrs = (r) => r.steps.flatMap((s) => (s.packet ?? []).filter((l) => l.id === "outer-ip").flatMap((l) => l.fields.map(([, v]) => String(v).split(" ")[0])));
test("every available Junos preset has the same steps and outcome as NX-OS and a command on every step; packets match unless the pair is involved", () => {
  assert.ok(available.length >= 20);
  let touched = 0;
  for (const [id, p] of available) {
    const jn = run(p, "junos"), nx = run(p, "nxos");
    assert.equal(jn.dialect, "junos");
    assert.equal(jn.outcome, nx.outcome, id);
    assert.deepEqual(jn.steps.map((s) => s.id + "@" + s.at), nx.steps.map((s) => s.id + "@" + s.at), id);
    for (const s of jn.steps) assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
    if (JSON.stringify(nx).includes(SHARED)) {
      touched++;
      assert.ok(!JSON.stringify(jn).includes(SHARED), id + " never mentions the shared VTEP");
      for (const a of outerAddrs(jn)) assert.ok(OWN.has(a) || /^2\d\d\./.test(a), id + ": outer address " + a + " is a leaf's own lo0.0 (or a group)");
    } else {
      assert.deepEqual(jn.steps.map((s) => s.packet), nx.steps.map((s) => colonPackets(s.packet)), id);
      assert.deepEqual(jn.packet, colonPackets(nx.packet), id);
    }
  }
  assert.ok(touched >= 3);
});
test("Junos: a Leaf-4 source uses its own lo0.0, and flood lists name Leaf-3 and Leaf-4 separately", () => {
  const esi = M.trace(demo, index, {source: "web5", destination: "web6", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.equal(fact(step(esi, "encap"), "Outer source"), "10.0.0.4");
  const flood = M.trace(demo, index, {source: "web1", destination: "web2", traffic: "arp", learned: false, dialect: "junos"});
  assert.equal(fact(step(flood, "lookup"), "Fabric copies"), "10.0.0.2, 10.0.0.3, 10.0.0.4");
  assert.ok(!flood.links.some((l) => l[2]?.kind === "peer"));
  // A dual-attached lab host is single-homed on its leaf in Junos mode.
  const dual = M.trace(demo, index, {source: "web1", destination: "web4", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.equal(dual.outcome, "deliver");
  assert.equal(step(dual, "deliver").at, "leaf3");
  assert.ok(!JSON.stringify(dual).includes(SHARED));
});
test("Junos: MACs in colon form in prose and facts; ESI MACs on an esi. interface; DF per ESI; multicast VNI flagged", () => {
  const dotted = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/i;
  for (const [id, p] of available) for (const s of run(p, "junos").steps)
    for (const t of [s.title, s.detail, ...s.facts.flat().map(String)]) assert.doesNotMatch(t, dotted, id + " " + s.id + ": " + t);
  const routed = M.trace(demo, index, {source: "web1", destination: "app1", protocol: "TCP", dstPort: 8080, dialect: "junos"});
  assert.match(step(routed, "gateway").detail, /20:20:00:00:00:aa/);
  const esi = M.trace(demo, index, {source: "web5", destination: "web6", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.equal(fact(step(esi, "lookup"), "Points to"), "esi.17xx (ESI 00:00:00:00:00:00:00:00:01:01 → VTEPs 10.0.0.1, 10.0.0.2)");
  const df = M.trace(demo, index, {source: "web5", destination: "web6", traffic: "arp", learned: false, dialect: "junos"});
  assert.match(step(df, "df").check.why, /In default-switch \(VLAN-aware bundle\) Junos elects one DF per ESI, using the lowest VLAN on the segment, so the same leaf is DF for every VLAN of ES-1; the twin computes it from VLAN 10\./);
  assert.doesNotMatch(step(df, "df").detail, /share the BUM load across VLANs/);
  const mc = M.trace(demo, index, {source: "app2", destination: "app1", traffic: "arp", dialect: "junos"});
  assert.match(step(mc, "lookup").detail, /VNI 10020 uses multicast group 239\.1\.1\.20 \(the lab’s group, kept for comparison; QFX EVPN-VXLAN fabrics use ingress replication\)/);
  const sup = M.trace(demo, index, {source: "web1", destination: "web2", traffic: "arp", dialect: "junos"});
  assert.equal(step(sup, "lookup").check.cmd, "show evpn database mac-address 00:50:00:00:10:12 extensive");
  assert.match(step(sup, "lookup").check.why, /show ethernet-switching evpn arp-table/);
  const br = M.trace(demo, index, {source: "web1", destination: "web2", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.match(step(br, "encap").check.why, /Type-3 \(IMET\) route/);
});
test("NX-OS keeps the per-VLAN DF wording", () => {
  const df = M.trace(demo, index, {source: "web5", destination: "web6", traffic: "arp", learned: false, dialect: "nxos"});
  assert.match(step(df, "df").detail, /share the BUM load across VLANs/);
});

test("no Junos run says an NX-OS or Arista word (demo and a lab without the pair)", () => {
  const noPair = clone(demo);
  delete noPair.vpcPairs;
  for (const ep of noPair.endpoints) delete ep.vpc;
  for (const cfg of [demo, noPair]) for (const [id, p] of presets.filter(([, p]) => kit.available(p, cfg)))
    for (const t of texts(run(p, "junos", cfg))) assert.deepEqual(leaks(t), [], id + ": " + t);
});

test("Junos words: irb.<vlan>, lo0.0, xe-0/0/<n>, ae<n>, vni under vlans, the Junos ESI form", () => {
  const routed = M.trace(demo, index, {source: "web1", destination: "app1", protocol: "TCP", dstPort: 8080, dialect: "junos"});
  assert.match(step(routed, "gateway").detail, /irb\.10/);
  assert.equal(step(routed, "gateway").check.cmd, "show interfaces irb.10 terse");
  assert.equal(fact(step(routed, "egress-lookup"), "Next hop"), "Local, irb.20");
  assert.equal(routed.nodes.web.port, "xe-0/0/1 · VLAN 10");
  assert.match(step(routed, "ingress").detail, /vxlan vni 10010/);
  assert.equal(step(routed, "lookup").check.cmd, "show route table Tenant-1.inet.0 192.168.20.21".replace("Tenant-1", demo.vrfs[0].name));
  assert.equal(step(routed, "transit").check.cmd, "show route table inet.0 10.0.0.2");
  const esi = M.trace(demo, index, {source: "web5", destination: "web6", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.equal(esi.nodes.app.port, "ae20 · ES-1 · VLAN 10");
  assert.match(step(esi, "lookup").detail, /ESI 00:00:00:00:00:00:00:00:01:01/);
  const df = M.trace(demo, index, {source: "web5", destination: "web6", traffic: "arp", learned: false, dialect: "junos"});
  assert.equal(step(df, "df").check.cmd, "show evpn instance extensive");
  assert.match(step(esi, "deliver").detail, /esi 00:00:00:00:00:00:00:00:01:01 with all-active/);
  assert.match(step(esi, "deliver").detail, /lacp system-id 00:00:00:00:01:01/);
  const out = M.trace(demo, index, {source: "web1", destination: "ext", externalIp: "203.0.113.50", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.equal(out.nodes.app.port, "xe-0/0/49.3001 · VLAN 3001");
  const inb = M.trace(demo, index, {source: "ext", destination: "web1", externalIp: "203.0.113.50", protocol: "TCP", dstPort: 443, dialect: "junos"});
  assert.equal(step(inb, "ingress").check.cmd, "show bgp summary instance " + demo.vrfs[0].name);
});

test("NX-OS and EOS keep their SVI names (the Junos terms do not change them)", () => {
  for (const [d, name] of [["nxos", "Local, Vlan20"], ["eos", "Local, Vlan20"]]) {
    const r = M.trace(demo, index, {source: "web1", destination: "app1", protocol: "TCP", dstPort: 8080, dialect: d});
    assert.equal(fact(step(r, "egress-lookup"), "Next hop"), name);
  }
});

test("Call 1: in Junos the vPC/MLAG presets are unavailable with the reason; the hosts stay in the lab", () => {
  const vpc = kit.packs.find((u) => u.id === "vpc");
  assert.equal(vpc.title, "vPC / MLAG (not used on Junos)");
  for (const p of vpc.presets) {
    assert.equal(kit.available(p, demo), false, p.id);
    assert.equal(kit.unavailableReason(p, demo), REASON, p.id);
  }
  assert.ok(demo.endpoints.some((e) => e.id === "web4" && e.vpc));
  // Every other preset on the sample stays available, and has no reason.
  for (const [id, p, u] of presets.filter(([, , u]) => u.id !== "vpc")) {
    assert.equal(kit.available(p, demo), true, id);
    assert.equal(kit.unavailableReason(p, demo), undefined, id);
  }
  // NX-OS and EOS keep the vPC/MLAG presets.
  for (const d of ["nxos", "eos"]) for (const p of vpc.presets) assert.equal(P.forDialect(d).available(p, demo), true, d + " " + p.id);
});

test("Junos use-case texts, labels, notes and verify commands never use an NX-OS or Arista word (except the Call-1 reason and the vPC card title)", () => {
  const t = PacketWalk.tech("evpn", "junos"), ui = t.ui, uc = t.useCases;
  const list = [ui.tagline, ui.mapperIntro, ui.failable.label, ...ui.notes,
    ...ui.endpoints(demo, index).map(([, l]) => l), ...ui.failable.choices(demo).map(([, l]) => l),
    ...ui.topology.leafFields.map((f) => f.label), ...ui.topology.importers.flatMap((i) => [i.label, i.help, i.placeholder]),
    ...Object.values(uc.typeLabels), ...Object.values(uc.schema).flat().map((f) => f.label),
    ...uc.packs.flatMap((u) => [...(u.id === "vpc" ? [] : [u.title]), u.summary, u.group, ...u.verify.map((v) => uc.resolve(v, demo)), ...u.presets.map((p) => p.label)])];
  for (const x of list) assert.deepEqual(leaks(x), [], x);
  assert.deepEqual(leaks(ui.editorIntro.replace(/vpcPairs|vpc: true/g, "")), [], ui.editorIntro);
  // Verify lines name ports and MACs the Junos way.
  const lines = uc.packs.flatMap((u) => u.verify.map((v) => uc.resolve(v, demo)));
  for (const l of lines) assert.doesNotMatch(l, /\bEth\d|\bPo\d|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}/, l);
  assert.ok(lines.some((l) => /ae20/.test(l)));
  assert.ok(lines.some((l) => /show ethernet-switching vxlan-tunnel-end-point remote/.test(l)));
});

test("NX-OS, EOS and Junos variants share use cases, presets and storage", () => {
  const nx = PacketWalk.tech("evpn", "nxos"), jn = PacketWalk.tech("evpn", "junos");
  assert.equal(nx.id, jn.id);
  assert.equal(nx.sample, jn.sample);
  assert.deepEqual(jn.useCases.packs.map((u) => u.id + ":" + u.presets.map((p) => p.id)), nx.useCases.packs.map((u) => u.id + ":" + u.presets.map((p) => p.id)));
});

// ---- Importer: show ethernet-switching vxlan-tunnel-end-point remote ----
const base = (({vpcPairs, ...rest}) => ({...rest, leaves: rest.leaves.slice(0, 2), links: rest.links.filter(([l]) => l === "leaf1" || l === "leaf2"),
  endpoints: rest.endpoints.filter((e) => e.leaf === "leaf1" || e.leaf === "leaf2")}))(demo);
const junosOutput = `
Logical System Name       Id  SVTEP-IP         IFL   L3-Idx    SVTEP-Mode    ELP-SVTEP-IP
<default>                 0   10.0.0.1         lo0.0    0
 RVTEP-IP         IFL-Idx   Interface    NH-Id   RVTEP-Mode  ELP-IP        Flags
 10.0.0.2         586       vtep.32769   1752    RNVE
    VNID          MC-Group-IP
    10010         0.0.0.0
    10020         0.0.0.0
 10.0.0.3         587       vtep.32770   1753    RNVE
    VNID          MC-Group-IP
    10010         0.0.0.0
 10.0.0.4         588       vtep.32771   1754    RNVE
    VNID          MC-Group-IP
    10010         0.0.0.0
`;
test("the Junos importer adds remote VTEPs as leaves linked to every spine", () => {
  const r = Topo.parseRemoteVteps(junosOutput, base);
  assert.deepEqual(r.leaves.map((l) => [l.id, l.vtep]), [["leaf1", "10.0.0.1"], ["leaf2", "10.0.0.2"], ["leaf3", "10.0.0.3"], ["leaf4", "10.0.0.4"]]);
  assert.equal(r.links.length, 8);
  assert.deepEqual(r.spines, base.spines);
  assert.match(r.notes[0], /3 peers: 2 new leaves/);
  C.validate({...base, ...r});
});
test("the Junos importer reads the L2-RTT layout of recent releases", () => {
  const text = `Logical System Name       Id  SVTEP-IP         IFL   L3-Idx    SVTEP-Mode    ELP-SVTEP-IP
<default>                 0   10.0.0.1         lo0.0    0
 RVTEP-IP  L2-RTT  IFL-Idx  Interface  NH-Id  RVTEP-Mode  ELP-IP  Flags
 10.0.0.2   default-switch   1743   vtep.32769   1734   RNVE
 10.0.0.7   default-switch   1744   vtep.32770   1735   RNVE
`;
  const r = Topo.parseRemoteVteps(text, base);
  assert.deepEqual(r.leaves.map((l) => l.vtep), ["10.0.0.1", "10.0.0.2", "10.0.0.7"]);
});
test("the Junos importer reads the older layout without an Interface column, and adds the local SVTEP", () => {
  const old = `Logical System Name       Id  SVTEP-IP         IFL   L3-Idx
<default>                 0   10.0.0.9         lo0.0    0
 RVTEP-IP         IFL-Idx   NH-Id
 10.0.0.2         586       1752
    VNID          MC-Group-IP
    10010         0.0.0.0
`;
  const r = Topo.parseRemoteVteps(old, base);
  assert.deepEqual(r.leaves.map((l) => l.vtep), ["10.0.0.1", "10.0.0.2", "10.0.0.9"]);
});
test("the Junos importer never adds a pair's shared VTEP as a leaf", () => {
  const r = Topo.parseRemoteVteps(junosOutput.replace(/10\.0\.0\.3 /, "10.0.0.34"), demo);
  assert.ok(!r.leaves.some((l) => l.vtep === "10.0.0.34"));
  assert.ok(r.notes.some((n) => /10\.0\.0\.34 is the shared VTEP/.test(n)));
});
test("the Junos importer rejects NX-OS and EOS output, and garbage", () => {
  const nx = "Interface Peer-IP          State LearnType Uptime   Router-Mac\nnve1      10.0.0.3         Up    CP        01:15:09 5254.0003.0003";
  const eos = "Remote VTEPS for Vxlan1:\n\nVTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n-------------- ------------------- -------------------------- --------------\n10.0.0.3       control plane       control plane              unicast, flood";
  for (const text of [nx, eos, "hello world", "10.0.0.3 586 1752", ""]) assert.throws(() => Topo.parseRemoteVteps(text, base), /RVTEP|Paste/);
  assert.throws(() => Topo.parseRemoteVteps("x".repeat(524289), base), /512 KB/);
});
test("the Junos variant imports with parseRemoteVteps", () => {
  const imp = PacketWalk.tech("evpn", "junos").ui.topology.importers;
  assert.equal(imp.length, 1);
  assert.equal(imp[0].parse, Topo.parseRemoteVteps);
  assert.ok(Topo.parseRemoteVteps(imp[0].placeholder, base).leaves.length > base.leaves.length);
});
