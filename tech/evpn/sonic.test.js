"use strict";
// Edgecore Enterprise SONiC dialect: the same model and packets as NX-OS, Enterprise SONiC words (interface vxlan vtep1 with
// source-ip, map vni … vlan …, ip anycast-address, neigh-suppress, MCLAG with an anycast VTEP and per-peer primary-ip,
// Eth1/<n>, PortChannel<n>, Vrf-prefixed VRF names in commands) and Management Framework CLI commands, BUM by ingress
// replication only, the ESI use case unavailable, and the show vxlan remote vni importer.
// Sources: docs/design/specs/2026-12-06-edgecore-sonic-design.md.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js"), Topo = require("./topology.js"), D = require("./dialects.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const demo = C.demo, index = C.validate(demo);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (r) => r.steps.map((s) => s.id + "@" + s.at);
const colon = PacketWalk.net.colonMac;
const colonPackets = (stack) => stack && stack.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));
const allFields = (r) => [r.packet, ...r.steps.map((s) => s.packet)].flatMap((st) => (st ?? []).flatMap((l) => l.fields.map(([, v]) => String(v))));
const kit = P.forDialect("sonic");
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p]));
const run = (p, dialect, cfg = demo) => M.trace(cfg, C.validate(cfg), {...P.resolveFlow(p, cfg), dialect});
const trace = (flow) => M.trace(demo, index, {...flow, dialect: "sonic"});
const ep = (id) => demo.endpoints.find((e) => e.id === id);
const VIP = demo.vpcPairs[0].vip;

test("the EVPN pack offers Edgecore Enterprise SONiC, vendor Edgecore", () => {
  assert.deepEqual(PacketWalk.dialects("evpn").find(([d]) => d === "sonic"), ["sonic", "Edgecore Enterprise SONiC", "Edgecore"]);
  assert.equal(PacketWalk.dialectFor("evpn", "Edgecore"), "sonic");
  assert.equal(PacketWalk.vendorOfDialect("sonic"), "Edgecore");
  assert.equal(PacketWalk.vendorOfDialect("edgecore"), "Edgecore");
  assert.ok(PacketWalk.techsFor("Edgecore").some((t) => t.id === "evpn"));
  const t = PacketWalk.tech("evpn", "sonic");
  assert.equal(t.dialect, "sonic");
  assert.equal(t.trace(demo, index, {source: "web1", destination: "web2"}).dialect, "sonic");
});

test("sonicPort and sonicVrf name Enterprise SONiC interfaces and VRFs", () => {
  const {sonicPort, sonicVrf} = D.util;
  assert.equal(sonicPort("Eth1/5"), "Eth1/5");
  assert.equal(sonicPort("Ethernet1/5"), "Eth1/5");
  assert.equal(sonicPort("Eth1/49.3001"), "Eth1/49.3001");
  assert.equal(sonicPort("Po20"), "PortChannel20");
  assert.equal(sonicPort("Port-channel10"), "PortChannel10");
  assert.equal(sonicPort("PortChannel10"), "PortChannel10");
  assert.equal(sonicPort(undefined), undefined);
  assert.equal(sonicVrf("TENANT1"), "VrfTENANT1");
  assert.equal(sonicVrf("Vrf-tenant1"), "Vrf-tenant1");
});

test("BUM goes by ingress replication only: the lab's group is never used", () => {
  const f = {source: "app2", destination: "app1", traffic: "arp"};
  const r = trace(f), nx = M.trace(demo, index, {...f, dialect: "nxos"});
  assert.equal(fact(step(r, "lookup"), "Replication"), "Ingress (head-end)");
  assert.match(step(r, "lookup").detail, /239\.1\.1\.20 is not used/);
  assert.equal(step(r, "transit").label, "Spine");
  for (const v of allFields(r)) assert.doesNotMatch(v, /^2(2[4-9]|3\d)\./, v);
  assert.deepEqual(ids(r), ids(nx));
  assert.equal(step(r, "lookup").check.cmd, "show vxlan remote vni");
});

const available = presets.filter(([, p]) => kit.available(p, demo));
test("the ESI presets are unavailable with the reason; every other preset is available", () => {
  const off = presets.filter(([, p]) => !kit.available(p, demo)).map(([id]) => id);
  assert.deepEqual(off, ["esi/esi-alias", "esi/esi-down", "esi/esi-df", "esi/esi-bias"]);
  for (const [, p] of presets.filter(([id]) => id.startsWith("esi/"))) assert.match(kit.unavailableReason(p, demo), /MCLAG/);
  for (const [, p] of available) assert.equal(kit.unavailableReason(p, demo), undefined);
  // The MCLAG (vPC) presets stay available: the pair is modelled.
  assert.ok(available.some(([id]) => id === "vpc/vpc-orphan"));
  assert.equal(kit.typeLabels.vpcPairs, "MCLAG pair");
  assert.match(kit.packs.find((u) => u.id === "esi").title, /not modelled on Enterprise SONiC/);
});

test("every available SONiC preset equals NX-OS step for step, with a command on every step; packets match up to MAC notation except the group flood", () => {
  let n = 0;
  for (const [id, p] of available) {
    const so = run(p, "sonic"), nx = run(p, "nxos");
    assert.equal(so.dialect, "sonic");
    assert.equal(so.outcome, nx.outcome, id);
    assert.deepEqual(ids(so), ids(nx), id);
    for (const s of so.steps) {
      assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
      assert.match(s.check.cmd, /^show /, id + " " + s.id);
    }
    if (id !== "arp/flooded") {
      assert.deepEqual(so.steps.map((s) => s.packet), nx.steps.map((s) => colonPackets(s.packet)), id);
      assert.deepEqual(so.packet, colonPackets(nx.packet), id);
    }
    n++;
  }
  assert.equal(n, 22);
});

// Commands shown verbatim in the cited sources (prefixes); anything else must be marked approx (≈).
const VERIFIED = ["show vxlan tunnel", "show vxlan vlanvnimap", "show vxlan vrfvnimap", "show vxlan remote vni", "show vxlan remote mac",
  "show bgp l2vpn evpn route", "show bgp l2vpn evpn vni", "show bgp ipv4 unicast summary", "show mac address-table", "show ip arp vrf ",
  "show ip route", "show mclag brief", "show PortChannel summary", "show interface counters"];
const verified = (cmd) => VERIFIED.some((v) => cmd === v.trim() || cmd.startsWith(v.endsWith(" ") ? v : v + " ") || cmd === v);
test("every SONiC command is either shown verbatim in the cited sources or marked ≈", () => {
  const cmds = new Map();
  const runs = [...available.map(([, p]) => run(p, "sonic")),
    trace({source: "web1", destination: "web2", protocol: "TCP", dstPort: 443, unavailableSpine: "leaf2"}),
    trace({source: "web1", destination: "web6", protocol: "TCP", dstPort: 443})];
  for (const r of runs) for (const s of r.steps) {
    if (!verified(s.check.cmd)) assert.equal(s.check.approx, true, s.check.cmd + " must be ≈");
    cmds.set(s.check.cmd.replace(/ \S+$/, ""), s.check.approx);
  }
  assert.ok(cmds.size >= 12, [...cmds.keys()].join(" | "));
});

test("SONiC commands", () => {
  const web2 = ep("web2"), web4 = ep("web4");
  const bridged = trace({source: "web1", destination: "web2", protocol: "TCP", dstPort: 443});
  assert.equal(step(bridged, "ingress").check.cmd, "show vxlan vlanvnimap");
  assert.equal(step(bridged, "lookup").check.cmd, "show mac address-table address " + colon(web2.mac));
  assert.match(step(bridged, "lookup").check.why, /VxLAN DIP: 10\.0\.0\.2/);
  assert.equal(step(bridged, "encap").check.cmd, "show vxlan tunnel");
  assert.equal(step(bridged, "decap").check.cmd, "show vxlan vlanvnimap");
  assert.equal(step(bridged, "deliver").check.cmd, "show interface counters");

  const routed = trace({source: "web1", destination: "app1", protocol: "TCP", dstPort: 8080});
  assert.equal(step(routed, "gateway").check.cmd, "show running-configuration interface Vlan 10");
  assert.equal(step(routed, "gateway").check.approx, true);
  assert.match(step(routed, "gateway").check.why, /ip anycast-address/);
  assert.equal(step(routed, "lookup").check.cmd, "show ip route vrf VrfTENANT1");
  assert.equal(step(routed, "decap").check.cmd, "show vxlan vrfvnimap");
  assert.match(step(routed, "decap").check.why, /VNI 50001 maps to VrfTENANT1/);
  assert.match(step(routed, "encap").check.why, /Router MAC extended community/);

  const suppressed = trace({source: "web1", destination: "web2", traffic: "arp"});
  assert.equal(step(suppressed, "lookup").check.cmd, "show ip arp vrf VrfTENANT1");
  assert.match(step(suppressed, "lookup").check.why, /Type R.*VxLAN DIP: 10\.0\.0\.2.*neigh-suppress/);

  // MCLAG: the anycast VTEP (the shared source-ip) is the next hop and the outer source; primary-ip is the peer's own.
  const dual = trace({source: "web1", destination: "web4", protocol: "TCP", dstPort: 443});
  assert.equal(step(dual, "lookup").check.cmd, "show vxlan remote mac");
  assert.match(step(dual, "lookup").check.why, new RegExp("RemoteVTEP " + VIP.replace(/\./g, "\\.") + " \\(the pair’s anycast VTEP\\)"));
  assert.match(step(dual, "transit").check.why, /anycast VTEP 10\.0\.0\.34\/32/);
  assert.equal(step(dual, "deliver").check.cmd, "show mclag brief");
  assert.match(step(dual, "deliver").check.why, /MCLAG Interface PortChannel10/);
  const fromPair = trace({source: "web4", destination: "web1", protocol: "TCP", dstPort: 443});
  assert.equal(step(fromPair, "ingress").check.cmd, "show mclag brief");
  assert.equal(step(fromPair, "encap").check.cmd, "show vxlan interface");
  assert.equal(step(fromPair, "encap").check.approx, true);
  assert.match(step(fromPair, "encap").check.why, /source-ip 10\.0\.0\.34 .*primary-ip 10\.0\.0\.3/);
  const orphan = trace({source: "web1", destination: "web5", protocol: "TCP", dstPort: 443});
  assert.equal(step(orphan, "peer-link").check.cmd, "show mclag brief");
  assert.match(step(orphan, "peer-link").title, /MCLAG peer-link/);

  const inbound = M.trace(demo, index, {source: "ext", destination: "web1", externalIp: "203.0.113.50", protocol: "TCP", dstPort: 443, dialect: "sonic"});
  assert.equal(step(inbound, "ingress").check.cmd, "show bgp ipv4 unicast vrf VrfTENANT1 summary");
  assert.equal(step(inbound, "ingress").check.approx, true);
  assert.equal(web4.port, "Po10");
});

test("SONiC words: anycast VTEP, primary-ip, MCLAG, VxLAN DIP, neigh-suppress, PortChannel, colon MACs", () => {
  const dual = trace({source: "web1", destination: "web4", protocol: "TCP", dstPort: 443});
  const text = JSON.stringify(dual.steps.map((s) => [s.title, s.detail, s.facts]));
  assert.match(text, /anycast VTEP/);
  assert.match(text, /MCLAG/);
  assert.match(text, /PortChannel10/);
  assert.doesNotMatch(text, /[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}/i);
  const fromPair = trace({source: "web4", destination: "web1", protocol: "TCP", dstPort: 443});
  assert.match(step(fromPair, "encap").detail, /not its own primary-ip 10\.0\.0\.3/);
  const flooded = trace({source: "web1", destination: "web2", traffic: "arp", learned: false});
  assert.match(JSON.stringify(flooded.steps.map((s) => s.facts)), /neigh-suppress/);
});

const FORBIDDEN_SONIC = [/\bnve\d?\b/i, /vPC/, /\bVIP\b/, /\bPIP\b/, /NX-OS/, /anycast-gateway/, /fabric forwarding/, /l2route/, /suppression-cache/, /CFSoE/, /show nve/, /vn-segment/,
  /Vxlan1/, /\bMLAG\b/, /ip address virtual/, /virtual-router(?!-id)/, /Ethernet\d/, /Port-Channel/, /\bEOS\b/, /Arista/,
  /lo0\.0/, /\birb\.\d/, /xe-0\//, /\bae\d/, /show ethernet-switching/, /show route table/, /show evpn/, /vtep\.327/, /Junos/,
  /interface vxlan 1\b/, /active-gateway/, /\bVSX\b/, /\bISL\b/, /\b1\/1\/\d/, /show interface vxlan/, /show mac-address-table/, /AOS-CX/, /Aruba/,
  /irb0/, /mac-vrf/, /system0\.0/, /network-instance/, /ethernet-1\//, /\blag\d/, /SR Linux/, /Nokia/, /show tunnel/, /\bPo\d/];
const DOTTED = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/i;
const leaks = (t) => [...FORBIDDEN_SONIC, DOTTED].filter((re) => re.test(t)).map(String);
const texts = (r) => [r.stopText, r.deliverText, r.host, ...Object.values(r.nodes).flatMap((n) => [n.label, n.port]),
  ...r.links.map((l) => l[2]?.label), ...r.steps.flatMap((s) => [s.label, s.title, s.detail, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter(Boolean);
const clone = (cfg) => JSON.parse(JSON.stringify(cfg));
test("no SONiC run says another vendor's word (demo, a lab without the pair, failures)", () => {
  const noPair = clone(demo);
  delete noPair.vpcPairs;
  for (const e of noPair.endpoints) delete e.vpc;
  let n = 0;
  for (const cfg of [demo, noPair]) for (const [id, p] of presets.filter(([, p]) => kit.available(p, cfg))) {
    for (const t of texts(run(p, "sonic", cfg))) assert.deepEqual(leaks(t), [], id + ": " + t);
    n++;
  }
  for (const x of [{unavailableSpine: "leaf2"}, {unavailableSpine: "leaf3"}, {unavailableSpine: "spine1"}])
    for (const t of texts(trace({source: "web1", destination: "web4", protocol: "TCP", dstPort: 443, ...x}))) assert.deepEqual(leaks(t), [], t);
  // A custom trace to the ES host still walks, in neutral words.
  for (const t of texts(trace({source: "web1", destination: "web6", protocol: "TCP", dstPort: 443}))) assert.deepEqual(leaks(t), [], t);
  assert.ok(n >= 40);
});

test("SONiC use-case texts, labels, notes and verify commands never use another vendor's word", () => {
  const t = PacketWalk.tech("evpn", "sonic"), ui = t.ui, uc = t.useCases;
  const list = [ui.tagline, ui.mapperIntro, ui.failable.label, ...ui.notes,
    ...ui.endpoints(demo, index).map(([, l]) => l), ...ui.failable.choices(demo).map(([, l]) => l),
    ...ui.topology.leafFields.map((f) => f.label), ...ui.topology.importers.flatMap((i) => [i.label, i.help, i.placeholder]),
    ...Object.values(uc.typeLabels), ...Object.values(uc.schema).flat().map((f) => f.label),
    ...uc.packs.flatMap((u) => [u.title, u.summary, u.group, ...u.verify.map((v) => uc.resolve(v, demo)), ...u.presets.map((p) => p.label)])];
  // The lab file's own names may be named where the text says how they are mapped (Po20 is shown as PortChannel20).
  const labNames = (x) => x.replace(/\bPo\d+(?= in the lab file| is shown|\)| or Po|; shown)|(?<=or |and )Po\d+(?=;| \(shown)/g, "");
  for (const x of list) assert.deepEqual(leaks(labNames(x)), [], x);
  assert.deepEqual(leaks(labNames(ui.editorIntro.replace(/vpcPairs|vpc: true/g, ""))), [], ui.editorIntro);
  const lines = uc.packs.flatMap((u) => u.verify.map((v) => uc.resolve(v, demo)));
  for (const l of lines) assert.doesNotMatch(l, /\bPo\d|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}|vrf TENANT1/, l);
  assert.ok(lines.some((l) => /show ip route vrf VrfTENANT1/.test(l)));
  assert.ok(lines.some((l) => /PortChannel1\b/.test(l)));
  assert.ok(lines.some((l) => /PortChannel10\b/.test(l)));
  assert.ok(lines.some((l) => /20:20:00:00:00:aa/.test(l)));
});

// ---- Importer: show vxlan remote vni ----
const base = (({vpcPairs, ...rest}) => ({...rest, leaves: rest.leaves.slice(0, 2), links: rest.links.filter(([l]) => l === "leaf1" || l === "leaf2"),
  endpoints: rest.endpoints.filter((e) => e.leaf === "leaf1" || e.leaf === "leaf2"), ethernetSegments: undefined}))(demo);
delete base.ethernetSegments;
for (const e of base.endpoints) delete e.es;
const sonicOutput = `Vlan      Tunnel           Group      VNI
====      ======           =====      ===
Vlan10    10.0.0.2         internal   10010
Vlan10    10.0.0.3         internal   10010
Vlan20    10.0.0.4         internal   10020
`;
test("the SONiC importer adds remote VTEPs as leaves linked to every spine", () => {
  const r = Topo.parseVxlanRemoteVni(sonicOutput, base);
  assert.deepEqual(r.leaves.map((l) => [l.id, l.vtep]), [["leaf1", "10.0.0.1"], ["leaf2", "10.0.0.2"], ["leaf3", "10.0.0.3"], ["leaf4", "10.0.0.4"]]);
  assert.equal(r.links.length, 8);
  assert.deepEqual(r.spines, base.spines);
  assert.match(r.notes[0], /3 peers: 2 new leaves/);
  C.validate({...base, ...r});
  // The Group column is optional (single-site fabrics).
  assert.equal(Topo.parseVxlanRemoteVni("Vlan10    10.0.0.5    10010", base).leaves.at(-1).vtep, "10.0.0.5");
});
test("the SONiC importer never adds an MCLAG pair's anycast VTEP as a leaf", () => {
  const r = Topo.parseVxlanRemoteVni(sonicOutput.replace("10.0.0.3         internal", "10.0.0.34        internal"), demo);
  assert.ok(!r.leaves.some((l) => l.vtep === "10.0.0.34"));
  assert.ok(r.notes.some((n) => /10\.0\.0\.34 is the shared VTEP/.test(n)));
});
test("the SONiC importer rejects NX-OS, EOS, Junos, AOS-CX and SR Linux output, and garbage", () => {
  const nx = "Interface Peer-IP          State LearnType Uptime   Router-Mac\nnve1      10.0.0.3         Up    CP        01:15:09 5254.0003.0003";
  const eos = "Remote VTEPS for Vxlan1:\n\nVTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n-------------- ------------------- -------------------------- --------------\n10.0.0.3       control plane       control plane              unicast, flood";
  const junos = "Logical System Name       Id  SVTEP-IP         IFL   L3-Idx\n<default>                 0   10.0.0.1         lo0.0    0\n RVTEP-IP         IFL-Idx   Interface    NH-Id\n 10.0.0.2         586       vtep.32769   1752";
  const cx = "Source          Destination     Origin      Status          VNI      VLAN   VRF\n10.0.0.1        10.0.0.2        evpn        operational     10010    10     --";
  const srl = "| VTEP Address |    Index     | Number of Bridge |\n| 10.0.0.2     | 160078821962 | 1                |";
  for (const text of [nx, eos, junos, cx, srl, "hello world", "Vlan Tunnel Group VNI", ""]) assert.throws(() => Topo.parseVxlanRemoteVni(text, base), /remote VTEPs|Paste/);
  assert.throws(() => Topo.parseVxlanRemoteVni("x".repeat(524289), base), /512 KB/);
});
test("the SONiC variant imports with parseVxlanRemoteVni", () => {
  const imp = PacketWalk.tech("evpn", "sonic").ui.topology.importers;
  assert.equal(imp.length, 1);
  assert.equal(imp[0].parse, Topo.parseVxlanRemoteVni);
  assert.ok(Topo.parseVxlanRemoteVni(imp[0].placeholder, base).leaves.length > base.leaves.length);
});
