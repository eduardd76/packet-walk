"use strict";
// Nokia SR Linux dialect: the same model and packets as NX-OS, SR Linux words (network-instances, system0.0, irb0.<n>,
// vxlan1.<vni>, ethernet-1/<n>, lag<n>) and commands, the vPC/MLAG use case unavailable (SR Linux dual-homes with an
// ethernet-segment), BUM by ingress replication only, symmetric IRB as Type-5 host routes, and the
// show tunnel vxlan-tunnel all importer.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js"), Topo = require("./topology.js"), D = require("./dialects.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const demo = C.demo, index = C.validate(demo);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];

test("the EVPN pack offers Nokia SR Linux, vendor Nokia", () => {
  assert.deepEqual(PacketWalk.dialects("evpn").find(([d]) => d === "srl"), ["srl", "Nokia SR Linux", "Nokia"]);
  assert.equal(PacketWalk.dialectFor("evpn", "Nokia"), "srl");
  assert.equal(PacketWalk.vendorOfDialect("srl"), "Nokia");
  assert.equal(PacketWalk.vendorOfDialect("nokia"), "Nokia");
  assert.ok(PacketWalk.techsFor("Nokia").some((t) => t.id === "evpn"));
  const t = PacketWalk.tech("evpn", "srl");
  assert.equal(t.dialect, "srl");
  assert.equal(t.trace(demo, index, {source: "web1", destination: "web2"}).dialect, "srl");
});

test("srlPort names SR Linux interfaces", () => {
  const {srlPort} = D.util;
  assert.equal(srlPort("Eth1/5"), "ethernet-1/5");
  assert.equal(srlPort("Ethernet1/5"), "ethernet-1/5");
  assert.equal(srlPort("Eth1/49.3001"), "ethernet-1/49.3001");
  assert.equal(srlPort("Po20"), "lag20");
  assert.equal(srlPort(undefined), undefined);
});

// ---- Call 2: BUM by ingress replication only ----
const ids = (r) => r.steps.map((s) => s.id + "@" + s.at);
const allFields = (r) => [r.packet, ...r.steps.map((s) => s.packet)].flatMap((st) => (st ?? []).flatMap((l) => l.fields.map(([, v]) => String(v))));
test("Call 2: SR Linux floods by ingress replication, never to a group", () => {
  const f = {source: "app2", destination: "app1", traffic: "arp"};
  const r = M.trace(demo, index, {...f, dialect: "srl"}), nx = M.trace(demo, index, {...f, dialect: "nxos"});
  assert.equal(fact(step(r, "lookup"), "Replication"), "Ingress (head-end)");
  assert.equal(fact(step(r, "lookup"), "Fabric copies"), "10.0.0.2, 10.0.0.3, 10.0.0.4");
  assert.equal(fact(step(r, "encap"), "Outer destination"), "10.0.0.2 (one of 3 copies)");
  assert.equal(step(r, "transit").label, "Spine");
  assert.match(step(r, "lookup").detail, /239\.1\.1\.20 is not used/);
  for (const v of allFields(r)) assert.doesNotMatch(v, /^2(2[4-9]|3\d)\./, v);
  assert.deepEqual(ids(r), ids(nx));
  // The glean ARP into the App VNI also goes by ingress replication.
  const glean = M.trace(demo, index, {source: "web1", destination: "app1", protocol: "TCP", dstPort: 8080, learned: false, dialect: "srl"});
  assert.match(step(glean, "lookup").detail, /by that VNI’s replication \(ingress replication\)/);
});
// ---- Call 3: symmetric IRB as Type-5 host routes (EVPN IFL) ----
const clone = (cfg) => JSON.parse(JSON.stringify(cfg));
// NX-OS packets as SR Linux prints them: the same headers, MACs in colon form.
const colonPackets = (stack) => stack && stack.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, PacketWalk.net.colonMacs(v)])}));
const kit = P.forDialect("srl");
const presetOf = (path) => { const [u, p] = path.split("/"); return kit.packs.find((x) => x.id === u).presets.find((x) => x.id === p); };
const runPreset = (path, dialect, cfg = demo) => M.trace(cfg, C.validate(cfg), {...P.resolveFlow(presetOf(path), cfg), dialect});
// A lab without the shared-VTEP pair and with a routed host on Leaf-4, so a routed flow reaches the ES host by aliasing.
const lab3 = clone(demo);
delete lab3.vpcPairs;
for (const ep of lab3.endpoints) delete ep.vpc;
lab3.endpoints.push({id: "app3", name: "App-3", vni: "v20", leaf: "leaf4", ip: "192.168.20.23", mac: "0050.0000.2023", port: "Eth1/7"});
const TWO = /two VNIs|two labels|its two labels/;
test("Call 3: routed lookups name Type-5 host routes, not two-label Type-2 routes", () => {
  const runs = [...["routing/route", "routing/return", "routing/alternate", "silent/after", "border/inbound"].map((p) => [p, runPreset(p, "srl"), runPreset(p, "nxos"), true]),
    ...[{}, {unavailableSpine: "es-link:leaf1"}].map((x) => ["alias" + JSON.stringify(x), ...["srl", "nxos"].map((d) =>
      M.trace(lab3, C.validate(lab3), {source: "app3", destination: "web6", protocol: "TCP", dstPort: 8080, ...x, dialect: d})), true]),
    ["esi-local", ...["srl", "nxos"].map((d) => M.trace(demo, index, {source: "app1", destination: "web6", protocol: "TCP", dstPort: 8080, dialect: d})), false]];
  for (const [id, r, nx, remote] of runs) {
    for (const s of r.steps) for (const t of [s.title, s.detail, ...s.facts.flat().map(String)]) assert.doesNotMatch(t, TWO, id + " " + s.id + ": " + t);
    if (remote) assert.match(step(r, "lookup").detail, /Type-5/, id);
    assert.deepEqual(r.steps.map((s) => s.packet), nx.steps.map((s) => colonPackets(s.packet)), id);
    assert.deepEqual(ids(r), ids(nx), id);
  }
  const route = runPreset("routing/route", "srl");
  assert.equal(fact(step(route, "lookup"), "Labels"), "L3VNI 50001 (Type-5 IP prefix route)");
  assert.match(step(route, "lookup").detail, /ipv4 arp host-route populate dynamic/);
  assert.equal(fact(step(runPreset("border/inbound", "srl"), "lookup"), "EVPN route"), "Type-5 IP prefix (/32 host route)");
  const alias = M.trace(lab3, C.validate(lab3), {source: "app3", destination: "web6", protocol: "TCP", dstPort: 8080, dialect: "srl"});
  assert.match(step(alias, "lookup").detail, /ECMP, ≈/);
  const glean = runPreset("silent/first", "srl");
  assert.match(step(glean, "lookup").detail, /a Type-5 host route/);
  assert.doesNotMatch(step(glean, "stop").detail, /Type-2/);
});
test("NX-OS keeps the Type-2 symmetric IRB wording", () => {
  assert.match(step(runPreset("routing/route", "nxos"), "lookup").detail, /That route carries two VNIs/);
  assert.equal(fact(step(runPreset("border/inbound", "nxos"), "lookup"), "EVPN route"), "Type-2 MAC/IP");
});
// ---- Call 1: no shared VTEP; SR Linux words ----
const REASON = "SR Linux has no MC-LAG and never shares one VTEP between two leaves: it dual-homes a host with EVPN multihoming, an ethernet-segment on a LAG of both leaves (all-active). See the ESI card.";
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, p, u]));
const available = presets.filter(([, p]) => kit.available(p, demo));
const run = (p, dialect, cfg = demo) => M.trace(cfg, C.validate(cfg), {...P.resolveFlow(p, cfg), dialect});
const SHARED = demo.vpcPairs[0].vip, OWN = new Set(demo.leaves.map((l) => l.vtep));
test("Call 1: the vPC presets are unavailable on SR Linux with the reason; the hosts stay in the lab", () => {
  const vpc = kit.packs.find((u) => u.id === "vpc");
  assert.equal(vpc.title, "Shared-VTEP pair / MC-LAG (not used on SR Linux)");
  for (const p of vpc.presets) {
    assert.equal(kit.available(p, demo), false, p.id);
    assert.equal(kit.unavailableReason(p, demo), REASON, p.id);
  }
  assert.ok(demo.endpoints.some((e) => e.id === "web4" && e.vpc));
  for (const [id, p] of presets.filter(([, , u]) => u.id !== "vpc")) {
    assert.equal(kit.available(p, demo), true, id);
    assert.equal(kit.unavailableReason(p, demo), undefined, id);
  }
  assert.equal(available.length, 21);
  for (const d of ["nxos", "eos", "aoscx"]) for (const p of vpc.presets) assert.equal(P.forDialect(d).available(p, demo), true, d + " " + p.id);
});
test("SR Linux: pair members are ordinary leaves on their own system0.0", () => {
  const esi = M.trace(demo, index, {source: "web5", destination: "web6", protocol: "TCP", dstPort: 443, dialect: "srl"});
  assert.equal(fact(step(esi, "encap"), "Outer source"), "10.0.0.4");
  const flood = M.trace(demo, index, {source: "web1", destination: "web2", traffic: "arp", learned: false, dialect: "srl"});
  assert.equal(fact(step(flood, "lookup"), "Fabric copies"), "10.0.0.2, 10.0.0.3, 10.0.0.4");
  assert.ok(!flood.links.some((l) => l[2]?.kind === "peer"));
  const dual = M.trace(demo, index, {source: "web1", destination: "web4", protocol: "TCP", dstPort: 443, dialect: "srl"});
  assert.equal(dual.outcome, "deliver");
  assert.equal(step(dual, "deliver").at, "leaf3");
  for (const [id, p] of available) assert.ok(!JSON.stringify(run(p, "srl")).includes(SHARED), id);
});
test("SR Linux words: irb0.<vlan>, mac-vrf-<vlan>, vxlan1.<vni>, ethernet-1/<n>, lag<n>, the ethernet-segment", () => {
  const routed = runPreset("routing/route", "srl");
  assert.match(step(routed, "gateway").detail, /irb0\.10/);
  assert.match(step(routed, "gateway").detail, /anycast-gw/);
  assert.equal(fact(step(routed, "egress-lookup"), "Next hop"), "Local, irb0.20");
  assert.equal(routed.nodes.web.port, "ethernet-1/1 · VLAN 10");
  assert.match(step(routed, "ingress").detail, /mac-vrf-10/);
  assert.match(step(routed, "ingress").detail, /vxlan1\.10010/);
  const esi = M.trace(demo, index, {source: "web5", destination: "web6", protocol: "TCP", dstPort: 443, dialect: "srl"});
  assert.equal(esi.nodes.app.port, "lag20 · ES-1 · VLAN 10");
  assert.equal(fact(step(esi, "lookup"), "Points to"), "ES destination 00:00:00:00:00:00:00:00:01:01 → vteps 10.0.0.1, 10.0.0.2");
  assert.match(step(esi, "deliver").detail, /multi-homing-mode all-active/);
  const df = M.trace(demo, index, {source: "web5", destination: "web6", traffic: "arp", learned: false, dialect: "srl"});
  assert.match(step(df, "df").check.why + " " + step(df, "df").detail, /per EVI/);
  assert.match(step(df, "df").detail, /here evi 10 = VLAN 10/);
  const out = M.trace(demo, index, {source: "web1", destination: "ext", externalIp: "203.0.113.50", protocol: "TCP", dstPort: 443, dialect: "srl"});
  assert.equal(out.nodes.app.port, "ethernet-1/49.3001 · VLAN 3001");
  for (const d of ["nxos", "eos"]) assert.equal(fact(step(runPreset("routing/route", d), "egress-lookup"), "Next hop"), "Local, Vlan20");
});
// ---- Parity and commands ----
const outerAddrs = (r) => r.steps.flatMap((s) => (s.packet ?? []).filter((l) => l.id === "outer-ip").flatMap((l) => l.fields.map(([, v]) => String(v).split(" ")[0])));
test("every available SR Linux preset equals NX-OS step for step, with a command on every step; packets match unless the pair or the group is involved", () => {
  let touched = 0, flooded = 0;
  for (const [id, p] of available) {
    const sr = run(p, "srl"), nx = run(p, "nxos");
    assert.equal(sr.dialect, "srl");
    assert.equal(sr.outcome, nx.outcome, id);
    assert.deepEqual(ids(sr), ids(nx), id);
    for (const s of sr.steps) {
      assert.ok(s.check?.cmd && s.check.why && s.check.on, id + " " + s.id + " has a command");
      assert.notEqual(s.check.why, "placeholder", id + " " + s.id);
      assert.match(s.check.cmd, /^(show|info) /, id + " " + s.id);
    }
    if (id === "arp/flooded") {
      flooded++;
      assert.equal(fact(step(sr, "encap"), "Outer destination"), "10.0.0.2 (one of 3 copies)");
      assert.equal(step(sr, "transit").label, "Spine");
      for (const v of allFields(sr)) assert.doesNotMatch(v, /^2(2[4-9]|3\d)\./, id + ": " + v);
    }
    if (JSON.stringify(nx).includes(SHARED)) {
      touched++;
      assert.ok(!JSON.stringify(sr).includes(SHARED), id + " never mentions the shared VTEP");
      for (const a of outerAddrs(sr)) assert.ok(OWN.has(a), id + ": outer address " + a + " is a leaf's own system0.0");
    } else if (id !== "arp/flooded") {
      assert.deepEqual(sr.steps.map((s) => s.packet), nx.steps.map((s) => colonPackets(s.packet)), id);
      assert.deepEqual(sr.packet, colonPackets(nx.packet), id);
    }
  }
  assert.ok(touched >= 3);
  assert.equal(flooded, 1);
});
test("SR Linux commands", () => {
  const cmd = (r, id) => step(r, id).check.cmd;
  const bridge = runPreset("bridging/bridge", "srl");
  assert.equal(cmd(bridge, "lookup"), "show network-instance mac-vrf-10 bridge-table mac-table all");
  assert.match(step(bridge, "lookup").check.why, /vxlan-interface:vxlan1\.10010 vtep:10\.0\.0\.2/);
  assert.equal(cmd(runPreset("arp/miss", "srl"), "lookup"), "show tunnel-interface vxlan1 vxlan-interface vxlan1.10010 bridge-table multicast-destinations destination *");
  const alias = runPreset("esi/esi-alias", "srl");
  assert.equal(cmd(alias, "lookup"), "show tunnel-interface vxlan1 vxlan-interface vxlan1.10010 bridge-table unicast-destinations destination *");
  assert.match(step(alias, "lookup").check.why, /Ethernet Segment Destinations/);
  const route = runPreset("routing/route", "srl");
  assert.equal(cmd(route, "lookup"), "show network-instance TENANT1 route-table ipv4-unicast prefix 192.168.20.21/32");
  assert.equal(cmd(route, "gateway"), "show interface irb0.10");
  assert.equal(cmd(route, "transit"), "show network-instance default route-table ipv4-unicast prefix 10.0.0.2/32");
  assert.equal(cmd(route, "decap"), "show tunnel-interface vxlan1 vxlan-interface vxlan1.50001 detail");
  assert.equal(cmd(runPreset("esi/esi-df", "srl"), "df"), "show system network-instance ethernet-segments ES-1 detail");
  assert.equal(cmd(runPreset("esi/esi-bias", "srl"), "local-bias"), "show network-instance default protocols bgp routes evpn route-type 1 summary");
  const sup = step(runPreset("arp/suppressed", "srl"), "lookup").check;
  assert.equal(sup.approx, true);
  assert.match(sup.why, /proxy-ARP/);
  assert.equal(cmd(runPreset("border/inbound", "srl"), "ingress"), "show network-instance TENANT1 protocols bgp neighbor");
  assert.equal(cmd(runPreset("border/partner", "srl"), "deliver"), "show arpnd arp-entries interface ethernet-1/49 subinterface 3001");
  assert.equal(cmd(runPreset("bridging/bridge", "srl"), "ingress"), "show interface ethernet-1/1.0");
  assert.equal(cmd(runPreset("esi/esi-alias", "srl"), "ingress"), "show interface ethernet-1/5.0");
  assert.equal(cmd(runPreset("esi/esi-bias", "srl"), "ingress"), "show system network-instance ethernet-segments ES-1");
});
test("SR Linux review fixes: anycast-gw-mac, arpnd per subinterface, counters, ES peer entry, gateway ARP, border summary", () => {
  const route = runPreset("routing/route", "srl");
  assert.match(step(runPreset("routing/gateway", "srl"), "deliver").detail, /anycast-gw anycast-gw-mac/);
  assert.equal(step(route, "gateway").check.approx, false);
  assert.equal(step(route, "egress-lookup").check.cmd, "show arpnd arp-entries interface irb0 subinterface 20");
  assert.equal(step(route, "deliver").check.cmd, "show interface ethernet-1/2 detail");
  assert.match(step(route, "lookup").detail, /ipv4 arp learn-unsolicited true/);
  assert.match(step(runPreset("silent/first", "srl"), "stop").check.why, /ipv4 arp learn-unsolicited true, required with anycast-gw/);
  assert.match(step(runPreset("esi/esi-down", "srl"), "egress-lookup").check.why, /type evpn, on lag20\.0 \(the local ES\)/);
  assert.match(step(runPreset("esi/esi-alias", "srl"), "egress-lookup").check.why, /type learnt/);
  const gw = step(runPreset("routing/gateway", "srl"), "deliver").detail;
  assert.match(gw, /irb0\.10 answers ARP for its anycast-gw address whatever the proxy-ARP setting/);
  assert.doesNotMatch(gw, /Proxy-ARP is on/);
  assert.match(kit.packs.find((u) => u.id === "border").summary, /Type-5 \/32 host routes/);
  const lines = kit.packs.flatMap((u) => u.verify.map((v) => kit.resolve(v, demo)));
  assert.ok(lines.includes("info from state interface irb0 subinterface 20 anycast-gw  (every leaf: anycast-gw-mac 20:20:00:00:00:aa)"));
  assert.ok(!lines.some((l) => /anycast-mac/.test(l)));
  const alias = M.trace(lab3, C.validate(lab3), {source: "app3", destination: "web6", protocol: "TCP", dstPort: 8080, dialect: "srl"});
  assert.match(step(alias, "lookup").detail, /installs the same ARP entry \(type evpn\) on irb0\.10 .*ipv4 arp host-route populate evpn/);
});
test("irOnly is inert without the term", () => {
  const nx = M.trace(demo, index, {source: "app2", destination: "app1", traffic: "arp", dialect: "nxos"});
  assert.equal(step(nx, "transit").label, "Replicate");
  assert.equal(fact(step(nx, "encap"), "Outer destination"), "239.1.1.20");
});

// ---- Leak test: no NX-OS, EOS, Junos, AOS-CX or generic Cisco word in SR Linux text ----
const FORBIDDEN_SRL = [/\bnve\d?\b/i, /vPC/, /\bVIP\b/, /\bPIP\b/, /NX-OS/, /anycast-gateway/, /fabric forwarding/, /l2route/, /suppression-cache/, /CFSoE/, /advertise-pip/, /show nve/, /show bgp l2vpn/, /vn-segment/,
  /Vxlan1/, /MLAG/, /ip address virtual/, /virtual-router(?!-id)/, /Ethernet\d/, /Port-Channel/, /show vxlan/, /\bEOS\b/, /Arista/,
  /lo0\.0/, /\birb\.\d/, /xe-0\//, /\bae\d/, /show ethernet-switching/, /show route table/, /show evpn/, /vtep\.327/, /esi\.17/, /Junos/,
  /interface vxlan 1/, /active-gateway/, /\bVSX\b/, /\bISL\b/, /\b1\/1\/\d/, /show interface vxlan/, /show mac-address-table/, /AOS-CX/, /Aruba/, /loopback0/i,
  /\bVlan\d/, /\bEth\d/, /\bPo\d/, /\bSVI\b/, /show ip route/, /show ip arp/, /show mac address-table/, /show interfaces/, /port-channel/i, /peer-link/i, /Loopback\d/];
const DOTTED = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/i;
const leaks = (t) => [...FORBIDDEN_SRL, DOTTED].filter((re) => re.test(t)).map(String);
const texts = (r) => [r.stopText, r.deliverText, r.host, ...Object.values(r.nodes).flatMap((n) => [n.label, n.port]),
  ...r.links.map((l) => l[2]?.label), ...r.steps.flatMap((s) => [s.label, s.title, s.detail, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter(Boolean);
test("no SR Linux run says another vendor's word (demo and a lab without the pair)", () => {
  const noPair = clone(demo);
  delete noPair.vpcPairs;
  for (const ep of noPair.endpoints) delete ep.vpc;
  let n = 0;
  for (const cfg of [demo, noPair, lab3]) for (const [id, p] of presets.filter(([, p]) => kit.available(p, cfg))) {
    for (const t of texts(run(p, "srl", cfg))) assert.deepEqual(leaks(t), [], id + ": " + t);
    n++;
  }
  for (const x of [{}, {unavailableSpine: "es-link:leaf1"}, {unavailableSpine: "leaf2"}])
    for (const t of texts(M.trace(lab3, C.validate(lab3), {source: "app3", destination: "web6", protocol: "TCP", dstPort: 8080, ...x, dialect: "srl"}))) assert.deepEqual(leaks(t), [], t);
  for (const t of texts(M.trace(demo, index, {source: "web1", destination: "web2", protocol: "TCP", dstPort: 443, unavailableSpine: "leaf2", dialect: "srl"}))) assert.deepEqual(leaks(t), [], t);
  assert.ok(n >= 60);
});
test("SR Linux use-case texts, labels, notes and verify commands never use another vendor's word (except the Call-1 reason and the vPC card title)", () => {
  const t = PacketWalk.tech("evpn", "srl"), ui = t.ui, uc = t.useCases;
  const list = [ui.tagline, ui.mapperIntro, ui.failable.label, ...ui.notes,
    ...ui.endpoints(demo, index).map(([, l]) => l), ...ui.failable.choices(demo).map(([, l]) => l),
    ...ui.topology.leafFields.map((f) => f.label), ...ui.topology.importers.flatMap((i) => [i.label, i.help, i.placeholder]),
    ...Object.values(uc.typeLabels), ...Object.values(uc.schema).flat().map((f) => f.label),
    ...uc.packs.flatMap((u) => [...(u.id === "vpc" ? [] : [u.title]), u.summary, u.group, ...u.verify.map((v) => uc.resolve(v, demo)), ...u.presets.map((p) => p.label)])];
  // The lab file's own names may be named where the text says how they are mapped (Eth1/5 → ethernet-1/5, Po20 is shown as lag20).
  const labNames = (x) => x.replace(/\b(?:Eth1\/\d+|Po\d+)(?= →| or Po| is shown| and Po|; shown)|(?<=or |and )Po\d+(?=;| \(shown)/g, "");
  for (const x of list) assert.deepEqual(leaks(labNames(x)), [], x);
  assert.deepEqual(leaks(labNames(ui.editorIntro.replace(/vpcPairs|vpc: true/g, ""))), [], ui.editorIntro);
  const lines = uc.packs.flatMap((u) => u.verify.map((v) => uc.resolve(v, demo)));
  for (const l of lines) assert.doesNotMatch(l, /\bEth\d|\bPo\d|[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}/, l);
  assert.ok(lines.some((l) => /ethernet-1\//.test(l)));
  assert.ok(lines.some((l) => /lag20/.test(l)));
  assert.ok(lines.some((l) => /20:20:00:00:00:aa/.test(l)));
});

// ---- Importer: show tunnel vxlan-tunnel all ----
const base = (({vpcPairs, ...rest}) => ({...rest, leaves: rest.leaves.slice(0, 2), links: rest.links.filter(([l]) => l === "leaf1" || l === "leaf2"),
  endpoints: rest.endpoints.filter((e) => e.leaf === "leaf1" || e.leaf === "leaf2")}))(demo);
const srlOutput = `--------------------------------------------------------------------------------------------------------
Show report for vxlan-tunnels
--------------------------------------------------------------------------------------------------------
+--------------+--------------+------------------+--------------------------+
| VTEP Address |    Index     | Number of Bridge |       Last Change        |
|              |              |    Instances     |                          |
+==============+==============+==================+==========================+
| 10.0.0.2     | 160078821962 | 1                | 2024-06-10T09:12:31.000Z |
| 10.0.0.3     | 160078821963 | 1                | 2024-06-10T09:12:31.000Z |
| 10.0.0.4     | 160078821964 | 1                | 2024-06-10T09:12:32.000Z |
+--------------+--------------+------------------+--------------------------+
3 VXLAN tunnels, 3 active, 0 inactive
`;
test("the SR Linux importer adds remote VTEPs as leaves linked to every spine", () => {
  const r = Topo.parseVxlanTunnels(srlOutput, base);
  assert.deepEqual(r.leaves.map((l) => [l.id, l.vtep]), [["leaf1", "10.0.0.1"], ["leaf2", "10.0.0.2"], ["leaf3", "10.0.0.3"], ["leaf4", "10.0.0.4"]]);
  assert.equal(r.links.length, 8);
  assert.deepEqual(r.spines, base.spines);
  assert.match(r.notes[0], /3 peers: 2 new leaves/);
  C.validate({...base, ...r});
});
test("the SR Linux importer never adds a pair's shared VTEP as a leaf", () => {
  const r = Topo.parseVxlanTunnels(srlOutput.replace("| 10.0.0.3     |", "| 10.0.0.34    |"), demo);
  assert.ok(!r.leaves.some((l) => l.vtep === "10.0.0.34"));
  assert.ok(r.notes.some((n) => /10\.0\.0\.34 is the shared VTEP/.test(n)));
});
test("the SR Linux importer rejects NX-OS, EOS, Junos and AOS-CX output, and garbage", () => {
  const nx = "Interface Peer-IP          State LearnType Uptime   Router-Mac\nnve1      10.0.0.3         Up    CP        01:15:09 5254.0003.0003";
  const eos = "Remote VTEPS for Vxlan1:\n\nVTEP           Learned Via         MAC Address Learning       Tunnel Type(s)\n-------------- ------------------- -------------------------- --------------\n10.0.0.3       control plane       control plane              unicast, flood";
  const junos = "Logical System Name       Id  SVTEP-IP         IFL   L3-Idx\n<default>                 0   10.0.0.1         lo0.0    0\n RVTEP-IP         IFL-Idx   Interface    NH-Id\n 10.0.0.2         586       vtep.32769   1752";
  const cx = "Source          Destination     Origin      Status          VNI      VLAN   VRF\n10.0.0.1        10.0.0.2        evpn        operational     10010    10     --";
  for (const text of [nx, eos, junos, cx, "hello world", "| VTEP Address | Index |", ""]) assert.throws(() => Topo.parseVxlanTunnels(text, base), /VXLAN tunnel|VTEP|Paste/);
  assert.throws(() => Topo.parseVxlanTunnels("x".repeat(524289), base), /512 KB/);
});
test("the SR Linux variant imports with parseVxlanTunnels", () => {
  const imp = PacketWalk.tech("evpn", "srl").ui.topology.importers;
  assert.equal(imp.length, 1);
  assert.equal(imp[0].parse, Topo.parseVxlanTunnels);
  assert.ok(Topo.parseVxlanTunnels(imp[0].placeholder, base).leaves.length > base.leaves.length);
});
