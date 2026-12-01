"use strict";
// EVPN all-active multihoming with an Ethernet segment (ESI): validation and golden traces in both dialects.
// Each test is a row of the README's "ESI multihoming" rows in the EVPN table.
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js"), M = require("./model.js"), P = require("./packs.js");

const clone = (cfg) => JSON.parse(JSON.stringify(cfg));
const demo = C.demo, index = C.validate(demo);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id + "@" + s.at);
const DIALECTS = ["nxos", "eos"];
const on = (cfg, flow, dialect) => M.trace(cfg, C.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow, dialect});
const trace = (flow, dialect = "nxos") => on(demo, flow, dialect);
// A lab with a host in VLAN 20 on Leaf-4, so a remote leaf routes to Web-6 (symmetric IRB).
const routedLab = (() => {
  const cfg = clone(demo);
  cfg.endpoints.push({id: "app3", name: "App-3", vni: "v20", leaf: "leaf4", ip: "192.168.20.23", mac: "0050.0000.2023", port: "Eth1/6"});
  return cfg;
})();
const FORBIDDEN = [/\bnve\d?\b/i, /vPC/, /anycast-gateway/, /fabric forwarding/, /l2route/, /NX-OS/, /suppression-cache/, /\bPIP\b/, /\bVIP\b/, /CFSoE/, /advertise-pip/];
const texts = (run) => [run.stopText, run.deliverText, run.host, ...Object.values(run.nodes).flatMap((n) => [n.label, n.port]),
  ...run.links.map((l) => l[2]?.label), ...run.steps.flatMap((s) => [s.label, s.title, s.detail, s.check.cmd, s.check.why, ...s.facts.flat().map(String)])].filter(Boolean);
const leakFree = (run) => { for (const t of texts(run)) assert.deepEqual(FORBIDDEN.filter((re) => re.test(t)).map(String), [], t); };

// ---- Task 1: config and validation ----
test("the sample has ES-1 on Leaf-1 and Leaf-2 with Web-6 multihomed on Po20", () => {
  assert.equal(index.esOf.get("leaf1").id, "es1");
  assert.equal(index.esOf.get("leaf2").id, "es1");
  assert.equal(index.esOf.get("leaf3"), undefined);
  const web6 = index.endpoints.get("web6");
  assert.deepEqual([web6.es, web6.leaf, web6.port, index.vnis.get(web6.vni).vni], ["es1", "leaf1", "Po20", 10010]);
});

const rejects = (edit, pattern) => { const cfg = clone(demo); edit(cfg); assert.throws(() => C.validate(cfg), pattern); };
test("a vPC member in an Ethernet segment is rejected", () => rejects((c) => { c.ethernetSegments[0].leaves = ["leaf1", "leaf3"]; }, /vPC/i));
test("a duplicate ESI is rejected", () => rejects((c) => {
  c.leaves.push({id: "leaf5", name: "Leaf-5", vtep: "10.0.0.5", rmac: "5254.0005.0005"}, {id: "leaf6", name: "Leaf-6", vtep: "10.0.0.6", rmac: "5254.0006.0006"});
  c.ethernetSegments.push({...c.ethernetSegments[0], id: "es2", name: "ES-2", leaves: ["leaf5", "leaf6"]});
}, /ESI/));
test("a malformed ESI is rejected", () => {
  for (const esi of ["00:00:00:00:00:00:01:01", "0000.0000.0000.0000.0101", "00:00:00:00:00:00:00:00:01:zz", 101])
    rejects((c) => { c.ethernetSegments[0].esi = esi; }, /10 bytes/);
});
test("an Ethernet segment needs exactly two existing leaves", () => {
  rejects((c) => { c.ethernetSegments[0].leaves = ["leaf1"]; }, /two leaves/);
  rejects((c) => { c.ethernetSegments[0].leaves = ["leaf1", "leaf1"]; }, /two leaves/);
  rejects((c) => { c.ethernetSegments[0].leaves = ["leaf1", "leaf9"]; }, /two leaves/);
});
test("a host on an Ethernet segment must sit on a member leaf", () => rejects((c) => { c.endpoints.find((e) => e.id === "web6").leaf = "leaf4"; }, /member/));
test("a host cannot name an unknown Ethernet segment", () => rejects((c) => { c.endpoints.find((e) => e.id === "web6").es = "es9"; }, /Ethernet segment/));

const withoutEs = (() => {
  const cfg = clone(demo);
  delete cfg.ethernetSegments;
  for (const ep of cfg.endpoints) delete ep.es;
  return cfg;
})();
test("a lab without ethernetSegments validates, and the multihoming presets are unavailable there", () => {
  const ix = C.validate(withoutEs);
  assert.equal(ix.esOf.size, 0);
  const esi = P.packs.find((u) => u.id === "esi");
  assert.equal(esi.group, "Multihoming");
  assert.equal(esi.presets.length, 4);
  for (const p of esi.presets) {
    assert.equal(P.available(p, demo), true, p.id + " on the sample");
    assert.equal(P.available(p, withoutEs), false, p.id + " without ethernetSegments");
  }
});

// ---- Task 2: the walks, in both dialects ----
for (const d of DIALECTS) {
  test(d + ": aliasing, bridged: Web-5 → Web-6 has ECMP next hops to both ES-1 VTEPs; the twin draws the first", () => {
    const run = trace({source: "web5", destination: "web6"}, d);
    assert.equal(run.outcome, "deliver");
    assert.deepEqual(ids(run), ["ingress@leaf4", "lookup@leaf4", "encap@leaf4", "transit@spine1", "decap@leaf1", "egress-lookup@leaf1", "deliver@leaf1"]);
    const lookup = step(run, "lookup");
    assert.equal(fact(lookup, "Next hops"), "10.0.0.1, 10.0.0.2 (ECMP)");
    assert.match(fact(lookup, "Learned via"), /Type-2.*Leaf-1.*Type-1.*Leaf-1.*Leaf-2/);
    assert.match(lookup.detail, /aliasing/i);
    assert.equal(fact(step(run, "encap"), "Outer destination"), "10.0.0.1", "own VTEP, no shared address for an ES");
    assert.match(fact(step(run, "encap"), "Aliasing"), /hash/);
    assert.equal(fact(step(run, "deliver"), "Egress port"), d === "eos" ? "Port-Channel20" : "Po20");
    assert.equal(run.nodes.app.port, (d === "eos" ? "Port-Channel20" : "Po20") + " · ES-1 · VLAN 10");
    assert.deepEqual(run.links.filter(([a]) => a === "app").map(([, b, s]) => b + (s ? ":" + s.kind : "")), ["leaf1", "leaf2"], "Web-6 drawn with a link to each ES leaf");
    assert.ok(run.nodes.app.xyz[0] > run.nodes.leaf1.xyz[0] && run.nodes.app.xyz[0] < run.nodes.leaf2.xyz[0], "between its two leaves");
    for (const s of run.steps) assert.ok(s.check?.cmd && s.packet?.length, s.id);
    if (d === "eos") leakFree(run);
  });

  test(d + ": aliasing, routed: App-3 → Web-6 has a /32 with both ES-1 VTEPs; Leaf-1's router MAC on the drawn path", () => {
    const run = on(routedLab, {source: "app3", destination: "web6", dstPort: 8080}, d);
    assert.equal(run.outcome, "deliver");
    const lookup = step(run, "lookup");
    assert.equal(fact(lookup, "Route"), "192.168.10.16/32 via 10.0.0.1, 10.0.0.2 (ECMP)");
    assert.equal(fact(step(run, "encap"), "Outer destination"), "10.0.0.1");
    assert.equal(fact(step(run, "encap"), "Inner destination MAC"), "5254.0001.0001 (router MAC)");
    assert.equal(step(run, "deliver").at, "leaf1");
    // Ruling: only Leaf-1 originates Web-6's Type-2; the second path is IP aliasing on the A-D routes (≈).
    assert.doesNotMatch(lookup.detail, /advertised the host as well|installed Web-6 on its own/);
    assert.match(lookup.detail, /only leaf that advertises/);
    assert.match(fact(lookup, "Second path"), /IP aliasing.*≈/);
    assert.match(lookup.check.why, d === "eos" ? /maximum-paths 2/ : /maximum-paths ibgp 2/);
    if (d === "eos") leakFree(run);
  });

  test(d + ": mass withdrawal: with Leaf-1's ES link down every remote path to Web-6 uses Leaf-2 only", () => {
    const bridged = trace({source: "web5", destination: "web6", unavailableSpine: "es-link:leaf1"}, d);
    assert.equal(bridged.outcome, "deliver");
    assert.equal(fact(step(bridged, "lookup"), "Next hops"), "10.0.0.2 only · mass withdrawal (per-ES Type-1 withdrawn)");
    assert.equal(fact(step(bridged, "lookup"), "Learned via"), "Type-1 A-D from Leaf-2; Leaf-1’s Type-2 until its withdrawal arrives, then Leaf-2’s own Type-2 (Web-6 now uses only that link)");
    assert.equal(fact(step(bridged, "lookup"), "DF for VLAN 10"), "Leaf-2 (re-elected: Leaf-1 withdrew its Type-4 route)");
    assert.match(step(bridged, "lookup").detail, /withdrew its per-ES Type-1 route \(and its per-EVI A-D and Type-4 routes; the DF election reruns\)/);
    assert.equal(fact(step(bridged, "encap"), "Outer destination"), "10.0.0.2");
    assert.equal(step(bridged, "deliver").at, "leaf2");
    assert.deepEqual(bridged.links.filter(([a]) => a === "app").map(([, b, s]) => b + (s ? ":" + s.kind : "")), ["leaf2", "leaf1:down"]);
    const routed = on(routedLab, {source: "app3", destination: "web6", dstPort: 8080, unavailableSpine: "es-link:leaf1"}, d);
    assert.equal(fact(step(routed, "lookup"), "Route"), "192.168.10.16/32 via 10.0.0.2 only · mass withdrawal (per-ES Type-1 withdrawn)");
    assert.equal(fact(step(routed, "encap"), "Inner destination MAC"), "5254.0002.0002 (router MAC)");
    assert.equal(step(routed, "deliver").at, "leaf2");
    assert.match(step(routed, "lookup").detail, /The twin shows the converged state: one path, via Leaf-2\./);
    for (const flow of [{source: "web5", destination: "web6"}, {source: "web4", destination: "web6"}, {source: "web5", destination: "web6", traffic: "arp", learned: false}])
      assert.ok(trace({...flow, unavailableSpine: "es-link:leaf1"}, d).steps.every((s) => s.at !== "leaf1"), JSON.stringify(flow));
    if (d === "eos") { leakFree(bridged); leakFree(routed); }
  });

  test(d + ": a leaf down behaves likewise: Leaf-1 down → Web-6 via Leaf-2, bridged and routed", () => {
    const bridged = trace({source: "web5", destination: "web6", unavailableSpine: "leaf1"}, d);
    assert.equal(bridged.outcome, "deliver");
    assert.match(fact(step(bridged, "lookup"), "Next hops"), /^10\.0\.0\.2 only · .*mass withdrawal/);
    assert.equal(step(bridged, "deliver").at, "leaf2");
    const routed = on(routedLab, {source: "app3", destination: "web6", dstPort: 8080, unavailableSpine: "leaf1"}, d);
    assert.equal(step(routed, "deliver").at, "leaf2");
    const from = trace({source: "web6", destination: "web5", unavailableSpine: "leaf1"}, d);
    assert.equal(from.outcome, "deliver");
    assert.equal(step(from, "ingress").at, "leaf2", "Web-6's LAG hashes onto the leaf that is up");
  });

  test(d + ": flooding toward the ES: both ES leaves get a copy, only the DF (modulo) sends to Po20", () => {
    const run = trace({source: "web5", destination: "web6", traffic: "arp", learned: false}, d);
    assert.equal(run.outcome, "deliver");
    assert.deepEqual(ids(run), ["ingress@leaf4", "lookup@leaf4", "encap@leaf4", "transit@spine1", "decap@leaf1", "df@leaf1", "egress-lookup@leaf1", "deliver@leaf1"]);
    assert.equal(fact(step(run, "lookup"), "Fabric copies"), "10.0.0.1, 10.0.0.2", "both ES leaves, as separate VTEPs");
    const df = step(run, "df");
    assert.equal(fact(df, "Election"), "Modulo: VLAN 10 mod 2 = 0 → Leaf-1");
    assert.equal(fact(df, "DF"), "Leaf-1 (10.0.0.1): sends to " + (d === "eos" ? "Port-Channel20" : "Po20"));
    assert.equal(fact(df, "Non-DF"), "Leaf-2 (10.0.0.2): drops its copy for " + (d === "eos" ? "Port-Channel20" : "Po20"));
    assert.match(df.detail, /drops/);
    assert.match(fact(df, "DF timer"), d === "eos" ? /3 s hold timer/ : /≈/);
    // With Leaf-1's ES link down, Leaf-1 withdraws its Type-4 route: Leaf-2 is the only candidate and the DF.
    const alone = trace({source: "web5", destination: "web6", traffic: "arp", learned: false, unavailableSpine: "es-link:leaf1"}, d);
    assert.equal(step(alone, "df").at, "leaf2");
    assert.match(fact(step(alone, "df"), "Election"), /Leaf-2/);
    // An odd VLAN picks index 1: the DF is Leaf-2 and the drawn copy goes there.
    const odd = clone(demo); odd.vnis[0].vlan = 11;
    assert.equal(step(on(odd, {source: "web5", destination: "web6", traffic: "arp", learned: false}, d), "df").at, "leaf2");
    // Unknown unicast to Web-6 is BUM too.
    assert.equal(step(trace({source: "web5", destination: "web6", learned: false}, d), "df").at, "leaf1");
    if (d === "eos") leakFree(run);
  });

  test(d + ": local bias: BUM from Web-6 entering Leaf-1 is never sent back to Web-6 by Leaf-2", () => {
    const run = trace({source: "web6", destination: "web2", traffic: "arp", learned: false}, d);
    assert.equal(run.outcome, "deliver");
    assert.deepEqual(ids(run), ["ingress@leaf1", "lookup@leaf1", "encap@leaf1", "transit@spine1", "decap@leaf2", "local-bias@leaf2", "egress-lookup@leaf2", "deliver@leaf2"]);
    assert.equal(fact(step(run, "ingress"), "Hashed to"), "Leaf-1 (ES-1: Leaf-1 + Leaf-2)");
    assert.equal(fact(step(run, "encap"), "Outer source"), "10.0.0.1", "Leaf-1's own VTEP");
    const lb = step(run, "local-bias");
    assert.equal(fact(lb, "Copy to " + (d === "eos" ? "Port-Channel20" : "Po20")), "None (local bias)");
    assert.match(fact(lb, "Outer source"), /10\.0\.0\.1.*ES-1/);
    assert.match(lb.detail, /RFC 8365/);
    assert.match(lb.detail, /per-ES Ethernet A-D route/);
    assert.doesNotMatch(lb.detail, /Ethernet Segment route/, "local bias keys on per-ES A-D originators, not Type-4");
    assert.equal(lb.check.cmd, d === "eos" ? "show bgp evpn route-type auto-discovery" : "show bgp l2vpn evpn route-type 1");
    assert.match(step(run, "ingress").detail, /an access port-channel in VLAN 10/);
    // Even when Leaf-2 is the DF for the VLAN (VLAN 11: index 1), local bias still keeps the copy off the ES.
    const odd = clone(demo); odd.vnis[0].vlan = 11;
    const lb2 = step(on(odd, {source: "web6", destination: "web2", traffic: "arp", learned: false}, d), "local-bias");
    assert.equal(fact(lb2, "DF for VLAN 11"), "Leaf-2 (this leaf): local bias still applies");
    assert.equal(fact(lb2, "Copy to " + (d === "eos" ? "Port-Channel20" : "Po20")), "None (local bias)");
    if (d === "eos") leakFree(run);
  });
}

test("north-south: a border leaf on the host's segment delivers locally; with its ES link down it crosses to the other leaf", () => {
  const inbound = (extra) => trace({source: "ext", destination: "web6", externalIp: "192.0.2.10", ...extra});
  assert.deepEqual(ids(inbound({})), ["ingress@leaf2", "lookup@leaf2", "deliver@leaf2"]);
  assert.equal(step(inbound({unavailableSpine: "es-link:leaf2"}), "deliver").at, "leaf1");
  assert.equal(step(trace({source: "web6", destination: "ext", externalIp: "192.0.2.10", unavailableSpine: "es-link:leaf1"}), "ingress").at, "leaf2");
});

test("the failable list offers each ES leaf and its segment link", () => {
  const PacketWalk = require("../../core/registry.js");
  require("./pack.js");
  for (const d of DIALECTS) {
    const choices = PacketWalk.tech("evpn", d).ui.failable.choices(demo);
    assert.ok(choices.some(([id, label]) => id === "es-link:leaf1" && label === "ES link Leaf-1 (ES-1)"));
    assert.ok(choices.some(([id]) => id === "leaf2"));
  }
});

test("every multihoming preset runs in both dialects with the same steps and packets, a command per step, and no NX-OS word in EOS", () => {
  const esi = P.packs.find((u) => u.id === "esi");
  for (const p of esi.presets) {
    const [nx, eos] = DIALECTS.map((d) => M.trace(demo, index, {...P.resolveFlow(p, demo), dialect: d}));
    assert.equal(nx.outcome, "deliver", p.id);
    assert.deepEqual(ids(eos), ids(nx), p.id);
    assert.deepEqual(eos.steps.map((s) => s.packet), nx.steps.map((s) => s.packet), p.id);
    for (const run of [nx, eos]) for (const s of run.steps) assert.ok(s.check?.cmd, p.id + " " + s.id);
    leakFree(eos);
  }
  const kit = P.forDialect("eos"), eosPack = kit.packs.find((u) => u.id === "esi");
  for (const line of eosPack.verify.map((v) => kit.resolve(v, demo))) {
    assert.deepEqual(FORBIDDEN.filter((re) => re.test(line)).map(String), [], line);
    assert.doesNotMatch(line, /\bPo\d/, line);
  }
});

test("ESI per dialect: EOS prints 0000:…:0101; NX-OS never shows the lab's type-0 value as NX-OS output", () => {
  const flows = [{source: "web5", destination: "web6"}, {source: "web5", destination: "web6", traffic: "arp", learned: false}, {source: "web6", destination: "web2", traffic: "arp", learned: false}];
  for (const f of flows) {
    const eos = trace(f, "eos"), nx = trace(f, "nxos");
    for (const s of eos.steps) assert.doesNotMatch(s.detail + " " + s.check.why + " " + s.facts.flat().join(" "), /00:00:00:00:00:00:00:00:01:01/, s.id);
    for (const s of nx.steps) {
      assert.doesNotMatch(s.check.why, /00:00:00:00:00:00:00:00:01:01/, "NX check " + s.id);
      assert.doesNotMatch(s.detail, /00:00:00:00:00:00:00:00:01:01/, "NX detail " + s.id);
    }
  }
  assert.match(step(trace(flows[0], "eos"), "lookup").detail, /ESI 0000:0000:0000:0000:0101/);
  assert.match(step(trace(flows[0], "nxos"), "lookup").detail, /type 3, derived from system-mac \+ ethernet-segment 1/);
});

test("EOS: the segment's port-channel also needs the same lacp system-id on both leaves", () => {
  const run = trace({source: "web6", destination: "web2", traffic: "arp", learned: false}, "eos");
  assert.match(step(run, "ingress").detail, /lacp system-id under Port-Channel20 on both leaves \(e\.g\. 0000\.0000\.0101\)/);
  assert.match(step(run, "ingress").check.why, /and lacp system-id 0000\.0000\.0101/);
  const kit = P.forDialect("eos");
  assert.ok(kit.packs.find((u) => u.id === "esi").verify.some((v) => /lacp system-id/.test(v)));
  assert.doesNotMatch(kit.packs.find((u) => u.id === "esi").summary, /preferred/);
});

test("the border leaf on Web-6's segment explains its host entry comes from Leaf-1's Type-2 with the ESI", () => {
  const run = trace({source: "ext", destination: "web6", externalIp: "192.0.2.10"});
  assert.match(step(run, "lookup").detail, /did not learn Web-6 on the wire: Leaf-1’s Type-2 route carries/);
});
