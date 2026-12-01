"use strict";
// Golden traces for the MPLS L2VPN flavor (VPWS and VPLS, LDP-signalled). The first tests are the README's L2VPN table.
const test = require("node:test");
const assert = require("node:assert/strict");
const MplsConfig = require("./config.js");
const MplsLab = require("./model.js");
const L2 = require("./l2vpn.js");
const MplsPacks = require("./packs.js");

const demo = MplsConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => MplsLab.trace(cfg, MplsConfig.validate(cfg), {flavor: "l2vpn", protocol: "TCP", dstPort: 443, ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const where = (run) => run.steps.map((s) => s.id + "@" + s.at);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, id, key) => layer(s, id)?.fields.find(([k]) => k === key)?.[1];
const labels = (s) => s.packet.filter((l) => l.group === "MPLS label stack").map((l) => field(s, l.id, "label"));
const layers = (s) => s.packet.map((l) => l.id);

// ---- README table: VPWS ----
test("E1 → E2 over XC-100: AC pops VLAN 100, push 16004 | 24200 + control word, swap, PHP, PE2 pops the PW label, pushes VLAN 200", () => {
  const run = trace({source: "e1", destination: "e2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "xconnect@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "pw-label@pe2", "deliver@pe2"]);
  assert.deepEqual(layers({packet: run.packet}), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(field({packet: run.packet}, "dot1q", "VLAN"), "100");
  assert.deepEqual(layers(step(run, "ingress")), ["eth", "ip", "l4"], "rewrite ingress tag pop 1: the PW carries an untagged frame");
  const xc = step(run, "xconnect");
  assert.equal(fact(xc, "PW"), "10.0.0.4 pw-id 100 · up");
  assert.equal(fact(xc, "Local label"), "24100 (PE2 pushes it toward PE1)");
  assert.equal(fact(xc, "Remote label"), "24200 (PE1 pushes it)");
  assert.equal(fact(xc, "MTU"), "1500 / 1500");
  const imp = step(run, "impose");
  assert.deepEqual(labels(imp), ["16004", "24200"]);
  assert.deepEqual(layers(imp), ["lsp", "pw", "cw", "eth", "ip", "l4"], "transport, PW label (S=1), control word, then the whole customer frame");
  assert.equal(field(imp, "pw", "S"), "1");
  assert.equal(field(imp, "lsp", "S"), "0");
  assert.ok(layer(imp, "pw").approx.includes("label"), "PW labels are illustrative");
  assert.equal(field(imp, "eth", "src"), "0050.5600.0101");
  assert.equal(imp.badge.text, "push 16004 | 24200 + CW");
  assert.deepEqual(labels(step(run, "swap-1")), ["16004", "24200"]);
  assert.deepEqual(labels(step(run, "penultimate")), ["24200"], "PHP pops the transport label, never the PW label");
  assert.deepEqual(layers(step(run, "pw-label")), ["eth", "ip", "l4"], "PE2 pops the PW label and strips the control word");
  assert.deepEqual(layers(step(run, "deliver")), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(field(step(run, "deliver"), "dot1q", "VLAN"), "200", "rewrite symmetric pushes the egress AC's own VLAN");
  assert.equal(run.nodes.web.label, "E1");
  assert.equal(run.nodes.app.label, "E2");
  assert.match(xc.detail, /The control word is set by a pw-class \(encapsulation mpls \/ control-word\) on both PEs; the IOS XR default for Ethernet PWs is no control word\./);
});

test("PWs ride SR only: a remote PE without a prefix-SID leaves the PW down with SR-only advice", () => {
  const cfg = clone();
  delete cfg.routers.find((r) => r.id === "pe2").sidIndex;
  const run = traceOn(cfg, {source: "e1", destination: "e2"});
  assert.equal(run.outcome, "unreachable");
  assert.match(step(run, "stop").detail, /give PE2's loopback a prefix-SID \(the twin carries PWs over SR only\)\./);
  assert.ok(!/link LDP|run LDP/.test(JSON.stringify(run.steps)), "no LDP transport advice");
  assert.match(step(run, "xconnect").check.why, /Transport LSP Down/);
});

test("Reply E2 → E1: per-direction PW labels (PE2 pushes PE1's label 24100)", () => {
  const run = trace({source: "e2", destination: "e1", srcPort: 443, dstPort: 51000});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe2", "xconnect@pe2", "impose@pe2", "swap-1@p2", "penultimate@p1", "pw-label@pe1", "deliver@pe1"]);
  assert.deepEqual(labels(step(run, "impose")), ["16001", "24100"]);
  assert.equal(field(step(run, "deliver"), "dot1q", "VLAN"), "100");
  assert.equal(field(step(run, "impose"), "l4", "ports"), "443 → 51000");
});

test("F1 → F2 over XC-200: MTU 1500 vs 9000, the label mapping is rejected, the PW stays down, stop at PE1", () => {
  const run = trace({source: "f1", destination: "f2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "xconnect@pe1", "stop@pe1"]);
  assert.equal(fact(step(run, "xconnect"), "PW"), "10.0.0.4 pw-id 200 · down");
  assert.equal(fact(step(run, "xconnect"), "MTU"), "1500 / 9000");
  assert.match(step(run, "xconnect").detail, /Make the AC MTUs match: IOS XR signals the AC's interface MTU minus its L2 header \(14 bytes, plus 4 per dot1q tag\), so a port with mtu 1514 signals 1500\./);
  assert.equal(fact(step(run, "xconnect"), "Local label"), "24101 (advertised; unused while the PW is down)");
  assert.equal(step(run, "xconnect").check.approx, true);
  assert.match(step(run, "xconnect").check.why, /the detail view shows the PW down; the signalled MTUs differ \(1500 vs 9000\)/);
  assert.match(step(run, "stop").detail, /label mapping/);
  assert.equal(run.stopText, "PW down: MTU mismatch");
  assert.ok(!step(run, "impose"), "nothing is pushed on a down PW");
  assert.deepEqual(layers({packet: run.packet}), ["eth", "ip", "l4"], "port mode: no tag on the AC");
});

// ---- README table: VPLS ----
test("R1 → R2 known MAC: one PW to PE2, push 16004 | 24202, PE2 looks up the MAC and sends it on its AC", () => {
  const run = trace({source: "r1", destination: "r2", learned: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "mac-lookup@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "pw-label@pe2", "egress-lookup@pe2", "deliver@pe2"]);
  assert.equal(fact(step(run, "mac-lookup"), "Result"), "0050.5600.0302 → PW to PE2 (10.0.0.4, pw-id 300)");
  assert.deepEqual(labels(step(run, "impose")), ["16004", "24202"]);
  assert.deepEqual(layers(step(run, "impose")), ["lsp", "pw", "eth", "ip", "l4"], "no control word in VPLS-RED");
  assert.equal(fact(step(run, "egress-lookup"), "Result"), "0050.5600.0302 → Gi0/0/0/6.300");
  assert.equal(field(step(run, "deliver"), "dot1q", "VLAN"), "300");
});

test("R1 → R2 unknown MAC: flooded to the other local AC and every remote PE whose PW is up (2 copies; PE3's PW is down)", () => {
  const run = trace({source: "r1", destination: "r2", learned: false});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "mac-lookup@pe1", "flood@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "pw-label@pe2", "split-horizon@pe2", "deliver@pe2"]);
  const flood = step(run, "flood");
  assert.equal(fact(flood, "Copies"), "2 (1 AC, 1 PW)");
  assert.equal(fact(flood, "To ACs"), "Gi0/0/0/7.300");
  assert.equal(fact(flood, "To PWs"), "PE2");
  assert.equal(fact(flood, "Not sent"), "PE3: PW down (no LSP to 10.0.0.5)");
  assert.equal(fact(flood, "Full mesh"), "One copy per remote PE: PE2 sent, PE3 none (PW down)");
  assert.match(flood.detail, /Full mesh: one copy per remote PE\. PE2 gets one; PE3 would get the second, but its PW is down \(no transport LSP to 10\.0\.0\.5\), so it gets none: with a prefix-SID on PE3 this flood would be 2 PW copies \+ 1 AC copy\./);
  assert.match(flood.check.why, /List of VFIs: VFI VPLS-RED .*PW: neighbor 10\.0\.0\.4, PW ID 300, state is up \( established \).*PW: neighbor 10\.0\.0\.5, PW ID 300, state is down \( local ready \) \(Transport LSP Down\)/);
  assert.equal(flood.check.approx, true);
  assert.equal(step(run, "mac-lookup").check.cmd, "show l2vpn forwarding bridge-domain BG-RED:VPLS-RED mac-address location 0/0/CPU0");
  assert.match(step(run, "split-horizon").detail, /already sent every remote PE it could reach its own copy;/);
  assert.deepEqual(run.flood.copies, {acs: ["Gi0/0/0/7.300"], pws: ["pe2"], down: ["pe3"]});
  const sh = step(run, "split-horizon");
  assert.equal(fact(sh, "To ACs"), "Gi0/0/0/6.300");
  assert.equal(fact(sh, "To PWs"), "None (split horizon: not to PE1 or PE3)");
  assert.deepEqual(run.egressFlood, {acs: ["Gi0/0/0/6.300"], pws: []});
});

test("R1 → R3: the PW to PE3 is down (PE3 has no prefix-SID), so no flood copy reaches R3", () => {
  const run = trace({source: "r1", destination: "r3", learned: false});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "mac-lookup@pe1", "flood@pe1", "stop@pe1"]);
  assert.match(step(run, "stop").detail, /no LSP/);
  const known = trace({source: "r1", destination: "r3", learned: true});
  assert.equal(known.outcome, "unreachable", "a MAC is never learned over a down PW");
});

test("R2 → R1 ARP broadcast: PE2 floods to PE1 only; PE1 sends it on both local ACs and never on the PW to PE3 (split horizon)", () => {
  const run = trace({source: "r2", destination: "r1", broadcast: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe2", "mac-lookup@pe2", "flood@pe2", "impose@pe2", "swap-1@p2", "penultimate@p1", "pw-label@pe1", "split-horizon@pe1", "deliver@pe1"]);
  assert.equal(field({packet: run.packet}, "eth", "dst"), "ffff.ffff.ffff");
  assert.ok(layer({packet: run.packet}, "arp"));
  assert.equal(fact(step(run, "flood"), "Copies"), "1 (0 ACs, 1 PW)");
  assert.deepEqual(labels(step(run, "impose")), ["16001", "24102"]);
  assert.deepEqual(run.egressFlood, {acs: ["Gi0/0/0/6.300", "Gi0/0/0/7.300"], pws: []});
  assert.match(step(run, "split-horizon").detail, /never/);
});

// ---- Beyond the table ----
test("with a prefix-SID on PE3 the PWs to it come up: flood copies = every remote PE in the bridge domain", () => {
  const cfg = clone();
  cfg.routers.find((r) => r.id === "pe3").sidIndex = 5;
  const run = traceOn(cfg, {source: "r1", destination: "r3", learned: false});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(run.flood.copies, {acs: ["Gi0/0/0/7.300"], pws: ["pe2", "pe3"], down: []});
  assert.equal(fact(step(run, "flood"), "Copies"), "3 (1 AC, 2 PWs)");
  assert.deepEqual(labels(step(run, "impose")), ["16005", "24300"]);
  assert.deepEqual(where(run).slice(3), ["impose@pe1", "swap-1@p1", "swap-2@p2", "penultimate@p3", "pw-label@pe3", "split-horizon@pe3", "deliver@pe3"]);
  // Split horizon at PE3: the frame came from a PW and goes to no PW at all.
  assert.deepEqual(run.egressFlood.pws, []);
});

test("local bridging: R1 → R4 on the same PE never enters the core", () => {
  const run = trace({source: "r1", destination: "r4"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "mac-lookup@pe1", "deliver@pe1"]);
  assert.ok(run.packet.every((l) => l.group === "Customer frame"));
});

test("PE2 down: the PW goes down with the targeted LDP session; P1 down: IS-IS reroutes, the labels stay", () => {
  const down = trace({source: "e1", destination: "e2", unavailableSpine: "pe2"});
  assert.equal(down.outcome, "unreachable");
  assert.deepEqual(where(down), ["ingress@pe1", "xconnect@pe1", "stop@pe1"]);
  const p1 = trace({source: "e1", destination: "e2", unavailableSpine: "p1"});
  assert.equal(p1.outcome, "deliver");
  assert.deepEqual(where(p1), ["ingress@pe1", "xconnect@pe1", "impose@pe1", "penultimate@p2", "pw-label@pe2", "deliver@pe2"]);
  assert.deepEqual(labels(step(p1, "impose")), ["16004", "24200"]);
  const src = trace({source: "e1", destination: "e2", unavailableSpine: "pe1"});
  assert.equal(src.outcome, "unreachable");
});

test("hosts in different L2 services never meet; unknown endpoints are not modelled", () => {
  const run = trace({source: "e1", destination: "r2"});
  assert.equal(run.outcome, "unreachable");
  assert.ok(run.nodes.web && run.nodes.app);
  assert.equal(trace({source: "ha1", destination: "ha2"}).outcome, "unsupported");
});

test("every step has an IOS XR command, a packet and no missing values", () => {
  const kit = MplsPacks.forFlavor("l2vpn");
  for (const pack of kit.packs) for (const preset of pack.presets) {
    const run = MplsLab.trace(demo, MplsConfig.validate(demo), {...kit.resolveFlow(preset, demo), flavor: "l2vpn"});
    for (const s of run.steps) {
      assert.ok(s.check && s.check.cmd && s.check.why && s.check.on, pack.id + "/" + preset.id + "/" + s.id + " has a command");
      assert.ok(/^show /.test(s.check.cmd), s.check.cmd);
      const text = JSON.stringify([s.title, s.detail, s.facts, s.check, s.badge ?? ""]);
      assert.ok(!/undefined|NaN|(?<!-)\bnull\b|\[object/.test(text), pack.id + "/" + preset.id + "/" + s.id + ": " + text);
      if (s.badge) assert.ok(s.badge.text.length <= 32, s.badge.text);
      assert.ok(s.label.length <= 10, "short block label: " + s.label);
    }
  }
});

test("use cases: expected outcomes, verify placeholders, availability and the mapping form", () => {
  const kit = MplsPacks.forFlavor("l2vpn");
  const expected = {vpws: {"e1-e2": "deliver", "e2-e1": "deliver"}, mtu: {"f1-f2": "unreachable"},
    "vpls-known": {"r1-r2": "deliver"}, "vpls-flood": {"r1-r2-flood": "deliver", "r1-r3": "unreachable"}, "split-horizon": {"r2-r1-arp": "deliver"}};
  assert.deepEqual(kit.packs.map((p) => p.id), Object.keys(expected));
  for (const pack of kit.packs) {
    assert.ok(["VPWS", "VPLS"].includes(pack.group));
    assert.deepEqual(pack.presets.map((p) => p.id), Object.keys(expected[pack.id]));
    for (const preset of pack.presets) {
      assert.ok(kit.available(preset, demo), preset.id);
      const run = MplsLab.trace(demo, MplsConfig.validate(demo), {...kit.resolveFlow(preset, demo), flavor: "l2vpn"});
      assert.equal(run.outcome, expected[pack.id][preset.id], pack.id + "/" + preset.id);
    }
    for (const cmd of pack.verify) assert.ok(!kit.resolve(cmd, demo).includes("{"), cmd);
    for (const {type, id} of kit.entitiesFor(pack, demo)) assert.ok(kit.find(demo, type, id), type + "/" + id);
  }
  const cfg = kit.applyValues(demo, [{type: "l2hosts", id: "e2", key: "mac", raw: "0050.56aa.bbcc"}, {type: "xconnects", id: "xc200", key: "mtu", raw: "9000"}]);
  MplsConfig.validate(cfg);
  assert.equal(field(step(traceOn(cfg, {source: "e1", destination: "e2"}), "impose"), "eth", "dst"), "0050.56aa.bbcc");
  // XC-200 at 9000 on both sides: the PW comes up.
  const xc = clone(); xc.xconnects.find((x) => x.id === "xc200").b.mtu = 1500;
  assert.equal(traceOn(xc, {source: "f1", destination: "f2"}).outcome, "deliver");
});

// ---- Validation ----
test("a lab without L2VPN keys validates, and the L2VPN presets are unavailable on it", () => {
  const cfg = clone();
  delete cfg.xconnects; delete cfg.bridgeDomains; delete cfg.l2hosts;
  assert.ok(MplsConfig.validate(cfg));
  const kit = MplsPacks.forFlavor("l2vpn");
  for (const pack of kit.packs) for (const preset of pack.presets) assert.equal(kit.available(preset, cfg), false);
  assert.ok(L2.endpoints(cfg, MplsConfig.validate(cfg)).length >= 2, "the endpoint list never runs empty");
});

test("rejects broken L2VPN configs with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg); assert.throws(() => MplsConfig.validate(cfg), re); };
  broken((c) => { c.xconnects[0].b.pe = "p1"; }, /XC-100: side b must be on an existing PE/);
  broken((c) => { c.xconnects[0].b.pe = "pe1"; }, /XC-100: the two sides must be on different PEs/);
  broken((c) => { c.xconnects[0].pwId = 0; }, /pwId/);
  broken((c) => { c.xconnects[0].a.vlan = 5000; }, /VLAN/);
  broken((c) => { c.bridgeDomains[0].acs = c.bridgeDomains[0].acs.filter((a) => a.pe === "pe1"); }, /VPLS-RED needs attachment circuits on at least two PEs/);
  broken((c) => { c.l2hosts[0].attach.interface = "Gi0/0/0/9"; }, /E1: no attachment circuit Gi0\/0\/0\/9 on PE1 in XC-100/);
  broken((c) => { c.l2hosts[0].attach = {bd: "nope", pe: "pe1", interface: "Gi0/0/0/6.300"}; }, /E1: unknown xconnect or bridge domain/);
  broken((c) => { c.l2hosts.find((h) => h.id === "r2").mac = "0050.5600.0301"; }, /MAC 0050.5600.0301 is used twice in VPLS-RED/);
  broken((c) => { c.l2hosts[0].mac = "00:50:56:00:01:01"; }, /E1: the MAC looks like 0050.5600.0101/);
  broken((c) => { c.bridgeDomains[0].acs[0].interface = "Gi0/0/0/4.100"; }, /interface Gi0\/0\/0\/4.100 is used twice on PE1/);
  broken((c) => { c.bridgeDomains[0].group = ""; }, /VPLS-RED: the bridge group is a name/);
  broken((c) => { c.xconnects[1].a.interface = "Gi0/0/0/1"; }, /interface Gi0\/0\/0\/1 is used twice on PE1/);
});
