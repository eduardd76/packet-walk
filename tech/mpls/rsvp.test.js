"use strict";
// Golden traces for the MPLS RSVP-TE + FRR flavor. Each of the first tests is a row of the README's RSVP-TE table.
const test = require("node:test");
const assert = require("node:assert/strict");
const MplsConfig = require("./config.js");
const MplsLab = require("./model.js");
const Rsvp = require("./rsvp.js");
const MplsPacks = require("./packs.js");

const demo = MplsConfig.demo;
const clone = () => JSON.parse(JSON.stringify(demo));
const traceOn = (cfg, flow) => MplsLab.trace(cfg, MplsConfig.validate(cfg), {protocol: "TCP", dstPort: 443, flavor: "rsvp", ...flow});
const trace = (flow) => traceOn(demo, flow);
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];
const where = (run) => run.steps.map((s) => s.id + "@" + s.at);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, id, key) => layer(s, id)?.fields.find(([k]) => k === key)?.[1];
const labels = (s) => s.packet.filter((l) => l.group === "MPLS label stack").map((l) => l.id + ":" + field(s, l.id, "label"));
const a1a2 = {source: "ha1", destination: "ha2"};

// ---- README table ----
test("A1 → A2 rides tunnel-te1 (explicit path, autoroute): Resv labels hop by hop, PHP at P2, VPN label under the tunnel label", () => {
  const run = trace(a1a2);
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "swap-1@p1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"]);
  const auto = step(run, "autoroute");
  assert.equal(fact(auto, "Tunnel"), "tunnel-te1 · PE1 → PE2 (10.0.0.4)");
  assert.equal(fact(auto, "Path"), "PE1 → P1 → P2 → PE2 · explicit (path-option 10)");
  assert.equal(fact(auto, "Resv labels"), "P1 24200 · P2 24300 · PE2 implicit-null");
  assert.equal(fact(auto, "FRR"), "node protection requested");
  assert.match(fact(auto, "Compare"), /SR: 16004 on every router/);
  assert.deepEqual(labels(step(run, "impose")), ["lsp:24200", "vpn:24006"]);
  assert.equal(step(run, "impose").badge.text, "push 24200 | 24006");
  assert.deepEqual(labels(step(run, "swap-1")), ["lsp:24300", "vpn:24006"], "RSVP labels are local: they change hop by hop");
  assert.equal(step(run, "swap-1").badge.text, "swap 24200→24300");
  assert.deepEqual(labels(step(run, "penultimate")), ["vpn:24006"], "PE2 asked for implicit-null: P2 pops");
  assert.deepEqual(labels(step(run, "vpn-label")), []);
  assert.ok(layer(step(run, "impose"), "lsp").approx.includes("label"), "RSVP labels are illustrative");
  assert.equal(auto.check.cmd, "show mpls traffic-eng tunnels 1 detail");
  assert.match(auto.check.why, /Fast Reroute: Enabled, Protection Desired: Node/);
  assert.match(auto.detail, /along the path PE1 → P1 → P2 → PE2 \(ERO: P1, P2, PE2\)/);
  const mid = step(run, "swap-1").check.why;
  assert.match(mid, /PE1_t1 \(tunnel-ID 1, LSP-ID 1, source 10\.0\.0\.1\)/, "a midpoint knows the LSP by its signalled identity");
  assert.doesNotMatch(mid, /tunnel-te1/);
  assert.equal(run.legs, undefined, "no repair: one leg");
  assert.ok(!run.links.some(([, , s]) => s?.kind === "down"));
});

test("Reply A2 → A1: PE2 heads no tunnel, so the IGP's SR label carries it", () => {
  const run = trace({source: "ha2", destination: "ha1", dstPort: 51000, srcPort: 443});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe2", "lookup@pe2", "resolve@pe2", "impose@pe2", "swap-1@p2", "penultimate@p1", "vpn-label@pe1", "deliver@pe1"]);
  assert.match(step(run, "resolve").detail, /No RSVP-TE tunnel/);
  assert.equal(fact(step(run, "resolve"), "RSVP-TE"), "No tunnel from PE2 to 10.0.0.1");
  assert.equal(run.tunnel, "None: SR-MPLS (IGP)");
});

test("A1 → A3 rides tunnel-te2 (dynamic path): RSVP needs neither LDP on P3 nor a prefix-SID on PE3", () => {
  const run = trace({source: "ha1", destination: "ha3"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "swap-1@p1", "swap-2@p2", "penultimate@p3", "vpn-label@pe3", "deliver@pe3"]);
  assert.equal(fact(step(run, "autoroute"), "Path"), "PE1 → P1 → P2 → P3 → PE3 · dynamic (CSPF, metric 40)");
  assert.deepEqual(labels(step(run, "impose")), ["lsp:24202", "vpn:24006"]);
  assert.deepEqual(labels(step(run, "swap-2")), ["lsp:24502", "vpn:24006"]);
});

test("Link protection: P1–P2 down, PLR P1 swaps to P2's label and pushes the NHOP bypass label", () => {
  const run = trace({...a1a2, unavailableSpine: "link:p1-p2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "frr@p1", "bypass-pop@pe1", "merge@p2", "vpn-label@pe2", "deliver@pe2"]);
  const frr = step(run, "frr");
  assert.deepEqual(labels(frr), ["bypass:24152", "lsp:24300", "vpn:24006"], "bypass label on top of the merge point's label");
  assert.equal(frr.badge.text, "swap 24200→24300, push 24152");
  assert.equal(fact(frr, "Bypass"), "tunnel-te1102 (NHOP) · P1 → PE1 → P2");
  assert.equal(fact(frr, "Merge point"), "P2 · expects 24300");
  assert.match(fact(frr, "Headend"), /keeps sending on LSP 1/);
  assert.match(frr.detail, /no NNHOP bypass/);
  assert.match(step(run, "autoroute").detail, /within tens of milliseconds/);
  assert.match(frr.check.why, /^Protected LSP PE1_t1 \(tunnel-ID 1, LSP-ID 1, source 10\.0\.0\.1\): In-label 24200/);
  assert.equal(frr.check.cmd, "show mpls traffic-eng fast-reroute database");
  assert.deepEqual(labels(step(run, "bypass-pop")), ["lsp:24300", "vpn:24006"], "the bypass's penultimate hop pops the bypass label");
  assert.deepEqual(labels(step(run, "merge")), ["vpn:24006"], "the merge point gets its own LSP label and continues (here: PHP)");
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 1, 1, 2, 2, 1, 1, 1]);
  assert.deepEqual(run.legs.map((l) => l.label), ["Primary LSP · tunnel-te1", "Bypass · tunnel-te1102"]);
  assert.ok(run.links.some(([a, b, s]) => a === "p1" && b === "p2" && s?.kind === "down"));
});

test("Facility backup: the same bypass also carries tunnel-te2 (A1 → A3) across P1–P2", () => {
  const run = trace({source: "ha1", destination: "ha3", unavailableSpine: "link:p1-p2"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "frr@p1", "bypass-pop@pe1", "merge@p2", "penultimate@p3", "vpn-label@pe3", "deliver@pe3"]);
  assert.deepEqual(labels(step(run, "frr")), ["bypass:24152", "lsp:24302", "vpn:24006"]);
  assert.deepEqual(labels(step(run, "merge")), ["lsp:24502", "vpn:24006"]);
  assert.equal(step(run, "merge").badge.text, "merge: swap 24302→24502");
});

test("Node protection: P1 down, PLR PE1 swaps to P2's label (from the RRO); the one-hop NNHOP bypass adds no label", () => {
  const run = trace({...a1a2, unavailableSpine: "p1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "frr@pe1", "merge@p2", "vpn-label@pe2", "deliver@pe2"]);
  const frr = step(run, "frr");
  assert.deepEqual(labels(frr), ["lsp:24300", "vpn:24006"]);
  assert.equal(fact(frr, "Bypass"), "tunnel-te2001 (NNHOP) · PE1 → P2");
  assert.match(fact(frr, "Merge point"), /P2 · expects 24300/);
  assert.match(frr.detail, /RRO/);
  assert.match(frr.detail, /PE1 imposes 24300 instead of 24200/);
  assert.match(frr.detail, /every LSP that goes through P1 to P2/);
  assert.equal(frr.badge.text, "impose 24300");
  assert.match(frr.check.why, /^Tunnel head entry tunnel-te1: Out intf\/label toward P1:24200, FRR intf\/label tunnel-te2001:24300, Status Active/);
  const auto = step(run, "autoroute").detail;
  assert.match(auto, /PE1 is itself the point of local repair: it switches to its bypass within tens of milliseconds \(no PathErr needed\) and keeps sending on LSP 1 until it re-signals/);
  assert.doesNotMatch(auto, /PathErr \(tunnel locally repaired\)/);
  assert.deepEqual(labels(step(run, "merge")), ["vpn:24006"]);
});

test("P2 down: P1 cannot tell link from node failure, switches to its NHOP bypass, which ends on dead P2: lost", () => {
  const run = trace({...a1a2, unavailableSpine: "p2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "stop@p1"]);
  const stop = step(run, "stop");
  assert.equal(stop.detail, "P1 only sees its link to P2 go down and cannot tell a link failure from a node failure. No path to PE2 avoids P2, so its only backup is the NHOP bypass tunnel-te1102 (P1 → PE1 → P2). P1 switches to it, but it ends on P2, which is down: the traffic is lost until PE1 re-signals, and here no path is left.");
  assert.equal(stop.check.cmd, "show mpls traffic-eng fast-reroute database");
  assert.match(stop.check.why, /FRR intf\/label tunnel-te1102:24300, Status Active, but the merge point P2 is down/);
  assert.equal(stop.badge.text, "lost: bypass ends on P2");
  assert.equal(run.stopText, "lost: bypass ends on P2");
  assert.deepEqual(labels(stop), ["bypass:24152", "lsp:24300", "vpn:24006"], "the packet does leave on the bypass");
  const auto = step(run, "autoroute").detail;
  assert.doesNotMatch(auto, /within tens of milliseconds/);
  assert.match(auto, /P1 switches to a bypass that cannot reach the next hop/);
});

test("x-ray TTL: only the top label's TTL moves; inner labels and the IP TTL stay until exposed (uniform model)", () => {
  const ttl = (s, id) => field(s, id, "TTL");
  const run = trace(a1a2);
  assert.deepEqual([ttl(step(run, "swap-1"), "lsp"), ttl(step(run, "swap-1"), "vpn"), ttl(step(run, "swap-1"), "ip")], ["62", "63", "63"]);
  assert.deepEqual([ttl(step(run, "penultimate"), "vpn"), ttl(step(run, "penultimate"), "ip")], ["61", "63"], "PHP copies the TTL down");
  assert.equal(ttl(step(run, "vpn-label"), "ip"), "60");
  const frr = trace({...a1a2, unavailableSpine: "link:p1-p2"});
  assert.deepEqual(["bypass", "lsp", "vpn", "ip"].map((id) => ttl(step(frr, "frr"), id)), ["62", "62", "63", "63"]);
  assert.deepEqual(["lsp", "vpn", "ip"].map((id) => ttl(step(frr, "bypass-pop"), id)), ["61", "63", "63"]);
  assert.deepEqual(["vpn", "ip"].map((id) => ttl(step(frr, "merge"), id)), ["60", "63"]);
  assert.equal(ttl(step(frr, "vpn-label"), "ip"), "59");
});

test("autoroute is off by default (IOS XR): a tunnel without it attracts no traffic", () => {
  for (const edit of [(t) => { delete t.autoroute; }, (t) => { t.autoroute = false; }]) {
    const cfg = clone();
    edit(cfg.tunnels.find((t) => t.id === "te1"));
    const run = traceOn(cfg, a1a2);
    assert.equal(run.outcome, "deliver");
    assert.ok(step(run, "resolve") && !step(run, "autoroute"));
    assert.equal(run.tunnel, "None: SR-MPLS (IGP)");
  }
});

test("After re-optimization: the headend re-signals over PE1 → P2 → PE2 with fresh labels and no bypass", () => {
  for (const fail of ["link:p1-p2", "p1"]) {
    const run = trace({...a1a2, unavailableSpine: fail, converged: true});
    assert.equal(run.outcome, "deliver", fail);
    assert.deepEqual(where(run), ["ingress@pe1", "lookup@pe1", "autoroute@pe1", "impose@pe1", "penultimate@p2", "vpn-label@pe2", "deliver@pe2"], fail);
    const auto = step(run, "autoroute");
    assert.equal(fact(auto, "Path"), "PE1 → P2 → PE2 · dynamic (path-option 20, metric 40)");
    assert.equal(fact(auto, "LSP"), "LSP 2 (make-before-break; LSP 1 torn down)");
    assert.equal(fact(auto, "FRR"), "node protection requested · unprotected at PE1, P2");
    assert.match(auto.detail, /LSP 2 is unprotected at PE1, P2/);
    assert.deepEqual(labels(step(run, "impose")), ["lsp:24301", "vpn:24006"], "a new LSP: P2 allocates a new label");
    assert.ok(run.steps.every((s) => !s.packet.some((l) => l.id === "bypass")));
    assert.equal(run.legs, undefined);
  }
});

test("a failure off the LSP changes nothing; flow.failLink works like link:a-b", () => {
  const off = trace({...a1a2, failLink: ["p3", "p2"]});
  assert.equal(off.outcome, "deliver");
  assert.deepEqual(labels(step(off, "impose")), ["lsp:24200", "vpn:24006"]);
  assert.match(step(off, "autoroute").detail, /not on this LSP/);
  const on = trace({...a1a2, failLink: ["p2", "p1"]});
  assert.ok(step(on, "frr"));
});

test("frr none: the PLR drops until the headend re-signals", () => {
  const cfg = clone();
  cfg.tunnels.find((t) => t.id === "te1").frr = "none";
  const run = traceOn(cfg, {...a1a2, unavailableSpine: "link:p1-p2"});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.steps.at(-1).id, "stop");
  assert.equal(run.steps.at(-1).at, "p1");
  assert.match(run.steps.at(-1).check.why, /no entry for the LSP in show mpls traffic-eng fast-reroute database \(no backup assigned\)/);
});

test("explicit path only (no dynamic fallback): after convergence the tunnel stays down", () => {
  const cfg = clone();
  delete cfg.tunnels.find((t) => t.id === "te1").dynamicFallback;
  const run = traceOn(cfg, {...a1a2, unavailableSpine: "link:p1-p2", converged: true});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.steps.at(-1).id, "stop");
});

test("every step has an IOS XR command, an x-ray stack and no missing values", () => {
  const flows = [a1a2, {source: "ha1", destination: "ha3"}, {...a1a2, unavailableSpine: "link:p1-p2"}, {...a1a2, unavailableSpine: "p1"},
    {...a1a2, unavailableSpine: "p2"}, {...a1a2, unavailableSpine: "p1", converged: true}, {source: "ha1", destination: "ha3", unavailableSpine: "link:p1-p2"}];
  for (const flow of flows) {
    const run = trace(flow);
    assert.equal(new Set(run.steps.map((s) => s.id)).size, run.steps.length);
    for (const s of run.steps) {
      assert.ok(s.check && s.check.cmd && s.check.why && s.check.on, s.id);
      assert.ok(Array.isArray(s.packet) && s.packet.length, s.id);
      const text = JSON.stringify([s.title, s.detail, s.facts, s.check, s.badge ?? ""]);
      assert.ok(!/undefined|NaN|(?<!-)\bnull\b|\[object/.test(text), s.id + ": " + text);
      if (s.badge) assert.ok(s.badge.text.length <= 32, s.badge.text);
      assert.ok(s.label.length <= 10, s.label);
    }
  }
});

// ---- Validation ----
test("a lab without tunnels validates, and the flavor's presets are unavailable on it", () => {
  const cfg = clone();
  delete cfg.tunnels;
  assert.ok(MplsConfig.validate(cfg));
  const kit = MplsPacks.forFlavor("rsvp");
  for (const pack of kit.packs) for (const p of pack.presets) assert.ok(!kit.available(p, cfg), p.id);
  for (const pack of kit.packs) for (const p of pack.presets) assert.ok(kit.available(p, demo), p.id);
});

test("rejects broken tunnels with a readable message", () => {
  const broken = (edit, re) => { const cfg = clone(); edit(cfg.tunnels[0], cfg); assert.throws(() => MplsConfig.validate(cfg), re); };
  broken((t) => { t.path = ["pe1", "p1", "pe2"]; }, /P1 and PE2 are not adjacent/);
  broken((t) => { t.path = ["pe1", "px", "p2", "pe2"]; }, /unknown router px/);
  broken((t) => { t.tail = "nope"; }, /tail must be an existing PE/);
  broken((t) => { t.headend = "p1"; }, /headend must be an existing PE/);
  broken((t) => { t.frr = "both"; }, /frr is link, node or none/);
  broken((t) => { t.path = ["p1", "p2", "pe2"]; }, /starts at the headend/);
  broken((t) => { t.path = ["pe1", "p1", "p2", "p1", "p2", "pe2"]; }, /loops/);
  broken((t, cfg) => { cfg.tunnels[1].id = t.id; }, /Duplicate tunnel ID/);
  broken((t) => { t.autoroute = "yes"; }, /autoroute is true or false/);
});

test("the pack variant: title, notes, options, failable links and use cases", () => {
  const PacketWalk = require("../../core/registry.js");
  require("./pack.js");
  const v = PacketWalk.tech("mpls", undefined, "rsvp");
  assert.equal(v.flavorLabel, "RSVP-TE + FRR");
  assert.equal(v.title, "MPLS RSVP-TE and Fast Reroute");
  assert.deepEqual(v.ui.options.map((o) => o.key), ["converged"]);
  assert.ok(v.ui.failable.choices(demo).some(([id, label]) => id === "link:p1-p2" && label === "Link P1–P2"));
  assert.deepEqual(v.useCases.packs.map((p) => p.group), ["RSVP-TE", "RSVP-TE", "Fast reroute", "Fast reroute", "Fast reroute"]);
  for (const pack of v.useCases.packs) for (const cmd of pack.verify) assert.ok(!v.useCases.resolve(cmd, demo).includes("{"), cmd);
  for (const pack of v.useCases.packs) for (const {type, id} of v.useCases.entitiesFor(pack, demo)) assert.ok(v.useCases.find(demo, type, id), type + "/" + id);
  const flow = v.useCases.resolveFlow(v.useCases.packs[2].presets[0], demo);
  assert.equal(flow.converged, false);
  assert.ok(Rsvp.id === "rsvp");
});
