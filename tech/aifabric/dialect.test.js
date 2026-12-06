"use strict";
// Vendor dialects of the AI Fabric pack: Cisco NX-OS output is pinned to a baseline.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const snapshot = require("./baseline.js");

const baselineFile = path.join(__dirname, "nxos-baseline.json");
test("NX-OS runs and texts are unchanged by dialect work", () => {
  if (process.env.AI_BASELINE === "write") fs.writeFileSync(baselineFile, JSON.stringify(snapshot("nxos"), null, 1) + "\n");
  assert.ok(fs.existsSync(baselineFile), "tech/aifabric/nxos-baseline.json is the NX-OS guard; regenerate it only for an intended NX-OS change");
  const base = JSON.parse(fs.readFileSync(baselineFile, "utf8")), now = snapshot("nxos");
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});

// ---- NVIDIA Cumulus Linux (NVUE) ----
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
const variant = (d) => PacketWalk.tech("aifabric", d);
// Every text a dialect shows, with host steps (check.on "… (host)") left out: their Linux and NIC words are right in every dialect.
function textsOf(dialect) {
  const tech = variant(dialect), cfg = tech.sample, index = tech.validate(cfg), ui = tech.ui, kit = tech.useCases;
  const texts = [tech.title, ui.viewLabel, ui.tagline, ui.mapperIntro, ui.editorIntro, ...ui.notes, ...ui.links.map(([t]) => t), ...ui.options.flatMap((o) => [o.label, o.title]),
    JSON.stringify(ui.summary(cfg, index)), JSON.stringify(ui.endpoints(cfg, index)), JSON.stringify(ui.failable.choices(cfg)), JSON.stringify(ui.focusTargets(cfg))];
  for (const u of kit.packs) {
    texts.push(u.title, u.summary, u.group, ...u.verify.map((v) => kit.resolve(v, cfg)), ...u.presets.map((p) => p.label), ...u.presets.map((p) => kit.unavailableReason?.(p, cfg) ?? ""));
    for (const p of u.presets.filter((x) => kit.available(x, cfg))) {
      const run = tech.trace(cfg, index, kit.resolveFlow(p, cfg));
      const sw = run.steps.filter((s) => !/\(host\)$/.test(s.check.on));
      texts.push(JSON.stringify(sw.map(({packet, ...s}) => s)), JSON.stringify(run.nodes), JSON.stringify(run.legs ?? []), run.host, run.deliverText ?? "", run.lb, run.state,
        JSON.stringify(ui.flowFacts(run)), JSON.stringify(sw.map((s) => s.packet)));
    }
  }
  return texts;
}
const leaks = (texts, words, label) => {
  for (const text of texts) {
    const hit = words.filter((re) => re.test(text));
    const at = hit.length ? String(text).search(hit[0]) : 0;
    assert.deepEqual(hit.map(String), [], label + ": … " + String(text).slice(Math.max(0, at - 150), at + 80));
  }
};
const DOTTED = /(?<![0-9a-f]\.)\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b(?!\.[0-9a-f])/i;
// NX-OS (and Nexus hardware) words that must never reach NVIDIA text.
const NOT_CUMULUS = [/qos-group/, /network-qos/, /pfc-cos/, /show queuing/, /tx-queue/, /\bEthernet\d/, /\bEth1\//, /priority-flow-control/, /\bDLB\b/, /\bPLB\b/,
  /static pinning/i, DOTTED, /NX-OS/, /Nexus/, /CloudScale/, /Silicon One/, /hardware profile/, /random-detect/, /policy-map/, /class-map/, /\bshow ip\b/, /show routing/,
  /matches class/, /Policy matches/, /Fix the match/, /\bKmin\b/, /\bKmax\b/, /WRED/,
  /(?<!nv )show interface/, /\bCisco\b/, /N9364/, /\bG200\b/, /priority level/, /class-default/, /watch-dog/, /load-sharing/, /\bCVD\b/, /\bNDFC\b/];
// NVIDIA (and EOS) words that must never reach NX-OS text. Not "adaptive routing": Cisco's own guide uses it for what
// hardware profile spectrum-x turns on in the NIC (the NX-OS verify line and the out-of-order text say so, pinned in the baseline).
const NOT_NXOS = [/\bswp\d/, /\bnv (show|set)\b/, /tx-queue/, /\bEthernet\d/, /Cumulus/, /NVUE/, /switch priority/, /SN5600/, /cl-ecmpcalc/];

test("the AI Fabric pack has three vendors: Cisco NX-OS, NVIDIA Cumulus Linux and Edgecore Enterprise SONiC", () => {
  assert.deepEqual(PacketWalk.dialects("aifabric"), [["nxos", "Cisco NX-OS", "Cisco"], ["cumulus", "NVIDIA Cumulus Linux", "NVIDIA"], ["sonic", "Edgecore Enterprise SONiC", "Edgecore"]]);
  assert.deepEqual(PacketWalk.vendorsOf("aifabric"), ["Cisco", "NVIDIA", "Edgecore"]);
  assert.equal(PacketWalk.techsFor("NVIDIA").map((t) => t.id).join(), "aifabric");
  assert.equal(variant("cumulus").dialect, "cumulus");
});

test("NVIDIA runs equal NX-OS step for step: IDs, places, outcome, legs and the x-ray up to MAC and port notation", () => {
  const nx = variant("nxos"), cu = variant("cumulus"), cfg = nx.sample, index = nx.validate(cfg);
  const swp = (v) => typeof v === "string" ? PacketWalk.net.colonMacs(v).replace(/\bEth1\/(\d+)/g, "swp$1") : v;
  const stack = (p) => p && p.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, swp(v)])}));
  let walked = 0;
  for (const u of cu.useCases.packs) for (const p of u.presets.filter((x) => cu.useCases.available(x, cfg))) {
    const id = u.id + "/" + p.id, a = nx.trace(cfg, index, nx.useCases.resolveFlow(p, cfg)), b = cu.trace(cfg, index, cu.useCases.resolveFlow(p, cfg));
    walked++;
    assert.equal(b.dialect, "cumulus", id);
    assert.equal(b.outcome, a.outcome, id);
    assert.equal(b.spine, a.spine, id);
    const shape = (r) => r.steps.map((s) => [s.id, s.at, Boolean(s.drop), s.leg ?? 0, s.from ?? "", Boolean(s.hop)].join("|"));
    assert.deepEqual(shape(b), shape(a), id);
    assert.deepEqual(b.packet, stack(a.packet), id + " arrival");
    b.steps.forEach((s, i) => assert.deepEqual(s.packet, stack(a.steps[i].packet), id + " " + s.id));
    assert.deepEqual(b.links.map((l) => l.slice(0, 2)), a.links.map((l) => l.slice(0, 2)), id + " links");
  }
  assert.ok(walked >= 20, walked + " presets walked");
});

test("NVIDIA text has no NX-OS word and no dotted MAC (steps, facts, commands, x-ray, use cases, notes)", () => {
  leaks(textsOf("cumulus"), NOT_CUMULUS, "NX-OS word in NVIDIA text");
});

test("NX-OS text has no NVIDIA word", () => {
  leaks(textsOf("nxos"), NOT_NXOS, "NVIDIA word in NX-OS text");
});

test("every NVIDIA step has a command: NVUE (or cl-ecmpcalc) on a switch, Linux on a host", () => {
  const cu = variant("cumulus"), cfg = cu.sample, index = cu.validate(cfg);
  const switches = new Set([...cfg.leaves, ...cfg.spines].map((d) => d.name));
  for (const u of cu.useCases.packs) for (const p of u.presets.filter((x) => cu.useCases.available(x, cfg))) for (const s of cu.trace(cfg, index, cu.useCases.resolveFlow(p, cfg)).steps) {
    const where = u.id + "/" + p.id + "/" + s.id;
    assert.ok(s.check?.cmd && s.check.on && s.check.why, where);
    if (/\(host\)$/.test(s.check.on)) continue;
    assert.ok(switches.has(s.check.on), where + ": " + s.check.on);
    assert.match(s.check.cmd, /^(nv show |sudo cl-ecmpcalc )/, where);
  }
});

test("presets NVIDIA has no source for are unavailable with a reason; adaptive routing replaces spray", () => {
  const cu = variant("cumulus"), nx = variant("nxos"), cfg = cu.sample;
  const all = cu.useCases.packs.flatMap((u) => u.presets);
  const off = all.filter((p) => !cu.useCases.available(p, cfg)).map((p) => p.id);
  assert.deepEqual(off, ["hot-uplink-dlb-nogap", "hot-uplink-dlb", "high-entropy", "pinning"]);
  for (const p of all) {
    assert.equal(Boolean(cu.useCases.unavailableReason?.(p, cfg)), off.includes(p.id), p.id);
    assert.equal(nx.useCases.available(p, cfg), true, p.id);
  }
  const index = cu.validate(cfg), spray = all.find((p) => p.id === "spray-supernic");
  const lookup = cu.trace(cfg, index, cu.useCases.resolveFlow(spray, cfg)).steps.find((s) => s.id === "lookup");
  assert.match(lookup.detail, /adaptive routing/);
  assert.match(lookup.check.cmd, /^nv show router adaptive-routing/);
});

// ---- NVIDIA review fixes ----
const cuRun = (id) => {
  const cu = variant("cumulus"), cfg = cu.sample, p = cu.useCases.packs.flatMap((u) => u.presets).find((x) => x.id === id);
  return cu.trace(cfg, cu.validate(cfg), cu.useCases.resolveFlow(p, cfg));
};
const step = (run, id) => run.steps.find((s) => s.id === id);

test("NVIDIA PAUSE commands name the switch's own port and the direction: sent on pause, received on pause-2 and pause-3", () => {
  let seen = 0;
  for (const id of ["pfc-victim", "pfc-spread", "hot-uplink"]) for (const s of cuRun(id).steps.filter((x) => /^pause(-[23])?$/.test(x.id))) {
    const port = (s.facts.find(([k]) => k === "Out")?.[1] ?? s.facts.find(([k]) => k === "Paused")[1]).match(/\bswp\d+/)[0];
    assert.match(s.check.cmd, new RegExp("^nv show interface " + port + " counters qos pfc-stats$"), id + "/" + s.id);
    assert.match(s.check.why, s.id === "pause" ? /tx-pause-frames/ : /rx-pause-frames/, id + "/" + s.id);
    seen++;
  }
  assert.equal(seen, 6);
});

test("NVIDIA texts follow NVIDIA's documentation: ECN above the max-threshold, cut-through, adaptive routing on Spectrum-X only", () => {
  const kmax = step(cuRun("ecn-kmax"), "queue");
  assert.match(kmax.detail, /every ECN-capable packet/);
  assert.doesNotMatch(kmax.detail, /≈: NVIDIA/);
  const crc = step(cuRun("crc"), "classify");
  assert.match(crc.detail, /cut-through \(always on for Spectrum\)/);
  assert.match(JSON.stringify(crc.facts), /always on for Spectrum/);
  const cx7 = step(cuRun("hot-uplink-spray"), "deliver");
  assert.match(cx7.detail, /only on the NVIDIA Spectrum-X networking platform/);
  assert.match(cx7.detail, /unsupported/);
  assert.match(cx7.detail, /go-back-N/);
  assert.match(step(cuRun("selective-spray"), "lookup").detail, /same feature/);
  assert.deepEqual(step(cuRun("rail-local"), "classify").facts[0], ["Trust", "pcp,dscp (nv set qos roce)"]);
  for (const s of [step(cuRun("hot-uplink"), "uplink"), step(cuRun("incast"), "queue")]) assert.equal(s.check.approx, true, s.id + ": the RoCE counter rows are ≈");
  const notes = variant("cumulus").ui.notes.join(" ");
  for (const re of [/reloads switchd/, /mutually exclusive with resilient hashing/, /one microsecond/, /70 %/, /Cut-through is always on/]) assert.match(notes, re);
  assert.doesNotMatch(variant("cumulus").useCases.packs.find((u) => u.id === "ecn").summary, /≈/);
});

test("the failures use case does not say a dead spine withdraws routes, in either dialect", () => {
  for (const d of ["nxos", "cumulus"]) assert.doesNotMatch(variant(d).useCases.packs.find((u) => u.id === "failures").summary, /BGP withdraws/, d);
});
