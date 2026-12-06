"use strict";
// Edgecore Enterprise SONiC dialect of the AI Fabric pack: same model, lab and use cases as NX-OS; Enterprise SONiC words and
// sonic-cli commands, each from a cited source or marked ≈ (dialects.js lists the sources).
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const variant = (d) => PacketWalk.tech("aifabric", d);
const presets = (tech) => tech.useCases.packs.flatMap((u) => u.presets.map((p) => [u, p]));
const runOf = (d, id) => {
  const t = variant(d), cfg = t.sample, p = presets(t).find(([, x]) => x.id === id)[1];
  return t.trace(cfg, t.validate(cfg), t.useCases.resolveFlow(p, cfg));
};
const step = (run, id) => run.steps.find((s) => s.id === id);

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
// Cisco NX-OS (and Nexus hardware) and NVIDIA Cumulus Linux words that must never reach Enterprise SONiC text.
const NOT_SONIC = [/qos-group/, /network-qos/, /pfc-cos/, /show queuing/, /\bDLB\b(?! Quality)/, /\bPLB\b/, /static pinning/i, DOTTED, /NX-OS/, /Nexus/, /CloudScale/,
  /Silicon One/, /hardware profile/, /random-detect/, /policy-map/, /class-map/, /show routing/, /show ip bgp/, /load-sharing/, /matches class/, /Policy matches/,
  /Fix the match/, /\bKmin\b/, /\bKmax\b/, /\bCisco\b/, /N9364/, /\bG200\b/, /priority level/, /class-default/, /watch-dog/, /\bCVD\b/, /\bNDFC\b/,
  /\bswp\d/, /\bnv (show|set)\b/, /Cumulus/, /NVUE/, /switch priority/, /SN5600/, /Spectrum-4/, /cl-ecmpcalc/, /\bEthernet\d/, /\bEth \d/];
// Enterprise SONiC words that must never reach NX-OS or NVIDIA text.
const NOT_OTHERS = [/Enterprise SONiC/, /\bARS\b/, /roce enable/, /load-share/, /sonic-cli/, /AIS800/, /Tomahawk/, /Edgecore/, /wred-ecn/, /flowlet-quality/, /packet-quality/];

test("the AI Fabric pack has a third vendor: Edgecore Enterprise SONiC", () => {
  assert.deepEqual(PacketWalk.dialects("aifabric").map(([d]) => d), ["nxos", "cumulus", "sonic"]);
  assert.deepEqual(PacketWalk.dialects("aifabric")[2], ["sonic", "Edgecore Enterprise SONiC", "Edgecore"]);
  assert.deepEqual(PacketWalk.vendorsOf("aifabric"), ["Cisco", "NVIDIA", "Edgecore"]);
  assert.ok(PacketWalk.techsFor("Edgecore").some((t) => t.id === "aifabric"), "Edgecore lists the AI Fabric pack");
  assert.equal(PacketWalk.dialectFor("aifabric", "Edgecore"), "sonic");
  assert.equal(variant("sonic").dialect, "sonic");
});

test("Enterprise SONiC runs equal NX-OS step for step: IDs, places, outcome, legs and the x-ray up to MAC notation", () => {
  const nx = variant("nxos"), so = variant("sonic"), cfg = nx.sample, index = nx.validate(cfg);
  const colon = (v) => typeof v === "string" ? PacketWalk.net.colonMacs(v) : v;
  const stack = (p) => p && p.map((l) => ({...l, fields: l.fields.map(([k, v]) => [k, colon(v)])}));
  let walked = 0;
  for (const [u, p] of presets(so).filter(([, x]) => so.useCases.available(x, cfg))) {
    const id = u.id + "/" + p.id, a = nx.trace(cfg, index, nx.useCases.resolveFlow(p, cfg)), b = so.trace(cfg, index, so.useCases.resolveFlow(p, cfg));
    walked++;
    assert.equal(b.dialect, "sonic", id);
    assert.equal(b.outcome, a.outcome, id);
    assert.equal(b.spine, a.spine, id);
    const shape = (r) => r.steps.map((s) => [s.id, s.at, Boolean(s.drop), s.leg ?? 0, s.from ?? "", Boolean(s.hop)].join("|"));
    assert.deepEqual(shape(b), shape(a), id);
    assert.deepEqual(b.packet, stack(a.packet), id + " arrival");
    b.steps.forEach((s, i) => assert.deepEqual(s.packet, stack(a.steps[i].packet), id + " " + s.id));
    assert.deepEqual(b.links.map((l) => l.slice(0, 2)), a.links.map((l) => l.slice(0, 2)), id + " links");
  }
  assert.equal(walked, 24, walked + " presets walked");
});

test("presets with no Enterprise SONiC source are unavailable with a reason; ARS replaces DLB and per-packet spray", () => {
  const so = variant("sonic"), nx = variant("nxos"), cfg = so.sample;
  const all = presets(so).map(([, p]) => p);
  const off = all.filter((p) => !so.useCases.available(p, cfg)).map((p) => p.id);
  assert.deepEqual(off, ["selective-spray", "pinning"]);
  for (const p of all) {
    assert.equal(Boolean(so.useCases.unavailableReason?.(p, cfg)), off.includes(p.id), p.id);
    assert.equal(nx.useCases.available(p, cfg), true, p.id);
  }
  assert.match(so.useCases.unavailableReason(all.find((p) => p.id === "selective-spray"), cfg), /attaches ARS to routes/);
  const dlb = step(runOf("sonic", "hot-uplink-dlb"), "lookup");
  assert.match(dlb.detail, /ARS per flowlet .*flowlet-quality/);
  assert.match(dlb.detail, /idle-time \(255 µs, the lab's value\)/);
  assert.equal(dlb.check.cmd, "show ars object default");
  assert.match(dlb.check.why, /Per flow-let quality/);
  const nogap = step(runOf("sonic", "hot-uplink-dlb-nogap"), "lookup");
  assert.match(nogap.detail, /keeps its current uplink \(≈/);
  const spray = step(runOf("sonic", "hot-uplink-spray"), "lookup");
  assert.match(spray.detail, /ARS per packet .*packet-quality.*≈ its CLI spelling/);
  assert.match(spray.detail, /set ars-object/);
  assert.equal(spray.check.cmd, "show ars port-quality");
  const qpn = step(runOf("sonic", "high-entropy"), "lookup");
  assert.match(qpn.detail, /ip load-share hash roce qpn/);
  assert.equal(qpn.check.cmd, "show running-configuration | grep load-share");
  assert.equal(runOf("sonic", "hot-uplink-dlb").lb, "ARS per flowlet (flowlet-quality)");
});

test("Enterprise SONiC text has no NX-OS or NVIDIA word and no dotted MAC (steps, facts, commands, x-ray, use cases, notes)", () => {
  leaks(textsOf("sonic"), NOT_SONIC, "other vendor's word in Enterprise SONiC text");
});

test("NX-OS and NVIDIA text have no Enterprise SONiC word", () => {
  leaks(textsOf("nxos"), NOT_OTHERS, "Enterprise SONiC word in NX-OS text");
  leaks(textsOf("cumulus"), NOT_OTHERS, "Enterprise SONiC word in NVIDIA text");
});

// Source integrity: a switch command is either one the cited sources show (prefixes below) or marked ≈ (approx).
const VERIFIED = ["show qos map dscp-tc", "show qos map pfc-priority-queue", "show qos wred-policy", "show qos scheduler-policy",
  "show qos interface Eth all priority-flow-control statistics", "show queue wred-ecn counters", "show queue counters", "show queue watermark unicast",
  "show priority-flow-control watchdog", "show interface counters", "show interface Eth1/", "show ip route", "show bgp ipv4 unicast summary",
  "show running-configuration | grep load-share", "show ars object default", "show ars port-quality", "show ars bind", "show ars nhg-statistics"];
const verified = (cmd) => VERIFIED.some((v) => cmd === v || cmd.startsWith(v + " ") || (v.endsWith("/") && cmd.startsWith(v)));

test("every Enterprise SONiC switch step has a cited command, or carries ≈", () => {
  const so = variant("sonic"), cfg = so.sample, index = so.validate(cfg);
  const switches = new Set([...cfg.leaves, ...cfg.spines].map((d) => d.name));
  let seen = 0;
  for (const [u, p] of presets(so).filter(([, x]) => so.useCases.available(x, cfg))) for (const s of so.trace(cfg, index, so.useCases.resolveFlow(p, cfg)).steps) {
    const where = u.id + "/" + p.id + "/" + s.id;
    assert.ok(s.check?.cmd && s.check.on && s.check.why, where);
    if (/\(host\)$/.test(s.check.on)) continue;
    assert.ok(switches.has(s.check.on), where + ": " + s.check.on);
    assert.ok(verified(s.check.cmd) || s.check.approx === true, where + ": " + s.check.cmd + " is not from a cited source and not marked ≈");
    if (/≈/.test(s.check.why)) assert.equal(s.check.approx, true, where + ": a why with ≈ marks the check approx");
    seen++;
  }
  assert.ok(seen > 100, seen + " switch steps");
});

test("Enterprise SONiC use-case verify lines: cited commands, host commands, or ≈", () => {
  const so = variant("sonic"), cfg = so.sample;
  const host = /^(nvidia-smi|NCCL_DEBUG|cat \/sys\/|ethtool )/;
  for (const u of so.useCases.packs) for (const v of u.verify) {
    const cmd = v.split("  (")[0];
    assert.ok(host.test(cmd) || verified(cmd) || /≈/.test(v), u.id + ": " + v);
    assert.doesNotMatch(so.useCases.resolve(v, cfg), /\{[a-z]+\./, u.id + ": unresolved name in " + v);
  }
});

test("Enterprise SONiC PAUSE commands name the switch's own port and the direction: sent on pause, received on pause-2 and pause-3", () => {
  let seen = 0;
  for (const id of ["pfc-victim", "pfc-spread", "hot-uplink"]) for (const s of runOf("sonic", id).steps.filter((x) => /^pause(-[23])?$/.test(x.id))) {
    const port = (s.facts.find(([k]) => k === "Out")?.[1] ?? s.facts.find(([k]) => k === "Paused")[1]).match(/\bEth1\/\d+/)[0];
    assert.equal(s.check.cmd, "show qos interface Eth all priority-flow-control statistics", id + "/" + s.id);
    assert.match(s.check.why, new RegExp("^the " + port.replace("/", "\\/") + " row"), id + "/" + s.id);
    assert.match(s.check.why, s.id === "pause" ? /frames sent/ : /frames received/, id + "/" + s.id);
    seen++;
  }
  assert.equal(seen, 6);
});

test("Enterprise SONiC texts follow the sources: roce enable maps, the hand-edited map, the watchdog, ≈ where they are silent", () => {
  const ok = step(runOf("sonic", "rail-local"), "classify");
  assert.deepEqual(ok.facts[0], ["Trust", "DSCP (qos-map dscp-tc ROCE)"]);
  assert.match(ok.check.why, /DSCP 24 and 26 → traffic class 3, DSCP 48 → traffic class 6/);
  assert.equal(ok.check.approx, false);
  const bad = step(runOf("sonic", "dscp-24"), "classify");
  assert.match(bad.detail, /roce enable alone maps both 24 and 26 to traffic class 3/);
  assert.match(bad.title, /traffic class 0 \(lossy\)/);
  const storm = step(runOf("sonic", "storm"), "queue");
  assert.match(storm.detail, /priority-flow-control watchdog on detect-time 200, watchdog action drop and watchdog restore-time 400/);
  assert.equal(storm.check.approx, true);
  assert.match(step(runOf("sonic", "ecn-kmax"), "queue").detail, /≈: the cited Enterprise SONiC sources do not say whether the ASIC marks or drops/);
  assert.match(step(runOf("sonic", "crc"), "classify").detail, /cut-through \(≈ for Tomahawk 5\)/);
  assert.match(step(runOf("sonic", "spray-supernic"), "deliver").detail, /≈: the cited Enterprise SONiC sources do not say how it is enabled/);
  assert.equal(runOf("sonic", "incast").state, "SU2-Rail5 Eth1/2 (to D·GPU5) above the minimum-threshold: incast from A and B");
  assert.equal(runOf("sonic", "dscp-24-drop").state, "SU1-Rail5 Eth1/2 traffic class 0 queue full");
  for (const s of runOf("sonic", "incast").steps.filter((x) => /^cnp-/.test(x.id) && x.facts.some(([k]) => k === "Class"))) assert.equal(s.facts.find(([k]) => k === "Class")[1], "traffic class 6 → queue 6 (strict)", s.id);
  const notes = variant("sonic").ui.notes.join(" ");
  for (const re of [/AIS800-64D/, /Tomahawk 5/, /restarts the switch/, /Eth1\/1\/1 and Eth1\/1\/2/, /drop-probability 20/, /149, 1499 and 100/, /ip load-share hash roce qpn/, /≈ CLI spelling/])
    assert.match(notes, re);
  const links = variant("sonic").ui.links.map(([, url]) => url).join(" ");
  for (const host of ["supermicro.com", "dell.com", "docs.ansible.com", "businesswire.com"]) assert.ok(links.includes(host), host);
});

test("Enterprise SONiC keeps the lab's ports: Eth1/N in steps, nodes and the x-ray; colon MACs", () => {
  const run = runOf("sonic", "same-rail-su");
  assert.match(run.nodes.web.port, /→ SU1-Rail3 Eth1\/\d+$/);
  assert.match(step(run, "lookup").title, /^Uplink Eth1\/\d+ to Spine-\d$/);
  const eth = run.packet.find((l) => l.id === "eth").fields.find(([k]) => k === "src")[1];
  assert.match(eth, /^([0-9a-f]{2}:){5}[0-9a-f]{2}$/);
  const pause = runOf("sonic", "pfc-victim").steps.find((s) => s.id === "pause").packet.find((l) => l.id === "eth").fields.find(([k]) => k === "dst")[1];
  assert.equal(pause, "01:80:c2:00:00:01");
});
