"use strict";
// Vendor dialects of the Firewall pack: Cisco ASA, PAN-OS, FortiOS and SRX output are pinned to baselines, and no ASA word reaches PAN-OS text (nor an ASA or PAN-OS word FortiOS text, nor any other vendor's word SRX or Check Point text, nor a Check Point word any other vendor's text).
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const snapshot = require("./baseline.js");

const baselineFile = path.join(__dirname, "asa-baseline.json");
test("Cisco ASA runs and texts are unchanged by the dialect work", () => {
  assert.ok(fs.existsSync(baselineFile), "tech/firewall/asa-baseline.json is the ASA guard; regenerate it only for an intended ASA change");
  const base = JSON.parse(fs.readFileSync(baselineFile, "utf8")), now = snapshot();
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});

const panosFile = path.join(__dirname, "panos-baseline.json");
test("Palo Alto PAN-OS runs and texts are unchanged by later dialect work", () => {
  assert.ok(fs.existsSync(panosFile), "tech/firewall/panos-baseline.json is the PAN-OS guard; regenerate it only for an intended PAN-OS change");
  const base = JSON.parse(fs.readFileSync(panosFile, "utf8")), now = snapshot("panos");
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});

const fortiosFile = path.join(__dirname, "fortios-baseline.json");
test("Fortinet FortiOS runs and texts are unchanged by later dialect work", () => {
  assert.ok(fs.existsSync(fortiosFile), "tech/firewall/fortios-baseline.json is the FortiOS guard; regenerate it only for an intended FortiOS change");
  const base = JSON.parse(fs.readFileSync(fortiosFile, "utf8")), now = snapshot("fortios");
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});

const srxFile = path.join(__dirname, "srx-baseline.json");
test("Juniper SRX runs and texts are unchanged by later dialect work", () => {
  assert.ok(fs.existsSync(srxFile), "tech/firewall/srx-baseline.json is the SRX guard; regenerate it only for an intended SRX change");
  const base = JSON.parse(fs.readFileSync(srxFile, "utf8")), now = snapshot("srx");
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});

// Words that only the ASA uses. Interface IDs (inside, outside) are lab IDs; ASA syntax around them is not allowed.
const FORBIDDEN = [/packet-tracer/, /access-group/, /access-list/, /security-level/, /xlate/i, /show conn/, /show nat/, /\bASA\b/, /\bFTD\b/, /\bLina\b/, /nat \(inside/, /nameif/, /show asp/];
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
// Every text a dialect shows: titles, notes, options, use cases, and every preset's run (steps, facts, commands).
function textsOf(dialect) {
  const tech = PacketWalk.tech("firewall", dialect), cfg = tech.sample, index = tech.validate(cfg), ui = tech.ui;
  assert.equal(tech.dialect, dialect);
  const texts = [tech.title, ui.tagline, ui.mapperIntro, ui.editorIntro, ...ui.notes, ...ui.links.flat(), ...ui.options.flatMap((o) => [o.label, o.title]),
    JSON.stringify(ui.summary(cfg, index)), JSON.stringify(ui.endpoints(cfg, index)), JSON.stringify(ui.failable.choices(cfg))];
  for (const u of tech.useCases.packs) {
    texts.push(u.title, u.summary, u.group, ...u.verify, ...u.presets.map((p) => p.label));
    for (const p of u.presets) {
      const run = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
      texts.push(JSON.stringify(run.steps), JSON.stringify(run.nodes), JSON.stringify(run.legs ?? []), run.host, run.stopText ?? "", JSON.stringify(ui.flowFacts(run)));
    }
  }
  return texts;
}
const leaks = (texts, words, label) => {
  for (const text of texts) {
    const hit = words.filter((re) => re.test(text));
    assert.deepEqual(hit.map(String), [], label + ": " + String(text).slice(0, 200));
  }
};
test("the Firewall pack has five vendors", () => {
  assert.deepEqual(PacketWalk.vendorsOf("firewall"), ["Cisco", "Palo Alto", "Fortinet", "Juniper", "Check Point"]);
});
test("PAN-OS text has no ASA word (runs, facts, commands, use cases, notes)", () => {
  leaks(textsOf("panos"), FORBIDDEN, "ASA word in PAN-OS text");
});
// Words of the other two vendors (ASA syntax, PAN-OS syntax and terms).
const NOT_FORTIOS = [...FORBIDDEN, /test security-policy-match/, /nat-policy-match/, /zone untrust/, /PAN-OS/, /Palo Alto/, /App-ID/, /interzone-default/, /intrazone-default/, /\bDIPP\b/, /show session all/];
test("FortiOS text has no ASA or PAN-OS word (runs, facts, commands, use cases, notes)", () => {
  leaks(textsOf("fortios"), NOT_FORTIOS, "ASA or PAN-OS word in FortiOS text");
});

test("every FortiOS preset runs and every step has a FortiOS command on FG-1", () => {
  const tech = PacketWalk.tech("firewall", "fortios"), cfg = tech.sample, index = tech.validate(cfg);
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    assert.ok(tech.useCases.available(p, cfg), u.id + "/" + p.id + " is available on the sample");
    const run = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
    for (const s of run.steps) assert.ok(s.check && s.check.on === "FG-1" && s.check.cmd && s.check.why, u.id + "/" + p.id + " " + s.id + " has a command");
  }
});

test("every PAN-OS preset runs and every step has a PAN-OS command on PA-1", () => {
  const tech = PacketWalk.tech("firewall", "panos"), cfg = tech.sample, index = tech.validate(cfg);
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    assert.ok(tech.useCases.available(p, cfg), u.id + "/" + p.id + " is available on the sample");
    const run = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
    for (const s of run.steps) assert.ok(s.check && s.check.on === "PA-1" && s.check.cmd && s.check.why, u.id + "/" + p.id + " " + s.id + " has a command");
  }
});

// Words of the other three vendors. Junos flow traces really print flow_first_src_xlate, so the ASA /xlate/i becomes the word xlate.
const NOT_SRX = [...FORBIDDEN.filter((re) => String(re) !== "/xlate/i"), /\bxlate\b/, /show xlate/,
  /test security-policy-match/, /nat-policy-match/, /App-ID/, /interzone-default/, /intrazone-default/, /\bDIPP\b/, /show session all/, /PAN-OS/, /Palo Alto/,
  /diagnose/, /\bVIP\b/, /extintf/, /mappedip/, /iprope/, /central-snat/, /policy 0/, /FortiGate/, /FortiOS/, /Fortinet/, /port[1-3]\b/];
test("SRX text has no ASA, PAN-OS or FortiOS word (runs, facts, commands, use cases, notes)", () => {
  assert.equal(NOT_SRX.length, FORBIDDEN.length + 21);
  leaks(textsOf("srx"), NOT_SRX, "another vendor's word in SRX text");
});

test("every SRX preset runs and every step has a Junos command on SRX-1", () => {
  const tech = PacketWalk.tech("firewall", "srx"), cfg = tech.sample, index = tech.validate(cfg);
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    assert.ok(tech.useCases.available(p, cfg), u.id + "/" + p.id + " is available on the sample");
    const run = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
    assert.equal(run.dialect, "srx");
    for (const s of run.steps) assert.ok(s.check && s.check.on === "SRX-1" && s.check.cmd && s.check.why, u.id + "/" + p.id + " " + s.id + " has a command");
  }
});

test("SRX presets are unavailable, with a reason, on a lab without an srx section", () => {
  const tech = PacketWalk.tech("firewall", "srx"), cfg = JSON.parse(JSON.stringify(tech.sample));
  delete cfg.srx;
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    assert.equal(tech.useCases.available(p, cfg), false);
    assert.equal(tech.useCases.unavailableReason(p, cfg), "needs an srx section in the configuration");
  }
});

// Words of the other four vendors. SmartConsole logs really say Xlate, so the ASA /xlate/i becomes the lower-case word xlate.
const NOT_CHECKPOINT = [...FORBIDDEN.filter((re) => String(re) !== "/xlate/i"), /\bxlate\b/,
  /test security-policy-match/, /nat-policy-match/, /zone untrust/, /PAN-OS/, /Palo Alto/, /App-ID/, /interzone-default/, /intrazone-default/, /\bDIPP\b/, /show session all/,
  /diagnose/, /\bVIP\b/, /extintf/, /mappedip/, /iprope/, /central-snat/, /policy 0/, /FortiGate/, /FortiOS/, /Fortinet/, /port[1-3]\b/,
  /security-zone/, /match-policies/, /traceoptions/, /flow-trace/, /show security/, /\bJunos\b/, /\bSRX\b/, /inet\.0/, /ge-0\//, /first pak not syn/, /default-policy/, /host-inbound/, /ip spoofing/, /security screen/];
test("Check Point text has no ASA, PAN-OS, FortiOS or Junos word (runs, facts, commands, use cases, notes)", () => {
  assert.equal(NOT_CHECKPOINT.length, FORBIDDEN.length + 35);
  leaks(textsOf("checkpoint"), NOT_CHECKPOINT, "another vendor's word in Check Point text");
});

// Check Point words: none of them may appear in the other four vendors' texts.
const CHECKPOINT_WORDS = [/fw monitor/, /fwaccel/, /fw ctl/, /fw tab/, /SecureXL/, /SmartConsole/, /Check Point/, /\bGaia\b/, /cpview/, /\bF2F\b/, /\bPXL\b/, /Leads To/,
  /implied rule/i, /inline layer/i, /cleanup rule/i, /Hide NAT/, /\beth[0-9]\b/, /stealth/i];
for (const [d, label] of [["asa", "ASA"], ["panos", "PAN-OS"], ["fortios", "FortiOS"], ["srx", "SRX"]]) {
  test(label + " text has no Check Point word", () => {
    leaks(textsOf(d), CHECKPOINT_WORDS, "Check Point word in " + label + " text");
  });
}

test("every Check Point preset runs and every step has a command on CP-GW or in SmartConsole", () => {
  const tech = PacketWalk.tech("firewall", "checkpoint"), cfg = tech.sample, index = tech.validate(cfg);
  assert.equal(tech.title, "Check Point gateway packet flow (SecureXL and firewall kernel)");
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    assert.ok(tech.useCases.available(p, cfg), u.id + "/" + p.id + " is available on the sample");
    const run = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
    assert.equal(run.dialect, "checkpoint");
    for (const s of run.steps) assert.ok(s.check && ["CP-GW", "SmartConsole"].includes(s.check.on) && s.check.cmd && s.check.why, u.id + "/" + p.id + " " + s.id + " has a command");
  }
});

test("Check Point presets are unavailable, with a reason, on a lab without a checkpoint section", () => {
  const tech = PacketWalk.tech("firewall", "checkpoint"), cfg = JSON.parse(JSON.stringify(tech.sample));
  delete cfg.checkpoint;
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    assert.equal(tech.useCases.available(p, cfg), false);
    assert.equal(tech.useCases.unavailableReason(p, cfg), "needs a checkpoint section in the configuration");
  }
});
