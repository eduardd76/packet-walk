"use strict";
// Leak tests for the AWS pack: AWS steps speak AWS (on-prem command words only inside the "On-prem equivalent" fact), and the
// generic on-prem edge names no vendor or product anywhere (one allow-listed "IOS XE-style syntax" in the notes).
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");

const tech = PacketWalk.tech("aws", undefined, "hybrid");
const {sample: demo} = tech, kit = tech.useCases, index = tech.validate(demo);
const runs = kit.packs.flatMap((u) => u.presets.map((p) => [u.id + "/" + p.id, tech.trace(demo, index, kit.resolveFlow(p, demo))]));
const ONPREM = new Set(demo.onprem.devices.map((d) => d.id));
const IOS_WORDS = [/\bshow /, /router bgp/, /interface Gi/, /crypto/, /zone-pair/];
const BRANDS = [/Cisco/, /\bIOS\b/, /\bASA\b/, /Juniper/, /Junos/, /Arista/, /Fortinet/, /FortiGate/, /Palo Alto/, /PAN-OS/, /Check Point/, /Nokia/, /\bHPE\b/, /Aruba/];

// Every string of a step: prose, badge, facts (with their key), command and why, x-ray values.
function stepTexts(s) {
  const out = [];
  for (const k of ["label", "title", "detail", "result"]) if (typeof s[k] === "string") out.push([k, s[k]]);
  if (s.badge) out.push(["badge", s.badge.text]);
  for (const [k, v] of s.facts) out.push(["fact " + k, k + ": " + v]);
  if (s.check) out.push(["command", s.check.cmd], ["command why", s.check.why]);
  for (const l of s.packet ?? []) for (const [k, v] of l.fields) out.push(["x-ray " + l.id + "." + k, v]);
  return out;
}

test("AWS steps use no on-prem command words, except in the On-prem equivalent fact", () => {
  const leaks = [];
  for (const [name, r] of runs) for (const s of r.steps.filter((s) => !ONPREM.has(s.at)))
    for (const [where, text] of stepTexts(s)) if (where !== "fact On-prem equivalent") for (const re of IOS_WORDS) if (re.test(text)) leaks.push(name + " " + s.id + " " + where + ": " + text.match(re)[0]);
  assert.deepEqual(leaks, []);
});

test("the on-prem edge uses on-prem commands only on on-prem nodes", () => {
  const names = new Set(demo.onprem.devices.map((d) => d.name));
  for (const [name, r] of runs) for (const s of r.steps) assert.equal(ONPREM.has(s.at), names.has(s.check.on), name + " " + s.id);
});

test("the Direct Connect gateway is never called a route reflector (it is an eBGP route server with its own ASN)", () => {
  const all = JSON.stringify(runs) + JSON.stringify(tech.ui.notes) + JSON.stringify(kit.packs);
  assert.doesNotMatch(all, /route reflector|reflects|reflected/i);
});

test("no vendor or product name anywhere; the notes may say IOS XE-style syntax once", () => {
  const ui = tech.ui, texts = [];
  for (const [name, r] of runs) {
    for (const k of ["stopText", "deliverText", "host"]) if (typeof r[k] === "string") texts.push([name + " " + k, r[k]]);
    for (const s of r.steps) for (const [where, t] of stepTexts(s)) texts.push([name + " " + s.id + " " + where, t]);
    texts.push([name + " flow facts", JSON.stringify(ui.flowFacts(r))]);
  }
  for (const u of kit.packs) texts.push([u.id + " title", u.title], [u.id + " summary", u.summary], ...u.verify.map((v) => [u.id + " verify", v]), ...u.presets.map((p) => [p.id + " label", p.label]));
  texts.push(["tagline", ui.tagline], ["mapper", ui.mapperIntro], ["editor", ui.editorIntro], ["summary", JSON.stringify(ui.summary(demo, index))],
    ["endpoints", JSON.stringify(ui.endpoints(demo, index))], ["options", JSON.stringify(ui.options)], ["failable", JSON.stringify(ui.failable.choices(demo))],
    ["links", JSON.stringify(ui.links.map(([t]) => t))]);
  const notes = ui.notes.join(" ");
  assert.equal((notes.match(/IOS XE-style syntax/g) ?? []).length, 1, "the notes name the on-prem syntax once");
  texts.push(["notes", notes.replace("IOS XE-style syntax", "")]);
  const leaks = texts.flatMap(([where, t]) => BRANDS.filter((re) => re.test(t)).map((re) => where + ": " + t.match(re)[0]));
  assert.deepEqual(leaks.slice(0, 10), [], leaks.length + " brand names");
});

test("Inside the VPC: no on-prem command words outside the On-prem equivalent fact, no vendor or product name", () => {
  const vtech = PacketWalk.tech("aws", undefined, "vpc"), vkit = vtech.useCases, vindex = vtech.validate(demo);
  const leaks = [];
  for (const u of vkit.packs) for (const p of u.presets) {
    const r = vtech.trace(demo, vindex, vkit.resolveFlow(p, demo)), name = u.id + "/" + p.id;
    for (const s of r.steps) for (const [where, text] of stepTexts(s)) {
      if (where !== "fact On-prem equivalent") for (const re of IOS_WORDS) if (re.test(text)) leaks.push(name + " " + s.id + " " + where + ": " + text.match(re)[0]);
      for (const re of BRANDS) if (re.test(text)) leaks.push(name + " " + s.id + " " + where + ": " + text.match(re)[0]);
    }
  }
  const ui = vtech.ui, texts = [ui.tagline, ...ui.notes, ui.mapperIntro, JSON.stringify(ui.options), JSON.stringify(ui.summary(demo, vindex)), JSON.stringify(ui.endpoints(demo, vindex)),
    ...vkit.packs.flatMap((u) => [u.title, u.summary, ...u.verify, ...u.presets.map((p) => p.label)])];
  for (const t of texts) for (const re of [...BRANDS, /route reflector/i]) if (re.test(t)) leaks.push("ui: " + t.match(re)[0]);
  assert.deepEqual(leaks, []);
});
