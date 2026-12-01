"use strict";
// MPLS vendor dialects: IOS XR output pinned to a baseline, EOS the same walk with EOS words and commands,
// no IOS XR (or other vendor) word in EOS text, and no LDP-signalled VPLS on EOS.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
const C = require("./config.js");

const FLAVORS = PacketWalk.flavors("mpls").map(([f]) => f);
const variant = (dialect, flavor) => PacketWalk.tech("mpls", dialect, flavor);
const runsOf = (tech, onlyAvailable) => {
  const index = tech.validate(tech.sample), kit = tech.useCases;
  return kit.packs.flatMap((u) => u.presets.filter((p) => !onlyAvailable || (kit.available?.(p, tech.sample) ?? true))
    .map((p) => [tech.flavor + "/" + u.id + "/" + p.id, tech.trace(tech.sample, index, kit.resolveFlow(p, tech.sample))]));
};
// The texts a variant shows outside the walk: use cases, notes, options, labels.
const uiOf = (tech) => {
  const ui = tech.ui, index = tech.validate(tech.sample), kit = tech.useCases;
  return {title: tech.title, tagline: ui.tagline, notes: ui.notes, links: ui.links, mapperIntro: ui.mapperIntro, editorIntro: ui.editorIntro,
    options: ui.options, failable: ui.failable && {label: ui.failable.label, choices: ui.failable.choices(tech.sample)},
    endpoints: ui.endpoints(tech.sample, index), typeLabels: kit.typeLabels, schema: kit.schema,
    packs: kit.packs.map((u) => ({id: u.id, group: u.group, title: u.title, summary: u.summary, verify: u.verify.map((v) => kit.resolve(v, tech.sample)),
      presets: u.presets.map((p) => [p.id, p.label, kit.available?.(p, tech.sample) ?? true])}))};
};
const snapshot = (dialect) => Object.fromEntries(FLAVORS.flatMap((f) => {
  const tech = variant(dialect, f);
  return [...runsOf(tech, false), ["ui/" + f, uiOf(tech)]];
}).map(([k, v]) => [k, JSON.parse(JSON.stringify(v))]));

// One pinned snapshot per dialect: <dialect>-baseline.json (MPLS_BASELINE=write rewrites IOS XR, EOS_BASELINE=write EOS, JUNOS_BASELINE=write Junos, SROS_BASELINE=write SR OS).
const baselineFile = (dialect) => path.join(__dirname, dialect + "-baseline.json");
const pinned = [["iosxr", "IOS XR", "MPLS_BASELINE"], ["eos", "EOS", "EOS_BASELINE"], ["junos", "Junos", "JUNOS_BASELINE"], ["sros", "SR OS", "SROS_BASELINE"]];
for (const [dialect, , env] of pinned) if (process.env[env] === "write") fs.writeFileSync(baselineFile(dialect), JSON.stringify(snapshot(dialect), null, 1) + "\n");
const sameAsBaseline = (dialect, env) => {
  const file = baselineFile(dialect);
  assert.ok(fs.existsSync(file), "tech/mpls/" + dialect + "-baseline.json is the " + dialect + " guard; regenerate it (" + env + "=write) only for an intended change");
  const base = JSON.parse(fs.readFileSync(file, "utf8")), now = snapshot(dialect);
  assert.deepEqual(Object.keys(now), Object.keys(base));
  for (const k of Object.keys(base)) assert.deepEqual(now[k], base[k], k);
};

test("IOS XR output (every preset of every flavor, and the use-case texts) is unchanged by the dialect work", () => sameAsBaseline("iosxr", "MPLS_BASELINE"));
test("EOS output (every preset of every flavor, and the use-case texts) is unchanged by the Junos work", () => sameAsBaseline("eos", "EOS_BASELINE"));
test("Junos output (every preset of every flavor, and the use-case texts) is pinned after the JNCIE-SP review", () => sameAsBaseline("junos", "JUNOS_BASELINE"));
test.skip("SR OS output (every preset of every flavor, and the use-case texts) is pinned after the SR OS review", () => sameAsBaseline("sros", "SROS_BASELINE"));

test("the MPLS pack offers Cisco IOS XR, Arista EOS, Juniper Junos and Nokia SR OS, IOS XR first, and every flavor in each", () => {
  assert.deepEqual(PacketWalk.dialects("mpls").map(([d]) => d), ["iosxr", "eos", "junos", "sros"]);
  assert.deepEqual(PacketWalk.vendorsOf("mpls"), ["Cisco", "Arista", "Juniper", "Nokia"]);
  assert.ok(PacketWalk.techsFor("Arista").some((t) => t.id === "mpls"));
  assert.equal(PacketWalk.tech("mpls").dialect, "iosxr");
  for (const f of FLAVORS) {
    const eos = variant("eos", f);
    assert.equal(eos.dialect, "eos");
    assert.equal(eos.flavor, f);
    assert.deepEqual(eos.flavors, variant("iosxr", f).flavors);
    assert.equal(eos.sample, variant("iosxr", f).sample);
  }
});

const VPLS = ["vpls-known", "vpls-flood", "split-horizon"];
const REASON = "The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF).";
test("EOS runs have the same steps, outcome and packets as IOS XR (every available preset)", () => {
  for (const f of FLAVORS) {
    const xr = new Map(runsOf(variant("iosxr", f), false));
    const eos = runsOf(variant("eos", f), true);
    assert.ok(eos.length > 0, f);
    for (const [id, run] of eos) {
      const ref = xr.get(id);
      assert.equal(run.outcome, ref.outcome, id);
      assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at), id);
      // The same headers and values; a layer's display name may carry a vendor name (RSVP-TE label (TE1 LSP 1)).
      const bare = (stack) => stack.map(({name, ...layer}) => layer);
      assert.deepEqual(bare(run.packet), bare(ref.packet), id);
      assert.deepEqual(run.steps.map((s) => bare(s.packet)), ref.steps.map((s) => bare(s.packet)), id);
    }
  }
});

test("on EOS the VPLS use cases are unavailable, with the reason; VPWS stays", () => {
  const kit = variant("eos", "l2vpn").useCases, xr = variant("iosxr", "l2vpn").useCases;
  for (const u of kit.packs) for (const p of u.presets) {
    const vpls = VPLS.includes(u.id);
    assert.equal(kit.available(p, C.demo), !vpls, u.id + "/" + p.id);
    assert.equal(kit.unavailableReason?.(p, C.demo), vpls ? REASON : undefined, u.id + "/" + p.id);
    if (vpls) assert.match(u.title, /\(not on EOS\)$/);
  }
  assert.equal(xr.unavailableReason?.(xr.packs[0].presets[0], C.demo), undefined);
  // A bridge-domain host picked by hand on EOS gets an explanation, not an IOS XR walk.
  const eos = variant("eos", "l2vpn"), run = eos.trace(C.demo, C.validate(C.demo), {source: "r1", destination: "r2"});
  assert.equal(run.outcome, "unsupported");
  assert.match(run.steps.at(-1).detail, /EVPN/);
});

// Words that only IOS XR (or another vendor than Arista) uses.
const FORBIDDEN = [/show mpls forwarding/, /show cef/, /show bgp vpnv4/, /show route vrf/, /show l2vpn/, /show isis fast-reroute/, /show segment-routing traffic-eng/,
  /show mpls traffic-eng/, /IOS XR/, /IOS XE/, /\bIOS\b/, /GigabitEthernet/, /\bGi\d/, /tunnel-te/, /Junos/, /NX-OS/, /path-option/, /Exp-Null-v4/, /Bundle-Ether/,
  // Nokia SR OS words.
  /\bSR OS\b/, /Nokia/, /\bVPRN\b/i, /\bEpipe\b/i, /tunnel-table/, /show router /, /show service /, /auto-bind-tunnel/, /spoke-sdp|mesh-sdp/, /\bSAP\b/, /\b1\/\d+\/c\d+/, /\bMD-CLI\b/, /\[sros\?\]/];
const leaks = (text) => FORBIDDEN.filter((re) => re.test(text)).map(String);
const runTexts = (run) => [run.stopText, run.deliverText, run.host, run.tunnel, run.service, run.pwText, run.transport, run.steering, run.phase,
  ...Object.values(run.nodes).flatMap((n) => [n.label, n.port]), ...run.links.map((l) => l[2]?.label), ...(run.legs ?? []).map((l) => l.label),
  ...run.steps.flatMap((s) => [s.label, s.title, s.detail, s.badge?.text, s.check?.cmd, s.check?.why, ...s.facts.flat().map(String)])].filter((t) => typeof t === "string");

test("every EOS step has a command, and no EOS run text uses an IOS XR word", () => {
  for (const f of FLAVORS) for (const [id, run] of runsOf(variant("eos", f), false)) {
    for (const s of run.steps) assert.ok(s.check?.cmd && s.check.on, id + " " + s.id + " has a command");
    for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], id + ": " + t);
  }
});

test("EOS runs on a lab with long IOS XR interface names use EOS names too", () => {
  const cfg = JSON.parse(JSON.stringify(C.demo));
  for (const s of cfg.sites) s.interface = s.interface.replace(/^Gi/, "GigabitEthernet");
  const tech = variant("eos", "l3vpn"), index = tech.validate(cfg);
  const run = tech.trace(cfg, index, {source: "ha1", destination: "ha2"});
  assert.equal(run.nodes.web.port, "Ethernet1 · vrf CUST-A");
  for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], t);
});

// Arista SP review: label values stay the lab's, explained with the EOS defaults; RSVP names as EOS signals them.
test("EOS explains the lab's labels with the EOS defaults, and names RSVP sessions and bypasses as EOS does", () => {
  const index = C.validate(C.demo), run = (f, flow) => variant("eos", f).trace(C.demo, index, {protocol: "TCP", dstPort: 443, ...flow});
  const step = (r, id) => r.steps.find((s) => s.id === id);
  const a = run("l3vpn", {source: "ha1", destination: "ha2"});
  assert.match(step(a, "ingress").check.why, /^no switchport and vrf CUST-A under the interface/);
  assert.match(step(a, "resolve").check.why, /SRGB base 16000 \(mpls label range isis-sr; EOS default 900000\)/);
  assert.match(step(a, "vpn-label").check.why, /EOS allocates one VPN label per VRF by default: show mpls lfib route lists it as B3 … via I, ipv4, vrf CUST-A/);
  const ldp = run("l3vpn", {source: "ha1", destination: "ha2", ldp: true});
  assert.match(step(ldp, "resolve").detail, /tunnel-RIB preference decides which tunnel resolves the next hop; LDP is commonly preferred by default ≈/);
  const notes = variant("eos", "l3vpn").ui.notes.join(" ");
  assert.match(notes, /the same on every router\)\. The lab's SRGB base 16000 assumes `mpls label range isis-sr 16000 <size>`; the EOS default base is 900000, and dynamic labels \(LDP, RSVP, VPN, adjacency SIDs\) start at 100000/);
  assert.match(notes, /EOS allocates one VPN label per VRF by default/);
  assert.match(notes, /LDP is commonly preferred by default ≈/);
  const voice = run("te", {source: "hb1", destination: "hb2v"});
  assert.match(step(voice, "impose").check.why, /binding SID from the SRLB \(965536 and up by default; the twin shows 24200, illustrative\)/);
  assert.match(step(voice, "steer").check.why, /adjacency SIDs: dynamic \(100000 and up\) or from the SRLB ≈/);
  const frr = [run("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "link:p1-p2"}), run("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "p1"}),
    run("rsvp", {source: "ha1", destination: "ha2", unavailableSpine: "p2"})];
  for (const r of frr) for (const t of runTexts(r)) assert.doesNotMatch(t, /_t\d|\bTE1\d{3}\b|\bTE2\d{3}\b/, t);
  assert.ok(runTexts(frr[0]).some((t) => /the automatic NHOP bypass from P1 ≈/.test(t)));
  assert.ok(runTexts(frr[1]).some((t) => /the automatic NNHOP bypass from PE1 ≈/.test(t)));
  assert.ok(runTexts(frr[0]).some((t) => /TE1 \(tunnel-ID 1, LSP-ID 1, source 10\.0\.0\.1\)/.test(t)));
  const rsvpEos = uiOf(variant("eos", "rsvp"));
  assert.match(rsvpEos.notes.join(" "), /the protection mode can be set per tunnel or on the PLR under mpls rsvp \(fast-reroute mode …\) ≈/);
  assert.match(rsvpEos.notes.join(" "), /falls back to link protection where the release does ≈/);
  assert.ok(rsvpEos.packs.find((u) => u.id === "frr-link").verify.some((v) => /the protection mode can be set per tunnel or on the PLR under mpls rsvp \(fast-reroute mode …\) ≈/.test(v)));
  for (const t of [...rsvpEos.notes, ...rsvpEos.packs.flatMap((u) => [u.summary, ...u.verify])]) assert.doesNotMatch(t, /\bTE1\d{3}\b|\bTE2\d{3}\b|_t\d/, t);
});

// Beyond the presets: every pair of endpoints, with every failure and every option, in every flavor.
test("EOS walks off the presets (every endpoint pair, failure and option) match IOS XR step for step and never leak an IOS XR word", () => {
  let n = 0;
  for (const f of FLAVORS) {
    const xr = variant("iosxr", f), eos = variant("eos", f), index = xr.validate(xr.sample);
    const ends = xr.ui.endpoints(xr.sample, index).map(([id]) => id);
    const fails = [undefined, ...(xr.ui.failable?.choices(xr.sample) ?? []).map(([id]) => id)];
    const opts = [{}, ...(xr.ui.options ?? []).map((o) => ({[o.key]: !o.default}))];
    for (const source of ends) for (const destination of ends) {
      if (source === destination) continue;
      for (const unavailableSpine of fails) for (const o of opts) {
        if (unavailableSpine !== undefined && Object.keys(o).length) continue;
        const flow = {protocol: "TCP", dstPort: 443, source, destination, unavailableSpine, ...o};
        let ref;
        try { ref = xr.trace(xr.sample, index, flow); } catch { continue; }
        const run = eos.trace(eos.sample, index, flow), id = f + " " + JSON.stringify(flow);
        n++;
        for (const s of run.steps) assert.ok(s.check?.cmd, id + " " + s.id + " has a command");
        for (const t of runTexts(run)) assert.deepEqual(leaks(t), [], id + ": " + t);
        if (run.service?.endsWith("· VPLS")) continue;
        assert.equal(run.outcome, ref.outcome, id);
        assert.deepEqual(run.steps.map((s) => s.id + "@" + s.at), ref.steps.map((s) => s.id + "@" + s.at), id);
      }
    }
  }
  assert.ok(n > 500, n + " walks");
});

test("EOS use cases, notes, options and labels never use an IOS XR word", () => {
  for (const f of FLAVORS) {
    const ui = uiOf(variant("eos", f));
    const texts = [ui.title, ui.tagline, ...ui.notes, ui.mapperIntro, ui.editorIntro, ...(ui.links ?? []).flat(),
      ...(ui.options ?? []).flatMap((o) => [o.label, o.title]), ui.failable?.label, ...(ui.failable?.choices ?? []).map(([, l]) => l),
      ...ui.endpoints.map(([, l]) => l), ...Object.values(ui.typeLabels), ...Object.values(ui.schema).flat().map((x) => x.label),
      ...ui.packs.flatMap((u) => [u.title, u.summary, u.group, ...u.verify, ...u.presets.map(([, l]) => l)])].filter(Boolean);
    for (const t of texts) assert.deepEqual(leaks(t), [], f + ": " + t);
  }
});

test("EOS verify lines and interface names follow one scheme (Gi0/0/0/1 → Ethernet1, Gi0/0/0/4.100 → Ethernet4.100)", () => {
  const D = require("./dialects.js");
  assert.equal(D.eosInterface("Gi0/0/0/1"), "Ethernet1");
  assert.equal(D.eosInterface("Gi0/0/0/4.100"), "Ethernet4.100");
  assert.equal(D.eosInterface("GigabitEthernet0/0/1/2"), "Ethernet1/2");
  assert.equal(D.eosInterface("TenGigE0/0/0/7"), "Ethernet7");
  assert.equal(D.eosInterface("Bundle-Ether10"), "Port-Channel10");
  assert.equal(D.eosInterface("Ethernet3"), "Ethernet3");
  const kit = variant("eos", "l3vpn").useCases;
  const lines = kit.packs.flatMap((u) => u.verify.map((v) => kit.resolve(v, C.demo)));
  assert.ok(lines.some((l) => /Ethernet1\b/.test(l)), "a verify line names an EOS interface");
});
