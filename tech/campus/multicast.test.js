"use strict";
// Campus Multicast goldens: the README's "Multicast" table, step by step (ids, branches, TTL, OIL, receivers, commands).
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");
const PacketWalk = require("../../core/registry.js");
require("./pack.js");
const tech = PacketWalk.tech("campus", "iosxe", "multicast");
const cfg = C.demo, index = C.validate(cfg);
const walk = (source, group, extra = {}) => tech.trace(cfg, index, {source, destination: "g:" + group, traffic: "data", ...extra});
const ids = (run) => run.steps.map((s) => s.id);
const step = (run, id) => run.steps.find((s) => s.id === id);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, l, k) => layer(s, l)?.fields.find(([key]) => key === k)?.[1];
const facts = (run, id) => step(run, id).facts.map(([k, v]) => k + ": " + v).join(" | ");
const recv = (run) => Object.fromEntries(run.receivers.map((r) => [r.id, r.outcome]));

test("the Multicast flavor is registered after Routing, on Cisco IOS XE; AOS-CX marks every preset unavailable", () => {
  assert.deepEqual(PacketWalk.flavors("campus", "iosxe").map(([id]) => id), ["switching", "routing", "wireless", "multicast"]);
  assert.equal(tech.flavorLabel, "Multicast (PIM · IGMP)");
  const cx = PacketWalk.tech("campus", "aoscx", "multicast");
  for (const u of cx.useCases.packs) for (const p of u.presets) {
    assert.equal(cx.useCases.available(p, cfg), false);
    assert.match(cx.useCases.unavailableReason(p, cfg), /IOS XE only/);
  }
  for (const u of tech.useCases.packs) for (const p of u.presets) assert.equal(tech.useCases.available(p, cfg), true, p.id);
});

test("Video-1 → 239.1.1.1, steady state: the source tree via Core-1, one copy per OIL interface, snooping on Acc-1", () => {
  const run = walk("video-1", "video");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "rpf", "replicate", "rpf-2", "replicate-2", "rpf-3", "replicate-3", "snoop", "deliver", "deliver-2",
    "rpf-4", "replicate-4", "snoop-2", "deliver-3"]);
  assert.deepEqual(run.steps.map((s) => s.at), ["dc1", "dc1", "dc1", "core1", "core1", "dist1", "dist1", "acc1", "acc1", "acc1", "dist2", "dist2", "acc2", "acc2"]);
  assert.equal(step(run, "rpf-4").from, "replicate-2");
  assert.equal(step(run, "deliver-2").to, "rcv-pc-c"); assert.equal(step(run, "deliver-3").to, "rcv-pc-b");
  assert.equal(step(run, "deliver").to, undefined, "the main copy ends at app");
  assert.equal(run.nodes.app.label, "PC-A");
  assert.deepEqual(["replicate", "replicate-2", "replicate-3", "deliver", "deliver-3"].map((id) => field(step(run, id), "ip", "TTL")), ["31", "30", "29", "29", "29"]);
  assert.equal(field(step(run, "rpf"), "ip", "TTL"), "32");
  assert.equal(field(step(run, "deliver"), "eth", "dst"), "0100.5e01.0101");
  assert.equal(field(step(run, "replicate-2"), "eth", "src"), "00ab.0003.0001", "the source MAC is rewritten per routed hop");
  assert.equal(field(step(run, "snoop"), "eth", "src"), field(step(run, "replicate-3"), "eth", "src"), "snooping is L2: nothing changes");
  assert.equal(step(run, "replicate-2").badge.text, "OIL ×2");
  assert.equal(step(run, "snoop").badge.text, "2 ports · snooping", "a switch is not a router: no OIL badge on Acc-1");
  assert.equal(step(run, "replicate").badge, undefined);
  assert.deepEqual(recv(run), {"pc-a": "deliver", "pc-c": "deliver", "pc-b": "deliver"});
  assert.match(facts(run, "rpf-3"), /RPF.*Te1\/1\/1.*10\.0\.0\.2/);
  assert.match(facts(run, "rpf-3"), /O IA 10\.2\.10\.0\/24 \[110\/21\]/);
  assert.match(facts(run, "replicate-2"), /Te1\/0\/1.*Te1\/0\/2/);
  assert.match(step(run, "rpf-2").check.cmd, /^show ip rpf 10\.2\.10\.20$/);
  assert.match(step(run, "replicate-2").check.cmd, /^show ip mroute 239\.1\.1\.1 10\.2\.10\.20$/);
  assert.match(step(run, "snoop").check.cmd, /^show ip igmp snooping groups vlan 10 239\.1\.1\.1$/);
  assert.ok(run.steps.every((s) => s.check?.cmd && s.packet?.length), "every step has a command and a packet");
  assert.equal(step(run, "deliver").check.cmd, "show ip igmp interface Vlan10");
  assert.match(step(run, "deliver").check.why, /IGMP querying router is 10\.1\.10\.2 \(this system\).*designated router \(DR\) is 10\.1\.10\.2 \(this system\)/);
  assert.match(step(run, "deliver-3").check.why, /IGMP querying router is 10\.1\.20\.2.*DR\) is 10\.1\.20\.3 \(this system\)/);
  assert.match(facts(run, "replicate-3"), /Not DR on Vlan10: Dist-2/);
  assert.match(step(walk("video-1", "video", {first: true}), "rpf").check.why, /^Acl: MCAST-ASM, Static.*RP: 10\.255\.0\.4/);
});

test("first packet: Register to the RP, decapsulated down the shared tree, then SPT joins, (S,G,rpt) prunes and Register-Stop", () => {
  const run = walk("video-1", "video", {first: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "rpf", "register", "rp-decap", "rpf-2", "replicate", "snoop", "deliver", "deliver-2",
    "rpf-3", "replicate-2", "snoop-2", "deliver-3", "rp-join", "rp-join-2", "rpf-4", "register-stop",
    "spt-join", "spt-join-2", "spt-join-3", "spt-join-4", "spt-join-5", "rpt-prune", "rpt-prune-2", "sg-prune"]);
  // The RP joins the source, native packets reach it, then Register-Stop; only then the last-hop routers switch over.
  assert.deepEqual(["rp-join", "rp-join-2", "rpf-4", "register-stop"].map((id) => step(run, id).at), ["core2", "dc1", "core2", "dc1"]);
  assert.equal(step(run, "rp-join").from, "rp-decap");
  assert.equal(field(step(run, "rp-join"), "pim", "upstream neighbor"), "10.0.0.30");
  assert.match(facts(run, "rp-join-2"), /Outgoing interface list: Te1\/1\/2, Forward/);
  assert.equal(step(run, "rpf-4").leg, 1); assert.equal(field(step(run, "rpf-4"), "ip", "TTL"), "31");
  assert.match(facts(run, "spt-join-3"), /Outgoing interface list: Te1\/1\/1, Forward\/Sparse; Te1\/1\/2, Forward/, "Te1/1/2 stays until the RP prunes");
  const pr = step(run, "sg-prune");
  assert.equal(pr.at, "dc1"); assert.equal(field(pr, "pim", "upstream neighbor"), "10.0.0.30");
  assert.match(field(pr, "pim", "prunes"), /\(10\.2\.10\.20, 239\.1\.1\.1\)/);
  assert.match(facts(run, "sg-prune"), /flags: FT;.*Outgoing interface list: Te1\/1\/1, Forward\/Sparse$/);
  assert.match(facts(run, "rpt-prune-2"), /flags: PT/);
  const reg = step(run, "register");
  assert.deepEqual([field(reg, "outer-ip", "src"), field(reg, "outer-ip", "dst")], ["10.0.0.30", "10.255.0.4"]);
  assert.equal(layer(reg, "pim").group, "PIM Register · unicast to the RP");
  assert.equal(layer(reg, "eth"), undefined, "the Register carries the IP packet, not the frame");
  assert.deepEqual(layer(reg, "l4").fields, layer(step(run, "rpf"), "l4").fields, "the inner packet is untouched by the encapsulation");
  assert.equal(field(reg, "ip", "dst"), "239.1.1.1");
  assert.equal(step(run, "rp-decap").at, "core2"); assert.equal(layer(step(run, "rp-decap"), "outer-ip"), undefined);
  assert.equal(step(run, "rp-decap").badge.text, "OIL ×2");
  assert.equal(step(run, "rpf-3").from, "rp-decap");
  assert.deepEqual(["spt-join", "spt-join-2", "spt-join-3", "spt-join-4", "spt-join-5"].map((id) => step(run, id).at), ["dist1", "core1", "dc1", "dist2", "core1"]);
  assert.equal(field(step(run, "spt-join"), "pim", "upstream neighbor"), "10.0.0.2");
  assert.equal(field(step(run, "spt-join"), "ip", "dst"), "224.0.0.13"); assert.equal(field(step(run, "spt-join"), "ip", "TTL"), "1");
  assert.deepEqual(["rpt-prune", "rpt-prune-2"].map((id) => [step(run, id).at, step(run, id).from]), [["core2", "spt-join"], ["core2", "spt-join-4"]]);
  assert.match(field(step(run, "rpt-prune"), "pim", "prunes"), /10\.2\.10\.20.*rpt/i);
  const stop = step(run, "register-stop");
  assert.equal(stop.hop, true);
  assert.equal(stop.at, "dc1"); assert.equal(field(stop, "ip", "src"), "10.255.0.4"); assert.equal(field(stop, "ip", "dst"), "10.0.0.30");
  assert.deepEqual(run.legs.map((l) => l.label.split(" · ")[0]), ["Multicast data", "PIM Register", "PIM control"]);
  assert.equal(reg.leg, 2); assert.equal(step(run, "spt-join").leg, 3); assert.equal(step(run, "deliver").leg, 1);
  assert.match(step(run, "register").check.cmd, /^show ip pim tunnel$/);
  assert.match(step(run, "rp-decap").check.cmd, /show ip mroute 239\.1\.1\.1/);
});

test("spt-threshold infinity: the data stays on the shared tree, DC-1 → Core-2 → both distribution routers", () => {
  const run = walk("video-1", "video", {sptInfinity: true});
  assert.deepEqual(run.steps.filter((s) => s.id.startsWith("replicate")).map((s) => s.at), ["dc1", "core2", "dist1", "dist2"]);
  assert.match(facts(run, "rpf-3"), /\(\*, 239\.1\.1\.1\), RP 10\.255\.0\.4, flags: SC;.*Te1\/1\/2/);
  assert.equal(step(run, "replicate-2").badge.text, "OIL ×2");
  assert.deepEqual(recv(run), {"pc-a": "deliver", "pc-c": "deliver", "pc-b": "deliver"});
});

test("Ticker: source TTL 1 dies on DC-1", () => {
  const run = walk("ticker", "ticker");
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "rpf", "replicate"]);
  assert.equal(step(run, "replicate").drop, true); assert.equal(step(run, "replicate").at, "dc1");
  assert.match(step(run, "replicate").result, /TTL/);
  assert.deepEqual(recv(run), {"pc-a": "unreachable"});
});

test("Trainer: TTL 8 reaches PC-A with 5; Dist-2 does not forward out Vlan20 (threshold 16)", () => {
  const run = walk("trainer", "trainer");
  assert.equal(run.outcome, "deliver");
  assert.equal(field(step(run, "deliver"), "ip", "TTL"), "5");
  const d2 = step(run, "replicate-4");
  assert.equal(d2.at, "dist2"); assert.equal(d2.drop, true); assert.equal(step(run, "rpf-4").from, "replicate-2");
  assert.match(d2.result, /TTL 5 not above threshold 16/);
  assert.match(d2.check.cmd, /^show ip multicast interface Vlan20$/);
  assert.match(d2.check.why, /Internet address is 10\.1\.20\.3\/24/, "the SVI's own address, never the HSRP VIP");
  assert.ok(!run.steps.some((s) => s.at === "acc2"));
  assert.deepEqual(recv(run), {"pc-a": "deliver", "pc-b": "unreachable"});
});

test("no IGMP snooping: Acc-1 floods VLAN 10 to every forwarding port, listed in the facts", () => {
  const run = walk("video-1", "video", {noSnooping: true});
  assert.match(facts(run, "snoop"), /Gi1\/0\/5 \(PC-1\).*Gi1\/0\/7 \(PC-A\).*Gi1\/0\/8 \(PC-C\)/);
  assert.match(facts(run, "snoop"), /Te1\/1\/2/);
  assert.match(step(run, "snoop").badge.text, /flood/);
  assert.equal(recv(run)["pc-a"], "deliver");
});

test("every data run: the x-ray of a branch step continues from its from step", () => {
  const run = walk("video-1", "video");
  const at = (id) => run.steps.findIndex((s) => s.id === id);
  assert.equal(PacketWalk.prior(run, at("rpf-4")), at("replicate-2"));
  assert.deepEqual(step(run, "rpf-4").packet.map((l) => l.fields), step(run, "replicate-2").packet.map((l) => l.fields));
});

const join = (receiver, group, extra = {}) => tech.trace(cfg, index, {source: receiver, destination: "g:" + group, traffic: "join", ...extra});

test("PC-B joins 239.1.1.1: IGMPv3 report, snooping learns Gi1/0/9, Dist-2 (*,G), PIM join to 10.0.0.14, Core-2 is the RP", () => {
  const run = join("pc-b", "video");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "snoop", "igmp", "join", "deliver"]);
  assert.deepEqual(run.steps.map((s) => s.at), ["acc2", "acc2", "dist2", "dist2", "core2"]);
  assert.equal(run.nodes.web.label, "PC-B"); assert.equal(run.nodes.app.label, "RP 10.255.0.4 · Loopback0");
  assert.deepEqual([field(step(run, "ingress"), "ip", "dst"), field(step(run, "ingress"), "ip", "TTL"), field(step(run, "ingress"), "eth", "dst")], ["224.0.0.22", "1", "0100.5e00.0016"]);
  assert.match(field(step(run, "ingress"), "igmp", "type"), /v3 Membership Report/);
  assert.match(facts(run, "snoop"), /Gi1\/0\/9/);
  assert.match(facts(run, "igmp"), /\(\*, 239\.1\.1\.1\), RP 10\.255\.0\.4/);
  assert.match(facts(run, "igmp"), /Interface: Vlan20 · 10\.1\.20\.3/);
  assert.match(facts(run, "igmp"), /PIM on Vlan20: Dist-1 10\.1\.20\.2 \(DR priority 1\) and Dist-2 10\.1\.20\.3 \(DR priority 200\)/);
  assert.match(facts(run, "igmp"), /IGMP querier: Dist-1 10\.1\.20\.2 \(lowest address\)/);
  assert.match(facts(run, "igmp"), /Not DR on Vlan20: Dist-1: .*no OIL/);
  assert.equal(step(run, "igmp").check.cmd, "show ip pim interface Vlan20");
  assert.match(step(run, "igmp").check.why, /DR Prior 200, DR 10\.1\.20\.3/);
  assert.doesNotMatch(JSON.stringify(run.steps), /10\.1\.20\.1(?!\d)/, "no HSRP VIP in PIM or IGMP");
  assert.equal(field(step(run, "join"), "pim", "upstream neighbor"), "10.0.0.14");
  assert.deepEqual([field(step(run, "join"), "ip", "dst"), field(step(run, "join"), "ip", "TTL")], ["224.0.0.13", "1"]);
  assert.match(field(step(run, "join"), "pim", "joins"), /\(\*, 239\.1\.1\.1\).*RP 10\.255\.0\.4/);
  assert.equal(step(run, "deliver").hop, true);
  assert.deepEqual(run.legs.map((l) => l.label.split(" · ")[0]), ["IGMP", "PIM Join/Prune"]);
  assert.deepEqual([step(run, "snoop").leg, step(run, "join").leg], [1, 2]);
  assert.match(step(run, "join").check.cmd, /^show ip rpf 10\.255\.0\.4$/);
  assert.deepEqual(recv(run), {"pc-b": "deliver"});
});

test("SSM: PC-B joins (10.2.10.23, 232.1.1.1) straight to the source via Core-1, no RP", () => {
  const run = join("pc-b", "feed");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "snoop", "igmp", "join", "join-2", "deliver"]);
  assert.deepEqual(run.steps.map((s) => s.at).slice(3), ["dist2", "core1", "dc1"]);
  assert.deepEqual(["join", "join-2"].map((id) => field(step(run, id), "pim", "upstream neighbor")), ["10.0.0.10", "10.0.0.26"]);
  assert.match(field(step(run, "ingress"), "igmp", "record"), /INCLUDE \{10\.2\.10\.23\}/);
  assert.match(field(step(run, "join"), "pim", "joins"), /\(10\.2\.10\.23, 232\.1\.1\.1\)/);
  assert.match(facts(run, "igmp"), /\(10\.2\.10\.23, 232\.1\.1\.1\), flags: sTI/);
  assert.equal(run.nodes.app.label, "Feed-1 · 10.2.10.23");
  assert.ok(!JSON.stringify(run.steps.map((s) => s.facts)).includes("10.255.0.4"), "no RP in SSM");
});

test("SSM data: Feed-1 → 232.1.1.1 reaches PC-B only; PC-A's IGMPv2 report created no state", () => {
  const run = walk("feed-1", "feed");
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(run.steps.filter((s) => s.id.startsWith("rpf")).map((s) => s.at), ["dc1", "core1", "dist2"]);
  assert.ok(!ids(run).includes("register"));
  assert.equal(step(run, "replicate-2").badge, undefined, "Core-1 OIL ×1");
  assert.equal(run.nodes.app.label, "PC-B");
  assert.deepEqual(recv(run), {"pc-a": "unreachable", "pc-b": "deliver"});
  assert.match(run.receivers.find((r) => r.id === "pc-a").why, /IGMPv2.*SSM/);
});

test("PC-A's IGMPv2 report for 232.1.1.1 is ignored on Dist-1: no state, no join", () => {
  const run = join("pc-a", "feed");
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "snoop", "igmp", "stop"]);
  assert.equal(step(run, "stop").at, "dist1");
  assert.match(step(run, "igmp").detail, /IGMPv2 report cannot name a source/);
  assert.match(step(run, "igmp").check.cmd, /^show ip igmp groups 232\.1\.1\.1$/);
});

test("no PIM on Dist-2–Core-2: Dist-2's RPF neighbour for the RP is none, the join is never sent; the data reaches Dist-1 only", () => {
  const run = join("pc-b", "video", {pimOff: "dist2-core2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "snoop", "igmp", "join"]);
  const j = step(run, "join");
  assert.equal(j.at, "dist2"); assert.equal(j.drop, true);
  assert.equal(j.check.cmd, "show ip rpf 10.255.0.4"); assert.match(j.check.why, /show ip pim neighbor Te1\/1\/2/);
  assert.ok(run.links.some(([a, b, o]) => a === "dist2" && b === "core2" && o?.kind === "blocked"));
  const data = walk("video-1", "video", {pimOff: "dist2-core2"});
  assert.equal(data.outcome, "deliver");
  assert.equal(step(data, "replicate-2").at, "core1"); assert.equal(step(data, "replicate-2").badge, undefined, "Core-1 OIL ×1");
  assert.ok(!data.steps.some((s) => s.at === "dist2" || s.at === "acc2"));
  assert.deepEqual(recv(data), {"pc-a": "deliver", "pc-c": "deliver", "pc-b": "unreachable"});
  assert.match(data.failure, /No PIM on Dist-2–Core-2/);
});

test("the static mroute on Dist-2 fixes it: RPF toward the RP via Core-1, the join is delivered", () => {
  const run = join("pc-b", "video", {pimOff: "dist2-core2", mroute: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(run.steps.map((s) => s.at).slice(3), ["dist2", "core1", "core2"]);
  assert.equal(field(step(run, "join"), "pim", "upstream neighbor"), "10.0.0.10");
  assert.match(facts(run, "join"), /static mroute 10\.255\.0\.4\/32 via 10\.0\.0\.10/);
  assert.equal(field(step(run, "join-2"), "pim", "upstream neighbor"), "10.0.0.22");
});

test("no RP for 239.2.2.2: the data dies on DC-1 at register, the join never leaves Dist-1", () => {
  const data = walk("lab-cam", "lab");
  assert.equal(data.outcome, "unreachable");
  assert.deepEqual(ids(data), ["ingress", "rpf", "register"]);
  assert.equal(step(data, "register").drop, true); assert.equal(step(data, "register").at, "dc1");
  assert.match(step(data, "register").check.cmd, /^show ip pim rp mapping 239\.2\.2\.2$/);
  const j = join("pc-a", "lab");
  assert.deepEqual(ids(j), ["ingress", "snoop", "igmp", "join"]);
  assert.equal(step(j, "join").at, "dist1"); assert.equal(step(j, "join").drop, true);
  assert.match(facts(j, "join"), /RP 0\.0\.0\.0/);
});

test("RP mismatch: Dist-2 maps 239.1.0.0/16 to 10.255.0.3; Core-1 drops the (*,G) join (%PIM-6-INVALID_RP_JOIN)", () => {
  const run = join("pc-b", "video", {wrongRp: "dist2"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress", "snoop", "igmp", "join", "join-2"]);
  assert.equal(field(step(run, "join"), "pim", "upstream neighbor"), "10.0.0.10");
  assert.match(field(step(run, "join"), "pim", "joins"), /RP 10\.255\.0\.3/);
  const drop = step(run, "join-2");
  assert.equal(drop.at, "core1"); assert.equal(drop.drop, true);
  assert.equal(drop.check.cmd, "show logging | include INVALID_RP_JOIN");
  assert.match(drop.check.why, /%PIM-6-INVALID_RP_JOIN: Received \(\*, 239\.1\.1\.1\) Join from 10\.0\.0\.9 for invalid RP 10\.255\.0\.3/);
  assert.match(run.failure, /Dist-2 maps the RP to 10\.255\.0\.3/);
});

test("the use cases and their presets (the README's Multicast table), with the failure select showing PIM faults", () => {
  const kit = tech.useCases;
  assert.deepEqual(kit.packs.map((u) => [u.id, u.presets.map((p) => p.id)]), [
    ["spt", ["video", "first", "infinity"]], ["ttl", ["ticker", "trainer"]], ["join", ["pc-b-video", "pc-a-video"]],
    ["ssm", ["pc-b-feed", "feed-data", "pc-a-feed"]],
    ["die", ["pim-off-join", "pim-off-data", "pim-off-mroute", "lab-data", "lab-join", "wrong-rp"]], ["snooping", ["snoop-on", "snoop-off"]]]);
  const flow = kit.resolveFlow(kit.packs.find((u) => u.id === "die").presets[0], cfg);
  assert.equal(flow.unavailableSpine, "pim:dist2-core2");
  assert.ok(tech.ui.failable.choices(cfg).some(([v]) => v === "pim:dist2-core2"));
  assert.ok(tech.ui.failable.choices(cfg).some(([v]) => v === "rp:dist2"));
  const outcomes = Object.fromEntries(kit.packs.flatMap((u) => u.presets.map((p) => [p.id, tech.trace(cfg, index, kit.resolveFlow(p, cfg)).outcome])));
  assert.deepEqual(outcomes, {video: "deliver", first: "deliver", infinity: "deliver", ticker: "unreachable", trainer: "deliver", "pc-b-video": "deliver", "pc-a-video": "deliver",
    "pc-b-feed": "deliver", "feed-data": "deliver", "pc-a-feed": "unreachable", "pim-off-join": "unreachable", "pim-off-data": "deliver", "pim-off-mroute": "deliver",
    "lab-data": "unreachable", "lab-join": "unreachable", "wrong-rp": "unreachable", "snoop-on": "deliver", "snoop-off": "deliver"});
  assert.deepEqual(kit.entitiesFor(kit.packs[0], cfg).map((e) => e.type + ":" + e.id), ["mcast/sources:video-1", "mcast/groups:video", "mcast/receivers:pc-a", "mcast/receivers:pc-c", "mcast/receivers:pc-b", "mcast/rps:rp-core2"]);
  const mapped = kit.applyValues(cfg, [{type: "mcast/sources", id: "video-1", key: "ttl", raw: "4"}]);
  const r = tech.trace(mapped, tech.validate(mapped), {source: "video-1", destination: "g:video", traffic: "data"});
  assert.equal(field(r.steps.find((s) => s.id === "deliver"), "ip", "TTL"), "1", "the mapped TTL follows");
  assert.equal(tech.ui.checkFlow({source: "video-1", destination: "pc-a"}), "Pick a group as the destination.");
});

test("ttl-threshold forwards only a TTL above the threshold: leaving with exactly 16 is dropped, 17 passes", () => {
  const at = (ttl) => {
    const c = JSON.parse(JSON.stringify(cfg)); c.mcast.sources.find((s) => s.id === "trainer").ttl = ttl;
    return tech.trace(c, tech.validate(c), {source: "trainer", destination: "g:trainer", traffic: "data"});
  };
  assert.equal(at(19).receivers.find((r) => r.id === "pc-b").outcome, "unreachable", "19 → leaves Dist-2 with 16");
  assert.equal(at(20).receivers.find((r) => r.id === "pc-b").outcome, "deliver", "20 → leaves Dist-2 with 17");
});

test("first packet: the RP's (S,G) keeps flag T while an interface is left, PT once its OIL is Null", () => {
  const run = walk("video-1", "video", {first: true});
  assert.match(facts(run, "rpt-prune"), /flags: T;.*Outgoing interface list: Te1\/0\/2, Forward/);
  assert.match(facts(run, "rpt-prune-2"), /flags: PT;.*Outgoing interface list: Null/);
});

test("every mapper entity type has a schema, a label and a sample item with a name (nested mcast/… types included)", () => {
  const kit = tech.useCases;
  for (const u of kit.packs) for (const {type, id} of kit.entitiesFor(u, cfg)) {
    assert.ok(kit.schema[type]?.length && kit.typeLabels[type], type);
    assert.ok(kit.find(cfg, type, id)?.name, type + "/" + id + " has a name for the heading");
  }
});
