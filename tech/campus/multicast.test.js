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
  assert.deepEqual(PacketWalk.flavors("campus", "iosxe").map(([id]) => id).slice(0, 3), ["switching", "routing", "multicast"]);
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
});

test("first packet: Register to the RP, decapsulated down the shared tree, then SPT joins, (S,G,rpt) prunes and Register-Stop", () => {
  const run = walk("video-1", "video", {first: true});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "rpf", "register", "rp-decap", "rpf-2", "replicate", "snoop", "deliver", "deliver-2",
    "rpf-3", "replicate-2", "snoop-2", "deliver-3", "spt-join", "spt-join-2", "spt-join-3", "spt-join-4", "spt-join-5", "rpt-prune", "rpt-prune-2", "register-stop"]);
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
  assert.equal(stop.at, "dc1"); assert.equal(field(stop, "ip", "src"), "10.255.0.4"); assert.equal(field(stop, "ip", "dst"), "10.0.0.30");
  assert.deepEqual(run.legs.map((l) => l.label.split(" · ")[0]), ["Multicast data", "PIM Register", "PIM control"]);
  assert.equal(reg.leg, 2); assert.equal(step(run, "spt-join").leg, 3); assert.equal(step(run, "deliver").leg, 1);
  assert.match(step(run, "register").check.cmd, /^show ip pim tunnel$/);
  assert.match(step(run, "rp-decap").check.cmd, /show ip mroute 239\.1\.1\.1/);
});

test("spt-threshold infinity: the data stays on the shared tree, DC-1 → Core-2 → both distribution routers", () => {
  const run = walk("video-1", "video", {sptInfinity: true});
  assert.deepEqual(run.steps.filter((s) => s.id.startsWith("replicate")).map((s) => s.at), ["dc1", "core2", "dist1", "dist2"]);
  assert.match(facts(run, "rpf-3"), /\(\*, 239\.1\.1\.1\).*Te1\/1\/2/);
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
  assert.match(d2.result, /TTL 5 below threshold 16/);
  assert.match(d2.check.cmd, /^show ip multicast interface Vlan20$/);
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
