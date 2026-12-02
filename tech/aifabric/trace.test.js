"use strict";
// AI Fabric golden traces: one test per README row (rails and PXN, ECN/CNP, load balancing, PFC, losses, failures).
const test = require("node:test");
const assert = require("node:assert/strict");
const C = require("./config.js");
const L = require("./model.js");
const {PORTS} = require("./packs.js");

const demo = C.demo, index = C.validate(demo);
const tr = (flow, cfg = demo) => L.trace(cfg, cfg === demo ? index : C.validate(cfg), {pxn: true, ...flow});
const ids = (r) => r.steps.map((s) => s.id);
const step = (r, id) => r.steps.find((s) => s.id === id);

test("rail-local: A·GPU3 → B·GPU3 crosses one switch, qos-group 3", () => {
  const r = tr({source: "a-g3", destination: "b-g3"});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "queue", "deliver"]);
  assert.deepEqual(["ingress", "classify", "lookup", "queue", "deliver"].map((i) => step(r, i).at), ["a-nic3", "su1-r3", "su1-r3", "su1-r3", "b-nic3"]);
  assert.ok(step(r, "classify").facts.some(([k, v]) => k === "Class" && /qos-group 3/.test(v)));
  assert.equal(r.nodes.web.label, "A·GPU3");
  assert.equal(r.host, "B·GPU3");
  assert.ok(r.links.some(([a, b]) => a === "web" && b === "a-nic3"));
  assert.ok(r.links.some(([a, b]) => a === "app" && b === "b-nic3"));
});

test("same rail across SUs: leaf → spine → leaf, the spine the source port hashes to", () => {
  const r = tr({source: "a-g3", destination: "c-g3", srcPort: PORTS.a3c3.s2});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "transit").at, "s2");
  assert.equal(r.spine, "s2");
  assert.equal(step(r, "queue").at, "su2-r3");
});

test("cross-rail without PXN goes through the spine from the source GPU's own rail", () => {
  const r = tr({source: "a-g3", destination: "d-g5", pxn: false});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "ingress").at, "a-nic3");
  assert.equal(step(r, "classify").at, "su1-r3");
  assert.equal(step(r, "queue").at, "su2-r5");
  assert.equal(step(r, "deliver").at, "d-nic5");
});

test("cross-rail with PXN: NVLink to the GPU on the destination's rail, then that rail", () => {
  const r = tr({source: "a-g3", destination: "d-g5"});
  assert.deepEqual(ids(r), ["ingress", "post", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "ingress").at, "a-nvsw");
  assert.equal(step(r, "post").at, "a-nic5");
  assert.equal(step(r, "post").hop, true);
  assert.equal(step(r, "classify").at, "su1-r5");
  assert.equal(r.nodes["a-nvsw"].type, "NVSwitch");
  assert.ok(!r.nodes["a-nic3"], "the GPU's own NIC is not used");
});

test("PXN to a GPU on the same SU is rail-local after NVLink: one switch", () => {
  const r = tr({source: "a-g3", destination: "b-g5"});
  assert.deepEqual(ids(r), ["ingress", "post", "classify", "lookup", "queue", "deliver"]);
  assert.ok(r.steps.filter((s) => /^su/.test(s.at)).every((s) => s.at === "su1-r5"));
});

test("Spine-2 down: the same flow takes another bucket, Spine-2's links drawn down", () => {
  const r = tr({source: "a-g3", destination: "c-g3", srcPort: PORTS.a3c3.s2, unavailableSpine: "down:s2"});
  assert.equal(r.outcome, "deliver");
  assert.notEqual(step(r, "transit").at, "s2");
  assert.equal(r.unavailableSpine, "s2");
  assert.ok(r.links.filter(([a, b]) => a === "s2" || b === "s2").every(([, , k]) => k?.kind === "down"));
});

test("every spine down: no uplink, dropped at lookup, unreachable", () => {
  const cfg = JSON.parse(JSON.stringify(demo));
  cfg.spines = [cfg.spines[1]]; cfg.links = cfg.links.filter((k) => k.spine === "s2");
  cfg.loadBalancing.pins = []; cfg.states = cfg.states.filter((s) => !["pfc-1", "pfc-3", "hot-uplink", "gap"].includes(s.id));
  const r = tr({source: "a-g3", destination: "c-g3", unavailableSpine: "down:s2"}, cfg);
  assert.equal(r.outcome, "unreachable");
  assert.equal(r.steps.at(-1).id, "lookup");
  assert.equal(r.steps.at(-1).drop, true);
});

test("16 leaves: only the leaves the walk uses are open; no step on a compact node", () => {
  for (const r of [tr({source: "a-g3", destination: "c-g3"}), tr({source: "a-g3", destination: "d-g5"}), tr({source: "a-g3", destination: "b-g3"})]) {
    const open = Object.entries(r.nodes).filter(([, n]) => n.type === "Leaf" && !n.compact).map(([id]) => id);
    assert.ok(open.length >= 1 && open.length <= 3, open.join());
    for (const s of r.steps) assert.ok(!r.nodes[s.at].compact, s.id);
    assert.equal(Object.values(r.nodes).filter((n) => n.type === "Leaf").length, 16);
  }
});

test("not a fabric path: GPUs in the same server talk over NVLink", () => {
  const r = tr({source: "a-g3", destination: "a-g5"});
  assert.equal(r.outcome, "unsupported");
});

// ---- Classification, ECN, CNP and the losses lossless does not stop ----
const fact = (s, k) => s.facts.find(([key]) => key === k)?.[1];

test("incast: the egress queue marks CE, D·mlx5_5 sends a CNP to each sender, each sender cuts its rate", () => {
  const r = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:incast"});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver",
    "cnp", "cnp-leaf", "cnp-spine", "cnp-leaf-2", "rate-cut", "cnp-b", "cnp-b-leaf", "rate-cut-b"]);
  assert.equal(step(r, "queue").badge.text, "ECN CE");
  assert.equal(step(r, "cnp").at, "d-nic5");
  assert.deepEqual(["cnp-leaf", "cnp-spine", "cnp-leaf-2", "rate-cut"].map((i) => [step(r, i).at, step(r, i).hop]), [["su2-r5", true], ["s2", true], ["su1-r5", true], ["a-nic5", true]]);
  assert.equal(step(r, "cnp-b").from, "cnp-leaf");
  assert.equal(step(r, "cnp-b").at, "s3");
  assert.equal(step(r, "rate-cut-b").at, "b-nic5");
  assert.ok(r.nodes["b-nic5"]);
  for (const s of r.steps.slice(6)) assert.equal(s.leg, 2, s.id);
  assert.equal(step(r, "deliver").leg, 1);
  assert.match(step(r, "cnp-leaf").detail, /strict/);
  assert.match(step(r, "cnp").detail, /receiving NIC/);
  for (const s of r.steps.slice(6)) assert.ok(s.result, s.id + " has a result line");
});

test("below Kmin: no mark, no CNP", () => {
  const r = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:ecn-below"});
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.ok(!step(r, "queue").badge);
  assert.match(step(r, "queue").detail, /below Kmin/);
});

test("above Kmax: NX-OS marks every ECT packet, drops none; the CNP chain follows", () => {
  const r = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:ecn-kmax"});
  assert.equal(r.outcome, "deliver");
  assert.equal(step(r, "queue").badge.text, "ECN CE");
  assert.match(step(r, "queue").detail, /every outgoing ECT packet/);
  assert.ok(ids(r).includes("rate-cut"));
  assert.ok(!ids(r).includes("cnp-b"), "no other sender in this state");
});

test("PFC storm: the watchdog drops what is queued for D·GPU5", () => {
  const r = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:storm"});
  assert.equal(r.outcome, "deny");
  assert.equal(r.steps.at(-1).id, "queue");
  assert.equal(r.steps.at(-1).drop, true);
  assert.equal(r.steps.at(-1).badge.text, "PFC watchdog: drop");
});

test("DSCP 24 on SU1-Rail5: the RoCE packet lands in class-default (lossy)", () => {
  const r = tr({source: "a-g5", destination: "b-g5", mistakenQos: true});
  assert.equal(r.outcome, "deliver");
  assert.match(fact(step(r, "classify"), "Class"), /qos-group 0/);
  assert.equal(step(r, "classify").badge.text, "lossy class!");
});

test("DSCP 24 and a full class-default queue: tail drop, NAK and go-back-N", () => {
  const r = tr({source: "a-g5", destination: "b-g5", mistakenQos: true, unavailableSpine: "state:default-full"});
  assert.equal(r.outcome, "deny");
  assert.equal(step(r, "queue").drop, true);
  assert.match(step(r, "queue").detail, /NAK/);
  assert.match(step(r, "queue").detail, /go-back-N/i);
  const ok = tr({source: "a-g5", destination: "b-g5", unavailableSpine: "state:default-full"});
  assert.equal(ok.outcome, "deliver", "without the mismatch the packet is in qos-group 3 and the full class-default does not touch it");
});

test("CRC on a bad optic: 400G in and out is cut-through, the CRC is stomped and the next hop discards it; PFC cannot help", () => {
  const r = tr({source: "a-g5", destination: "b-g5", unavailableSpine: "state:crc"});
  assert.equal(r.outcome, "deny");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "queue", "deliver"]);
  assert.ok(!step(r, "classify").drop);
  assert.match(step(r, "classify").detail, /cut-through/);
  assert.match(step(r, "classify").detail, /stomp/);
  assert.match(step(r, "classify").detail, /store-and-forward/);
  assert.match(step(r, "classify").detail, /PFC cannot/);
  assert.equal(step(r, "deliver").drop, true);
  assert.equal(step(r, "deliver").at, "b-nic5");
  assert.match(step(r, "deliver").detail, /go-back-N/i);
  assert.match(step(r, "deliver").check.cmd, /ethtool -S .* rx_crc_errors_phy/);
});

// ---- PFC: hop by hop, upstream, the whole priority on the link (victim flows) ----
const blockedLink = (r, a, b) => r.links.find(([x, y, k]) => (x === a && y === b || x === b && y === a) && k?.kind === "blocked");

test("PFC victim: the spine holds TC3 toward SU2-Rail5; the leaf paused it, the packet to idle C·GPU5 waits", () => {
  const r = tr({source: "a-g5", destination: "c-g5", srcPort: PORTS.a5c5.s1, unavailableSpine: "state:pfc-1"});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver", "pause", "pause-2"]);
  assert.equal(step(r, "transit").badge.text, "PAUSED p3");
  assert.equal(step(r, "pause").at, "su2-r5");
  assert.equal(step(r, "pause").from, "queue");
  assert.equal(step(r, "pause-2").at, "s1");
  assert.equal(step(r, "pause-2").hop, true);
  for (const id of ["pause", "pause-2"]) assert.equal(step(r, id).leg, 3);
  assert.match(step(r, "pause").detail, /upstream/);
  assert.match(step(r, "pause-2").detail, /victim/);
  const k = blockedLink(r, "s1", "su2-r5");
  assert.ok(k, "the paused link is drawn blocked");
  assert.equal(k[2].at, "s1");
  assert.equal(r.deliverText, "Delivered to C·GPU5 after the pause");
});

test("PFC spread: the pause reaches the source leaf and the senders' NIC", () => {
  const r = tr({source: "a-g5", destination: "c-g5", srcPort: PORTS.a5c5.s1, unavailableSpine: "state:pfc-3"});
  assert.deepEqual(ids(r).slice(-4), ["pause", "pause-2", "pause-3", "pause-4"]);
  assert.equal(step(r, "pause-3").at, "su1-r5");
  assert.equal(step(r, "pause-4").at, "a-nic5");
  assert.ok(blockedLink(r, "s1", "su1-r5"));
  assert.ok(blockedLink(r, "a-nic5", "su1-r5"));
});

test("PFC on another spine: this QP hashes to Spine-3, the paused link is not on its path", () => {
  const r = tr({source: "a-g5", destination: "c-g5", srcPort: PORTS.a5c5.s3, unavailableSpine: "state:pfc-1"});
  assert.equal(r.outcome, "deliver");
  assert.ok(!ids(r).some((i) => i.startsWith("pause")));
  assert.equal(step(r, "transit").at, "s3");
  assert.match(step(r, "lookup").detail, /Spine-1 → SU2-Rail5.*not on this path/);
});

// ---- The flagship: an uplink hash collision and its fixes ----
const hot = (o) => tr({source: "a-g1", destination: "c-g1", srcPort: PORTS.a1c1.s2, unavailableSpine: "state:hot-uplink", ...o});

test("hot uplink: same uplink as the elephant, CE on the uplink, PAUSE to the server NIC (victim), CNP back", () => {
  const r = hot();
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "uplink", "transit", "queue", "deliver",
    "cnp", "cnp-leaf", "cnp-spine", "cnp-leaf-2", "rate-cut", "pause", "pause-4"]);
  assert.equal(step(r, "lookup").badge.text, "same uplink as B·GPU1 → D·GPU1");
  assert.equal(step(r, "uplink").badge.text, "ECN CE");
  assert.equal(step(r, "transit").at, "s2");
  assert.equal(step(r, "pause").at, "su1-r1");
  assert.equal(step(r, "pause").from, "uplink");
  assert.equal(step(r, "pause-4").at, "a-nic1");
  assert.match(step(r, "pause-4").result, /QP to B·GPU1 that never uses Spine-2/);
  assert.ok(blockedLink(r, "a-nic1", "su1-r1"));
});

test("DLB without an idle gap keeps the path: same as the plain hash", () => {
  const r = hot({lb: "dlb"});
  assert.deepEqual(ids(r), ids(hot()));
  assert.match(step(r, "lookup").detail, /flowlet-aging 255/);
});

test("DLB after an idle gap: a new flowlet on the least-loaded spine, no CE, no pause", () => {
  const r = hot({lb: "dlb", unavailableSpine: "state:gap"});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "transit").at, "s3");
});

test("per-packet spray to a ConnectX-7 that cannot reorder: discarded, NAK, go-back-N", () => {
  const r = hot({lb: "spray"});
  assert.equal(r.outcome, "deny");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "transit", "queue", "deliver"]);
  assert.equal(step(r, "deliver").drop, true);
  assert.equal(step(r, "deliver").at, "c-nic1");
  assert.match(step(r, "deliver").detail, /go-back-N/);
});

test("per-packet spray to D's BlueField-3 SuperNIC: placed out of order, delivered", () => {
  const r = hot({destination: "d-g1", srcPort: PORTS.a1d1.s2, lb: "spray"});
  assert.equal(r.outcome, "deliver");
  assert.equal(step(r, "deliver").at, "d-nic1");
  assert.match(step(r, "deliver").detail, /out-of-order placement/);
});

test("another source port (entropy) and static pinning both land on Spine-3: no collision", () => {
  for (const r of [hot({qpIndex: 2, srcPort: PORTS.a1c1.s3}), hot({lb: "pinning"})]) {
    assert.equal(r.outcome, "deliver");
    assert.equal(step(r, "transit").at, "s3");
    assert.ok(!ids(r).includes("uplink"));
    assert.ok(!ids(r).some((i) => i.startsWith("pause") || i.startsWith("cnp")));
  }
  assert.match(step(hot({qpIndex: 2, srcPort: PORTS.a1c1.s3}), "lookup").detail, /NCCL_IB_QPS_PER_CONNECTION/);
  assert.match(step(hot({lb: "pinning"}), "lookup").detail, /static-pinning/);
});

test("storage shares the no-drop class with the GPUs", () => {
  const r = tr({source: "stor1", destination: "a-g0"});
  assert.equal(r.outcome, "deliver");
  assert.deepEqual(ids(r), ["ingress", "classify", "lookup", "queue", "deliver"]);
  assert.match(fact(step(r, "classify"), "Class"), /qos-group 3/);
  assert.equal(step(r, "classify").badge.text, "shares no-drop TC3");
});

// ---- RoCE review fixes ----
test("1:1 is 32×400G up = 8 parallel 400G members per spine, drawn as one line; the hot uplink is one 400G member", () => {
  const r = hot();
  assert.match(fact(step(r, "lookup"), "Oversubscription"), /8 parallel 400G links to each spine/);
  assert.match(fact(step(r, "lookup"), "Uplink"), /one of 8 parallel 400G members/);
  assert.match(step(r, "uplink").detail, /one 400G member/);
});

test("spray: the cause is path skew, the collision is gone, the cost moves to the receiver", () => {
  const r = hot({lb: "spray"});
  assert.match(step(r, "lookup").detail, /collision is gone/);
  assert.match(step(r, "lookup").detail, /out-of-order placement/);
  assert.match(step(r, "deliver").detail, /path skew/);
  const calm = tr({source: "a-g1", destination: "c-g1", srcPort: PORTS.a1c1.s2, lb: "spray"});
  assert.equal(calm.outcome, "deny");
  assert.match(step(calm, "deliver").detail, /path skew/);
  assert.doesNotMatch(step(r, "lookup").detail, /stays on ECMP\. every/);
});

test("PFC states name an incast sender that really enters through the paused spine", () => {
  const r = tr({source: "a-g5", destination: "c-g5", srcPort: PORTS.a5c5.s1, unavailableSpine: "state:pfc-1"});
  assert.match(step(r, "pause").detail, /B·GPU5 → D·GPU5 \(QP 0x2d5\).*Spine-1/);
  const cfg = JSON.parse(JSON.stringify(demo));
  cfg.background.find((b) => b.id === "bg3").srcPort = 49152;
  assert.throws(() => C.validate(cfg), /states pfc-1: flow bg3 .*Spine-3, not Spine-1/);
});

test("QP numbers: one RC pair per connection, distinct across presets; a second QP brings its own source port", () => {
  const a1c1 = hot(), a1d1 = hot({destination: "d-g1", srcPort: PORTS.a1d1.s2});
  const qp = (r) => fact(r.steps[0], "QP");
  assert.notEqual(qp(a1c1).split(" → ")[0], qp(a1d1).split(" → ")[0]);
  const second = hot({qpIndex: 2, srcPort: PORTS.a1c1.s3});
  assert.notEqual(qp(second), qp(a1c1));
  assert.match(step(second, "lookup").detail, /second QP/);
  assert.match(step(second, "ingress").detail, /the NIC derives/);
});

test("PFC watchdog: shuts the stuck queue, ignores further PAUSE, restores when it stops; go-back-N after the NIC recovers", () => {
  const d = step(tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:storm"}), "queue").detail;
  assert.match(d, /ignores further PAUSE/);
  assert.match(d, /restores/);
  assert.match(d, /after the stuck NIC recovers/);
});

test("the pause steps teach headroom; pfc-victim explains why the pause is shown after delivery", () => {
  const r = tr({source: "a-g5", destination: "c-g5", srcPort: PORTS.a5c5.s1, unavailableSpine: "state:pfc-1"});
  assert.match(step(r, "pause").detail, /[Hh]eadroom/);
  assert.match(step(r, "pause").detail, /before the packet reached Spine-1/);
  assert.match(step(hot(), "pause").detail, /[Hh]eadroom/);
});

test("minor wording: Kmax title, marked fraction, receiver QP, spine-down, anomaly source, dscp 24, pinning trade-off, DLB release", () => {
  assert.match(step(tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:ecn-kmax"}), "queue").title, /above Kmax/);
  const inc = tr({source: "a-g5", destination: "d-g5", unavailableSpine: "state:incast"});
  assert.match(step(inc, "queue").detail, /roughly 1 in \d+ packets/);
  assert.match(step(inc, "cnp").detail, /CE on its QP 0x4\w+.*sender's QP 0x1\w+/);
  assert.doesNotMatch(step(inc, "cnp-b").detail, /sends it toward/);
  const sd = step(tr({source: "a-g3", destination: "c-g3", srcPort: PORTS.a3c3.s2, unavailableSpine: "down:s2"}), "lookup").detail;
  assert.match(sd, /cannot withdraw/);
  assert.match(sd, /never used Spine-2/);
  assert.match(step(hot(), "uplink").detail, /DC-AI-Era p\.48/);
  assert.match(step(tr({source: "a-g5", destination: "b-g5", mistakenQos: true}), "classify").detail, /blueprint example.*NVIDIA's default/);
  assert.match(step(hot({lb: "pinning"}), "lookup").detail, /does not follow load or failures/);
  assert.doesNotMatch(step(hot({lb: "dlb"}), "lookup").detail, /DLB \(flowlet, DLB/);
  assert.equal(step(inc, "cnp").check.approx, false);
  assert.equal(step(inc, "rate-cut").check.approx, false);
});

test("policy-driven DLB sprays the RoCE class; BTH QP hashing moves the QP off the hot uplink", () => {
  const sel = hot({destination: "d-g1", srcPort: PORTS.a1d1.s2, lb: "selective-spray"});
  assert.equal(sel.outcome, "deliver");
  assert.match(step(sel, "lookup").detail, /set dlb mode per-packet/);
  const he = hot({lb: "high-entropy"});
  assert.equal(he.outcome, "deliver");
  assert.notEqual(step(he, "transit").at, "s2");
  assert.match(step(he, "lookup").detail, /rocev2 queuepair/);
});
