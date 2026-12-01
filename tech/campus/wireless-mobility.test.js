"use strict";
// Campus · Wireless, mobility: guest auto-anchor and the inter-controller L3 roam (the README's Campus › Wireless table).
const test = require("node:test");
const assert = require("node:assert/strict");
const PacketWalk = require("../../core/registry.js");
const C = require("./config.js");
require("./pack.js");

const tech = PacketWalk.tech("campus", "iosxe", "wireless");
const cfg = C.demo, index = C.validate(cfg);
const walk = (flow) => tech.trace(cfg, index, {protocol:"TCP", dstPort:443, ...flow});
const ids = (run) => run.steps.map((s) => s.id + "@" + s.at);
const step = (run, id) => run.steps.find((s) => s.id === id);
const layers = (s) => s.packet.map((l) => l.id);
const field = (s, layer, key) => s.packet.find((l) => l.id === layer)?.fields.find(([k]) => k === key)?.[1];
const inet = {destination:"ext", externalIp:"198.51.100.20"};

test("Guest-1 → 198.51.100.20: Export Foreign WLC-1 converts and tunnels (UDP 16667, T=0) to the Export Anchor, VLAN 50", () => {
  const run = walk({source:"guest1", ...inet});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@ap1","assoc@ap1","capwap-encap@ap1","transit@dist1","capwap-decap@wlc1","client@wlc1","convert@wlc1","mobility-encap@wlc1",
    "transit-2@dist1","mobility-decap@anchor","client-2@anchor","policy@anchor","bridge@anchor","deliver@anchor"]);
  assert.ok(!run.packet.some((l) => l.id === "ccmp"), "GUEST is open: no CCMP");
  assert.match(step(run, "client").check.why, /Mobility Role: Export Foreign; Mobility Anchor IP Address: 172\.16\.50\.10/);
  assert.match(step(run, "client-2").check.why, /Mobility Role: Export Anchor/);
  const enc = step(run, "mobility-encap");
  assert.deepEqual(layers(enc), ["mob-ip","mob-udp","mob-capwap","eth","ip","l4"]);
  assert.equal(field(enc, "mob-udp", "ports"), "16667 → 16667");
  assert.match(field(enc, "mob-capwap", "T"), /^0 /);
  assert.equal(enc.packet[0].group, "Mobility tunnel · WLC-1 → Anchor-WLC");
  assert.match(enc.check.why, /Mobility Anchor List: IP Address 172\.16\.50\.10/);
  assert.match(step(run, "policy").check.why, /Mobility Anchor: Export Anchor ENABLED/);
  assert.match(step(run, "transit-2").check.why, /via/, "the DMZ anchor is not attached to Dist-1");
  const roam = walk({source:"laptop1@ap4", destination:"prn1"});
  assert.equal(step(roam, "transit-2").check.why, "10.1.99.10: attached, Vlan99 (WLC-1's management VLAN, tagged on Te1/0/10).");
  assert.equal(step(run, "transit-2").hop, true);
  assert.equal(step(run, "mobility-decap").hop, true);
  assert.equal(field(step(run, "bridge"), "dot1q", "VLAN"), "50");
  assert.ok(!run.steps.some((s) => s.at === "wlc1" && s.id === "bridge"), "guest traffic never leaves WLC-1 locally");
  assert.equal(run.nodes.app.shape, "cloud");
  assert.deepEqual(run.legs.map((l) => l.label), ["802.11 + CAPWAP · AP-1 → WLC-1","Mobility tunnel · WLC-1 → Anchor-WLC","Guest VLAN 50 · Anchor-WLC"]);
  assert.deepEqual([...new Set(run.steps.map((s) => s.leg))], [1, 2, 3]);
  assert.ok(run.links.some(([a, b, s]) => [a, b].sort().join() === "anchor,wlc1" && s?.kind === "tunnel" && s.label === "Mobility 16666/16667"));
});

test("Guest-2 (Webauth Pending) → 198.51.100.20 HTTP: redirected on the anchor; DHCP and DNS named as the exceptions", () => {
  const run = walk({source:"guest2", ...inet, dstPort:80});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
  const p = step(run, "policy");
  assert.equal(p.at, "anchor");
  assert.equal(p.drop, true);
  assert.match(p.detail, /DHCP \(UDP 67\/68\) and DNS \(UDP 53\)/);
  assert.match(p.detail, /redirect to the login page/);
  const dns = walk({source:"guest2", ...inet, protocol:"UDP", dstPort:53});
  assert.equal(dns.outcome, "deliver", "DNS passes before the login");
});

test("Laptop-1 roamed to AP-4 (WLC-2, CORP → VLAN 110) → Printer-1: L3 roam, Foreign WLC-2, Anchor WLC-1 bridges VLAN 10", () => {
  const run = walk({source:"laptop1@ap4", destination:"prn1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run).slice(0, 12), ["ingress@ap4","assoc@ap4","capwap-encap@ap4","capwap-decap@wlc2","client@wlc2","convert@wlc2","mobility-encap@wlc2",
    "transit-2@dist1","mobility-decap@wlc1","client-2@wlc1","policy@wlc1","bridge@wlc1"]);
  assert.equal(ids(run).at(-1), "deliver@acc2");
  assert.equal(step(run, "wired-in").at, "dist1");
  assert.match(step(run, "client").check.why, /Mobility Role: Foreign/);
  assert.match(step(run, "client-2").check.why, /Mobility Role: Anchor/);
  assert.equal(field(step(run, "bridge"), "dot1q", "VLAN"), "10", "the anchor keeps the client's VLAN");
  assert.equal(field(step(run, "deliver"), "ip", "src"), "10.1.10.101", "the client's IP does not change on an L3 roam");
  assert.equal(field(step(run, "mobility-encap"), "mob-ip", "dst"), "10.1.99.10");
  assert.ok(!run.steps.some((s) => s.at === "wlc2" && s.id === "bridge"), "the foreign does not bridge the client onto its own VLAN");
  assert.equal(step(run, "capwap-decap").hop, true, "Building B is not modelled: no transit for AP-4");
});

test("Anchor-WLC down: the guest stops on WLC-1 (no anchor available), never bridged locally", () => {
  const run = walk({source:"guest1", ...inet, unavailableSpine:"anchor"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run).slice(-2), ["client@wlc1","stop@wlc1"]);
  assert.equal(run.stopText, "Dropped on WLC-1: no anchor available");
});
