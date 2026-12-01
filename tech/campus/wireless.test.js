"use strict";
// Campus · Wireless, local mode (central switching): golden walks over the sample (the README's Campus › Wireless table).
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
const TAIL = ["wired-in@dist1","w-stp@dist1","w-gateway@dist1","w-route@dist1","w-rewrite@dist1","w-stp-2@dist1","w-mac-2@dist1","w-mac-3@dist2","w-mac-4@acc2","deliver@acc2"];

test("Laptop-1 → Printer-1: AP-1 decrypts, CAPWAP to WLC-1, WLC-1 converts and bridges VLAN 10, the HSRP active routes", () => {
  const run = walk({source:"laptop1", destination:"prn1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@ap1","assoc@ap1","capwap-encap@ap1","transit@dist1","capwap-decap@wlc1","client@wlc1","policy@wlc1","convert@wlc1","bridge@wlc1",...TAIL]);
  assert.equal(run.spine, "dist1");
  // Over the air: ToDS, Addr3 = the HSRP virtual MAC of VLAN 10 (the next L2 hop), CCMP.
  assert.deepEqual(run.packet.map((l) => l.id), ["dot11","ccmp","llc","ip","l4"]);
  assert.equal(field({packet:run.packet}, "dot11", "DS"), "ToDS=1 FromDS=0");
  assert.match(field({packet:run.packet}, "dot11", "Addr3"), /^0000\.0c9f\.f00a /);
  assert.equal(run.packet.find((l) => l.id === "ccmp").enc, true);
  // assoc: CCMP removed, still 802.11 (the AP does not convert in local mode).
  assert.deepEqual(layers(step(run, "assoc")), ["dot11","llc","ip","l4"]);
  assert.equal(field(step(run, "assoc"), "dot11", "Protected"), "0");
  // capwap-encap: outer IP/UDP 5247/CAPWAP T=1 around the 802.11 frame.
  const encap = step(run, "capwap-encap");
  assert.deepEqual(layers(encap), ["outer-ip","outer-udp","capwap","dot11","llc","ip","l4"]);
  assert.equal(field(encap, "outer-ip", "dst"), "10.1.99.10");
  assert.match(field(encap, "outer-udp", "ports"), /→ 5247$/);
  assert.match(field(encap, "capwap", "T"), /^1 /);
  assert.equal(encap.packet[0].group, "CAPWAP · AP-1 → WLC-1");
  assert.deepEqual(layers(step(run, "capwap-decap")), ["dot11","llc","ip","l4"]);
  // convert on the WLC: Ethernet DA = Addr3, SA = Addr2; bridge adds 802.1Q VLAN 10.
  const conv = step(run, "convert");
  assert.deepEqual(layers(conv), ["eth","ip","l4"]);
  assert.deepEqual([field(conv, "eth", "src"), field(conv, "eth", "dst")], ["8c85.9001.0001", "0000.0c9f.f00a"]);
  assert.equal(field(step(run, "bridge"), "dot1q", "VLAN"), "10");
  assert.equal(step(run, "wired-in").hop, true);
  assert.equal(step(run, "wired-in").title, "Trunk Te1/0/10 · VLAN 10 (tagged)");
  assert.match(step(run, "w-gateway").title, /HSRP active for group 10/);
  assert.equal(field(step(run, "deliver"), "ip", "TTL"), "63");
  assert.deepEqual(run.legs.map((l) => l.label), ["802.11 + CAPWAP · AP-1 → WLC-1", "Wired campus · VLAN 10"]);
  // Scene: the radio link and the CAPWAP tunnel.
  assert.deepEqual(run.links.find(([a]) => a === "web"), ["web","ap1",{kind:"radio",label:"CORP · 5 GHz ch 36"}]);
  assert.ok(run.links.some(([a, b, s]) => a === "ap1" && b === "wlc1" && s?.kind === "tunnel" && s.label === "CAPWAP 5246/5247"));
  assert.deepEqual([run.nodes.ap1.tag, run.nodes.ap1.size, run.nodes.ap3.tag], ["local", "slim", "flex"]);
  assert.ok(run.nodes.wlc2.compact && run.nodes.ap4.compact, "devices off the path are compact");
});

test("Laptop-1 → Printer-1 Telnet: ACL-CORP seq 10 denies on WLC-1", () => {
  const run = walk({source:"laptop1", destination:"prn1", dstPort:23});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress@ap1","assoc@ap1","capwap-encap@ap1","transit@dist1","capwap-decap@wlc1","client@wlc1","policy@wlc1"]);
  const p = step(run, "policy");
  assert.equal(p.drop, true);
  assert.equal(p.title, "Deny: ACL-CORP seq 10");
  assert.deepEqual(p.facts.find(([k]) => k === "Match"), ["Match","10 deny tcp any host 10.1.20.50 eq telnet"]);
  assert.equal(p.check.cmd, "show ip access-lists ACL-CORP");
  assert.equal(run.stopText, "Denied on WLC-1: ACL-CORP seq 10");
});

test("Laptop-1 roamed to AP-2: the same walk on AP-2, an intra-WLC roam, Mobility Role Local", () => {
  const run = walk({source:"laptop1@ap2", destination:"prn1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run).slice(0, 9), ["ingress@ap2","assoc@ap2","capwap-encap@ap2","transit@dist1","capwap-decap@wlc1","client@wlc1","policy@wlc1","convert@wlc1","bridge@wlc1"]);
  assert.match(step(run, "ingress").facts.find(([k]) => k === "Roam")[1], /^intra-WLC \(AP-1 → AP-2 on WLC-1\), Mobility Role Local$/);
  assert.match(step(run, "client").check.why, /Mobility Role: Local/);
  assert.equal(field(step(run, "capwap-encap"), "outer-ip", "src"), "10.1.30.22");
  assert.equal(field(step(run, "bridge"), "dot1q", "VLAN"), "10");
});

test("Printer-1 → Laptop-1 (downstream): the wired walk to WLC-1, then 802.3 → 802.11 FromDS, CAPWAP to AP-1, encrypt, deliver", () => {
  const run = walk({source:"prn1", destination:"laptop1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress@acc2","stp@acc2","lookup@acc2","trunk@acc2","mac-2@dist2","gateway@dist1","route@dist1","rewrite@dist1","stp-2@dist1","mac-3@dist1","uplink@dist1",
    "bridge@wlc1","convert@wlc1","capwap-encap@wlc1","transit@dist1","capwap-decap@ap1","assoc@ap1","deliver@ap1"]);
  assert.deepEqual(layers(step(run, "uplink")), ["eth","dot1q","ip","l4"]);
  assert.deepEqual(layers(step(run, "bridge")), ["eth","ip","l4"]);
  const conv = step(run, "convert");
  assert.equal(field(conv, "dot11", "DS"), "ToDS=0 FromDS=1");
  assert.match(field(conv, "dot11", "Addr1"), /^8c85\.9001\.0001 \(client/);
  assert.match(field(conv, "dot11", "Addr2"), /^6c71\.0d31\.a020 \(BSSID/);
  assert.match(field(conv, "dot11", "Addr3"), /^70d3\.7901\.0001 \(SA\)/, "Addr3 = the source MAC: Dist-1's SVI after routing");
  assert.equal(field(step(run, "capwap-encap"), "outer-ip", "dst"), "10.1.30.21");
  assert.deepEqual(layers(step(run, "assoc")), ["dot11","ccmp","llc","ip","l4"]);
  assert.equal(field(step(run, "deliver"), "dot11", "Protected"), "1");
  assert.equal(run.host, "Laptop-1");
  // The router rewrites to the client's MAC: the WLC is an L2 bridge, never the next hop.
  assert.match(step(run, "rewrite").detail, /destination = Laptop-1's MAC/);
  assert.doesNotMatch(step(run, "rewrite").detail, /WLC-1's MAC/);
  assert.match(step(run, "mac-3").detail, /Out trunk Te1\/0\/10 toward WLC-1/);
  assert.doesNotMatch(step(run, "mac-3").detail, /access port/);
  assert.equal(step(run, "uplink").title, "Out Te1/0/10 tagged VLAN 10 to WLC-1");
  assert.deepEqual(step(run, "uplink").facts.find(([k]) => k === "Toward"), ["Toward","Laptop-1 · 8c85.9001.0001 (behind WLC-1)"]);
});

test("x-ray detail: 802.11 QoS header fields, the CCMP header and MIC, CAPWAP HLEN and F/K; the WMI VLAN is tagged on an unused native", () => {
  const run = walk({source:"laptop1", destination:"prn1"});
  const keys = (stack, id) => stack.find((l) => l.id === id).fields.map(([k]) => k);
  assert.deepEqual(keys(run.packet, "dot11"), ["type","Duration","DS","Addr1","Addr2","Addr3","Seq ctrl","QoS ctrl","Protected"]);
  assert.deepEqual(keys(run.packet, "ccmp"), ["header","PN","KeyID","cipher","key","MIC"]);
  assert.deepEqual(keys(step(run, "capwap-encap").packet, "capwap"), ["HLEN","T","F/K","WBID","radio ID"]);
  assert.match(field({packet:run.packet}, "dot11", "QoS ctrl"), /^TID 0/);
  assert.match(step(run, "bridge").check.why, /Native vlan 999; Vlans allowed on trunk 10,20,99/);
  assert.equal(cfg.wlcs[0].native, 999);
});

test("Laptop-1 → Printer-1 with WLC-1 down: the local-mode AP drops its clients (stop on AP-1, unreachable)", () => {
  const run = walk({source:"laptop1", destination:"prn1", unavailableSpine:"wlc1"});
  assert.equal(run.outcome, "unreachable");
  assert.deepEqual(ids(run), ["ingress@ap1","stop@ap1"]);
  assert.equal(run.unavailableSpine, "wlc1");
  assert.match(step(run, "stop").detail, /local-mode AP cannot forward client data without its controller/);
  assert.ok(!run.steps.some((s) => s.packet.some((l) => l.id === "capwap")));
});

test("Laptop-3 (L2 authentication) → Printer-1: dropped on AP-1, no PTK, no CAPWAP ever", () => {
  const run = walk({source:"laptop3", destination:"prn1"});
  assert.equal(run.outcome, "deny");
  assert.deepEqual(ids(run), ["ingress@ap1","assoc@ap1"]);
  assert.equal(step(run, "assoc").drop, true);
  assert.match(step(run, "assoc").detail, /only EAPOL/);
  assert.ok(!run.packet.some((l) => l.id === "ccmp"), "no PTK: nothing encrypted");
  assert.ok(!run.steps.some((s) => s.packet.some((l) => l.id === "capwap")));
  assert.match(step(run, "assoc").check.why, /Policy Manager State: L2 Authentication/);
});

test("every step of every wireless preset has a 9800, AP or IOS XE command and a packet; legs cover every step", () => {
  for (const u of tech.useCases.packs) for (const p of u.presets) {
    const run = tech.trace(cfg, index, tech.useCases.resolveFlow(p, cfg));
    for (const s of run.steps) {
      assert.ok(s.check?.on && /^show /.test(s.check.cmd) && s.check.why, p.id + "/" + s.id + " needs a command");
      assert.ok(s.leg >= 1 && s.leg <= Math.max(1, run.legs.length), p.id + "/" + s.id + " leg " + s.leg);
    }
    assert.ok(run.links.every(([, , s]) => !s || ["radio","tunnel","blocked","down"].includes(s.kind)));
  }
});

test("unsupported pairs are walked as a stop, not thrown", () => {
  const wired = walk({source:"pc1", destination:"prn1"});
  assert.equal(wired.outcome, "unsupported");
  assert.deepEqual(ids(wired), ["stop@acc1"]);
  const corpOut = walk({source:"laptop1", destination:"ext", externalIp:"198.51.100.20"});
  assert.equal(corpOut.outcome, "unsupported");
  assert.match(corpOut.stopText, /not anchored/);
});
