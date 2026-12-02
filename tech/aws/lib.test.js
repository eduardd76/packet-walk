"use strict";
// AWS decision library: one test per documented rule (R1–R16), on the sample lab or a copy of it.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const L = require("./lib.js");

const clone = () => JSON.parse(JSON.stringify(demo));
const byId = (list, id) => list.find((x) => x.id === id);
const index = validate(demo);
const adv = demo.onprem.advertise.map((a) => ({...a, asPath: [65010]}));
const ctx = (extra = {}) => ({advertise: adv, faults: L.faults(), ...extra});
const tcp = (src, dst, sport, dport) => ({src, dst, proto: "tcp", sport, dport});

test("VPC: the local route wins over a more specific propagated route (R2)", () => {
  const a = [...adv, {prefix: "10.50.9.0/24", path: "vif:vif-private", asPath: [65010]}];
  const r = L.vpcRoute(demo, index, "rtb-legacy", "10.50.9.5", ctx({advertise: a}));
  assert.equal(r.route.origin, "local");
  assert.ok(r.candidates.some((c) => c.prefix === "10.50.9.0/24" && c.origin === "propagated"));
  assert.match(r.why, /local/);
  // The sample's own trap: 10.20.9.0/24 from on-prem never beats VPC-App's local 10.20.0.0/16.
  assert.equal(L.vpcRoute(demo, index, "rtb-app", "10.20.9.5", ctx()).route.origin, "local");
});

test("VPC: static beats propagated on the same prefix; DX BGP beats VPN static beats VPN BGP (R1)", () => {
  const cfg = clone();
  byId(cfg.routeTables, "rtb-legacy").routes.push({prefix: "10.10.0.0/16", target: "legacy1"});
  const i = validate(cfg);
  const r = L.vpcRoute(cfg, i, "rtb-legacy", "10.10.20.15", ctx());
  assert.equal(r.route.origin, "static");
  assert.equal(r.route.target, "legacy1");
  // The propagated routes on rtb-legacy: 10.10.0.0/16 by DX BGP and by VPN static; DX BGP first.
  const p = L.vpcRoute(demo, index, "rtb-legacy", "10.10.20.15", ctx());
  assert.equal(p.route.origin, "propagated");
  assert.equal(p.route.source, "dx");
  assert.deepEqual(p.candidates.map((c) => c.source), ["dx", "vpn-static"]);
  // With DX down, VPN static; with the VPN on BGP instead, VPN static is gone and VPN BGP is used.
  assert.equal(L.vpcRoute(demo, index, "rtb-legacy", "10.10.20.15", ctx({faults: L.faults("dx:dxcon1")})).route.source, "vpn-static");
  const bgp = clone();
  Object.assign(byId(bgp.vpn.connections, "vpn-legacy"), {routing: "bgp"});
  const b = L.vpcRoute(bgp, validate(bgp), "rtb-legacy", "10.10.20.15", ctx({advertise: [...adv, {prefix: "10.10.0.0/16", path: "vpn:vpn-legacy", asPath: [65010]}], faults: L.faults("dx:dxcon1")}));
  assert.equal(b.route.source, "vpn-bgp");
  assert.deepEqual(L.SOURCES, ["dx", "vpn-static", "vpn-bgp"]);
});

test("TGW: longest prefix first, then static > prefix list > DXGW > VPN (R3)", () => {
  const sample = L.tgwRoute(demo, index, "rt-vpc", "10.10.20.15", ctx());
  assert.equal(sample.route.attachment, "att-dxgw");
  assert.deepEqual(sample.candidates.map((c) => [c.prefix, c.attachment, c.type]), [["10.10.0.0/16", "att-dxgw", "dxgw"], ["10.10.0.0/16", "att-vpn", "vpn"]]);
  assert.match(sample.why, /static.*prefix list.*Direct Connect gateway.*VPN/);
  // R3, the full order: a VPC-propagated route beats a DXGW-propagated one for the same CIDR.
  assert.deepEqual(["static", "system", "prefix-list", "vpc", "dxgw", "connect", "vpn-dx", "vpn"].map((t) => L.RANK[t]), [1, 2, 3, 4, 5, 6, 7, 8]);
  // specificOverVpn: on-prem advertises 10.10.20.0/24 over the VPN only; the /24 wins before any preference.
  const lpm = L.tgwRoute(demo, index, "rt-vpc", "10.10.20.15", ctx({advertise: [...adv, {prefix: "10.10.20.0/24", path: "vpn:vpn-tgw", asPath: [65010]}]}));
  assert.equal(lpm.route.prefix, "10.10.20.0/24");
  assert.equal(lpm.route.attachment, "att-vpn");
  assert.match(lpm.why, /longest prefix/i);
  // staticOverride: a static 10.10.0.0/16 to att-vpn beats the DXGW-propagated one.
  const cfg = clone();
  byId(cfg.tgws[0].routeTables, "rt-vpc").static.push({prefix: "10.10.0.0/16", attachment: "att-vpn"});
  const st = L.tgwRoute(cfg, validate(cfg), "rt-vpc", "10.10.20.15", ctx());
  assert.equal(st.route.attachment, "att-vpn");
  assert.equal(st.route.origin, "static");
  assert.match(st.why, /static beats propagated/);
  // Inbound: rt-onprem holds VPC-App's CIDR, propagated by att-vpc-app.
  const back = L.tgwRoute(demo, index, "rt-onprem", "10.20.1.10", ctx());
  assert.equal(back.route.attachment, "att-vpc-app");
  assert.equal(back.route.origin, "propagated");
});

test("TGW: no route and blackhole (R4)", () => {
  const cfg = clone();
  byId(cfg.tgws[0].attachments, "att-dxgw").propagateTo = [];
  byId(cfg.tgws[0].attachments, "att-vpn").propagateTo = [];
  const none = L.tgwRoute(cfg, validate(cfg), "rt-vpc", "10.10.20.15", ctx());
  assert.equal(none.route, null);
  assert.equal(none.blackhole, false);
  const bh = clone();
  byId(bh.tgws[0].routeTables, "rt-vpc").static.push({prefix: "10.10.20.0/24", blackhole: true});
  const b = L.tgwRoute(bh, validate(bh), "rt-vpc", "10.10.20.15", ctx());
  assert.equal(b.blackhole, true);
  assert.equal(b.route.prefix, "10.10.20.0/24");
});

test("TGW: DX down withdraws the DXGW routes; tunnel 1 down keeps tunnel 2", () => {
  const dxDown = L.tgwRoute(demo, index, "rt-vpc", "10.10.20.15", ctx({faults: L.faults("dx:dxcon1")}));
  assert.equal(dxDown.route.attachment, "att-vpn");
  assert.deepEqual(dxDown.candidates.map((c) => c.attachment), ["att-vpn"]);
  const t1 = L.faults("tunnel:vpn-tgw/1");
  assert.equal(L.activeTunnel(demo, index, "vpn-tgw", t1), 2);
  assert.equal(L.tgwRoute(demo, index, "rt-vpc", "10.10.20.15", ctx({faults: {...L.faults("dx:dxcon1"), tunnels: t1.tunnels}})).route.attachment, "att-vpn");
  const both = {dx: new Set(["dxcon1"]), tunnels: new Set(["vpn-tgw/1", "vpn-tgw/2"])};
  assert.equal(L.activeTunnel(demo, index, "vpn-tgw", both), null);
  assert.equal(L.tgwRoute(demo, index, "rt-vpc", "10.10.20.15", ctx({faults: both})).route, null);
});

test("VGW: DX BGP beats VPN static; with DX down the VPN static route is chosen (R1)", () => {
  const up = L.vgwSelect(demo, index, "vgw1", "10.10.20.15", ctx());
  assert.equal(up.path, "vif:vif-private");
  assert.deepEqual(up.candidates.map((c) => c.source), ["dx", "vpn-static"]);
  const down = L.vgwSelect(demo, index, "vgw1", "10.10.20.15", ctx({faults: L.faults("dx:dxcon1")}));
  assert.equal(down.path, "vpn:vpn-legacy");
  assert.match(down.why, /VPN static/);
});

test("NACL: first match by rule number, * deny, same subnet not evaluated, ephemeral reply denied when strict (R13, R14, R15)", () => {
  const ok = L.nacl(demo, index, "acl-app", "in", tcp("10.10.20.15", "10.20.1.10", 51000, 443));
  assert.deepEqual([ok.action, ok.rule], ["allow", 100]);
  const ssh = L.nacl(demo, index, "acl-app", "in", tcp("10.10.20.15", "10.20.1.10", 51000, 22));
  assert.deepEqual([ssh.action, ssh.rule, ssh.evaluated], ["deny", "*", [100, 110, 120, 130, 140, "*"]]);
  assert.equal(L.naclApplies("sn-app-a", "sn-app-a"), false);
  assert.equal(L.naclApplies("sn-tgw-a", "sn-app-a"), true);
  const cfg = clone();
  byId(cfg.nacls, "acl-app").outbound = demo.mistakes.strictNacl.outbound;
  const i = validate(cfg);
  const reply = L.nacl(cfg, i, "acl-app", "out", tcp("10.20.1.10", "10.10.20.15", 443, 51000));
  assert.deepEqual([reply.action, reply.rule], ["deny", "*"]);
  // R15: in the TGW subnet, traffic from the TGW to an instance is checked by the outbound rules (by destination).
  assert.equal(L.tgwSubnetNacl(demo, index, "acl-tgw", true, tcp("10.10.20.15", "10.20.1.10", 51000, 443)).dir, "out");
  assert.equal(L.tgwSubnetNacl(demo, index, "acl-tgw", false, tcp("10.20.1.10", "10.10.20.15", 443, 51000)).dir, "in");
});

test("SG: a tracked response is allowed without a rule; a new flow needs one (R16)", () => {
  const nope = L.sg(demo, index, ["sg-app"], "in", tcp("10.10.20.15", "10.20.1.10", 51000, 22), {});
  assert.equal(nope.permit, false);
  const tracked = L.sg(demo, index, ["sg-app"], "in", tcp("10.10.20.15", "10.20.1.10", 51000, 22), {tracked: true});
  assert.deepEqual([tracked.permit, tracked.tracked], [true, true]);
  const web = L.sg(demo, index, ["sg-app"], "in", tcp("10.10.20.15", "10.20.1.10", 51000, 443), {});
  assert.equal(web.permit, true);
  assert.match(web.rule, /tcp 443 from 10\.10\.0\.0\/16/);
  const cfg = clone();
  byId(cfg.securityGroups, "sg-app").outbound = [];
  const i = validate(cfg);
  assert.equal(L.sg(cfg, i, ["sg-app"], "out", tcp("10.20.1.10", "10.10.20.15", 443, 51000), {tracked: true}).permit, true);
  assert.equal(L.sg(cfg, i, ["sg-app"], "out", tcp("10.20.1.10", "10.10.20.15", 51000, 443), {}).permit, false);
  // A rule may name a security group: the source must be an instance in it.
  byId(cfg.securityGroups, "sg-app").inbound.push({proto: "tcp", ports: "8080", source: "sg-app"});
  const j = validate(cfg);
  assert.equal(L.sg(cfg, j, ["sg-app"], "in", tcp("10.20.1.11", "10.20.1.10", 51000, 8080), {}).permit, true);
  assert.equal(L.sg(cfg, j, ["sg-app"], "in", tcp("10.20.2.99", "10.20.1.10", 51000, 8080), {}).permit, false);
});

test("MTU: VPC attachment 8600 DF → ICMP; VPN 1500 DF does not fit 1446; private VIF 9001; transit VIF 8500 (R5–R7)", () => {
  const jumbo = L.pathMtu(demo, index, "tgw:vpc", {size: 8600, df: true});
  assert.deepEqual([jumbo.mtu, jumbo.ok, jumbo.icmp], [8500, false, true]);
  const dx = L.pathMtu(demo, index, "tgw:dxgw", {size: 8600, df: true});
  assert.deepEqual([dx.mtu, dx.ok, dx.icmp], [8500, false, false]);
  const vpn = L.pathMtu(demo, index, "vpn", {size: 1500, df: true});
  assert.deepEqual([vpn.mtu, vpn.ok], [1446, false]);
  assert.equal(L.pathMtu(demo, index, "vif:vif-private", {size: 9001, df: true}).ok, true);
  assert.equal(L.pathMtu(demo, index, "vif:vif-transit", {size: 8600, df: true}).mtu, 8500);
  assert.equal(L.pathMtu(demo, index, "ec2:app1", {size: 8600, df: true}).mtu, 9001);
});

test("ESP sizes: AES-GCM with an 8-byte IV, a 16-byte ICV, padding to 4 bytes, tunnel mode", () => {
  assert.deepEqual(L.espSize("AES256-GCM-16", 1400), {outer: 1456, iv: 8, icv: 16, pad: 2, esp: 1436});
  assert.deepEqual(L.espSize("AES256-GCM-16", 1379 + 40), {outer: 1476, iv: 8, icv: 16, pad: 3, esp: 1456});
});
