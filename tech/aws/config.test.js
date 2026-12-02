"use strict";
// AWS pack: the sample hybrid lab (DC-1, Direct Connect, Site-to-Site VPN, TGW-1, VGW-Legacy, two VPCs) and the validation rules.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const clone = () => JSON.parse(JSON.stringify(demo));
const rejects = (mutate, re) => { const cfg = clone(); mutate(cfg); assert.throws(() => validate(cfg), re); };
const byId = (list, id) => list.find((x) => x.id === id);

test("the sample validates", () => {
  const index = validate(demo);
  assert.equal(index.instances.get("app1").ip, "10.20.1.10");
  assert.equal(index.attachments.get("att-dxgw").routeTable, "rt-onprem");
  assert.equal(index.vifs.get("vif-transit").mtu, 8500);
  assert.equal(index.subnetOf("10.20.1.10").id, "sn-app-a");
  assert.equal(index.vpcOf("10.50.1.20").id, "vpc-legacy");
  assert.equal(index.hostById("srv1").ip, "10.10.20.15");
  assert.equal(index.hostById("app1").name, "App-1");
});

test("the Resolver inbound endpoints accept DNS from on-prem: NACL rules and their security group", () => {
  const acl = byId(demo.nacls, "acl-app").inbound;
  for (const [rule, proto] of [[130, "udp"], [140, "tcp"]]) assert.deepEqual(acl.find((r) => r.rule === rule), {rule, proto, ports: "53", cidr: "10.10.0.0/16", action: "allow"});
  assert.equal(demo.dns.resolver.securityGroup, "sg-resolver");
  assert.deepEqual(byId(demo.securityGroups, "sg-resolver").inbound.map((r) => r.proto + " " + r.ports + " " + r.source), ["udp 53 10.10.0.0/16", "tcp 53 10.10.0.0/16"]);
  rejects((c) => { c.dns.resolver.securityGroup = "sg-nope"; }, /dns\.resolver\.securityGroup/);
  rejects((c) => { c.dns.resolver.inbound[0] = "10.20.1.1"; }, /Resolver inbound endpoint 10\.20\.1\.1 is reserved/);
  rejects((c) => { c.dns.resolver.inbound[0] = "10.20.1.10"; }, /Resolver inbound endpoint 10\.20\.1\.10 is used by App-1/);
});

test("Tunnel IP MTU and MSS stay within the Site-to-Site VPN maxima (R7)", () => {
  const tu1 = (c) => c.onprem.devices.find((d) => d.id === "fw1").interfaces.find((i) => i.id === "tu1");
  assert.deepEqual([tu1(demo).mtu, tu1(demo).mss], [1400, 1379]);
  rejects((c) => { tu1(c).mtu = 1500; }, /1446/);
  rejects((c) => { tu1(c).mss = 1420; }, /1406/);
});

test("reserved subnet addresses are rejected with the reason (R19)", () => {
  const at = (ip, re) => rejects((c) => { byId(c.instances, "app1").ip = ip; }, re);
  at("10.20.1.1", /reserved for the VPC router/);
  at("10.20.1.2", /DNS/);
  at("10.20.1.3", /future use/);
  at("10.20.1.0", /network address/);
  at("10.20.1.255", /broadcast/);
  rejects((c) => { byId(c.instances, "app1").ip = "10.20.2.10"; }, /not inside subnet sn-app-a/);
  rejects((c) => { byId(c.instances, "app1").mac = "021a.2b3c.4d61"; }, /colon form/);
});

test("subnet size and placement", () => {
  rejects((c) => { byId(c.subnets, "sn-app-a").cidr = "10.20.1.0/29"; }, /\/16 to \/28/);
  rejects((c) => { byId(c.vpcs, "vpc-app").cidr = "10.20.0.0/15"; byId(c.subnets, "sn-app-a").cidr = "10.20.0.0/15"; }, /\/16 to \/28/);
  rejects((c) => { byId(c.subnets, "sn-app-b").cidr = "10.21.2.0/24"; }, /outside VPC vpc-app/);
  rejects((c) => { byId(c.subnets, "sn-app-b").cidr = "10.20.1.128/25"; }, /overlaps sn-app-a/);
});

test("VIF MTU values and VLANs (R6)", () => {
  rejects((c) => { byId(c.dx.vifs, "vif-private").mtu = 8500; }, /private VIF.*1500 or 9001/);
  rejects((c) => { byId(c.dx.vifs, "vif-transit").mtu = 9001; }, /transit VIF.*1500 or 8500/);
  rejects((c) => { byId(c.dx.vifs, "vif-private").vlan = 801; }, /VLAN 801 is used twice on dxcon1/);
});

test("ASNs (R11)", () => {
  rejects((c) => { byId(c.dx.gateways, "dxgw1").asn = 64512; }, /ASN 64512.*must differ/);
});

test("VPN inside CIDRs and tunnels (R8)", () => {
  const vpn = (c) => byId(c.vpn.connections, "vpn-tgw");
  rejects((c) => { vpn(c).tunnels[0].inside = "169.254.5.0/30"; }, /reserved/);
  rejects((c) => { vpn(c).tunnels[0].inside = "169.254.169.252/30"; }, /reserved/);
  rejects((c) => { vpn(c).tunnels[0].inside = "169.254.10.0/29"; }, /\/30 from 169\.254\.0\.0\/16/);
  rejects((c) => { vpn(c).tunnels.push({outside: "192.0.2.11", inside: "169.254.14.0/30"}); }, /exactly two tunnels/);
  rejects((c) => { delete byId(c.vpn.connections, "vpn-legacy").staticRoutes; }, /static routing needs staticRoutes/);
  rejects((c) => { byId(c.vpn.connections, "vpn-legacy").tunnels[0].inside = "169.254.12.0/30"; byId(c.vpn.connections, "vpn-legacy").tunnels[1].inside = "169.254.12.0/30"; }, /used twice/);
});

test("TGW references (R4)", () => {
  const tgw = (c) => c.tgws[0];
  rejects((c) => { delete byId(tgw(c).attachments, "att-vpn").routeTable; }, /att-vpn is associated with exactly one route table/);
  rejects((c) => {
    c.tgws.push({id: "tgw2", awsId: "tgw-0c99a1b2c3d4e5f60", name: "TGW-2", asn: 64520, routeTables: [{id: "rt-other", awsId: "tgw-rtb-0c99a1b2c3d4e5f60", name: "rt-other", static: []}], attachments: []});
    byId(tgw(c).attachments, "att-vpn").propagateTo.push("rt-other");
  }, /propagates to rt-other, not a route table of TGW-1/);
  rejects((c) => { byId(tgw(c).routeTables, "rt-vpc").static.push({prefix: "10.99.0.0/16", attachment: "att-nope"}); }, /att-nope is not an attachment of TGW-1/);
});

test("BGP prefix quota on a VIF (R12)", () => {
  rejects((c) => {
    for (let i = 0; i < 101; i++) c.onprem.advertise.push({prefix: "10.99." + i + ".0/24", path: "vif:vif-transit"});
  }, /100 prefixes.*idle/);
});

test("references", () => {
  rejects((c) => { byId(c.instances, "app1").sgs = ["sg-nope"]; }, /sg-nope/);
  rejects((c) => { byId(c.subnets, "sn-app-a").nacl = "acl-nope"; }, /acl-nope/);
  rejects((c) => { byId(c.routeTables, "rtb-app").routes.push({prefix: "10.99.0.0/16", target: "pcx-nope"}); }, /pcx-nope/);
  rejects((c) => { c.mistakes.staticOverride.attachment = "att-nope"; }, /mistakes\.staticOverride/);
  rejects((c) => { c.onprem.advertise.push({prefix: "10.98.0.0/16", path: "vif:vif-nope"}); }, /vif-nope/);
  rejects((c) => { byId(c.subnets, "sn-app-a").id = "app1"; }, /Duplicate ID app1/);
});

test("the CE sub-interface and the AWS side of a VIF agree", () => {
  rejects((c) => { c.onprem.devices.find((d) => d.id === "ce1").interfaces.find((i) => i.vif === "vif-transit").vlan = 805; }, /VLAN 805.*VIF vif-transit uses 801/);
});
