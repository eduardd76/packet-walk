"use strict";
// The Hybrid flavor (DX · VPN · TGW): golden walks, each a row of the README's Hybrid table.
const test = require("node:test");
const assert = require("node:assert/strict");
const {demo, validate} = require("./config.js");
const Lab = require("./model.js");

const index = validate(demo);
const trace = (flow) => Lab.trace(demo, index, {flavor: "hybrid", protocol: "TCP", dstPort: 443, srcPort: 51000, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];
const ids = (run) => run.steps.map((s) => s.id);
const layer = (s, id) => Object.fromEntries(s.packet.find((l) => l.id === id)?.fields ?? []);
const DX_IN = ["ingress", "fw", "handoff", "transit", "tgw-in", "tgw-route", "vpc-route", "nacl-in", "sg-in", "deliver"];
const DX_OUT = ["ingress", "sg-out", "nacl-out", "vpc-route", "tgw-in", "tgw-route", "transit", "edge-in", "fw", "core", "deliver"];
const ONPREM = new Set(["core1", "fw1", "ce1"]);
const reply = {source: "app1", destination: "srv1", srcPort: 443, dstPort: 51000, reply: true};
const DOTTED = /\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b/i;

test("dx: App-Srv-1 → App-1 over Direct Connect and TGW-1", () => {
  const run = trace({source: "srv1", destination: "app1"});
  assert.deepEqual(ids(run), DX_IN);
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "dx");
  assert.deepEqual(run.steps.map((s) => s.at), ["core1", "fw1", "ce1", "dx", "tgw1", "tgw1", "vpc-app", "vpc-app", "vpc-app", "vpc-app"]);
  assert.equal(fact(step(run, "tgw-in"), "Route table"), "rt-onprem");
  assert.match(fact(step(run, "tgw-route"), "Route"), /10\.20\.0\.0\/16 → att-vpc-app \(propagated\)/);
  assert.equal(fact(step(run, "nacl-in"), "Rule"), "100");
  assert.match(fact(step(run, "nacl-in"), "TGW subnet NACL"), /acl-tgw outbound rule 100 allow/);
  assert.match(fact(step(run, "sg-in"), "Rule"), /sg-app: tcp 443 from 10\.10\.0\.0\/16/);
  assert.match(step(run, "tgw-in").check.cmd, /aws ec2 create-network-insights-path --source tgw-attach-0e02a1b2c3d4e5f60 .*--destination i-0a61b2c3d4e5f6a70 .*· aws ec2 start-network-insights-analysis/);
  assert.match(step(run, "tgw-in").check.why, /AWS side/);
  for (const s of run.steps.filter((s) => !ONPREM.has(s.at))) {
    assert.ok(fact(s, "On-prem equivalent"), s.id + " has an On-prem equivalent");
    assert.equal(s.check.on, "AWS CLI", s.id);
  }
  for (const s of run.steps.filter((s) => ONPREM.has(s.at))) assert.ok(["Core-1", "FW-1", "CE-1"].includes(s.check.on), s.id);
  assert.ok(!run.steps.some((s) => s.at.startsWith("dxgw")), "the DXGW is never on the data path (R9)");
  assert.deepEqual(run.links.find(([a, b]) => a === "dx" && b === "dxgw1")?.[2], {kind: "control", label: "BGP route server"});
  assert.match(fact(step(run, "transit"), "DXGW"), /DXGW-Hub \(ASN 64600\): a control-plane-only eBGP route server with its own ASN; toward on-prem it advertises the association's allowed prefixes \(10\.20\.0\.0\/16\); no VIF-to-VIF transit without SiteLink; never on the data path/);
  assert.equal(run.nodes.dxgw1.tag, "BGP route server");
  // I1: the iBGP next hop is CE-1, resolved recursively through FW-1.
  assert.equal(fact(step(run, "ingress"), "Next hop"), "CE-1 10.255.0.2 (iBGP), recursive via FW-1 10.10.0.2");
  assert.match(step(run, "ingress").detail, /next hop is CE-1 10\.255\.0\.2, resolved recursively via FW-1 10\.10\.0\.2/);
  // M4: which TGW ENI receives traffic from DX or VPN is not documented.
  assert.match(fact(step(run, "vpc-route"), "TGW ENI"), /≈/);
  // M6: the AS path on a transit VIF: the DXGW's ASN; whether the TGW's ASN follows is not documented.
  assert.match(fact(step(run, "handoff"), "Route"), /AS path 64600 ≈/);
  assert.equal(run.nodes.dxgw1.type, "Controller");
  assert.equal(run.nodes.vgw1.compact, true);
  assert.deepEqual(run.legs.map((l) => l.label), ["On-prem", "Direct Connect", "AWS"]);
  assert.deepEqual(run.steps.map((s) => s.leg), [1, 1, 1, 2, 3, 3, 3, 3, 3, 3]);
});

test("dx-reply: App-1 → App-Srv-1, the reply in the same connection", () => {
  const run = trace(reply);
  assert.deepEqual(ids(run), DX_OUT);
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "sg-out").facts.find(([k]) => k === "Rule")[1], "tracked connection (response to an allowed flow)");
  assert.equal(fact(step(run, "nacl-out"), "Rule"), "100");
  const tr = step(run, "tgw-route");
  assert.match(fact(tr, "Candidates"), /10\.10\.0\.0\/16 → att-dxgw \(Direct Connect gateway\).*10\.10\.0\.0\/16 → att-vpn \(Site-to-Site VPN\)/);
  assert.match(fact(tr, "Route"), /10\.10\.0\.0\/16 → att-dxgw/);
  assert.match(fact(tr, "Why"), /static, then system \(1:1 NAT\), then prefix list, then VPC-propagated, then Direct Connect gateway-propagated, then Connect, then VPN over Direct Connect, then Site-to-Site VPN/);
  assert.match(fact(tr, "Why"), /same attachment type, BGP decides: shorter AS path, then lower MED \(default MED 0 on Direct Connect, 100 on VPN and Connect\)/);
  assert.match(fact(tr, "Lesson"), /AS-path prepend or MED cannot move AWS-to-on-prem traffic from Direct Connect to the VPN: only a longer prefix or a static route can/);
  assert.equal(tr.badge.text, "DXGW wins over VPN");
  assert.equal(fact(step(run, "fw"), "Session"), "hit (INSIDE-AWS-DX)");
  assert.equal(step(run, "edge-in").at, "ce1");
  assert.match(step(run, "ingress").check.cmd, /--source i-0a61b2c3d4e5f6a70 --destination-ip 10\.10\.20\.15/);
  assert.deepEqual(run.legs.map((l) => l.label), ["AWS", "Direct Connect", "On-prem"]);
});

test("aws-new: App-1 opens a new connection to App-Srv-1", () => {
  const run = trace({source: "app1", destination: "srv1"});
  assert.deepEqual(ids(run), DX_OUT);
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "fw"), "Zone pair"), "AWS-DX-INSIDE");
  assert.match(fact(step(run, "fw"), "Policy"), /^inspect tcp 443/);
  assert.equal(fact(step(run, "fw"), "Session"), "created (AWS-DX-INSIDE)");
  assert.notEqual(fact(step(run, "sg-out"), "Rule"), "tracked connection (response to an allowed flow)");
});

test("x-ray: the VIF's 802.1Q tag on the wire, gone inside AWS, the ENI MAC at delivery; MSS clamped by the TGW (≈)", () => {
  const run = trace({source: "srv1", destination: "app1"});
  assert.deepEqual(run.packet.map((l) => l.id), ["eth", "ip", "l4"]);
  assert.deepEqual(step(run, "handoff").packet.map((l) => l.id), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(layer(step(run, "handoff"), "dot1q").VLAN, "801");
  assert.deepEqual(step(run, "transit").packet.map((l) => l.id), ["ip", "l4"]);
  assert.equal(layer(step(run, "deliver"), "eth").dst, "02:1a:2b:3c:4d:61");
  assert.equal(layer(step(run, "deliver"), "eth").src, "VPC router MAC");
  const back = trace(reply);
  assert.equal(layer(step(back, "ingress"), "l4").MSS, "8961");
  assert.equal(layer(step(back, "tgw-route"), "l4").MSS, "8460");
  assert.ok(step(back, "tgw-route").packet.find((l) => l.id === "l4").approx.includes("MSS"));
  assert.deepEqual(step(back, "transit").packet.map((l) => l.id), ["eth", "dot1q", "ip", "l4"]);
  assert.deepEqual(step(back, "edge-in").packet.map((l) => l.id), ["eth", "ip", "l4"]);
  assert.equal(layer(step(back, "deliver"), "eth").dst, "00:50:56:0a:14:0f");
  for (const r of [run, back]) for (const s of r.steps) for (const l of s.packet) for (const [, v] of l.fields) assert.ok(!DOTTED.test(v), s.id + " " + l.id + ": " + v);
});

// ---- Site-to-Site VPN, failover and the asymmetric return ----
const VPN_IN = ["ingress", "fw", "handoff", "transit", "vpn-in", "tgw-in", "tgw-route", "vpc-route", "nacl-in", "sg-in", "deliver"];
const VPN_OUT = ["ingress", "sg-out", "nacl-out", "vpc-route", "tgw-in", "tgw-route", "vpn-out", "transit", "edge-in", "fw", "core", "deliver"];

test("dx-down: DX-FRA-1 unavailable, the same flow over the Site-to-Site VPN", () => {
  const run = trace({source: "srv1", destination: "app1", unavailableSpine: "dx:dxcon1"});
  assert.deepEqual(ids(run), VPN_IN);
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "inet");
  assert.match(fact(step(run, "ingress"), "Route"), /via FW-1 \(iBGP, local-pref 100\)/);
  assert.match(step(run, "ingress").detail, /Only the VPN path \(local-pref 100\) is left; the Direct Connect path was withdrawn/);
  assert.equal(fact(step(run, "ingress"), "Next hop"), "FW-1 10.10.0.2 (iBGP)");
  assert.deepEqual(step(run, "fw").packet.map((l) => l.id), ["ip", "l4"]);
  assert.match(fact(step(run, "vpn-in"), "ECMP"), /VpnEcmpSupport is enabled by default: equal BGP paths on both tunnels → ECMP per flow; a stateful customer gateway must treat both tunnels as one zone/);
  const h = step(run, "handoff");
  assert.equal(h.at, "fw1");
  assert.deepEqual(h.packet.map((l) => l.id), ["outer-ip", "esp", "ip", "l4", "esp-trailer"]);
  assert.deepEqual([layer(h, "outer-ip").src, layer(h, "outer-ip").dst], ["198.51.100.10", "192.0.2.10"]);
  assert.equal(h.packet.find((l) => l.id === "esp").enc, true);
  const Lib = require("./lib.js");
  assert.equal(layer(h, "outer-ip").length, String(Lib.espSize("AES256-GCM-16", 60).outer));
  assert.equal(step(run, "vpn-in").at, "vpn");
  assert.deepEqual(step(run, "vpn-in").packet.map((l) => l.id), ["ip", "l4"]);
  assert.deepEqual(run.links.find(([a, b]) => a === "ce1" && b === "dx")[2], {kind: "down", label: "DX-FRA-1 down"});
  assert.equal(fact(step(run, "tgw-in"), "Route table"), "rt-onprem");
  assert.deepEqual(run.legs.map((l) => l.label), ["On-prem", "Site-to-Site VPN", "AWS"]);
});

test("dx-down-reply: the reply leaves on the VPN too, and FW-1 finds the session on INSIDE-AWS-VPN", () => {
  const run = trace({...reply, unavailableSpine: "dx:dxcon1"});
  assert.deepEqual(ids(run), VPN_OUT);
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "vpn-out").at, "vpn");
  assert.equal(step(run, "edge-in").at, "fw1");
  assert.deepEqual(fact(step(run, "tgw-route"), "Candidates"), "10.10.0.0/16 → att-vpn (Site-to-Site VPN)");
  assert.equal(fact(step(run, "fw"), "Session"), "hit (INSIDE-AWS-VPN)");
  assert.equal(layer(step(run, "tgw-route"), "l4").MSS, "1406");
  assert.equal(layer(step(run, "edge-in"), "l4").MSS, "1379");
  assert.equal(run.returnPath, "same path (VPN)");
  assert.match(fact(step(run, "vpn-out"), "ECMP"), /VpnEcmpSupport/);
});

test("static-wins: a static route left from a migration sends the reply over the VPN; FW-1 drops it (asymmetric)", () => {
  const run = trace({...reply, staticOverride: true});
  assert.deepEqual(ids(run), VPN_OUT.slice(0, 10));
  assert.equal(run.outcome, "deny");
  const tr = step(run, "tgw-route");
  assert.match(fact(tr, "Route"), /10\.10\.0\.0\/16 → att-vpn \(static\)/);
  assert.match(fact(tr, "Why"), /static beats propagated/);
  assert.equal(tr.badge.text, "static beats DXGW, VPN");
  assert.equal(step(run, "edge-in").at, "fw1");
  const fw = step(run, "fw");
  assert.equal(fw.drop, true);
  assert.equal(fw.badge.tone, "deny");
  assert.match(fw.detail, /INSIDE-AWS-DX/);
  assert.match(fw.detail, /not a SYN/);
  assert.equal(run.returnPath, "asymmetric: request DX, reply VPN");
});

test("lpm-wins: 10.10.20.0/24 over the VPN beats 10.10.0.0/16 over DX before any preference; FW-1 drops the reply", () => {
  const run = trace({...reply, specificOverVpn: true});
  assert.equal(run.outcome, "deny");
  const tr = step(run, "tgw-route");
  assert.match(fact(tr, "Route"), /10\.10\.20\.0\/24 → att-vpn \(propagated\)/);
  assert.match(fact(tr, "Why"), /Longest prefix first/);
  assert.equal(step(run, "fw").drop, true);
  assert.equal(run.returnPath, "asymmetric: request DX, reply VPN");
});

test("tunnel 1 down (with DX down) uses tunnel 2", () => {
  const run = trace({source: "srv1", destination: "app1", unavailableSpine: "dx:dxcon1+tunnel:vpn-tgw/1"});
  assert.equal(run.outcome, "deliver");
  assert.match(step(run, "handoff").badge.text, /^→ Tunnel 2/);
  assert.equal(layer(step(run, "handoff"), "outer-ip").dst, "192.0.2.20");
  assert.deepEqual(run.links.filter(([a, b]) => a === "fw1" && b === "vpn").map(([, , s]) => s), [{kind: "down", label: "Tunnel 1 down"}, {kind: "tunnel", label: "Tunnel 2 · 169.254.11.0/30"}]);
  assert.match(step(run, "vpn-in").detail, /Tunnel 1 .* is down/);
});

// ---- Route table faults, MTU and MSS, NACL ephemeral ports, DNS, overlapping CIDRs ----
const last = (run) => run.steps.at(-1);

test("no-prop: rt-vpc without propagations has no route to on-prem (R4)", () => {
  const run = trace({source: "app1", destination: "srv1", noPropagation: true});
  assert.deepEqual(ids(run), DX_OUT.slice(0, 6));
  assert.equal(run.outcome, "unreachable");
  assert.equal(last(run).id, "tgw-route");
  assert.equal(last(run).drop, true);
  assert.match(fact(last(run), "Flow log"), /tgw-id tgw-0c30a1b2c3d4e5f60 .*tgw-attachment-id tgw-attach-0e01a1b2c3d4e5f60 .*packets-lost-no-route/);
  assert.equal(fact(last(run), "Propagations into rt-vpc"), "none");
  assert.match(last(run).check.cmd, /get-transit-gateway-route-table-propagations/);
});

test("blackhole: a more specific static blackhole route drops the flow (R4)", () => {
  const run = trace({source: "app1", destination: "srv1", blackhole: true});
  assert.equal(run.outcome, "unreachable");
  assert.equal(last(run).id, "tgw-route");
  assert.match(fact(last(run), "Route"), /10\.10\.20\.0\/24 → blackhole/);
  assert.match(fact(last(run), "Flow log"), /packets-lost-blackhole/);
  assert.equal(last(run).badge.text, "✗ blackhole");
});

test("jumbo: 8600 bytes with DF leave App-1 (MTU 9001) and stop at TGW-1 (8500): ICMP back to App-1 (R5)", () => {
  const run = trace({source: "app1", destination: "srv1", traffic: "ping-df", size: 8600});
  assert.equal(run.protocol, "ICMP");
  assert.deepEqual(ids(run), DX_OUT.slice(0, 5));
  assert.equal(last(run).drop, true);
  assert.equal(fact(last(run), "ICMP"), "Fragmentation Needed, MTU 8500 to 10.20.1.10");
  assert.match(fact(last(run), "Flow log"), /packets-lost-mtu-exceeded/);
  assert.equal(run.outcome, "unreachable");
  assert.equal(layer(run.steps[0], "ip").length, "8600");
  const ra = run.steps[0].check;
  assert.doesNotMatch(ra.cmd, /network-insights/);
  assert.equal(ra.cmd, "ping -M do -s 8572 10.10.20.15");
  assert.match(ra.why, /Reachability Analyzer has no ICMP and no MTU check/);
  assert.match(last(run).check.cmd, /describe-transit-gateway-attachments/);
});

test("vpn-mtu: 1500 bytes with DF do not fit Tunnel1 (ip mtu 1400): FW-1 drops and answers ICMP (R7)", () => {
  const run = trace({source: "srv1", destination: "app1", traffic: "ping-df", size: 1500, unavailableSpine: "dx:dxcon1"});
  assert.deepEqual(ids(run), ["ingress", "fw", "handoff"]);
  assert.equal(step(run, "handoff").drop, true);
  assert.equal(step(run, "handoff").at, "fw1");
  assert.equal(fact(step(run, "handoff"), "ICMP"), "Fragmentation Needed, MTU 1400 to 10.10.20.15");
  assert.equal(fact(step(run, "handoff"), "IP MTU"), "1400 (AWS's sample configuration; 1446 is the maximum, R7)");
  assert.equal(step(run, "handoff").check.cmd, "show interfaces Tunnel1 | include MTU");
  assert.equal(run.outcome, "unreachable");
});

test("vpn-mss: the SYN's MSS is clamped to 1379 on Tunnel1 (≈ 4)", () => {
  const run = trace({source: "srv1", destination: "app1", unavailableSpine: "dx:dxcon1"});
  const h = step(run, "handoff");
  assert.equal(h.badge.text, "→ Tunnel 1 · MSS 1460 → 1379");
  assert.equal(layer(step(run, "fw"), "l4").MSS, "1460");
  assert.equal(layer(h, "l4").MSS, "1379");
  assert.ok(h.packet.find((l) => l.id === "l4").approx.includes("MSS"));
  assert.equal(run.outcome, "deliver");
});

test("nacl-ok and nacl-ephemeral: a strict outbound NACL lets the request in and drops the reply (R13)", () => {
  const ok = trace({source: "srv1", destination: "app1", strictNacl: true});
  assert.equal(ok.outcome, "deliver");
  assert.equal(fact(step(ok, "nacl-in"), "Rule"), "100");
  const run = trace({...reply, strictNacl: true});
  assert.deepEqual(ids(run), DX_OUT.slice(0, 3));
  assert.equal(fact(step(run, "sg-out"), "Rule"), "tracked connection (response to an allowed flow)");
  const n = step(run, "nacl-out");
  assert.equal(n.drop, true);
  assert.equal(fact(n, "Rule"), "*");
  assert.match(fact(n, "Flow log"), /^2 111122223333 eni-0d61a2b3c4d5e6f70 10\.20\.1\.10 10\.10\.20\.15 443 51000 6 .*REJECT OK/);
  assert.match(n.detail, /ephemeral/);
  assert.equal(run.outcome, "deny");
});

test("dns-public: the name resolves to the public address and the flow leaves through the Internet edge", () => {
  const run = trace({source: "user1", destination: "app-dns", dnsPublic: true});
  assert.match(fact(step(run, "ingress"), "DNS"), /203\.0\.113\.30/);
  assert.deepEqual(ids(run), ["ingress", "fw", "deliver"]);
  assert.equal(last(run).at, "fw1");
  assert.equal(run.outcome, "deliver");
  assert.equal(run.deliverText, "Left the hybrid scope via the Internet edge, not Direct Connect");
  assert.equal(layer(step(run, "fw"), "ip").src, "198.51.100.10");
  assert.equal(run.nodes.app.shape, "cloud");
});

test("dns-resolver: the Resolver inbound endpoint answers the private address, and the flow takes Direct Connect (R29)", () => {
  const run = trace({source: "user1", destination: "app-dns", resolverForward: true});
  assert.match(fact(step(run, "ingress"), "DNS"), /10\.20\.1\.10 .*10\.20\.1\.53/);
  assert.deepEqual(ids(run), DX_IN);
  assert.equal(run.outcome, "deliver");
  assert.equal(run.dns.ip, "10.20.1.10");
  assert.match(step(run, "ingress").detail, /crosses the same Direct Connect and TGW path.* not walked here \(≈\)/);
});

test("overlap: from App-1, 10.20.9.5 is inside VPC-App's local route; on-prem's /24 never wins (R2)", () => {
  const run = trace({source: "app1", destination: "lab1", dstPort: 22});
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "stop"]);
  assert.equal(last(run).at, "vpc-app");
  assert.equal(run.outcome, "unreachable");
  assert.match(fact(last(run), "Why"), /local route 10\.20\.0\.0\/16/);
  assert.match(last(run).detail, /R2/);
});

test("overlap-onprem: from App-Srv-1, Core-1's connected VLAN 209 beats the BGP route; AWS never sees it", () => {
  const run = trace({source: "srv1", destination: "ext", externalIp: "10.20.9.5", dstPort: 22});
  assert.deepEqual(ids(run), ["ingress", "deliver"]);
  assert.equal(run.outcome, "deliver");
  assert.match(fact(step(run, "ingress"), "Route"), /^C 10\.20\.9\.0\/24 is directly connected, Vlan209/);
  assert.match(step(run, "deliver").detail, /AWS never sees it/);
  assert.match(run.deliverText, /Lab-Host/);
});

// ---- The virtual private gateway design (VPC-Legacy) ----
test("legacy: App-Srv-1 → Legacy-1 over the private VIF 802 and VGW-Legacy", () => {
  const run = trace({source: "srv1", destination: "legacy1"});
  assert.deepEqual(ids(run), ["ingress", "fw", "handoff", "transit", "vgw-in", "vpc-route", "nacl-in", "sg-in", "deliver"]);
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "handoff").at, "ce1");
  assert.equal(layer(step(run, "handoff"), "dot1q").VLAN, "802");
  assert.match(fact(step(run, "handoff"), "Interface"), /Gi0\/0\/1\.802 · VLAN 802 · MTU 9001/);
  assert.match(fact(step(run, "transit"), "DXGW"), /DXGW-Legacy .*advertises the association's allowed prefixes \(10\.50\.0\.0\/16\)/);
  assert.equal(step(run, "vgw-in").at, "vgw1");
  assert.match(step(run, "vgw-in").check.cmd, /create-network-insights-path --source vgw-0b77a1b2c3d4e5f60 .*--destination i-0a51b2c3d4e5f6a71/);
  assert.equal(fact(step(run, "vpc-route"), "Route"), "10.50.0.0/16 local");
  assert.equal(run.nodes.vgw1.pipeline, true);
  assert.equal(run.nodes.tgw1.compact, true);
  assert.equal(run.nodes.vgw1.xyz[2], 0.1, "the lane the walk uses is in front");
});

test("legacy-pref: Legacy-1 → App-Srv-1: the VGW prefers Direct Connect BGP over VPN static (R1)", () => {
  const run = trace({source: "legacy1", destination: "srv1"});
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "vpc-route", "vgw-out", "transit", "edge-in", "fw", "core", "deliver"]);
  assert.equal(run.outcome, "deliver");
  assert.match(fact(step(run, "vpc-route"), "Route"), /10\.10\.0\.0\/16 → vgw1 \(propagated, Direct Connect BGP\)/);
  const v = step(run, "vgw-out");
  assert.equal(fact(v, "Candidates"), "10.10.0.0/16 Direct Connect BGP · 10.10.0.0/16 VPN static");
  assert.match(fact(v, "Route"), /via VIF 802/);
  assert.equal(v.badge.text, "DX BGP wins");
  assert.equal(layer(step(run, "transit"), "dot1q").VLAN, "802");
  assert.equal(fact(step(run, "fw"), "Zone pair"), "AWS-DX-INSIDE");
});

test("legacy-dx-down: with DX down the VGW uses the VPN's static route; FW-1 permits 443 from AWS-VPN", () => {
  const run = trace({source: "legacy1", destination: "srv1", unavailableSpine: "dx:dxcon1"});
  assert.deepEqual(ids(run), ["ingress", "sg-out", "nacl-out", "vpc-route", "vgw-out", "vpn-out", "transit", "edge-in", "fw", "core", "deliver"]);
  assert.equal(run.outcome, "deliver");
  assert.match(fact(step(run, "vgw-out"), "Route"), /via VPN-Legacy/);
  assert.equal(step(run, "vpn-out").at, "vpnl");
  assert.equal(layer(step(run, "vpn-out"), "outer-ip").src, "192.0.2.30");
  assert.match(step(run, "vpn-out").detail, /MSS clamping on the VGW side is not modelled \(≈\)/);
  assert.equal(fact(step(run, "vpn-out"), "ECMP"), undefined);
  assert.equal(step(run, "edge-in").at, "fw1");
  assert.match(fact(step(run, "edge-in"), "Tunnel"), /Tunnel3/);
  assert.equal(fact(step(run, "fw"), "Zone pair"), "AWS-VPN-INSIDE");
  assert.equal(fact(step(run, "fw"), "Session"), "created (AWS-VPN-INSIDE)");
});
