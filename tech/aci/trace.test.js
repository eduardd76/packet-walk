"use strict";
// Regression tests for the README "Try a few traces" table. Run with: node --test
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const TwinConfig = require("./config.js");
const AciLab = require("./model.js");

const cfg = TwinConfig.demo;
const index = TwinConfig.validate(cfg);
const trace = (flow) => AciLab.trace(cfg, index, {protocol: "TCP", ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const fact = (s, key) => s.facts.find(([k]) => k === key)?.[1];

test("sample-fabric.json matches the built-in demo", () => {
  const sample = JSON.parse(fs.readFileSync(path.join(__dirname, "sample-fabric.json"), "utf8"));
  assert.deepEqual(sample, cfg);
});

test("Web-01 → Orders-01 TCP/8443 is routed over the fabric with the Prod L3 VNID", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 8443});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, false);
  assert.equal(run.spine, "s201");
  assert.equal(fact(step(run, "encap"), "L3 VRF VNID"), 2600010);
  assert.equal(run.steps.at(-1).id, "deliver");
});

test("Web-01 → Orders-01 TCP/22 is dropped at the ingress leaf policy step", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 22});
  assert.equal(run.outcome, "deny");
  const last = run.steps.at(-1);
  assert.equal(last.id, "policy");
  assert.equal(last.at, "l101");
  assert.equal(fact(last, "Action"), "DENY");
  assert.equal(step(run, "encap"), undefined);
});

test("Web-01 → Web-02 TCP/8443 is bridged over the fabric with the BD-Web L2 VNID", () => {
  const run = trace({source: "web01", destination: "web02", dstPort: 8443});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "encap"), "L2 BD VNID"), 1600110);
  assert.equal(fact(step(run, "policy"), "Rule"), "Intra-EPG permit");
});

test("Reports-01 → Orders-01 TCP/5432 is permitted by Reports-to-Orders", () => {
  const run = trace({source: "rep01", destination: "api01", dstPort: 5432});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "policy"), "Rule"), "Reports-to-Orders");
});

test("Web-01 → Orders-01 TCP/8443 with Spine 201 unavailable uses Spine 202", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 8443, unavailableSpine: "s201"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "s202");
  assert.equal(step(run, "transit").at, "s202");
});

// Intra-leaf scenarios: the packet never leaves the leaf, so there is no encap, spine, or decap step.
const fabricSteps = (run) => run.steps.filter((s) => ["encap", "transit", "decap"].includes(s.id));

test("Web-01 → Web-03 TCP/8443 is bridged inside Leaf 101 with the intra-EPG permit", () => {
  const run = trace({source: "web01", destination: "web03", dstPort: 8443});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, true);
  assert.deepEqual(fabricSteps(run), []);
  assert.ok(run.steps.every((s) => s.at === "l101"));
  assert.equal(step(run, "lookup").label, "MAC lookup");
  assert.equal(fact(step(run, "policy"), "Rule"), "Intra-EPG permit");
});

test("Admin-01 → Web-01 TCP/22 is bridged inside Leaf 101 across EPGs by Admin-to-Web", () => {
  const run = trace({source: "adm01", destination: "web01", dstPort: 22});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, true);
  assert.deepEqual(fabricSteps(run), []);
  assert.equal(step(run, "lookup").label, "MAC lookup");
  assert.equal(fact(step(run, "policy"), "Policy classes"), "16388 → 16385");
  assert.equal(fact(step(run, "policy"), "Rule"), "Admin-to-Web");
});

test("Admin-01 → Web-01 TCP/8443 is dropped: same BD still needs a contract between EPGs", () => {
  const run = trace({source: "adm01", destination: "web01", dstPort: 8443});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
});

test("Web-02 → Orders-01 TCP/8443 is routed inside Leaf 102 between BDs", () => {
  const run = trace({source: "web02", destination: "api01", dstPort: 8443});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, true);
  assert.deepEqual(fabricSteps(run), []);
  assert.ok(run.steps.every((s) => s.at === "l102"));
  assert.equal(step(run, "lookup").label, "VRF lookup");
  assert.equal(fact(step(run, "policy"), "Rule"), "Web-to-Orders");
});

// Where policy is enforced between leaves: ingress when the destination is learned, egress when it is not.
test("A learned remote destination is enforced at ingress, and the iVXLAN header carries the source pcTag", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 8443});
  assert.equal(step(run, "policy").at, "l101");
  const encap = step(run, "encap");
  assert.equal(fact(encap, "Outer destination TEP"), "192.0.2.102");
  assert.equal(fact(encap, "Source pcTag (iVXLAN)"), 16385);
  assert.equal(fact(encap, "Policy applied"), "Yes, at Leaf 101");
  assert.equal(fact(step(run, "decap"), "Source pcTag"), 16385);
});

test("First packet to an unlearned destination goes via the spine proxy and is permitted at the egress leaf", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 8443, learned: false});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(run.steps.map((s) => s.id),
    ["ingress", "source-epg", "source-bd", "lookup", "encap", "transit", "decap", "egress-lookup", "policy", "destination-epg", "deliver"]);
  assert.equal(fact(step(run, "lookup"), "Destination pcTag"), "Unknown");
  assert.equal(fact(step(run, "encap"), "Outer destination TEP"), "Spine IPv4 proxy anycast TEP");
  assert.equal(fact(step(run, "encap"), "Policy applied"), "No, Leaf 102 decides");
  assert.equal(fact(step(run, "transit"), "New outer destination TEP"), "192.0.2.102");
  assert.equal(step(run, "policy").at, "l102");
});

test("Web-01 → Orders-01 TCP/22 to an unlearned destination crosses the fabric and is dropped on Leaf 102", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 22, learned: false});
  assert.equal(run.outcome, "deny");
  const last = run.steps.at(-1);
  assert.equal(last.id, "policy");
  assert.equal(last.at, "l102");
  assert.equal(fact(last, "Action"), "DENY");
  assert.ok(step(run, "transit"), "the packet used the fabric before the drop");
});

test("The spine proxy still works when Spine 201 is unavailable", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 8443, learned: false, unavailableSpine: "s201"});
  assert.equal(run.outcome, "deliver");
  assert.equal(step(run, "transit").at, "s202");
});

test("The learned toggle does not apply to a destination on the same leaf", () => {
  const run = trace({source: "web01", destination: "web03", dstPort: 8443, learned: false});
  assert.equal(run.learned, true);
  assert.equal(step(run, "policy").at, "l101");
  assert.equal(step(run, "transit"), undefined);
});

test("Routed traffic is delivered with the gateway MAC as source; bridged traffic keeps the sender's MAC", () => {
  assert.equal(fact(step(trace({source: "web01", destination: "api01", dstPort: 8443}), "deliver"), "Source MAC"), "BD gateway MAC");
  assert.equal(fact(step(trace({source: "web01", destination: "web02", dstPort: 8443}), "deliver"), "Source MAC"), "0200.0000.0010");
});

// ARP and flooding. BD-Web keeps the APIC defaults (hardware proxy, no ARP flooding); BD-Legacy floods both.
test("ARP with flooding off goes straight to the target's leaf and needs no contract", () => {
  const run = trace({source: "web01", destination: "web02", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "policy"), "Rule"), "Implicit ARP permit");
  assert.equal(fact(step(run, "encap"), "Outer destination TEP"), "192.0.2.102");
  assert.equal(fact(step(run, "encap"), "L2 BD VNID"), 1600110);
  assert.equal(fact(step(run, "deliver"), "Also received by"), "None");
  assert.equal(run.deliverText, "ARP request reached Web-02");
});

test("ARP between different EPGs in one BD is allowed without a contract", () => {
  const run = trace({source: "web01", destination: "adm01", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "policy"), "Action"), "PERMIT");
});

test("ARP with flooding on is replicated through the BD's GIPo and reaches every BD port", () => {
  const run = trace({source: "bil01", destination: "bil02", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.flooded, true);
  assert.equal(fact(step(run, "lookup"), "Local copies"), "Billing-03");
  assert.equal(fact(step(run, "encap"), "Outer destination TEP"), "225.0.0.64");
  assert.equal(step(run, "transit").label, "Replicate");
  assert.equal(fact(step(run, "transit"), "Replicated to"), "Leaf 102");
  assert.equal(step(run, "egress-lookup"), undefined, "a flooded broadcast needs no egress lookup");
});

test("ARP for an address on another subnet is answered by the ingress leaf's gateway", () => {
  const run = trace({source: "web01", destination: "api01", traffic: "arp"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.arpTarget, "198.51.100.1");
  assert.deepEqual(run.steps.map((s) => s.id), ["ingress", "source-epg", "source-bd", "deliver"]);
  assert.ok(run.steps.every((s) => s.at === "l101"));
  assert.equal(run.deliverText, "Gateway answered Web-01");
});

test("Unknown unicast in a flood-mode BD uses GIPo instead of the spine proxy, and the egress leaf applies policy", () => {
  const run = trace({source: "bil01", destination: "bil02", dstPort: 8443, learned: false});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "encap"), "Outer destination TEP"), "225.0.0.64");
  assert.equal(step(run, "transit").label, "Replicate");
  assert.equal(step(run, "policy").at, "l102");
});

test("Routed traffic never floods, even when the source BD floods unknown unicast", () => {
  const run = trace({source: "bil01", destination: "api01", dstPort: 8443, learned: false});
  assert.equal(run.flooded, false);
  assert.equal(fact(step(run, "encap"), "Outer destination TEP"), "Spine IPv4 proxy anycast TEP");
});

test("Validation rejects bad flooding settings", () => {
  const broken = (patch) => {
    const copy = structuredClone(cfg);
    Object.assign(copy.bds[0], patch);
    return () => TwinConfig.validate(copy);
  };
  assert.throws(broken({unknownUnicast: "drop"}), /unknownUnicast/);
  assert.throws(broken({arpFlooding: "yes"}), /arpFlooding/);
  assert.throws(broken({gipo: "10.0.0.1"}), /multicast/);
  assert.throws(broken({gipo: "225.0.0.64"}), /Duplicate BD GIPo/);
});

test("The gateway ARP reply node is labelled as the reply, not as the unreached destination", () => {
  const run = trace({source: "web01", destination: "api01", traffic: "arp"});
  assert.equal(run.host, "Web-01 · ARP reply");
  assert.deepEqual(run.links.find(([id]) => id === "app"), ["app", "l101"]);
});

// L3Out: routes decide where a packet goes; external EPG subnets decide its class by longest prefix.
const ext = (flow) => AciLab.trace(cfg, index, {protocol: "TCP", dstPort: 443, ...flow});
// The sample's L3Out peer is the perimeter firewall FW-Edge. ACI-only lessons (classification, egress enforcement)
// run on a copy without it, so the firewall does not decide first.
const noFw = structuredClone(cfg); noFw.firewalls = noFw.firewalls.filter((f) => f.id !== "fw-edge");
const extAci = (flow) => AciLab.trace(noFw, TwinConfig.validate(noFw), {protocol: "TCP", dstPort: 443, ...flow});

test("Outbound to the internet routes via the border leaf; 0.0.0.0/0 classifies with pcTag 15; policy runs on the compute leaf", () => {
  const run = ext({source: "web01", destination: "ext", externalIp: "198.19.99.10"});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(step(run, "lookup"), "Matched route"), "0.0.0.0/0");
  assert.equal(fact(step(run, "classify"), "External EPG"), "Internet");
  assert.equal(fact(step(run, "classify"), "Class pcTag"), 15);
  assert.equal(step(run, "policy").at, "l101");
  assert.equal(fact(step(run, "encap"), "Outer destination TEP"), "192.0.2.103");
  assert.equal(step(run, "egress-lookup").at, "l103", "the border (service) leaf routes it to the L3Out peer");
  assert.equal(run.steps.at(-1).at, "fw-edge", "the L3Out peer is the perimeter firewall");
  assert.equal(run.deliverText, "Sent to 198.19.99.10 via FW-Edge");
});

test("Outbound on a port the contract does not allow is dropped on the compute leaf before the fabric", () => {
  const run = ext({source: "web01", destination: "ext", externalIp: "198.19.99.10", dstPort: 80});
  assert.equal(run.outcome, "deny");
  assert.equal(step(run, "policy").at, "l101");
  assert.equal(step(run, "encap"), undefined);
});

test("Longest prefix wins: the partner /24 beats 0.0.0.0/0, and the partner is permitted into Web", () => {
  const run = ext({source: "ext", destination: "web01", externalIp: "198.19.20.15"});
  assert.equal(run.outcome, "deliver");
  const classify = step(run, "source-epg");
  assert.equal(classify.at, "l103", "the border leaf classifies the outside source");
  assert.equal(fact(classify, "Matched subnet"), "198.19.20.0/24");
  assert.equal(fact(classify, "Class pcTag"), 16391);
  assert.equal(fact(classify, "Shorter matches"), "0.0.0.0/0 (Internet)");
  assert.equal(step(run, "policy").at, "l101", "policy runs on the compute leaf, not the border leaf");
  assert.equal(fact(step(run, "encap"), "Policy applied"), "No, Leaf 101 decides");
});

test("The same host and port from an internet address is dropped on the compute leaf after crossing the fabric", () => {
  const run = extAci({source: "ext", destination: "web01", externalIp: "198.19.99.10"});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
  assert.equal(run.steps.at(-1).at, "l101");
  assert.ok(step(run, "transit"));
});

test("A host on the border leaf reaches the L3Out without using the fabric", () => {
  // The sample keeps hosts off the service leaf; this lesson runs on a copy with Web-02 there.
  const c = structuredClone(cfg); c.endpoints.find((e) => e.id === "web02").leaf = "l103";
  const run = AciLab.trace(c, TwinConfig.validate(c), {protocol: "TCP", dstPort: 443, source: "web02", destination: "ext", externalIp: "198.19.99.10"});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.local, true);
  assert.ok(!run.steps.some((s) => s.id === "transit"), "no fabric crossing");
  assert.ok(run.steps.every((s) => s.at === "l103" || s.at === "fw-edge"));
});

test("Without a covering route the packet is dropped, even though an external EPG would classify it", () => {
  const noDefault = structuredClone(cfg);
  noDefault.l3outs[0].routes = ["198.19.20.0/24"];
  const run = AciLab.trace(noDefault, TwinConfig.validate(noDefault),
    {source: "web01", destination: "ext", externalIp: "198.19.99.10", protocol: "TCP", dstPort: 443});
  assert.equal(run.outcome, "unreachable");
  assert.equal(run.stopText, "No route to 198.19.99.10");
});

test("An outside address that matches no external EPG subnet is unclassified and dropped", () => {
  const noAny = structuredClone(cfg);
  noAny.externalEpgs = noAny.externalEpgs.filter((e) => e.id !== "internet");
  noAny.contracts = noAny.contracts.filter((c) => c.provider !== "internet");
  const run = AciLab.trace(noAny, TwinConfig.validate(noAny),
    {source: "web01", destination: "ext", externalIp: "198.19.99.10", protocol: "TCP", dstPort: 443});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "classify"), "External EPG"), "Unclassified");
});

test("Validation rejects bad L3Out and external EPG settings", () => {
  const broken = (mutate) => () => { const copy = structuredClone(cfg); mutate(copy); TwinConfig.validate(copy); };
  assert.throws(broken((c) => { c.l3outs[0].peer = "10.0.0.1"; }), /peer address in the same subnet/);
  assert.throws(broken((c) => { c.l3outs[0].routes = ["198.19.20.5/24"]; }), /network\/length prefixes/);
  assert.throws(broken((c) => { c.externalEpgs[1].subnets = ["0.0.0.0/0"]; }), /Duplicate external EPG subnet/);
  assert.throws(broken((c) => { c.externalEpgs[0].pcTag = 16385; }), /Duplicate pcTag in a VRF/);
  assert.throws(broken((c) => { c.contracts[0].provider = "nope"; }), /Invalid consumer\/provider/);
});


// ---- CCIE review fixes (A: wrong or misleading, B: precision) ----
test("A1: inbound 0.0.0.0/0 is classified with the VRF pcTag; outbound 0.0.0.0/0 with pcTag 15", () => {
  const inbound = extAci({source: "ext", destination: "web01", externalIp: "198.19.99.10"});
  assert.equal(fact(step(inbound, "source-epg"), "Class pcTag"), 49153);
  assert.equal(fact(step(inbound, "policy"), "Policy classes"), "49153 → 16385");
  const outbound = ext({source: "web01", destination: "ext", externalIp: "198.19.99.10"});
  assert.equal(fact(step(outbound, "classify"), "Class pcTag"), 15);
});

test("A2: the egress leaf's learning only helps the reply direction", () => {
  const decap = step(trace({source: "web01", destination: "api01", dstPort: 8443, learned: false}), "decap");
  assert.match(decap.detail, /Replies from Orders-01 can now go straight to Leaf 101/);
  assert.match(decap.detail, /Leaf 101 itself still sends Web-01 → Orders-01 through the proxy/);
  assert.doesNotMatch(decap.detail, /no longer needs the proxy/);
});

test("A3: L3Out policy text no longer claims 'never on the border leaf'", () => {
  const c = structuredClone(cfg); c.endpoints.find((e) => e.id === "web02").leaf = "l103"; // a host on the border leaf
  const run = AciLab.trace(c, TwinConfig.validate(c), {protocol: "TCP", dstPort: 443, source: "web02", destination: "ext", externalIp: "198.19.99.10"});
  assert.equal(fact(step(run, "policy"), "Enforced on"), "Leaf 103");
  assert.match(step(run, "policy").detail, /unless the endpoint is on the border leaf itself/);
});

test("A4: intra-EPG isolation blocks ARP between members", () => {
  const isolated = structuredClone(cfg);
  isolated.epgs.find((e) => e.id === "web").isolated = true;
  const run = AciLab.trace(isolated, TwinConfig.validate(isolated), {source: "web01", destination: "web02", traffic: "arp"});
  assert.equal(run.outcome, "deny");
  assert.equal(fact(step(run, "policy"), "Rule"), "Intra-EPG isolation");
});

test("A5: gateway ARP says whether the BD also floods it", () => {
  const off = step(trace({source: "web01", destination: "api01", traffic: "arp"}), "deliver");
  assert.equal(fact(off, "Also flooded"), "No");
  const on = step(trace({source: "bil01", destination: "api01", traffic: "arp"}), "deliver");
  assert.match(fact(on, "Also flooded"), /^Yes, in BD-Legacy/);
});

test("A6: a VLAN-tagged L3Out interface is called a routed sub-interface", () => {
  const run = ext({source: "ext", destination: "web01", externalIp: "198.19.20.15"});
  assert.match(step(run, "from-firewall").detail, /routed sub-interface \(encap vlan-2048\)/);
});

test("A7: the inbound spine-proxy step shows the rewritten outer destination", () => {
  const run = ext({source: "ext", destination: "web01", externalIp: "198.19.20.15", learned: false});
  assert.equal(fact(step(run, "transit"), "New outer destination TEP"), "192.0.2.101");
});

test("B1: decap explains the policy-applied flag", () => {
  assert.match(step(trace({source: "web01", destination: "api01", dstPort: 8443}), "decap").detail, /does not check contracts again/);
  assert.match(step(trace({source: "web01", destination: "api01", dstPort: 8443, learned: false}), "decap").detail, /has not been applied yet/);
});

test("B3: bridged traffic uses the MAC proxy TEP, routed traffic the IPv4 proxy TEP", () => {
  assert.equal(fact(step(trace({source: "web01", destination: "web02", dstPort: 8443, learned: false}), "encap"), "Outer destination TEP"), "Spine MAC proxy anycast TEP");
  assert.equal(fact(step(trace({source: "web01", destination: "api01", dstPort: 8443, learned: false}), "encap"), "Outer destination TEP"), "Spine IPv4 proxy anycast TEP");
});

test("B4: a local trace looks the destination up once", () => {
  const run = trace({source: "web01", destination: "web03", dstPort: 8443});
  assert.equal(run.steps.filter((s) => s.id.includes("lookup")).length, 1);
});

test("B5: the egress leaf learns the MAC when bridged and the IP when routed", () => {
  assert.equal(fact(step(trace({source: "web01", destination: "web02", dstPort: 8443}), "decap"), "Learns"), "MAC 0200.0000.0010 → Leaf 101");
  assert.equal(fact(step(trace({source: "web01", destination: "api01", dstPort: 8443}), "decap"), "Learns"), "IP 198.51.100.10 → Leaf 101");
});

test("B7: flooded ARP shows the BD flood class and the any → any implarp rule", () => {
  const policy = step(trace({source: "bil01", destination: "bil02", traffic: "arp"}), "policy");
  assert.equal(fact(policy, "Policy classes"), "16389 → BD-Legacy flood class");
  assert.equal(fact(policy, "Zoning rule"), "implarp · any → any · permit");
});

test("B8: validation requires ARP flooding when unknown unicast floods", () => {
  const copy = structuredClone(cfg);
  copy.bds.find((b) => b.id === "legacy").arpFlooding = false;
  assert.throws(() => TwinConfig.validate(copy), /APIC turns ARP flooding on/);
});

test("Every policy step names the zoning rule that decided it (proof of the drop)", () => {
  const deny = step(trace({source: "web01", destination: "api01", dstPort: 22}), "policy");
  assert.equal(fact(deny, "Zoning rule"), "implicit deny (16385 → 16386 · TCP 51000 → 22)");
  const permit = step(trace({source: "web01", destination: "api01", dstPort: 8443}), "policy");
  assert.equal(fact(permit, "Zoning rule"), "16385 → 16386 · TCP dport 8443 · permit");
});


// ---- C1: contract direction, replies, vzAny, preferred group, enforcement ----
const reply = (flow) => AciLab.trace(cfg, index, {protocol: "TCP", ...flow});
const policyOf = (run) => step(run, "policy");

test("A reply from the provider is permitted by the return rule on the source port", () => {
  const run = reply({source: "api01", destination: "web01", srcPort: 8443, dstPort: 51000});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(policyOf(run), "Zoning rule"), "16386 → 16385 · TCP sport 8443 · permit");
  assert.equal(fact(policyOf(run), "Rule"), "Web-to-Orders (reply direction)");
});

test("A provider cannot open a session to its consumer", () => {
  const run = reply({source: "api01", destination: "web01", srcPort: 51000, dstPort: 8443});
  assert.equal(run.outcome, "deny");
  assert.match(policyOf(run).detail, /A provider cannot start a session toward its consumer/);
});

test("Without reverse filter ports the reply is dropped, but the provider may send to the filter port", () => {
  const dropped = reply({source: "api01", destination: "rep01", srcPort: 5432, dstPort: 51000});
  assert.equal(dropped.outcome, "deny");
  assert.match(policyOf(dropped).detail, /reverse filter ports are off/);
  const odd = reply({source: "api01", destination: "rep01", srcPort: 51000, dstPort: 5432});
  assert.equal(odd.outcome, "deliver", "the return rule matches dport 5432 when reverse ports are off");
});

test("A contract applied in one direction only installs no return rule", () => {
  const oneWay = structuredClone(cfg);
  oneWay.contracts.find((c) => c.id === "web-orders").applyBothDirections = false;
  const run = AciLab.trace(oneWay, TwinConfig.validate(oneWay), {source: "api01", destination: "web01", protocol: "TCP", srcPort: 8443, dstPort: 51000});
  assert.equal(run.outcome, "deny");
});

test("vzAny as consumer covers every EPG in the VRF, including external EPGs", () => {
  const run = reply({source: "bil01", destination: "api01", dstPort: 9100});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(policyOf(run), "Zoning rule"), "any (vzAny) → 16386 · TCP dport 9100 · permit");
  const outside = AciLab.trace(noFw, TwinConfig.validate(noFw), {protocol: "TCP", source: "ext", destination: "api01", externalIp: "198.19.99.10", dstPort: 9100});
  assert.equal(outside.outcome, "deliver");
});

test("Preferred-group members talk freely; a member still needs a contract toward a non-member", () => {
  assert.equal(reply({source: "adm01", destination: "bil01", dstPort: 8443}).outcome, "deliver");
  const out = reply({source: "adm01", destination: "api01", dstPort: 8443});
  assert.equal(out.outcome, "deny");
  assert.match(policyOf(out).detail, /Preferred-group members reach non-members only through a contract/);
});

test("An unenforced VRF permits everything without contracts", () => {
  const open = structuredClone(cfg);
  open.vrfs[0].enforced = false;
  const run = AciLab.trace(open, TwinConfig.validate(open), {source: "web01", destination: "api01", protocol: "TCP", dstPort: 22});
  assert.equal(run.outcome, "deliver");
  assert.equal(fact(policyOf(run), "Rule"), "VRF unenforced");
});

test("Validation: preferred-group members need the VRF setting; 'any' is allowed as a contract side", () => {
  const copy = structuredClone(cfg);
  copy.vrfs[0].preferredGroup = false;
  assert.throws(() => TwinConfig.validate(copy), /enable preferredGroup on its VRF/);
  const both = structuredClone(cfg);
  both.contracts.find((c) => c.id === "any-metrics").provider = "any";
  assert.throws(() => TwinConfig.validate(both), /Invalid consumer\/provider/);
});

test("the topology is no longer fixed: a third leaf and a third spine validate and trace", () => {
  const cfg = structuredClone(TwinConfig.demo);
  cfg.leaves.push({id: "leaf104", name: "Leaf 104", tep: "192.0.2.104"});
  cfg.spines.push({id: "spine203", name: "Spine 203"});
  cfg.links.push(["leaf104", "s201"], ["leaf104", "spine203"], ["l101", "spine203"]);
  cfg.endpoints.push({id: "web04", name: "Web-04", epg: "web", leaf: "leaf104", ip: "198.51.100.13", mac: "0200.0000.0013", port: "Eth1/13", vlan: 110});
  const index = TwinConfig.validate(cfg);
  const run = AciLab.trace(cfg, index, {source: "web01", destination: "web04", protocol: "TCP", dstPort: 8443});
  assert.equal(run.outcome, "deliver");
  assert.equal(run.spine, "s201", "the first spine both leaves reach");
  assert.equal(step(run, "deliver").at, "leaf104");
  assert.ok(run.nodes.leaf104.xyz[0] > run.nodes.l102.xyz[0], "leaves are laid out left to right");
  const viaNew = AciLab.trace(cfg, index, {source: "web01", destination: "web04", protocol: "TCP", dstPort: 8443, unavailableSpine: "s201"});
  assert.equal(viaNew.spine, "spine203");
});

test("validation still rejects a link to an unknown switch", () => {
  const cfg = structuredClone(TwinConfig.demo);
  cfg.links.push(["l101", "nope"]);
  assert.throws(() => TwinConfig.validate(cfg), /leaf ID followed by a spine ID/);
});

// ---- Packet x-ray ----
const Xray = require("../../core/xray.js");
const TwinPacks = require("./packs.js");
const preset = (id) => { const p = TwinPacks.packs.flatMap((k) => k.presets).find((x) => x.id === id); return AciLab.trace(cfg, index, TwinPacks.resolveFlow(p, cfg)); };
const layers = (stack) => stack.map((l) => l.id);
const layer = (stack, id) => stack.find((l) => l.id === id);
const field = (stack, id, key) => layer(stack, id)?.fields.find(([k]) => k === key)?.[1];

test("x-ray: iVXLAN carries the VRF VNID, the source pcTag and the policy-applied bit", () => {
  const run = preset("permit");
  assert.deepEqual(layers(run.packet), ["eth", "dot1q", "ip", "l4"]);
  assert.equal(field(run.packet, "dot1q", "VLAN"), "110");
  const removed = Xray.diff(step(run, "ingress").packet, step(run, "source-epg").packet).find((r) => r.id === "dot1q");
  assert.equal(removed.state, "removed", "the access tag is consumed by classification");
  const encap = step(run, "encap").packet;
  assert.deepEqual(layers(encap).slice(0, 3), ["outer-ip", "outer-udp", "ivxlan"]);
  assert.equal(field(encap, "ivxlan", "VNID"), String(cfg.vrfs[0].vnid));
  assert.equal(field(encap, "ivxlan", "sclass"), String(cfg.epgs.find((e) => e.id === "web").pcTag));
  assert.equal(field(encap, "ivxlan", "SP"), "1");
  assert.equal(field(encap, "outer-udp", "dst port"), "48879");
  assert.equal(field(encap, "outer-ip", "dst"), "192.0.2.102");
});

test("x-ray: a first packet goes to the spine proxy, which rewrites the outer destination", () => {
  const run = preset("proxy");
  const encap = layer(step(run, "encap").packet, "outer-ip");
  assert.equal(field([encap], "outer-ip", "dst"), "spine IPv4-proxy TEP", "routed misses use the IPv4 proxy anycast TEP");
  assert.ok(encap.desc.includes("dst"));
  assert.equal(field(step(run, "transit").packet, "outer-ip", "dst"), "192.0.2.102");
  assert.equal(field(step(run, "encap").packet, "ivxlan", "SP"), "0", "policy not applied yet");
});

test("x-ray: a denied packet never gets outer headers", () => {
  const run = preset("deny");
  assert.equal(run.steps.at(-1).id, "policy");
  assert.deepEqual(layers(run.steps.at(-1).packet), ["eth", "ip", "l4"]);
});

test("x-ray: a routed packet is delivered from the BD gateway MAC with the egress tag", () => {
  const run = preset("permit");
  const out = step(run, "deliver").packet;
  assert.equal(field(out, "eth", "src"), "destination BD gateway MAC");
  assert.ok(layer(out, "eth").desc.includes("src"));
  assert.equal(field(out, "eth", "dst"), cfg.endpoints.find((e) => e.id === "api01").mac);
  assert.equal(field(out, "dot1q", "VLAN"), String(cfg.endpoints.find((e) => e.id === "api01").vlan));
});

test("x-ray: routed traffic inside iVXLAN carries fabric-internal router MACs, which the egress leaf ignores", () => {
  const encap = step(preset("permit"), "encap").packet;
  assert.equal(field(encap, "eth", "src"), "fabric-internal router MAC");
  assert.match(field(encap, "eth", "dst"), /^fabric-internal router MAC \(egress routes on IP \+ VNID\)$/);
});

test("x-ray: the gateway ARP reply gives the BD gateway MAC as the sender", () => {
  const run = preset("arp-gateway");
  assert.match(field(run.steps.at(-1).packet, "arp", "sender"), /is at BD gateway MAC$/);
});

// ---- Network-centric zones: FW-Int is the gateway of L2-only BDs (hairpin through the firewall) ----
const Core = require("../../core/registry.js");
const zt = (flow, c = cfg) => AciLab.trace(c, TwinConfig.validate(c), {protocol: "TCP", dstPort: 443, ...flow});
const ids = (run) => run.steps.map((s) => s.id);
const zoneVnid = (id) => String(cfg.bds.find((b) => b.id === id).vnid);
const allValues = (run) => run.steps.flatMap((s) => s.packet.flatMap((l) => l.fields.map(([, v]) => v)));

test("zones: ZoneA-01 → ZoneB-01 hairpins through FW-Int with a bridged leg in each BD", () => {
  const run = zt({source: "za1", destination: "zb1"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run), ["ingress", "source-epg", "source-bd", "lookup", "policy", "encap", "transit", "decap", "egress-lookup", "to-firewall",
    "firewall", "ingress-2", "lookup-2", "policy-2", "encap-2", "transit-2", "decap-2", "egress-lookup-2", "destination-epg", "deliver"]);
  const encap = step(run, "encap").packet, encap2 = step(run, "encap-2").packet;
  assert.equal(field(encap, "ivxlan", "VNID"), zoneVnid("zone-a"));
  assert.equal(field(encap, "ivxlan", "sclass"), "16401");
  assert.equal(field(encap2, "ivxlan", "VNID"), zoneVnid("zone-b"));
  assert.equal(field(encap2, "ivxlan", "sclass"), "16402");
  const fwStep = step(run, "firewall").packet;
  assert.equal(field(fwStep, "eth", "src"), "0050.56aa.0001");
  assert.equal(field(fwStep, "eth", "dst"), "0200.0000.0b11");
  assert.equal(field(fwStep, "dot1q", "VLAN"), "302");
  assert.equal(field(step(run, "to-firewall").packet, "dot1q", "VLAN"), "301");
  assert.equal(field(run.packet, "eth", "dst"), "0050.56aa.0001", "the host sends to its gateway: the firewall's MAC");
  const values = allValues(run);
  assert.ok(!values.some((v) => /router MAC|gateway MAC/.test(v)), "bridged legs never show router or BD gateway MACs");
  assert.ok(!values.includes("2600020"), "the VRF VNID is not the data-plane VNID on bridged legs");
  assert.equal(step(run, "transit-2").via, run.steps.find((s) => s.id === "transit-2").at);
});

test("zones: FW-Int drops TCP/22 and the run says so on the firewall step", () => {
  const run = zt({source: "za1", destination: "zb1", dstPort: 22});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "firewall");
  assert.equal(run.steps.at(-1).drop, true);
  assert.equal(Core.dropIndex(run), run.steps.length - 1);
});

test("zones: with the destination on the firewall leaf the second leg stays local", () => {
  const c = structuredClone(cfg); c.endpoints.find((e) => e.id === "zb2").leaf = "l103";
  const run = AciLab.trace(c, TwinConfig.validate(c), {protocol: "TCP", dstPort: 443, source: "za1", destination: "zb2"});
  assert.equal(run.outcome, "deliver");
  assert.ok(!ids(run).includes("encap-2") && !ids(run).includes("transit-2"));
});

test("zones: with the firewall on the service leaf the hairpin crosses three leaves", () => {
  const run = zt({source: "za1", destination: "zb2"});
  assert.equal(run.outcome, "deliver");
  assert.ok(ids(run).includes("transit") && ids(run).includes("transit-2"));
  assert.deepEqual([step(run, "to-firewall").at, step(run, "ingress-2").at, step(run, "ingress").at, step(run, "deliver").at], ["l103", "l103", "l101", "l102"]);
});

test("zones: hosts in the same subnet never reach the firewall", () => {
  const run = zt({source: "za1", destination: "za2"});
  assert.equal(run.outcome, "deliver");
  assert.ok(!ids(run).includes("firewall"));
});

test("zones: a reply is allowed by the session; without a session it is dropped", () => {
  const ok = zt({source: "zb1", destination: "za1", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(ok.outcome, "deliver");
  assert.match(fact(step(ok, "firewall"), "Decision"), /session/i);
  const none = zt({source: "zb1", destination: "za1", srcPort: 22, dstPort: 51000, reply: true});
  assert.equal(none.outcome, "deny");
  assert.equal(none.steps.at(-1).id, "firewall");
});

test("zones: other networks and ARP for the firewall gateway are not modelled", () => {
  const out = zt({source: "za1", destination: "web01"});
  assert.equal(out.outcome, "unsupported");
  assert.match(out.stopText, /firewall's routes/);
  const arp = zt({source: "za1", destination: "zb1", traffic: "arp"});
  assert.equal(arp.outcome, "unsupported");
  assert.match(arp.stopText, /ARP for the firewall gateway/);
});

test("zones: a mapped firewall MAC follows into the trace", () => {
  const c = JSON.parse(JSON.stringify(cfg));
  c.firewalls[0].mac = "0050.56bb.0009";
  assert.equal(field(step(zt({source: "za1", destination: "zb1"}, c), "firewall").packet, "eth", "src"), "0050.56bb.0009");
});

// ---- Perimeter firewall: FW-Edge is the L3Out peer (inside), with interface PAT toward the internet ----
const perim = (flow) => AciLab.trace(cfg, index, {protocol: "TCP", dstPort: 443, ...flow});

test("perimeter: outbound to the internet passes the contract, then FW-Edge, with PAT", () => {
  const run = perim({source: "web01", destination: "ext", externalIp: "198.19.99.10"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run).slice(-4), ["egress-lookup", "to-firewall", "firewall", "deliver"]);
  assert.equal(field(step(run, "egress-lookup").packet, "eth", "dst"), "0050.56aa.0002", "the next hop is FW-Edge's MAC");
  const fwPkt = step(run, "firewall").packet;
  assert.equal(field(fwPkt, "ip", "src"), "198.19.200.2", "interface PAT on the outside interface");
  assert.notEqual(field(fwPkt, "l4", "ports"), "51000 → 443");
  assert.match(fact(step(run, "firewall"), "NAT"), /198\.19\.200\.2/);
});

test("perimeter: the contract drops before the firewall is reached", () => {
  const run = perim({source: "web01", destination: "ext", externalIp: "198.19.99.10", dstPort: 22});
  assert.equal(run.outcome, "deny");
  assert.ok(!ids(run).includes("firewall"));
});

test("perimeter: ACI permits, FW-Edge drops", () => {
  const run = perim({source: "web01", destination: "ext", externalIp: "198.19.66.10"});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "firewall");
  assert.equal(run.steps.at(-1).drop, true);
});

test("perimeter: inbound from the partner meets FW-Edge first, then the border leaf, without NAT", () => {
  const run = perim({source: "ext", destination: "web01", externalIp: "198.19.20.15"});
  assert.equal(run.outcome, "deliver");
  assert.deepEqual(ids(run).slice(0, 3), ["ingress", "firewall", "from-firewall"]);
  assert.equal(step(run, "ingress").at, "fw-edge");
  assert.equal(field(step(run, "firewall").packet, "ip", "src"), "198.19.20.15");
});

test("perimeter: FW-Edge permits the partner, the ACI contract on the compute leaf drops", () => {
  const run = perim({source: "ext", destination: "api01", externalIp: "198.19.20.15", dstPort: 8443});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "policy");
  assert.ok(ids(run).includes("firewall"));
});

test("perimeter: inbound from the internet range is dropped by FW-Edge (no rule, no NAT)", () => {
  const run = perim({source: "ext", destination: "web01", externalIp: "198.19.99.10"});
  assert.equal(run.outcome, "deny");
  assert.equal(run.steps.at(-1).id, "firewall");
});

// ---- CCIE DC/Security review of the firewall implementation ----
test("fw review: commands describe what each leaf can really show", () => {
  const run = zt({source: "za1", destination: "zb1"});
  assert.equal(step(run, "to-firewall").check.cmd, "show vlan extended", "the trunk view lists internal VLANs, not the encaps");
  assert.match(step(run, "lookup").check.why, /remote entry .*tunnel/i);
  assert.ok(!/Eth1\/30, VLAN 301/.test(step(run, "lookup").check.why), "Leaf 101 cannot see the remote port");
  assert.match(step(run, "source-epg").check.cmd, /^show system internal epm endpoint mac /);
  assert.match(step(run, "decap-2").check.why, /two rows, one per BD/i);
  assert.equal(fact(step(run, "encap"), "Policy applied"), "Yes, at Leaf 101 (VRF permit)");
});

test("fw review: an unenforced VRF is an implicit any → any permit, in the facts and the command", () => {
  const run = zt({source: "za1", destination: "za2"});
  assert.equal(fact(step(run, "policy"), "Zoning rule"), "any → any implicit permit (VRF unenforced)");
  assert.match(step(run, "policy").check.why, /unenforced/);
});

// ---- CCIE Security review of the firewall implementation ----
test("fw sec: the reply to a PAT'd connection arrives at the PAT address and is un-translated", () => {
  const run = perim({source: "ext", destination: "web01", externalIp: "198.19.99.10", srcPort: 443, dstPort: 51000, reply: true});
  assert.equal(run.outcome, "deliver");
  assert.equal(field(run.packet, "ip", "dst"), "198.19.200.2");
  assert.equal(field(step(run, "firewall").packet, "ip", "dst"), "198.51.100.10");
  assert.match(fact(step(run, "firewall"), "NAT"), /un-PAT/);
  assert.ok(!/Only the partner range/.test(step(run, "ingress").detail));
});

test("fw sec: reply steps are verified with the session table or the drop counters, not packet-tracer", () => {
  assert.match(step(zt({source: "zb1", destination: "za1", srcPort: 443, dstPort: 51000, reply: true}), "firewall").check.cmd, /^show conn/);
  assert.match(step(zt({source: "zb1", destination: "za1", srcPort: 22, dstPort: 51000, reply: true}), "firewall").check.cmd, /^show asp drop/);
});

test("fw sec: a firewall drop at the edge says the packet never reaches the fabric", () => {
  const run = perim({source: "ext", destination: "web01", externalIp: "198.19.99.10"});
  assert.match(step(run, "firewall").detail, /never reaches the fabric/);
});

// ---- Scene hints for the firewall walks: legs, verdict badges, a firewall clear of every leaf ----
test("scene: the hairpin is leg 1 up to the firewall and leg 2 after it, with the verdict as a badge", () => {
  const run = preset("fw-hairpin");
  const at = run.steps.findIndex((s) => s.id === "ingress-2");
  assert.ok(run.steps.slice(0, at).every((s) => s.leg === 1) && run.steps.slice(at).every((s) => s.leg === 2));
  assert.equal(run.legs.length, 2);
  assert.deepEqual(step(run, "firewall").badge, {text: "✓ seq 10 a-to-b-https", tone: "permit"});
  assert.equal(step(preset("fw-drop"), "firewall").badge.tone, "deny");
  assert.match(step(preset("fw-no-session"), "firewall").badge.text, /no session/);
});
test("scene: outbound through FW-Edge shows the PAT rewrite on its deliver step; inbound legs start outside", () => {
  const out = preset("edge-out"), inb = preset("edge-partner-in");
  assert.match(step(out, "deliver").badge.text, /^PAT → 198\.19\.200\.2:/);
  assert.equal(step(out, "deliver").leg, 2);
  assert.match(inb.legs[0].label, /^Outside/);
  assert.equal(step(inb, "from-firewall").leg, 2);
  assert.equal(inb.nodes.web.shape, "cloud");
});
test("scene: a firewall chassis never overlaps a leaf, also on a fabric with more leaves", () => {
  const wide = structuredClone(cfg);
  for (const id of ["l104", "l105"]) wide.leaves.push({...wide.leaves[0], id, name: "Leaf " + id.slice(1), tep: "10.0.72." + id.slice(1)});
  for (const l of ["l104", "l105"]) for (const s of wide.spines) wide.links.push([l, s.id]);
  for (const [c, ix] of [[cfg, index], [wide, TwinConfig.validate(wide)]]) {
    for (const id of ["fw-hairpin", "edge-out"]) {
      const p = TwinPacks.packs.flatMap((k) => k.presets).find((x) => x.id === id);
      const run = AciLab.trace(c, ix, TwinPacks.resolveFlow(p, c));
      const fw = Object.values(run.nodes).find((n) => n.type === "Firewall");
      assert.equal(fw.size, "slim");
      for (const leaf of Object.values(run.nodes).filter((n) => n.type === "Leaf" && !n.compact))
        assert.ok(Math.abs(fw.xyz[0] - leaf.xyz[0]) > 2.62 + 1.73, id + ": " + fw.label + " clear of " + leaf.label);
    }
  }
});

test("inbound: the partner's L3Out is the one its external EPG belongs to, not the VRF's first", () => {
  const c = structuredClone(cfg);
  c.l3outs.unshift({id: "wan2", name: "L3Out-B2B", vrf: "prod", leaf: "l101", port: "Eth1/47", vlan: 2047, ip: "198.19.254.1/30",
    peer: "198.19.254.2", protocol: "BGP", routes: ["10.99.0.0/16"]});
  const run = AciLab.trace(c, TwinConfig.validate(c), {source: "ext", externalIp: "198.19.20.15", destination: "web01", protocol: "TCP", dstPort: 443});
  assert.ok(step(run, "firewall"), "enters through FW-Edge, the peer of L3Out-WAN");
  assert.equal(step(run, "from-firewall").at, c.l3outs.find((o) => o.id === "wan").leaf);
});

test("inbound: a flow that names its L3Out enters there", () => {
  const c = structuredClone(cfg);
  c.l3outs.push({id: "wan2", name: "L3Out-B2B", vrf: "prod", leaf: "l101", port: "Eth1/47", vlan: 2047, ip: "198.19.254.1/30",
    peer: "198.19.254.2", protocol: "BGP", routes: ["10.99.0.0/16"]});
  const run = AciLab.trace(c, TwinConfig.validate(c), {source: "ext", externalIp: "198.19.20.15", destination: "web01", protocol: "TCP", dstPort: 443, l3out: "wan2"});
  assert.equal(step(run, "firewall"), undefined, "L3Out-B2B has no firewall peer");
  assert.equal(step(run, "ingress").at, "l101");
});

test("scene: a leaf the trace does not use shows no placeholder blocks, and the service leaf carries its role as a tag", () => {
  const run = trace({source: "web01", destination: "api01", dstPort: 8443});
  assert.equal(run.nodes.l103.standby, undefined, "Leaf 103 is not on this path");
  assert.ok(run.nodes.l101.standby && run.nodes.l102.standby);
  assert.equal(run.nodes.l103.tag, "service");
});
