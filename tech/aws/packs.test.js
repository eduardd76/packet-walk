"use strict";
// AWS Hybrid use cases: every preset matches its README row, every step names its command, the AWS steps explain themselves
// in on-prem terms, and the mapping form keeps the presets working on a mapped lab.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const PacketWalk = require("../../core/registry.js");

// Load the packs in index.html order, so the vendor order is the header's.
const root = path.join(__dirname, "..", "..");
const html = fs.readFileSync(path.join(root, "index.html"), "utf8");
for (const [, src] of html.matchAll(/<script defer src="(tech\/[^"?]+\/pack\.js)\?v=\d+"><\/script>/g)) require(path.join(root, src));
const tech = PacketWalk.tech("aws", undefined, "hybrid");
const {sample: demo} = tech, kit = tech.useCases, index = tech.validate(demo);
const run = (p, cfg = demo) => tech.trace(cfg, tech.validate(cfg), kit.resolveFlow(p, cfg));
const presets = kit.packs.flatMap((u) => u.presets.map((p) => [u, p]));
const ONPREM = new Set(demo.onprem.devices.map((d) => d.id));
const fact = (s, key) => s?.facts.find(([k]) => k === key)?.[1];

test("AWS is a vendor; Hybrid VPC is its technology with the Hybrid and Inside-the-VPC flavors", () => {
  assert.ok(PacketWalk.vendors().includes("AWS"));
  assert.equal(PacketWalk.vendors().length, 11, "nine vendors plus NVIDIA (AI Fabric dialect) and Edgecore (EVPN dialect)");
  assert.deepEqual(PacketWalk.techsFor("AWS").map((t) => [t.id, t.name, t.title]), [["aws", "Hybrid VPC", "AWS hybrid packet walk"]]);
  assert.deepEqual(PacketWalk.flavors("aws"), [["hybrid", "Hybrid (DX · VPN · TGW)"], ["vpc", "Inside the VPC"]]);
  // A flavor's script loads after hybrid.js and before model.js (it registers itself in AwsFlavors).
  assert.ok(html.indexOf("tech/aws/hybrid.js") < html.indexOf("tech/aws/vpc.js") && html.indexOf("tech/aws/vpc.js") < html.indexOf("tech/aws/model.js"), "vpc.js between hybrid.js and model.js");
  // The AWS scripts load after the other packs, before the core scene; every asset shares one cache version.
  assert.match(html, /tech\/[a-z0-9]+\/pack\.js\?v=\d+"><\/script>\s*<script defer src="tech\/aws\/flavors\.js\?v=\d+">/);
  assert.ok(html.indexOf("tech/aws/pack.js") < html.indexOf("core/scene.js"), "AWS before the scene");
  assert.equal(new Set(html.match(/\?v=\d+/g)).size, 1, "one cache version on every asset");
  assert.match(html, /Amazon Web Services, AWS, Amazon VPC, AWS Direct Connect and AWS Transit Gateway (are trademarks )?of Amazon\.com, Inc\. or its affiliates/);
  assert.match(fs.readFileSync(path.join(root, "NOTICE"), "utf8").replace(/\s+/g, " "), /Amazon Web Services, AWS, Amazon VPC, AWS Direct Connect and AWS Transit Gateway are trademarks of Amazon\.com, Inc\. or its affiliates/);
});

test("the use cases are the spec's nine, 21 presets, each available on the sample", () => {
  assert.deepEqual(kit.packs.map((u) => [u.id, u.presets.map((p) => p.id)]), [
    ["dx", ["dx", "dx-reply"]], ["failover", ["aws-new", "dx-down", "dx-down-reply"]], ["asymmetric", ["static-wins", "lpm-wins"]],
    ["tgw-faults", ["no-prop", "blackhole"]], ["mtu", ["jumbo", "vpn-mtu", "vpn-mss"]], ["nacl", ["nacl-ok", "nacl-ephemeral"]],
    ["dns", ["dns-public", "dns-resolver"]], ["overlap", ["overlap", "overlap-onprem"]], ["legacy", ["legacy", "legacy-pref", "legacy-dx-down"]]]);
  for (const [u, p] of presets) assert.ok(kit.available(p, demo), u.id + "/" + p.id);
});

test("the README's Hybrid table lists the presets in order with their outcome", () => {
  const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
  const section = readme.split(/^## /m).find((s) => s.startsWith("AWS hybrid"))?.split(/^### /m)[0];
  assert.ok(section, "README has a ## AWS hybrid section");
  const rows = section.split("\n").filter((l) => /^\| [^-]/.test(l)).slice(1).map((l) => l.split("|").slice(1, -1).map((c) => c.trim()))
    .filter(([id]) => id !== "(test-only)");
  assert.equal(rows.length, presets.length);
  const word = {deliver: /[Dd]elivered/, deny: /[Dd]ropped/, unreachable: /[Dd]ropped|[Ss]top|[Nn]o route/, unsupported: /[Ss]top|[Ll]eft/};
  rows.forEach(([id, who, , result], i) => {
    const [, p] = presets[i], r = run(p);
    assert.equal(id, "`" + p.id + "`", "row " + (i + 1));
    assert.equal(who, r.source.name + " → " + r.destination.name, "row " + (i + 1) + " " + p.id);
    assert.match(result, word[r.outcome], "row " + (i + 1) + " " + p.id + " " + r.outcome);
  });
});

test("every step names its command; AWS steps explain themselves; AWS drops carry a flow log; Reachability Analyzer comes first", () => {
  const allowed = new Set(["Core-1", "FW-1", "CE-1", "AWS CLI"]);
  for (const [u, p] of presets) {
    const r = run(p), where = u.id + "/" + p.id;
    for (const s of r.steps) {
      assert.ok(s.check?.on && s.check.cmd && s.check.why, where + "/" + s.id);
      if (ONPREM.has(s.at)) { assert.ok(allowed.has(s.check.on), where + "/" + s.id); assert.match(s.check.cmd, /^show /, where + "/" + s.id); continue; }
      // An ICMP walk's first AWS step: Reachability Analyzer has no ICMP, so the check is a ping with DF on the instance.
      if (r.protocol === "ICMP" && s.check.on !== "AWS CLI") { assert.ok(demo.instances.some((i) => i.name === s.check.on), where + "/" + s.id); assert.match(s.check.cmd, /^ping -M do -s \d+ /); continue; }
      assert.equal(s.check.on, "AWS CLI", where + "/" + s.id);
      assert.match(s.check.cmd, /^aws /, where + "/" + s.id);
    }
    for (const s of r.steps.filter((s) => !ONPREM.has(s.at))) {
      assert.ok(fact(s, "On-prem equivalent"), where + "/" + s.id + " has an On-prem equivalent");
      if (s.drop) assert.ok(fact(s, "Flow log"), where + "/" + s.id + " has a Flow log record");
    }
    const firstAws = r.steps.find((s) => /^(tgw|vgw|vpc)/.test(s.at));
    if (firstAws && r.protocol === "ICMP") assert.doesNotMatch(firstAws.check.cmd, /network-insights/, where + ": Reachability Analyzer has no ICMP");
    else if (firstAws) assert.match(firstAws.check.cmd, /create-network-insights-path .*start-network-insights-analysis/, where + "/" + firstAws.id);
  }
});

test("flow context: path, the asymmetric return, the DNS answer", () => {
  const find = (id) => presets.find(([, p]) => p.id === id)[1];
  const facts = (id) => Object.fromEntries(tech.ui.flowFacts(run(find(id))));
  assert.equal(facts("dx").Path, "Direct Connect · transit VIF 801");
  assert.equal(facts("static-wins")["Return path"], "asymmetric: request DX, reply VPN");
  assert.equal(facts("dx-reply")["Return path"], "same path (Direct Connect)");
  assert.match(facts("dns-resolver").DNS, /10\.20\.1\.10/);
  assert.equal(facts("dx-down").Path, "Site-to-Site VPN · VPN-TGW tunnel 1");
});

test("the mapping form lists the objects each use case uses, and the presets keep working on a mapped lab", () => {
  for (const u of kit.packs) {
    const types = new Set(kit.entitiesFor(u, demo).map((e) => e.type));
    for (const t of ["instances", "subnets", "securityGroups", "nacls", "routeTables", "onprem/hosts", "dx/vifs", "vpn/connections"]) assert.ok(types.has(t), u.id + " lists " + t);
    for (const {type, id} of kit.entitiesFor(u, demo)) assert.ok(kit.find(demo, type, id), type + "/" + id);
    for (const cmd of u.verify) assert.ok(!kit.resolve(cmd, demo).includes("{"), cmd);
  }
  const mapped = kit.applyValues(demo, [{type: "instances", id: "app1", key: "ip", raw: "10.20.1.20"}, {type: "onprem/hosts", id: "srv1", key: "ip", raw: "10.10.20.40"},
    {type: "instances", id: "app1", key: "name", raw: "Orders-1"}]);
  assert.doesNotThrow(() => tech.validate(mapped));
  for (const [u, p] of presets) {
    if (["dns-public", "dns-resolver"].includes(p.id)) continue; // the DNS record still answers the sample's address
    assert.equal(run(p, mapped).outcome, run(p).outcome, u.id + "/" + p.id);
  }
  const r = run(presets[0][1], mapped);
  assert.equal(r.destination.name, "Orders-1");
  assert.equal(r.destination.ip, "10.20.1.20");
  // Ports come from the security group: a learner who maps sg-app to 8443 keeps a permitted preset.
  const port = JSON.parse(JSON.stringify(demo));
  port.securityGroups[0].inbound[0].ports = "8443"; port.nacls[0].inbound[0].ports = "8443";
  assert.equal(kit.resolveFlow(presets[0][1], port).dstPort, 8443);
  assert.equal(run(presets[0][1], port).outcome, "deliver");
});

test("presets that need an object the lab lacks are unavailable", () => {
  const cfg = JSON.parse(JSON.stringify(demo));
  delete cfg.mistakes.staticOverride;
  const sw = presets.find(([, p]) => p.id === "static-wins")[1];
  assert.equal(kit.available(sw, cfg), false);
  cfg.instances = cfg.instances.filter((i) => i.id !== "legacy1");
  assert.equal(kit.available(presets.find(([, p]) => p.id === "legacy")[1], cfg), false);
});

// ---- Inside the VPC ----
const vtech = PacketWalk.tech("aws", undefined, "vpc"), vkit = vtech.useCases;
const vrun = (p, cfg = demo) => vtech.trace(cfg, vtech.validate(cfg), vkit.resolveFlow(p, cfg));
const vpresets = vkit.packs.flatMap((u) => u.presets.map((p) => [u, p]));

test("Inside the VPC: five use cases, 13 presets, each available on the sample", () => {
  assert.equal(vtech.flavor, "vpc");
  assert.deepEqual(vkit.packs.map((u) => [u.id, u.presets.map((p) => p.id)]), [
    ["igw", ["igw-in", "igw-out"]], ["nat", ["natgw", "natgw-in", "natgw-idle", "no-public-ip"]], ["tiers", ["web-app", "app-db", "web-db"]],
    ["filters", ["nacl-deny-first", "same-subnet"]], ["nva", ["nva", "nva-off"]]]);
  for (const [u, p] of vpresets) assert.ok(vkit.available(p, demo), u.id + "/" + p.id);
  // Ports come from the security groups: sg-app's rule for sg-web (8080), sg-db's for sg-app (5432).
  const port = (id) => vkit.resolveFlow(vpresets.find(([, p]) => p.id === id)[1], demo).dstPort;
  assert.deepEqual(["igw-in", "web-app", "app-db", "web-db", "same-subnet"].map(port), [443, 8080, 5432, 5432, 443]);
});

test("the README's Inside-the-VPC table lists the presets in order with their outcome", () => {
  const readme = fs.readFileSync(path.join(root, "README.md"), "utf8");
  const section = readme.split(/^### /m).find((s) => s.startsWith("Inside the VPC"))?.split(/^## /m)[0];
  assert.ok(section, "README has a ### Inside the VPC subsection");
  const rows = section.split("\n").filter((l) => /^\| [^-]/.test(l)).slice(1).map((l) => l.split("|").slice(1, -1).map((c) => c.trim()))
    .filter(([id]) => id !== "(test-only)");
  assert.equal(rows.length, vpresets.length);
  const word = {deliver: /[Dd]elivered/, deny: /[Dd]ropped/, unreachable: /[Dd]ropped/, unsupported: /[Ss]top/};
  rows.forEach(([id, who, , result], i) => {
    const [, p] = vpresets[i], r = vrun(p);
    assert.equal(id, "`" + p.id + "`", "row " + (i + 1));
    assert.equal(who, r.source.name + " → " + r.destination.name, "row " + (i + 1) + " " + p.id);
    assert.match(result, word[r.outcome], "row " + (i + 1) + " " + p.id + " " + r.outcome);
    // Every "acl-x rule N" the row names is a rule the walk really matched in that ACL.
    for (const [, acl, n] of result.matchAll(/(acl-[\w-]+)(?: (?:in|out))? rule (\d+)/g))
      assert.ok(r.steps.some((s) => String(fact(s, "NACL")).startsWith(acl) && fact(s, "Rule") === n), "row " + (i + 1) + " " + p.id + ": " + acl + " rule " + n + " is not what the walk matched");
  });
});

test("Inside the VPC: every step is an AWS CLI command with an On-prem equivalent; drops carry a flow log; Reachability Analyzer first", () => {
  for (const [u, p] of vpresets) {
    const r = vrun(p), where = u.id + "/" + p.id;
    for (const s of r.steps) {
      assert.equal(s.check.on, "AWS CLI", where + "/" + s.id);
      assert.match(s.check.cmd, /^aws /, where + "/" + s.id);
      assert.ok(fact(s, "On-prem equivalent"), where + "/" + s.id);
      if (s.drop) assert.ok(fact(s, "Flow log"), where + "/" + s.id + " has a Flow log line");
    }
    assert.match(r.steps.find((s) => s.at !== "inet").check.cmd, /create-network-insights-path .*start-network-insights-analysis/, where);
    assert.equal(r.steps.filter((s) => /network-insights/.test(s.check.cmd)).length, 1, where + ": one Reachability Analyzer run");
  }
  const facts = (id) => Object.fromEntries(vtech.ui.flowFacts(vrun(vpresets.find(([, p]) => p.id === id)[1])));
  assert.equal(facts("natgw").Path, "NAT gateway → internet gateway");
  assert.match(facts("natgw").Translation, /10\.20\.10\.50 → 203\.0\.113\.40/);
  assert.equal(facts("same-subnet").Path, "Same subnet");
});

test("Inside the VPC: the mapping form lists what each use case uses, and the presets keep working on a mapped lab", () => {
  for (const u of vkit.packs) {
    const types = new Set(vkit.entitiesFor(u, demo).map((e) => e.type));
    for (const t of ["instances", "subnets", "securityGroups", "nacls", "routeTables", "igws", "natGateways"]) assert.ok(types.has(t), u.id + " lists " + t);
    for (const {type, id} of vkit.entitiesFor(u, demo)) assert.ok(vkit.find(demo, type, id), type + "/" + id);
    for (const cmd of u.verify) assert.ok(!vkit.resolve(cmd, demo).includes("{"), cmd);
  }
  assert.ok(vkit.entitiesFor(vkit.packs.find((u) => u.id === "nva"), demo).some((e) => e.type === "instances" && e.id === "nva1"), "the appliance");
  const mapped = vkit.applyValues(demo, [{type: "instances", id: "web1", key: "publicIp", raw: "203.0.113.25"}, {type: "natGateways", id: "nat-a", key: "eip", raw: "203.0.113.45"},
    {type: "instances", id: "app1", key: "ip", raw: "10.20.1.20"}, {type: "internet/hosts", id: "client1", key: "ip", raw: "192.0.2.17"}]);
  assert.doesNotThrow(() => vtech.validate(mapped));
  for (const [u, p] of vpresets) assert.equal(vrun(p, mapped).outcome, vrun(p).outcome, u.id + "/" + p.id);
  const sg = JSON.parse(JSON.stringify(demo));
  sg.securityGroups.find((g) => g.id === "sg-app").inbound.find((r) => r.source === "sg-web").ports = "8443";
  assert.equal(vkit.resolveFlow(vpresets.find(([, p]) => p.id === "web-app")[1], sg).dstPort, 8443);
  assert.equal(vrun(vpresets.find(([, p]) => p.id === "web-app")[1], sg).outcome, "deliver");
});

test("Inside-the-VPC presets that need an object the lab lacks are unavailable", () => {
  const cfg = JSON.parse(JSON.stringify(demo));
  delete cfg.natGateways;
  cfg.routeTables.find((r) => r.id === "rtb-app").routes = cfg.routeTables.find((r) => r.id === "rtb-app").routes.filter((r) => r.target !== "nat-a");
  assert.equal(vkit.available(vpresets.find(([, p]) => p.id === "natgw-in")[1], cfg), false);
  assert.doesNotThrow(() => vtech.validate(cfg));
});
