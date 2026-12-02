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

test("AWS is the ninth vendor, registered last; Hybrid VPC is its technology with the Hybrid flavor", () => {
  assert.equal(PacketWalk.vendors().at(-1), "AWS");
  assert.equal(PacketWalk.vendors().length, 9);
  assert.deepEqual(PacketWalk.techsFor("AWS").map((t) => [t.id, t.name, t.title]), [["aws", "Hybrid VPC", "AWS hybrid packet walk"]]);
  assert.deepEqual(PacketWalk.flavors("aws"), [["hybrid", "Hybrid (DX · VPN · TGW)"]]);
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
  const section = readme.split(/^## /m).find((s) => s.startsWith("AWS hybrid"));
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
