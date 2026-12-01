"use strict";
// DMVPN header arithmetic: every size in the x-ray comes from the transform set, the mode and the tunnel key.
const test = require("node:test");
const assert = require("node:assert/strict");
const Config = require("./config.js");
const Lab = require("./model.js");

const {espSize} = Lab.lib;
const clone = () => JSON.parse(JSON.stringify(Config.demo));
const traceOn = (cfg, flow) => Lab.trace(cfg, Config.validate(cfg), {protocol: "TCP", dstPort: 443, ...flow});
const step = (run, id) => run.steps.find((s) => s.id === id);
const layer = (s, id) => s.packet.find((l) => l.id === id);
const field = (s, id, key) => layer(s, id)?.fields.find(([k]) => k === key)?.[1];

test("AES-GCM 256, transport mode: 1400 → GRE 1404 → ESP 1440 → outer 1460", () => {
  // ESP header 8 + IV 8 + payload 1404 + pad 2 (1404 + 2 = 1406 → next multiple of 4 is 1408) + pad length/next header 2 + ICV 16
  assert.deepEqual(espSize("esp-gcm 256", "transport", 1404), {header: 8, iv: 8, payload: 1404, pad: 2, trailer: 2, icv: 16, esp: 1440, outer: 1460});
});

test("AES-GCM 256, tunnel mode: a second 20-byte IP header inside ESP → 1480", () => {
  // payload 20 + 1404 = 1424; 1424 + 2 = 1426 → 1428: pad 2; 8 + 8 + 1424 + 2 + 2 + 16 = 1460; + 20 = 1480
  assert.deepEqual(espSize("esp-gcm 256", "tunnel", 1404), {header: 8, iv: 8, payload: 1424, pad: 2, trailer: 2, icv: 16, esp: 1460, outer: 1480});
});

test("AES-CBC 256 + HMAC-SHA-256: 16-byte IV and blocks, 16-byte ICV", () => {
  // transport: 1404 + 2 = 1406 → 1408 (16 × 88): pad 2; 8 + 16 + 1404 + 2 + 2 + 16 = 1448; outer 1468
  assert.deepEqual(espSize("esp-aes 256 esp-sha256-hmac", "transport", 1404), {header: 8, iv: 16, payload: 1404, pad: 2, trailer: 2, icv: 16, esp: 1448, outer: 1468});
  // tunnel: 1424 + 2 = 1426 → 1440 (16 × 90): pad 14; 8 + 16 + 1424 + 14 + 2 + 16 = 1480; outer 1500
  assert.deepEqual(espSize("esp-aes 256 esp-sha256-hmac", "tunnel", 1404), {header: 8, iv: 16, payload: 1424, pad: 14, trailer: 2, icv: 16, esp: 1480, outer: 1500});
});

test("tunnel key: GRE 8 bytes, 1408 → outer 1464 with GCM transport", () => {
  // 1408 + 2 = 1410 → 1412: pad 2; 8 + 8 + 1408 + 2 + 2 + 16 = 1444; + 20 = 1464
  assert.equal(espSize("esp-gcm 256", "transport", 1408).outer, 1464);
  const cfg = clone(); for (const r of cfg.routers) r.tunnel.key = 100;
  const run = traceOn(cfg, {source: "pc1", destination: "server1"});
  assert.equal(field(step(run, "encap"), "gre", "bytes"), "8");
  assert.equal(field(step(run, "encap"), "gre", "key"), "100");
  assert.equal(field(step(run, "encap"), "outer-ip", "length"), "1428");
  assert.equal(field(step(run, "crypto"), "outer-ip", "length"), "1464");
});

test("the sample walk: outer length 1424 at encap (protocol 47), 1460 at crypto (protocol 50), ESP trailer 2 + 2 + 16", () => {
  const run = traceOn(Config.demo, {source: "pc1", destination: "server1"});
  const encap = step(run, "encap"), crypto = step(run, "crypto");
  assert.deepEqual(encap.packet.map((l) => l.id), ["outer-ip", "gre", "ip", "l4"]);
  assert.equal(field(encap, "outer-ip", "protocol"), "47 (GRE)");
  assert.equal(field(encap, "outer-ip", "length"), "1424");
  assert.equal(field(encap, "gre", "bytes"), "4");
  assert.equal(field(encap, "gre", "protocol type"), "0x0800 (IPv4)");
  assert.deepEqual(crypto.packet.map((l) => l.id), ["outer-ip", "esp", "gre", "ip", "l4", "esp-trailer"]);
  assert.equal(field(crypto, "outer-ip", "protocol"), "50 (ESP)");
  assert.equal(field(crypto, "outer-ip", "length"), "1460");
  assert.ok(layer(crypto, "esp").enc);
  assert.deepEqual(layer(crypto, "esp").approx, ["SPI", "seq"]);
  assert.equal(field(crypto, "esp", "bytes"), "8 + 8 IV");
  assert.deepEqual(layer(crypto, "esp-trailer").fields, [["pad", "2"], ["pad length · next header", "2 · 47 (GRE)"], ["ICV", "16"]]);
  assert.equal(field(crypto, "ip", "length"), "1400");
  assert.equal(field(crypto, "l4", "bytes"), "20 + 1360");
  assert.match(crypto.facts.find(([k]) => k === "Outer")[1], /1460 ≤ 1500 underlay MTU: no fragmentation after encryption/);
});

test("tunnel mode adds gre-ip inside ESP; the trailer's next header is 4 (IPv4)", () => {
  const cfg = clone(); cfg.crypto.mode = "tunnel";
  const crypto = step(traceOn(cfg, {source: "pc1", destination: "server1"}), "crypto");
  assert.deepEqual(crypto.packet.map((l) => l.id), ["outer-ip", "esp", "gre-ip", "gre", "ip", "l4", "esp-trailer"]);
  assert.equal(field(crypto, "outer-ip", "length"), "1480");
  assert.equal(field(crypto, "gre-ip", "length"), "1424");
  assert.equal(field(crypto, "gre-ip", "protocol"), "47 (GRE)");
  assert.equal(field(crypto, "esp-trailer", "pad length · next header"), "2 · 4 (IPv4)");
});

test("CBC + SHA-256 transport in the walk: 1468", () => {
  const cfg = clone(); cfg.crypto.transform = "esp-aes 256 esp-sha256-hmac";
  const crypto = step(traceOn(cfg, {source: "pc1", destination: "server1"}), "crypto");
  assert.equal(field(crypto, "outer-ip", "length"), "1468");
  assert.equal(field(crypto, "esp", "bytes"), "8 + 16 IV");
});
