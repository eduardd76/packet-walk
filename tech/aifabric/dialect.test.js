"use strict";
// Vendor dialects of the AI Fabric pack: Cisco NX-OS output is pinned to a baseline.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const snapshot = require("./baseline.js");

const baselineFile = path.join(__dirname, "nxos-baseline.json");
test("NX-OS runs and texts are unchanged by dialect work", () => {
  if (process.env.AI_BASELINE === "write") fs.writeFileSync(baselineFile, JSON.stringify(snapshot("nxos"), null, 1) + "\n");
  assert.ok(fs.existsSync(baselineFile), "tech/aifabric/nxos-baseline.json is the NX-OS guard; regenerate it only for an intended NX-OS change");
  const base = JSON.parse(fs.readFileSync(baselineFile, "utf8")), now = snapshot("nxos");
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});
