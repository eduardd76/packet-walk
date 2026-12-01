"use strict";
// Vendor dialects of the Firewall pack: Cisco ASA output is pinned to a baseline, and no ASA word reaches PAN-OS text.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const snapshot = require("./baseline.js");

const baselineFile = path.join(__dirname, "asa-baseline.json");
test("Cisco ASA runs and texts are unchanged by the dialect work", () => {
  assert.ok(fs.existsSync(baselineFile), "tech/firewall/asa-baseline.json is the ASA guard; regenerate it only for an intended ASA change");
  const base = JSON.parse(fs.readFileSync(baselineFile, "utf8")), now = snapshot();
  assert.deepEqual(now.texts, base.texts, "UI texts");
  assert.deepEqual(Object.keys(now.runs), Object.keys(base.runs), "the same presets");
  for (const id of Object.keys(base.runs)) assert.deepEqual(now.runs[id], base.runs[id], id);
});
