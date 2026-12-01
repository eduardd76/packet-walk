"use strict";
// Campus vendor dialects: Cisco IOS XE output pinned to a baseline (every preset of every flavor and the texts the app
// shows). Regenerate it (node tech/campus/baseline.js > tech/campus/iosxe-baseline.json) only for an intended IOS XE change.
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const snapshot = require("./baseline.js");

test("IOS XE output (every preset of every flavor, and the texts the app shows) is unchanged by the dialect work", () => {
  const base = JSON.parse(fs.readFileSync(path.join(__dirname, "iosxe-baseline.json"), "utf8")), now = snapshot("iosxe");
  assert.deepEqual(Object.keys(now), Object.keys(base));
  for (const k of Object.keys(base)) assert.deepEqual(now[k], base[k], k);
});
