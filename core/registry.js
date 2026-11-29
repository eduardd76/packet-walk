"use strict";
// Packet Walk core registry. Technology packs (tech/<id>/pack.js) register here; the app, the scene,
// and the contract tests read only this interface. See docs/TECH-PACK.md for the full contract.
// Classic script on purpose: index.html must work when opened from disk, where ES modules are blocked.

const PacketWalk = (() => {
  const techs = new Map();
  const required = ["id","name","sample","validate","trace","useCases"];

  // Register a technology pack. Throws early, with a readable message, if the pack is incomplete.
  function registerTech(pack) {
    const missing = required.filter((key)=>pack?.[key]===undefined);
    if (missing.length) throw new Error("Tech pack "+(pack?.id??"?")+" is missing: "+missing.join(", "));
    if (techs.has(pack.id)) throw new Error("Tech pack "+pack.id+" is registered twice.");
    techs.set(pack.id, pack);
    return pack;
  }

  // ---- Layout helpers a pack can use to place devices in the 3D scene ----
  // Two-tier Clos (leaf/spine): leaves in a row in front, spines in a row behind and above.
  // Spacing fits the leaf chassis drawn by core/scene.js; the scene scales the whole view to fit.
  function clos(leafIds, spineIds) {
    const row = (ids, gap, y, z) => Object.fromEntries(ids.map((id, i) => [id, [(i-(ids.length-1)/2)*gap, y, z]]));
    return {...row(leafIds, 9.6, .6, .1), ...row(spineIds, 6.6, 3.1, -2.9)};
  }

  return {
    registerTech,
    tech: (id) => techs.get(id),
    techs: () => [...techs.values()],
    layout: {clos},
  };
})();

if (typeof globalThis!=="undefined") globalThis.PacketWalk = PacketWalk;
if (typeof module!=="undefined") module.exports = PacketWalk;
