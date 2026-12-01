"use strict";
// Campus pack: the lab is one enterprise network. Each flavor contributes its own keys to the sample and checks
// them in its validate (switching: switches, trunks, vlans, hosts, stp, hsrp; routing: routers, links, prefixes…).
const CampusConfig = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  // In Node the flavor files register themselves when required (in the browser index.html loads them first).
  if (typeof module!=="undefined") for (const f of ["switching","routing","wireless","multicast"]) {
    try { require("./"+f+".js"); } catch (e) { if (e.code!=="MODULE_NOT_FOUND") throw e; }
  }
  const demo={version:1,name:"CAMPUS-1",...Object.assign({},...Flavors.list().map((f)=>f.sample??{}))};
  function validate(cfg) {
    if (!cfg||cfg.version!==1||typeof cfg.name!=="string"||!cfg.name.trim()) throw new Error("Use version 1 and a network name.");
    const index={};
    for (const f of Flavors.list()) f.validate?.(cfg,index);
    return index;
  }
  return {demo,validate};
})();

if (typeof module!=="undefined") module.exports=CampusConfig;
