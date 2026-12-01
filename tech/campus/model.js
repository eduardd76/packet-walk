"use strict";
// Campus walk: flow.flavor picks the flavor's own trace (switching by default); flow.dialect (iosxe by default) picks
// the words, and an AOS-CX walk runs on the lab with AOS-CX interface names (CampusDialects.labFor) and shows
// every MAC in AOS-CX colon form, the x-ray included.
const CampusLab = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Dialects = typeof CampusDialects!=="undefined" ? CampusDialects : require("./dialects.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  function trace(cfg,index,flow) {
    const f=Flavors.get(flow.flavor)??Flavors.list()[0];
    if (!f) throw new Error("No campus flavor is loaded.");
    const lab=Dialects.labFor(flow.dialect,cfg,index);
    const run=f.trace(lab.cfg,lab.index,flow);
    return flow.dialect==="aoscx"?Core.net.colonRun(run):run;
  }
  return {trace};
})();

if (typeof module!=="undefined") module.exports=CampusLab;
