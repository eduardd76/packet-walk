"use strict";
// Campus walk: flow.flavor picks the flavor's own trace (switching by default); flow.dialect (iosxe by default) picks
// the words, and an AOS-CX walk runs on the lab with AOS-CX interface names (CampusDialects.labFor).
const CampusLab = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Dialects = typeof CampusDialects!=="undefined" ? CampusDialects : require("./dialects.js");
  function trace(cfg,index,flow) {
    const f=Flavors.get(flow.flavor)??Flavors.list()[0];
    if (!f) throw new Error("No campus flavor is loaded.");
    const lab=Dialects.labFor(flow.dialect,cfg,index);
    return f.trace(lab.cfg,lab.index,flow);
  }
  return {trace};
})();

if (typeof module!=="undefined") module.exports=CampusLab;
