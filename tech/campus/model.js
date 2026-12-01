"use strict";
// Campus walk: flow.flavor picks the flavor's own trace (switching by default).
const CampusLab = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  function trace(cfg,index,flow) {
    const f=Flavors.get(flow.flavor)??Flavors.list()[0];
    if (!f) throw new Error("No campus flavor is loaded.");
    return f.trace(cfg,index,flow);
  }
  return {trace};
})();

if (typeof module!=="undefined") module.exports=CampusLab;
