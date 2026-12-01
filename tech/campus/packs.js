"use strict";
// Campus use cases: each flavor brings its own (and may bring schema and preset rules); forFlavor builds its kit.
const CampusPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination;
  const entitiesFor=()=>[];
  const kits=new Map();
  function forFlavor(id) {
    const f=Flavors.get(id)??Flavors.list()[0];
    if (!f) return Core.useCaseKit({schema:{},typeLabels:{},packs:[],available,resolveFlow,entitiesFor});
    if (!kits.has(f.id)) kits.set(f.id,Core.useCaseKit({schema:f.schema??{},typeLabels:f.typeLabels??{},
      packs:(f.packs??[]).map((p)=>({...p,flavor:f.id})),available:f.available??available,resolveFlow:f.resolveFlow??resolveFlow,
      entitiesFor:f.entitiesFor??entitiesFor,...(f.unavailableReason?{unavailableReason:f.unavailableReason}:{})}));
    return kits.get(f.id);
  }
  return {forFlavor,find};
})();

if (typeof module!=="undefined") module.exports=CampusPacks;
