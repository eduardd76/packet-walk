"use strict";
// Campus flavors: Switching (VLAN, STP, HSRP) and Routing (OSPF, BGP) each live in their own file and register
// here. One lab: every flavor brings its own part of the sample (its keys), its validation, walk and use cases.
//   CampusFlavors.add({id, label, title, tagline?, sample:{key:value}, validate?(cfg,index), trace(cfg,index,flow),
//     packs:[useCase], schema?, typeLabels?, available?, resolveFlow?, entitiesFor?, endpoints(cfg,index),
//     notes:[text], links?, options?, failable?, flowFacts?, summary?(cfg,index), focusTargets?(cfg), editorIntro?, mapperIntro?,
//     ports?:[[list,key,deviceKey] | (cfg)=>[[object,key,device]]] (where the lab names interfaces, renamed per dialect), aoscx?:{label, title, tagline, notes,
//     links, options, failable, flowFacts, mapperIntro, editorIntro, packs:{<id>:{title,summary,verify}}, unavailable:{<presetId>:reason}|fn|"<whole flavor>",
//     typeLabels, schemaLabels}}. A walk reads flow.dialect ("iosxe" or "aoscx") to pick its words; see dialects.js and pack.js.
const CampusFlavors = (() => {
  const list=[];
  return {
    add(flavor) {
      if (!flavor?.id||typeof flavor.trace!=="function") throw new Error("A campus flavor needs an id and a trace function.");
      if (list.some(({id})=>id===flavor.id)) throw new Error("Campus flavor "+flavor.id+" is registered twice.");
      list.push(flavor);
      return flavor;
    },
    get:(id)=>list.find((f)=>f.id===id),
    list:()=>[...list],
  };
})();

if (typeof module!=="undefined") module.exports=CampusFlavors;
