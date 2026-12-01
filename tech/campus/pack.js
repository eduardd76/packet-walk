"use strict";
// Campus technology pack (Cisco IOS XE): one enterprise network, walked as Switching (VLAN · STP · HSRP) or
// Routing (OSPF · BGP). Each flavor is its own file registered in flavors.js; this file builds the variants.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Config = typeof CampusConfig!=="undefined" ? CampusConfig : require("./config.js");
  const Lab = typeof CampusLab!=="undefined" ? CampusLab : require("./model.js");
  const Packs = typeof CampusPacks!=="undefined" ? CampusPacks : require("./packs.js");
  const list=Flavors.list();
  if (!list.length) return;   // nothing to walk yet
  const flavors=list.map((f)=>[f.id,f.label]);
  const variant=(id)=>{
    const f=Flavors.get(id)??list[0];
    return {id:"campus",vendor:"Cisco",name:"Campus",title:f.title??"Campus network",sample:Config.demo,validate:Config.validate,
      flavor:f.id,flavorLabel:f.label,flavors,forFlavor:variant,
      trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,flavor:f.id}),useCases:Packs.forFlavor(f.id),
      ui:{viewLabel:"CAMPUS NETWORK",tagline:f.tagline??"",summary:f.summary,focusTargets:f.focusTargets,endpoints:f.endpoints,
        options:f.options??[],failable:f.failable,flowFacts:f.flowFacts??(()=>[]),traffic:f.traffic,noPorts:f.noPorts,checkFlow:f.checkFlow,
        choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),notes:f.notes??[],links:f.links??[],
        mapperIntro:f.mapperIntro,editorIntro:f.editorIntro}};
  };
  Core.registerTech({...variant(list[0].id),forFlavor:variant});
})();
