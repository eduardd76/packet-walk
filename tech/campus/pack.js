"use strict";
// Campus technology pack: one enterprise network, walked as Switching (VLAN · STP · HSRP) or Routing (OSPF · BGP), in
// Cisco IOS XE (the default) or HPE Aruba AOS-CX. Each flavor is its own file registered in flavors.js; this file
// builds the variants: make(dialect) → a variant per flavor. A flavor's texts for a dialect come from its block named
// after the dialect (aoscx:{label, title, tagline, viewLabel, summary, endpoints, notes, links, options, failable, flowFacts, mapperIntro,
// editorIntro, packs, unavailable, typeLabels, schemaLabels}); whatever it leaves out keeps the flavor's own (IOS XE) value.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Config = typeof CampusConfig!=="undefined" ? CampusConfig : require("./config.js");
  const Lab = typeof CampusLab!=="undefined" ? CampusLab : require("./model.js");
  const Packs = typeof CampusPacks!=="undefined" ? CampusPacks : require("./packs.js");
  const Dialects = typeof CampusDialects!=="undefined" ? CampusDialects : require("./dialects.js");
  const list=Flavors.list();
  if (!list.length) return;   // nothing to walk yet
  const make=(dialect)=>{
    const flavors=list.map((f)=>[f.id,f[dialect]?.label??f.label]);
    // UI hooks that read the lab see it as this dialect names it (AOS-CX: 1/1/5, lag10, vlan10).
    const onLab=(fn)=>fn&&dialect!=="iosxe"?(cfg,index,...rest)=>{const lab=Dialects.labFor(dialect,cfg,index);return fn(lab.cfg,lab.index,...rest);}:fn;
    const variant=(id)=>{
      const f=Flavors.get(id)??list[0], d=f[dialect]??{}, failable=d.failable??f.failable;
      return {id:"campus",dialect,dialects:Dialects.list,name:"Campus",title:d.title??f.title??"Campus network",sample:Config.demo,validate:Config.validate,
        flavor:f.id,flavorLabel:d.label??f.label,flavors,forFlavor:variant,
        trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,flavor:f.id,dialect}),useCases:Packs.forFlavor(f.id,dialect),
        ui:{viewLabel:d.viewLabel??"CAMPUS NETWORK",tagline:d.tagline??f.tagline??"",summary:onLab(d.summary??f.summary),focusTargets:onLab(f.focusTargets),endpoints:onLab(d.endpoints??f.endpoints),
          options:d.options??f.options??[],failable:failable&&dialect!=="iosxe"?{...failable,choices:onLab(failable.choices)}:failable,
          flowFacts:d.flowFacts??f.flowFacts??(()=>[]),traffic:f.traffic,noPorts:f.noPorts,checkFlow:f.checkFlow,
          choices:(of,cfg)=>(Dialects.labFor(dialect,cfg).cfg[of]??[]).map(({id,name})=>[id,name??id]),notes:d.notes??f.notes??[],links:d.links??f.links??[],
          mapperIntro:d.mapperIntro??f.mapperIntro,editorIntro:d.editorIntro??f.editorIntro}};
    };
    return variant(list[0].id);
  };
  // Vendor dialects: the same lab, walks and use cases; the words and commands change. IOS XE is the default.
  const variants=Object.fromEntries(Dialects.list.map(([d])=>[d,make(d)]));
  Core.registerTech({...variants.iosxe,forDialect:(d)=>variants[d]??variants.iosxe});
})();
