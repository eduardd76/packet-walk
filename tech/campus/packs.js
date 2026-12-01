"use strict";
// Campus use cases: each flavor brings its own (and may bring schema and preset rules); forFlavor builds its kit, in a
// dialect. A flavor's block for that dialect (aoscx:{…}) may retitle use cases (packs:{<packId>:{title, summary, verify}}),
// relabel the mapping form (typeLabels, schemaLabels:{<type>:{<key>:label}}) and make presets unavailable with a reason
// (unavailable:{<presetId>:reason}, (preset,cfg)=>reason, or one reason string for the whole flavor). Verify lines resolve against the lab as that dialect names it
// (AOS-CX: interface names and MACs in colon form).
const CampusPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Dialects = typeof CampusDialects!=="undefined" ? CampusDialects : require("./dialects.js");
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination;
  const entitiesFor=()=>[];
  const kits=new Map();
  function forFlavor(id,dialect="iosxe") {
    const f=Flavors.get(id)??Flavors.list()[0];
    if (!f) return Core.useCaseKit({schema:{},typeLabels:{},packs:[],available,resolveFlow,entitiesFor});
    const key=f.id+"|"+dialect;
    if (kits.has(key)) return kits.get(key);
    const d=f[dialect]??{}, base=f.available??available, u=d.unavailable;
    // unavailable as a string: the whole flavor is unavailable in this dialect, every preset with that reason.
    const reason=u?(p,cfg)=>(typeof u==="function"?u(p,cfg):typeof u==="string"?u:u[p.id])??null:null;
    const unavailableReason=reason?(p,cfg)=>reason(p,cfg)??f.unavailableReason?.(p,cfg)??null:f.unavailableReason;
    const schema=d.schemaLabels?Object.fromEntries(Object.entries(f.schema??{}).map(([type,fields])=>[type,fields.map((x)=>({...x,label:d.schemaLabels[type]?.[x.key]??x.label}))])):f.schema??{};
    const kit=Core.useCaseKit({schema,typeLabels:{...f.typeLabels,...d.typeLabels},
      packs:(f.packs??[]).map((p)=>({...p,...d.packs?.[p.id],flavor:f.id})),available:reason?(p,cfg)=>!reason(p,cfg)&&base(p,cfg):base,
      resolveFlow:f.resolveFlow??resolveFlow,entitiesFor:f.entitiesFor??entitiesFor,...(unavailableReason?{unavailableReason}:{})});
    if (dialect!=="iosxe") { const resolve=kit.resolve; kit.resolve=(template,cfg)=>Dialects.cxMac(resolve(template,Dialects.labFor(dialect,cfg).cfg)); }
    kits.set(key,kit);
    return kit;
  }
  return {forFlavor,find};
})();

if (typeof module!=="undefined") module.exports=CampusPacks;
