"use strict";
// Fortinet SD-WAN use cases: presets, verify commands, and the mapping-form schema.
const FortisdwanPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    lans:[{key:"prefix",label:"LAN prefix",type:"text"},{key:"interface",label:"LAN interface",type:"text"}],
    sites:[{key:"name",label:"FortiGate name",type:"text"}],
    members:[{key:"interface",label:"Interface",type:"text"},{key:"ip",label:"Interface address",type:"text"},{key:"cost",label:"Cost",type:"int"},{key:"overlay",label:"Overlay tunnel",type:"text"}]
  };
  const typeLabels = {endpoints:"Host",lans:"LAN",sites:"FortiGate",members:"SD-WAN member"};

  const packs = [
    {id:"rules",group:"SD-WAN rules",title:"SD-WAN rules and strategies",
      summary:"Branch-1 checks its SD-WAN rules top-down. VoIP takes the member with the lowest latency (best quality), CRM the cheapest member in SLA (lowest cost), Office365 goes straight out port2 (manual), and anything no rule lists follows the routing table (implicit rule).",
      presets:[
        {id:"voip",label:"VoIP → best quality",flow:{source:"phone1",destination:"pbx1",protocol:"UDP",dstPort:5060}},
        {id:"crm",label:"CRM → lowest cost (SLA)",flow:{source:"pc1",destination:"crm1",protocol:"TCP",dstPort:443}},
        {id:"o365",label:"Office365 → manual breakout",flow:{source:"pc1",destination:"o365",protocol:"TCP",dstPort:443}},
        {id:"implicit",label:"SSH → implicit rule",flow:{source:"pc1",destination:"crm1",protocol:"TCP",dstPort:22}}],
      verify:["diagnose sys sdwan service4  (7.2+; 7.0: diagnose sys sdwan service. {sites.br1.name}: rules 1–3 with their members in the order chosen now; the first is selected)",
        "diagnose sys sdwan health-check status DC-SLA  ({sites.br1.name}: {members.br1-p1.overlay} and {members.br1-p2.overlay} alive, latency/jitter/loss, sla_map=0x1 when in SLA)",
        "diagnose sys sdwan member  ({sites.br1.name}: zone underlay port1, port2; zone overlay {members.br1-p1.overlay} cost {members.br1-p1.cost}, {members.br1-p2.overlay} cost {members.br1-p2.cost})",
        "get router info routing-table all  ({sites.br1.name}: {lans.dc.prefix} via {members.br1-p1.overlay} and {members.br1-p2.overlay}, equal routes)",
        "diagnose sys session list  ({sites.br1.name}: the CRM session to {endpoints.crm1.ip}:443 leaves on {members.br1-p2.overlay})"]},
    {id:"sla",group:"Performance SLA",title:"Performance SLA and member failure",
      summary:"Lowest cost (SLA) prefers the cheap Internet member only while it meets DC-SLA. Push its latency over the threshold, or take it down, and CRM moves to MPLS. Edit a member's measured values in the config to try your own.",
      presets:[
        {id:"inet-fail",label:"Internet out of SLA",flow:{source:"pc1",destination:"crm1",protocol:"TCP",dstPort:443,slaFail:"H1_INET"}},
        {id:"inet-down",label:"Internet member down",flow:{source:"pc1",destination:"crm1",protocol:"TCP",dstPort:443,unavailableSpine:"br1-p2"}}],
      verify:["diagnose sys sdwan health-check status DC-SLA  ({sites.br1.name}: {members.br1-p2.overlay} sla_map=0x0 when out of SLA, or state dead when {members.br1-p2.interface} is down)",
        "diagnose sys sdwan service4 2  ({sites.br1.name}: {members.br1-p1.overlay} is now first)",
        "diagnose sys sdwan sla-log DC-SLA 2  ({sites.br1.name}: the latency history of member 2)"]},
    {id:"advpn",group:"ADVPN",title:"ADVPN: via the hub, then a shortcut",
      summary:"Branch-1 reaches Branch-2 through Hub-1 first. The hub sends a shortcut offer, and the spokes build a tunnel between themselves: the next packets go straight.",
      presets:[
        {id:"via-hub",label:"Branch-1 → Branch-2 via hub",flow:{source:"pc1",destination:"pc2",protocol:"TCP",dstPort:443}},
        {id:"shortcut",label:"Shortcut tunnel",flow:{source:"pc1",destination:"pc2",protocol:"TCP",dstPort:443,shortcut:true}}],
      verify:["diagnose vpn tunnel list  ({sites.br1.name}: {members.br1-p1.overlay} to {members.hub1-p1.ip}, and with the shortcut up {members.br1-p1.overlay}_0 to {members.br2-p1.ip})",
        "get router info routing-table all  ({sites.br1.name}: {lans.br2-lan.prefix} via the shortcut once it is up)",
        "diagnose debug application ike -1  ({sites.hub1.name}: shortcut offer sent; {sites.br1.name}: shortcut query, reply)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&Boolean(find(cfg,"endpoints",preset.flow.source))&&Boolean(find(cfg,"endpoints",preset.flow.destination))&&
    (preset.flow.unavailableSpine===undefined||[...cfg.sites,...cfg.transports,...cfg.members].some(({id})=>id===preset.flow.unavailableSpine));
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),lans:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id);
        if (ep) { ids.endpoints.add(ep.id); if (ep.lan) ids.lans.add(ep.lan); }
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.sites.map(({id})=>({type:"sites",id})),...cfg.members.map(({id})=>({type:"members",id}))];
  }

  return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
})();

if (typeof module!=="undefined") module.exports=FortisdwanPacks;
