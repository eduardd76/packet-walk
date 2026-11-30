"use strict";
// End-to-end use cases: presets, verify commands, and the mapping form.
// The config nests the two packs' configs (cfg.aci, cfg.sdwan), so entity types are "aci.<type>" and "sdwan.<type>"
// (plus "handoffs" at the top), and this pack brings its own find, applyValues and resolve on top of the core kit:
// applyValues hands each half to a kit with that pack's schema, so field rules stay the packs' own.
const E2ePacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const AciPacks = typeof TwinPacks!=="undefined" ? TwinPacks : require("../aci/packs.js");
  const WanPacks = typeof SdwanPacks!=="undefined" ? SdwanPacks : require("../sdwan/packs.js");
  const Config = typeof E2eConfig!=="undefined" ? E2eConfig : require("./config.js");

  // ACI fields as the ACI pack has them, except: refs name "aci.<type>", and an L3Out's routes are optional (the
  // hand-off L3Out's are derived) while its advertised BDs can be edited.
  const aciSchema=Object.fromEntries(Object.entries(AciPacks.schema).map(([type,fields])=>[type,fields.map((f)=>
    f.type==="ref"?{...f,of:"aci."+f.of}:type==="l3outs"&&f.key==="routes"?{...f,label:"Routes learned from the peer (derived on the hand-off L3Out)",optional:true}:f)]));
  aciSchema.l3outs=[...aciSchema.l3outs,{key:"advertise",label:"Advertised BDs (BD IDs)",type:"list",optional:true}];
  const topSchema={handoffs:[{key:"name",label:"Name",type:"text"},{key:"interface",label:"DC edge interface (the sub-interface takes the L3Out's VLAN)",type:"text"}]};
  const prefixed=(d,obj)=>Object.fromEntries(Object.entries(obj).map(([k,v])=>[d+"."+k,v]));
  const schema={...prefixed("aci",aciSchema),...prefixed("sdwan",WanPacks.schema),...topSchema};
  const typeLabels={...Object.fromEntries(Object.entries(AciPacks.typeLabels).map(([k,v])=>["aci."+k,"ACI "+v.toLowerCase()])),
    ...Object.fromEntries(Object.entries(WanPacks.typeLabels).map(([k,v])=>["sdwan."+k,"SD-WAN "+v.toLowerCase()])),handoffs:"Hand-off"};
  const kits={aci:Core.useCaseKit({schema:aciSchema,typeLabels:AciPacks.typeLabels,packs:[],resolveFlow:()=>({})}),
    sdwan:Core.useCaseKit({schema:WanPacks.schema,typeLabels:WanPacks.typeLabels,packs:[],resolveFlow:()=>({})}),
    top:Core.useCaseKit({schema:topSchema,typeLabels:{handoffs:"Hand-off"},packs:[],resolveFlow:()=>({})})};

  // "aci.endpoints" → cfg.aci.endpoints; "handoffs" → cfg.handoffs; a bare type ("endpoints") looks in both halves.
  const domainOf=(type)=>/^(aci|sdwan)\./.exec(type)?.[1];
  const listOf=(cfg,type)=>{const d=domainOf(type);return d?cfg?.[d]?.[type.slice(d.length+1)]:cfg?.[type];};
  const byId=(list,id)=>Array.isArray(list)?list.find((item)=>item?.id===id):undefined;
  const find=(cfg,type,id)=>domainOf(type)||type==="handoffs"?byId(listOf(cfg,type),id):byId(cfg?.aci?.[type],id)??byId(cfg?.sdwan?.[type],id);
  function applyValues(cfg,values) {
    const part={aci:[],sdwan:[],top:[]};
    for (const v of values) { const d=domainOf(v.type); part[d??"top"].push(d?{...v,type:v.type.slice(d.length+1)}:v); }
    const next=kits.top.applyValues(cfg,part.top);
    next.aci=kits.aci.applyValues(cfg.aci,part.aci);
    next.sdwan=kits.sdwan.applyValues(cfg.sdwan,part.sdwan);
    return next;
  }
  // Placeholders: {aci:type.id.key}, {sdwan:type.id.key}, {aci:tenant}, and a few derived from the hand-off:
  // {e2e:border} (the L3Out's leaf), {e2e:vrf} (tenant:VRF), {e2e:vpn}, {e2e:edge}, {e2e:subif}, {e2e:l3outIp}.
  function resolve(template,cfg) {
    const h=cfg.handoffs?.[0], out=byId(cfg.aci?.l3outs,h?.l3out), leaf=byId(cfg.aci?.leaves,out?.leaf), vrf=byId(cfg.aci?.vrfs,out?.vrf);
    const derived={border:leaf?.name,vrf:vrf&&cfg.aci.tenant+":"+vrf.name,vpn:byId(cfg.sdwan?.vpns,h?.vpn)?.vpn,edge:byId(cfg.sdwan?.edges,h?.edge)?.name,
      subif:h&&out&&h.interface+(out.vlan?"."+out.vlan:""),l3outIp:out?.ip?.split("/")[0]};
    return template.replace(/\{(aci|sdwan|e2e):([^}]+)\}/g,(match,d,path)=>{
      if (d==="e2e") return derived[path]===undefined?match:String(derived[path]);
      const [type,id,key]=path.split(".");
      const value=id===undefined?cfg[d]?.[type]:byId(cfg[d]?.[type],id)?.[key];
      return value===undefined||typeof value==="object"?match:String(value);
    });
  }

  const packs = [
    {id:"branch-web",group:"Across both domains",title:"Branch user to the DC web tier",
      summary:"PC-1 at Branch-1 opens HTTPS to Web-01 in the ACI fabric. Branch-1 finds an OMP route that DC-Edge-1 learned over eBGP from the fabric's L3Out-SDWAN and advertised into OMP; the overlay carries the packet to the DC, "+
        "DC-Edge-1 hands it to the border leaf on a VLAN 2047 sub-interface, and the fabric classifies the branch prefix into the Branches external EPG and applies Branches-to-Web on the leaf where Web-01 is. The reply takes the same hand-off back.",
      presets:[
        {id:"to-web",label:"PC-1 → Web-01 {protocol}/{port}",flow:{source:"pc1",destination:"web01",permit:"branches-web"}},
        {id:"reply",label:"Reply Web-01 → PC-1",flow:{source:"web01",destination:"pc1",replyTo:"branches-web"}}],
      verify:["show ip bgp vpnv4 vrf {e2e:vpn} summary  ({e2e:edge}: the session to {e2e:l3outIp} is Established; PfxRcd = the BD subnets the L3Out advertises; also show bgp vpnv4 unicast vrf {e2e:vpn} summary)",
        "show sdwan omp routes vpn {e2e:vpn}  ({sdwan:edges.br1.name}: BD-Web's subnet (gateway {aci:bds.web.gateway}), originator {sdwan:edges.dc1.systemIp})",
        "show ip route vrf {e2e:vrf} {sdwan:endpoints.pc1.ip}  ({e2e:border}: {sdwan:lans.b1-corp.prefix} via {aci:l3outs.sdwan.peer}, learned over L3Out-SDWAN)",
        "show system internal policy-mgr prefix  ({e2e:border}: {sdwan:lans.b1-corp.prefix} in class {aci:externalEpgs.branches.pcTag}, Branches)",
        "show zoning-rule scope {aci:vrfs.prod.vnid} src-epg {aci:externalEpgs.branches.pcTag} dst-epg {aci:epgs.web.pcTag}  (the leaf with Web-01: the Branches-to-Web rule)"]},
    {id:"inet-branch",group:"Across both domains",title:"DC to an Internet-only branch",
      summary:"Web-01 sends to PC-4 at Branch-3, which has only a biz-internet TLOC. The fabric routes 10.203.10.0/24 to the border leaf (L3Out-SDWAN's route is longer than 0.0.0.0/0 via L3Out-WAN), DC-Edge-1 finds the OMP route, "+
        "and because mpls is restrict the only tunnel to Branch-3 is biz-internet to biz-internet.",
      presets:[{id:"to-br3",label:"Web-01 → PC-4 (Branch-3)",flow:{source:"web01",destination:"pc4",permit:"web-branches"}}],
      verify:["show ip route vrf {e2e:vrf} {sdwan:endpoints.pc4.ip}  ({e2e:border}: {sdwan:lans.b3-corp.prefix} via {aci:l3outs.sdwan.peer}; the longest match beats 0.0.0.0/0 via {aci:l3outs.wan.peer})",
        "show sdwan omp routes vpn {e2e:vpn} {sdwan:lans.b3-corp.prefix}  ({e2e:edge}: one path, color biz-internet, originator {sdwan:edges.br3.systemIp})",
        "show sdwan bfd sessions  ({e2e:edge}: to {sdwan:edges.br3.systemIp} only biz-internet → biz-internet)"]},
    {id:"dc-drop",group:"Policy",title:"Allowed by SD-WAN, dropped in the DC",
      summary:"PC-1 opens SSH to Orders-01. The branch data policy blocks SSH only toward the DC edge's own LAN (dc-corp), so it accepts this packet; the overlay and the hand-off carry it into the fabric, and the leaf with Orders-01 drops it: "+
        "there is no contract from Branches to API on TCP 22. Each domain enforces its own policy, and this packet crosses both before it is dropped.",
      presets:[{id:"ssh",label:"PC-1 → Orders-01 TCP/22",flow:{source:"pc1",destination:"api01",protocol:"TCP",dstPort:22}}],
      verify:["show logging ip access-list internal packet-log deny  (the leaf with Orders-01: {sdwan:endpoints.pc1.ip} → {aci:endpoints.api01.ip}, from class {aci:externalEpgs.branches.pcTag})",
        "show sdwan policy data-policy-filter  ({sdwan:edges.br1.name}: counter ssh-drop does not move: sequence 10 matches only {sdwan:lans.dc-corp.prefix})"]},
    {id:"failover",group:"Failures",title:"MPLS down: failover to the Internet",
      summary:"Failures stay inside their domain. With MPLS down, Branch-1's BFD sessions on mpls time out and its data plane skips that tunnel: the packet goes biz-internet to biz-internet. The OMP entry is unchanged (BFD does not change the OMP best path). The hand-off and the fabric do not change. "+
        "With a spine down, the fabric uses the other spine; the WAN does not change.",
      presets:[
        {id:"mpls-down",label:"PC-1 → Web-01, MPLS down",flow:{source:"pc1",destination:"web01",permit:"branches-web",unavailableSpine:"wan:mpls"}},
        {id:"spine-down",label:"Web-01 → PC-1, Spine 201 down",flow:{source:"web01",destination:"pc1",permit:"web-branches",unavailableSpine:"aci:s201"}}],
      verify:["show sdwan bfd sessions  ({sdwan:edges.br1.name}: the mpls sessions are down, biz-internet to {sdwan:edges.dc1.systemIp} is up)",
        "show sdwan omp routes vpn {e2e:vpn}  ({sdwan:edges.br1.name}: the OMP entry is unchanged, the mpls path still C,I,R)",
        "show sdwan policy service-path vpn {e2e:vpn} interface GigabitEthernet0/0/2 source-ip {sdwan:endpoints.pc1.ip} dest-ip {aci:endpoints.web01.ip} protocol 6 dest-port 443  ({sdwan:edges.br1.name}: now remote color biz-internet)",
        "show isis adjacency vrf overlay-1  (any leaf: the adjacency to the failed spine is gone)"]},
    {id:"segmentation",group:"Segmentation",title:"VPN 20 is not handed off",
      summary:"The hand-off maps one VRF to one VPN: Prod ↔ VPN 10. POS-1 is in VPN 20, so L3Out-SDWAN has no route for it and 0.0.0.0/0 sends Web-01's packet out of L3Out-WAN toward FW-Edge and the internet: "+
        "the walk stops where it leaves the fabric (to FW-Edge). In the other direction Branch-1 has no route in VPN 20 for the data centre.",
      presets:[
        {id:"pos",label:"Web-01 → POS-1",flow:{source:"web01",destination:"pos1",permit:"web-internet"}},
        {id:"pos-in",label:"POS-1 → Web-01",flow:{source:"pos1",destination:"web01",protocol:"TCP",dstPort:443}}],
      verify:["show ip route vrf {e2e:vrf} {sdwan:endpoints.pos1.ip}  ({e2e:border}: 0.0.0.0/0 via {aci:l3outs.wan.peer}, L3Out-WAN; nothing via {aci:l3outs.sdwan.peer})",
        "show ip route vrf {sdwan:vpns.pos.vpn} {aci:endpoints.web01.ip}  ({sdwan:edges.br1.name}: % Network not in table, or % Subnet not in table)"]},
  ];

  const contract=(cfg,id)=>byId(cfg?.aci?.contracts,id);
  // Ports come from the ACI contracts (permit: its first port; replyTo: the reply from that port), else the preset's own.
  function resolveFlow(preset,cfg) {
    const {permit,replyTo,...flow}=preset.flow;
    const reply=contract(cfg,replyTo);
    if (reply) return {traffic:"unicast",...flow,protocol:reply.protocol,srcPort:reply.ports[0],dstPort:51000};
    const c=contract(cfg,permit);
    if (c) return {traffic:"unicast",...flow,protocol:c.protocol,dstPort:c.ports[0]};
    return {protocol:"TCP",dstPort:443,traffic:"unicast",...flow};
  }
  const endpoint=(cfg,id)=>byId(cfg?.aci?.endpoints,id)??byId(cfg?.sdwan?.endpoints,id);
  function failed(cfg,value) {
    const m=/^(aci|wan):(.+)$/.exec(value);
    return Boolean(m)&&(m[1]==="aci"?Boolean(byId(cfg?.aci?.spines,m[2])):Boolean(byId(cfg?.sdwan?.transports,m[2])??byId(cfg?.sdwan?.edges,m[2])));
  }
  const available=(preset,cfg)=>{
    const {source,destination,permit,replyTo,unavailableSpine}=preset.flow, c=permit??replyTo;
    return source!==destination&&Boolean(endpoint(cfg,source))&&Boolean(endpoint(cfg,destination))&&Boolean(cfg?.handoffs?.length)&&
      (!c||Boolean(contract(cfg,c)))&&(unavailableSpine===undefined||failed(cfg,unavailableSpine));
  };
  // The objects a use case needs: the ACI side as the ACI pack derives it for a flow to the hand-off's external EPG
  // (endpoint → EPG → BD → VRF, the L3Outs and external EPGs of that VRF, the contracts, the leaves), the SD-WAN side as the
  // SD-WAN pack does (host → LAN → VPN, every edge and TLOC), and the hand-off.
  function entitiesFor(pack,cfg) {
    const list=[], seen=new Set(), add=(type,id)=>{const k=type+"/"+id;if (!seen.has(k)&&find(cfg,type,id)) { seen.add(k); list.push({type,id}); }};
    const h=cfg.handoffs?.[0], ext=(cfg.aci?.externalEpgs??[]).find((e)=>e.l3out===h?.l3out);
    let aci;
    try { aci=Config.expand(cfg).aci; } catch { aci=cfg.aci; }
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        if (byId(cfg.aci?.endpoints,id)) {
          const flow=ext?{source:id,destination:"ext",externalFrom:ext.id}:{source:id,destination:id};
          for (const e of AciPacks.entitiesFor({presets:[{id:"x",flow}]},aci)) add("aci."+e.type,e.id);
          add("aci.endpoints",id);
        }
        const ep=byId(cfg.sdwan?.endpoints,id), lan=ep&&byId(cfg.sdwan.lans,ep.lan);
        if (ep) { add("sdwan.endpoints",ep.id); if (lan) { add("sdwan.lans",lan.id); add("sdwan.vpns",lan.vpn); } }
      }
    if (h) { add("handoffs",h.id); add("sdwan.vpns",h.vpn); }
    for (const e of cfg.sdwan?.edges??[]) add("sdwan.edges",e.id);
    for (const t of cfg.sdwan?.tlocs??[]) add("sdwan.tlocs",t.id);
    return list;
  }

  return {...Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor}),find,applyValues,resolve,listOf};
})();

if (typeof module!=="undefined") module.exports=E2ePacks;
