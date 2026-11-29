"use strict";

// Use-case packs: what a learner picks, which traces it offers, which config it needs, and how to verify it on a leaf.
// Everything here is data or a pure function so it can be tested in Node; app.js owns the DOM.
const TwinPacks = (() => {
  const Lab = typeof AciLab!=="undefined" ? AciLab : require("./model.js");
  const Config = typeof TwinConfig!=="undefined" ? TwinConfig : require("./config.js");
  // Editable fields per entity type. IDs are never editable, so presets keep working on a mapped config.
  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"leaf",label:"Leaf",type:"ref",of:"leaves"},{key:"ip",label:"IPv4 address",type:"text"},
      {key:"mac",label:"MAC (xxxx.xxxx.xxxx)",type:"text"},{key:"port",label:"Interface",type:"text"},{key:"vlan",label:"Access VLAN",type:"int"}],
    epgs:[{key:"name",label:"Name",type:"text"},{key:"pcTag",label:"pcTag",type:"int"},{key:"isolated",label:"Intra-EPG isolation",type:"bool"},
      {key:"preferredGroup",label:"Preferred-group member",type:"bool",optional:true}],
    bds:[{key:"name",label:"Name",type:"text"},{key:"gateway",label:"Gateway / prefix",type:"text"},{key:"vnid",label:"BD VNID",type:"int"},
      {key:"unknownUnicast",label:"L2 unknown unicast",type:"enum",options:["proxy","flood"],optional:true},
      {key:"arpFlooding",label:"ARP flooding",type:"bool",optional:true},
      {key:"gipo",label:"GIPo (multicast group)",type:"text",optional:true}],
    vrfs:[{key:"name",label:"Name",type:"text"},{key:"vnid",label:"VRF VNID",type:"int"},{key:"pcTag",label:"VRF pcTag",type:"int",optional:true},
      {key:"enforced",label:"Policy enforced",type:"bool",optional:true,default:true},
      {key:"preferredGroup",label:"Preferred group enabled",type:"bool",optional:true}],
    contracts:[{key:"name",label:"Name",type:"text"},{key:"protocol",label:"Protocol",type:"enum",options:["TCP","UDP"]},
      {key:"ports",label:"Destination ports",type:"ports"},
      {key:"applyBothDirections",label:"Apply both directions",type:"bool",optional:true,default:true},
      {key:"reverseFilterPorts",label:"Reverse filter ports",type:"bool",optional:true,default:true}],
    externalEpgs:[{key:"name",label:"Name",type:"text"},{key:"pcTag",label:"pcTag",type:"int"},
      {key:"subnets",label:"Subnets (longest prefix wins)",type:"list"}],
    l3outs:[{key:"name",label:"Name",type:"text"},{key:"leaf",label:"Border leaf",type:"ref",of:"leaves"},{key:"port",label:"Interface",type:"text"},
      {key:"vlan",label:"Sub-interface VLAN",type:"int",optional:true},{key:"ip",label:"Interface IP / prefix",type:"text"},
      {key:"peer",label:"Peer router IP",type:"text"},{key:"protocol",label:"Routing protocol",type:"enum",options:["BGP","OSPF","EIGRP","Static"]},
      {key:"routes",label:"Routes learned from the peer",type:"list"}],
    leaves:[{key:"name",label:"Name",type:"text"},{key:"tep",label:"TEP address",type:"text"}]
  };
  const typeLabels = {endpoints:"Endpoint",epgs:"EPG",externalEpgs:"External EPG",bds:"Bridge domain",vrfs:"VRF",
    l3outs:"L3Out",contracts:"Contract",leaves:"Leaf"};

  const packs = [
    {id:"routing",group:"Inside the fabric",title:"Routing between leaves",
      summary:"Hosts in different BDs of one VRF, on different leaves. The ingress leaf routes, wraps the packet in VXLAN with the VRF VNID, and applies the contract before the packet uses the fabric.",
      presets:[
        {id:"permit",label:"Permit {protocol}/{port}",flow:{source:"web01",destination:"api01",permit:"web-orders"}},
        {id:"deny",label:"Deny {protocol}/{port}",flow:{source:"web01",destination:"api01",avoid:"web-orders"}},
        {id:"reports",label:"Reporting to Orders",flow:{source:"rep01",destination:"api01",permit:"report-orders"}},
        {id:"alternate",label:"Alternate spine",flow:{source:"web01",destination:"api01",permit:"web-orders",unavailableSpine:"s201"}}],
      verify:["show endpoint ip {endpoints.api01.ip}  (Leaf 101: remote via tunnel; Leaf 102: local port)",
        "show system internal epm endpoint ip {endpoints.api01.ip}  (Leaf 101)",
        "show zoning-rule scope {vrfs.prod.vnid}  (Leaf 101)",
        "show logging ip access-list internal packet-log deny  (Leaf 101, after the Deny trace)",
        "contract_parser.py --vrf {tenant}:{vrfs.prod.name}  (Leaf 101: zoning rules with EPG names)"]},
    {id:"bridging",group:"Inside the fabric",title:"Bridging between leaves",
      summary:"Two hosts in the same BD and EPG on different leaves. The frame is switched, not routed, and crosses the fabric with the BD VNID.",
      presets:[{id:"bridge",label:"Same-BD bridging",flow:{source:"web01",destination:"web02",dstPort:8443}}],
      verify:["show endpoint mac {endpoints.web02.mac}  (Leaf 101: remote; Leaf 102: local)",
        "show system internal epm endpoint mac {endpoints.web02.mac}  (Leaf 101)",
        "show vlan extended  (either leaf: access VLAN → internal VLANs)"]},
    {id:"learning",group:"Inside the fabric",title:"Before the destination is learned",
      summary:"The first packet of a flow: the ingress leaf has not learned the remote host, so the spine proxy finds it and the egress leaf applies the contract.",
      presets:[
        {id:"proxy",label:"First packet via spine proxy",flow:{source:"web01",destination:"api01",permit:"web-orders",learned:false}},
        {id:"egress-deny",label:"Dropped at egress leaf",flow:{source:"web01",destination:"api01",avoid:"web-orders",learned:false}}],
      verify:["show system internal epm endpoint ip {endpoints.api01.ip}  (Leaf 101: no entry until it learns Orders-01)",
        "show coop internal info ip-db key {vrfs.prod.vnid} {endpoints.api01.ip}  (spine)",
        "show zoning-rule scope {vrfs.prod.vnid}  (Leaf 102)",
        "show logging ip access-list internal packet-log deny  (Leaf 102, after the egress drop)"]},
    {id:"local",group:"Inside one leaf",title:"Traffic inside one leaf",
      summary:"Both hosts on the same leaf: bridged in one EPG, bridged between EPGs of one BD, or routed between BDs. The packet never enters the fabric.",
      presets:[
        {id:"local-epg",label:"Same EPG",flow:{source:"web01",destination:"web03",dstPort:8443}},
        {id:"local-bd",label:"EPGs in one BD",flow:{source:"adm01",destination:"web01",permit:"admin-web"}},
        {id:"local-routed",label:"Routed between BDs",flow:{source:"web02",destination:"api01",permit:"web-orders"}}],
      verify:["show endpoint ip {endpoints.web01.ip}  (Leaf 101)","show vlan extended  (Leaf 101)",
        "show zoning-rule scope {vrfs.prod.vnid}  (Leaf 101)"]},
    {id:"arp",group:"ARP & flooding",title:"ARP",
      summary:"How an ARP request travels: straight to the target when ARP flooding is off, through the BD's GIPo when it is on, or answered by the leaf when the host ARPs for its gateway.",
      presets:[
        {id:"arp-direct",label:"ARP, no flooding",flow:{source:"web01",destination:"web02",traffic:"arp"}},
        {id:"arp-flood",label:"ARP flooded via GIPo",flow:{source:"bil01",destination:"bil02",traffic:"arp"}},
        {id:"arp-gateway",label:"ARP for the gateway",flow:{source:"web01",destination:"api01",traffic:"arp"}}],
      verify:["show endpoint ip {endpoints.web02.ip}  (Leaf 101)","show zoning-rule | grep implarp  (any leaf)",
        "moquery -c fvBD -f 'fv.BD.name==\"{bds.legacy.name}\"'  (APIC: arpFlood, bcastP)"]},
    {id:"flooding",group:"ARP & flooding",title:"Flooding unknown unicast",
      summary:"The first packet in a BD set to flood: instead of asking the spine proxy, the leaf floods through the BD's multicast group and the leaf with the destination applies the contract.",
      presets:[{id:"flood-unknown",label:"Unknown unicast flooded",flow:{source:"bil01",destination:"bil02",dstPort:8443,learned:false}}],
      verify:["moquery -c fvBD -f 'fv.BD.name==\"{bds.legacy.name}\"'  (APIC: unkMacUcastAct, bcastP)",
        "show system internal epm endpoint mac {endpoints.bil02.mac}  (Leaf 102: local; Leaf 101: learned once Billing-02 replies)"]},
    {id:"l3out",group:"North-south",title:"L3Out to outside networks",
      summary:"Traffic between a fabric host and an outside address through the border leaf’s L3Out. Routes decide where the packet goes; external EPG subnets decide its policy group by longest prefix. Policy runs on the leaf with the endpoint, not on the border leaf.",
      presets:[
        {id:"l3out-out",label:"Web to the internet",flow:{source:"web01",destination:"ext",externalFrom:"internet",permit:"web-internet"}},
        {id:"l3out-partner",label:"Partner into Web (/24 wins)",flow:{source:"ext",externalFrom:"partner",destination:"web01",permit:"partner-web"}},
        {id:"l3out-blocked",label:"Internet into Web (0/0, dropped)",flow:{source:"ext",externalFrom:"internet",destination:"web01",portFrom:"partner-web"}},
        {id:"l3out-border",label:"From a host on the border leaf",flow:{source:"web02",destination:"ext",externalFrom:"internet",permit:"web-internet"}}],
      verify:["show ip route vrf {tenant}:{vrfs.prod.name}  (border leaf: routes from {l3outs.wan.peer})",
        "show bgp ipv4 unicast summary vrf {tenant}:{vrfs.prod.name}  (border leaf)",
        "show system internal policy-mgr prefix  (compute leaf: external EPG prefixes and pcTags)",
        "show zoning-rule scope {vrfs.prod.vnid}  (compute leaf: 16385 → 15 outbound, {vrfs.prod.pcTag} → 16385 inbound)",
        "moquery -c l3extSubnet  (APIC: external EPG subnets and their scope)"]},
    {id:"contracts",group:"Policy",title:"Contract direction and replies",
      summary:"A contract permits consumer → provider on the destination port. Replies come back through the return rule, which reverse filter ports make match the source port. A provider cannot open sessions to its consumer. vzAny and the preferred group change which groups a rule covers.",
      presets:[
        {id:"reply",label:"Reply Orders → Web",flow:{source:"api01",destination:"web01",replyTo:"web-orders"}},
        {id:"provider-opens",label:"Orders opens to Web (dropped)",flow:{source:"api01",destination:"web01",portFrom:"web-orders"}},
        {id:"no-reverse",label:"Reply without reverse ports (dropped)",flow:{source:"api01",destination:"rep01",replyTo:"report-orders"}},
        {id:"vzany",label:"vzAny: Billing to Orders metrics",flow:{source:"bil01",destination:"api01",permit:"any-metrics"}},
        {id:"preferred",label:"Preferred group: Admin to Billing",flow:{source:"adm01",destination:"bil01",dstPort:8443}},
        {id:"preferred-out",label:"Member to non-member (dropped)",flow:{source:"adm01",destination:"api01",dstPort:8443}}],
      verify:["show zoning-rule scope {vrfs.prod.vnid}  (any leaf: rules per pcTag pair, with sport or dport)",
        "contract_parser.py --vrf {tenant}:{vrfs.prod.name}  (leaf: the same rules with EPG names)",
        "show logging ip access-list internal packet-log deny  (the leaf that dropped the packet)",
        "moquery -c vzSubj  (APIC: revFltPorts per contract subject)",
        "moquery -c vzAny  (APIC: prefGrMemb and the VRF’s vzAny contracts)"]}
  ];

  const find = (cfg,type,id) => cfg[type]?.find((item)=>item.id===id);

  // Presets name outside addresses through external EPGs, so they follow a learner's mapped subnets: pick an
  // address that longest-prefix classification really puts in that EPG and that is not inside a fabric BD.
  const outsideCandidates=["198.19.99.10","100.64.99.10","172.31.99.10","10.255.99.10","192.168.255.10","203.0.113.250"];
  function outsideAddress(cfg,extId) {
    const ext=find(cfg,"externalEpgs",extId), out=ext&&find(cfg,"l3outs",ext.l3out);
    if (!out) return null;
    const inFabric=(ip)=>cfg.bds.some((bd)=>{
      const [net,len]=bd.gateway.split("/"), size=2**(32-Number(len));
      return Math.floor(Config.ipNumber(ip)/size)===Math.floor(Config.ipNumber(net)/size);
    });
    const fits=(ip)=>!inFabric(ip)&&Lab.classifyExternal(cfg,out.vrf,ip)?.ext.id===extId;
    const fromSubnets=ext.subnets.flatMap((subnet)=>{
      const prefix=Config.parsePrefix(subnet);
      if (!prefix||prefix.length===0) return [];
      return [15,1,2,3,10,20,100].filter((n)=>n<prefix.size-1).map((n)=>
        [24,16,8,0].map((shift)=>Math.floor((prefix.ip+n)/2**shift)%256).join("."));
    });
    return [...fromSubnets,...outsideCandidates].find(fits)??null;
  }

  // Presets name ports through contracts, so they stay right after a learner remaps the contract:
  // {permit:"web-orders"} uses the contract's first port; {avoid:"web-orders"} picks a port it does not allow.
  const avoidPorts=[22,23,3389,445,21,8080];
  function resolveFlow(preset,cfg) {
    const {permit,avoid,portFrom,replyTo,externalFrom,...flow}=preset.flow;
    if (externalFrom) flow.externalIp=outsideAddress(cfg,externalFrom);
    const reply=find(cfg,"contracts",replyTo);
    if (reply) return {traffic:"unicast",...flow,protocol:reply.protocol,srcPort:reply.ports[0],dstPort:51000};
    const contract=find(cfg,"contracts",permit??portFrom??avoid);
    if (contract) {
      flow.protocol=contract.protocol;
      flow.dstPort=permit||portFrom?contract.ports[0]:avoidPorts.find((p)=>!contract.ports.includes(p))??
        [...Array(65535).keys()].map((n)=>n+1).find((p)=>!contract.ports.includes(p));
    }
    return {protocol:"TCP",dstPort:8443,...flow};
  }
  const side = (id,preset,cfg) => id==="ext"?Boolean(preset.flow.externalFrom&&outsideAddress(cfg,preset.flow.externalFrom)):Boolean(find(cfg,"endpoints",id));
  const available = (preset,cfg) => {
    const {source,destination,permit,avoid,portFrom,replyTo}=preset.flow, contract=permit??portFrom??avoid??replyTo;
    return source!==destination&&side(source,preset,cfg)&&side(destination,preset,cfg)&&(!contract||Boolean(find(cfg,"contracts",contract)));
  };
  const label = (preset,cfg) => {
    const flow=resolveFlow(preset,cfg);
    return preset.label.replace("{port}",flow.dstPort).replace("{protocol}",flow.protocol);
  };

  // The config a pack needs, derived from its presets: endpoints → EPGs → BDs → VRFs, the contracts
  // between those EPGs, and both leaves. Deriving it keeps the form right when a learner remaps things.
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),epgs:new Set(),externalEpgs:new Set(),bds:new Set(),vrfs:new Set(),l3outs:new Set(),contracts:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg))) {
      const ext=preset.flow.externalFrom&&find(cfg,"externalEpgs",preset.flow.externalFrom);
      if (ext) {
        // Classification is VRF-wide, so every external EPG in the VRF competes and belongs in the form.
        const vrf=find(cfg,"l3outs",ext.l3out).vrf;
        for (const out of (cfg.l3outs??[]).filter((o)=>o.vrf===vrf)) ids.l3outs.add(out.id);
        for (const e of (cfg.externalEpgs??[]).filter((e)=>ids.l3outs.has(e.l3out))) ids.externalEpgs.add(e.id);
      }
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id), epg=ep&&find(cfg,"epgs",ep.epg), bd=epg&&find(cfg,"bds",epg.bd);
        if (ep) ids.endpoints.add(ep.id);
        if (epg) ids.epgs.add(epg.id);
        if (bd) { ids.bds.add(bd.id); ids.vrfs.add(bd.vrf); }
      }
    }
    const inPack=(id)=>ids.epgs.has(id)||ids.externalEpgs.has(id);
    for (const c of cfg.contracts) {
      const sides=[c.consumer,c.provider].filter((id)=>id!=="any");
      if (sides.length&&sides.every(inPack)) ids.contracts.add(c.id);
    }
    const list=Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id})));
    return [...list,...cfg.leaves.map(({id})=>({type:"leaves",id}))];
  }

  // Turn form text back into config values. Throws with a message that names the entity and field.
  function coerce(field,raw,where) {
    const text=typeof raw==="string"?raw.trim():raw;
    if (field.type==="bool") return Boolean(raw);
    if (field.optional&&text==="") return undefined;
    if (field.type==="int") {
      if (!/^\d+$/.test(text)) throw new Error(where+" · "+field.label+" needs a whole number.");
      return Number(text);
    }
    if (field.type==="list") {
      const parts=text.split(/[\s,]+/).filter(Boolean);
      if (!parts.length) throw new Error(where+" · "+field.label+" needs at least one entry.");
      return parts;
    }
    if (field.type==="ports") {
      const parts=text.split(/[\s,]+/).filter(Boolean);
      if (!parts.length||parts.some((p)=>!/^\d+$/.test(p))) throw new Error(where+" · "+field.label+" needs port numbers separated by commas.");
      return parts.map(Number);
    }
    return text;
  }

  // values: [{type,id,key,raw}]. Returns a new config; the caller validates it with TwinConfig.validate.
  function applyValues(cfg,values) {
    const next=JSON.parse(JSON.stringify(cfg));
    for (const {type,id,key,raw} of values) {
      const item=find(next,type,id), field=schema[type]?.find((f)=>f.key===key);
      if (!item||!field) throw new Error("Unknown field "+type+"/"+id+"/"+key+".");
      const value=coerce(field,raw,typeLabels[type]+" "+(item.name||id));
      if (value===undefined) delete item[key]; else item[key]=value;
    }
    return next;
  }

  // Fill {type.id.key} placeholders (and {tenant}) from the active config, so commands use the learner's values.
  function resolve(template,cfg) {
    return template.replace(/\{([^}]+)\}/g,(match,path)=>{
      if (path==="tenant") return cfg.tenant;
      const [type,id,key]=path.split(".");
      const value=find(cfg,type,id)?.[key];
      return value===undefined?match:String(value);
    });
  }

  return {schema,typeLabels,packs,available,resolveFlow,outsideAddress,label,entitiesFor,applyValues,resolve,find};
})();

if (typeof module!=="undefined") module.exports=TwinPacks;
