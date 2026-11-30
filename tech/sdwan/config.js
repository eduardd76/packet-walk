"use strict";
// Cisco SD-WAN pack: sample overlay and validation.
// The model is a Catalyst SD-WAN overlay with IOS XE WAN Edges: service VPNs, OMP routes that point at TLOCs
// (system IP, color, encapsulation), IPsec tunnels between TLOCs with BFD, color restrict, TLOC preference,
// and one centralized data policy applied from-service to a site list.
const SdwanConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;

  const demo = {
    version:1, overlay:"ACME-WAN", orgName:"ACME",
    controllers:[{id:"vsmart1",name:"vSmart-1",systemIp:"1.1.1.3"}],
    edges:[
      {id:"dc1",name:"DC-Edge-1",siteId:100,systemIp:"1.1.100.1"},
      {id:"br1",name:"Branch-1",siteId:201,systemIp:"1.1.201.1"},
      {id:"br2",name:"Branch-2",siteId:202,systemIp:"1.1.202.1"},
      {id:"br3",name:"Branch-3",siteId:203,systemIp:"1.1.203.1"}],
    // Display order only: which tunnel wins comes from the TLOC preference.
    transports:[
      {id:"mpls",name:"MPLS",color:"mpls",restrict:true},
      {id:"inet",name:"Internet",color:"biz-internet",restrict:false}],
    // One TLOC per edge per transport. preference is the OMP TLOC preference (default 0; higher wins;
    // equal preference = ECMP across those tunnels).
    tlocs:[
      {id:"dc1-mpls",edge:"dc1",transport:"mpls",ip:"172.16.100.1",interface:"Gi0/0/0",preference:100},
      {id:"dc1-inet",edge:"dc1",transport:"inet",ip:"203.0.113.100",interface:"Gi0/0/1",preference:0},
      {id:"br1-mpls",edge:"br1",transport:"mpls",ip:"172.16.201.1",interface:"Gi0/0/0",preference:100},
      {id:"br1-inet",edge:"br1",transport:"inet",ip:"198.51.100.201",interface:"Gi0/0/1",preference:0},
      {id:"br2-mpls",edge:"br2",transport:"mpls",ip:"172.16.202.1",interface:"Gi0/0/0",preference:100},
      {id:"br3-inet",edge:"br3",transport:"inet",ip:"198.51.100.203",interface:"Gi0/0/1",preference:0}],
    vpns:[{id:"corp",name:"Corporate",vpn:10},{id:"pos",name:"POS",vpn:20}],
    // Service-side subnets, advertised into OMP as routes in their VPN.
    lans:[
      {id:"dc-corp",edge:"dc1",vpn:"corp",prefix:"10.100.10.0/24",interface:"Gi0/0/2"},
      {id:"dc-pos",edge:"dc1",vpn:"pos",prefix:"10.100.20.0/24",interface:"Gi0/0/3"},
      {id:"b1-corp",edge:"br1",vpn:"corp",prefix:"10.201.10.0/24",interface:"Gi0/0/2"},
      {id:"b1-pos",edge:"br1",vpn:"pos",prefix:"10.201.20.0/24",interface:"Gi0/0/3"},
      {id:"b2-corp",edge:"br2",vpn:"corp",prefix:"10.202.10.0/24",interface:"Gi0/0/2"},
      {id:"b3-corp",edge:"br3",vpn:"corp",prefix:"10.203.10.0/24",interface:"Gi0/0/2"}],
    endpoints:[
      {id:"app1",name:"App-1",lan:"dc-corp",ip:"10.100.10.10"},
      {id:"pay1",name:"Pay-1",lan:"dc-pos",ip:"10.100.20.10"},
      {id:"pc1",name:"PC-1",lan:"b1-corp",ip:"10.201.10.11"},
      {id:"pc2",name:"PC-2",lan:"b1-corp",ip:"10.201.10.12"},
      {id:"pos1",name:"POS-1",lan:"b1-pos",ip:"10.201.20.11"},
      {id:"pc3",name:"PC-3",lan:"b2-corp",ip:"10.202.10.11"},
      {id:"pc4",name:"PC-4",lan:"b3-corp",ip:"10.203.10.11"}],
    // Centralized data policy: apply-policy site-list <sites> data-policy <name> from-service, for the listed
    // VPNs. Matches name lans (a data-prefix-list built from the lan's prefix), so mapped prefixes keep working.
    dataPolicy:{name:"DP-BRANCH",sites:["br1","br2","br3"],vpns:["corp"],defaultAction:"accept",
      sequences:[{seq:10,name:"block-ssh-to-dc",match:{dstLan:"dc-corp",protocol:"TCP",dstPort:22},action:"drop",count:"ssh-drop"}]}
  };

  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    check(cfg&&cfg.version===1&&text(cfg.overlay),"Use version 1 and an overlay name.");
    const groups={controllers:[1,3],edges:[1,24],transports:[1,8],tlocs:[1,192],vpns:[1,8],lans:[1,64],endpoints:[2,100]};
    const index={}, unnamed=new Set(["tlocs","lans"]);
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+(Array.isArray(items)?" (found "+items.length+").":"."));
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&(unnamed.has(key)||text(item.name)),
        "Each "+key+" entry needs an ID"+(unnamed.has(key)?".":" and a name."));
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    const ips=[...cfg.controllers,...cfg.edges].map(({systemIp})=>systemIp);
    check(ips.every((ip)=>ipNumber(ip)!==null),"Each edge and controller needs a system IP (IPv4).");
    unique(ips,"system IP");
    check(cfg.edges.every(({siteId})=>integer(siteId,1,4294967295)),"Each edge needs a site ID (a whole number).");
    check(cfg.transports.every(({color})=>text(color)),"Each transport needs a color, such as mpls or biz-internet.");
    unique(cfg.transports.map(({color})=>color),"transport color");

    index.tlocsOf=new Map(cfg.edges.map(({id})=>[id,[]]));
    for (const t of cfg.tlocs) {
      check(index.edges.has(t.edge)&&index.transports.has(t.transport),"TLOC "+t.id+" needs an existing edge and transport.");
      check(ipNumber(t.ip)!==null,"TLOC "+t.id+" needs its WAN interface address as IPv4.");
      check(t.preference===undefined||integer(t.preference,0,4294967295),"TLOC "+t.id+": preference is a whole number (0 by default).");
      check(!index.tlocsOf.get(t.edge).some((o)=>o.transport===t.transport),"An edge has one TLOC per transport: "+t.edge+" has two on "+t.transport+".");
      index.tlocsOf.get(t.edge).push(t);
    }
    unique(cfg.tlocs.map(({ip})=>ip),"TLOC address");
    for (const e of cfg.edges) check(index.tlocsOf.get(e.id).length>0,e.name+" has no TLOC: give it at least one transport.");

    check(cfg.vpns.every(({vpn})=>integer(vpn,1,65530)&&vpn!==512),"Service VPNs are numbered 1–511 or 513–65530 (VPN 0 is the transport VPN, 512 management).");
    unique(cfg.vpns.map(({vpn})=>vpn),"VPN number");
    index.lansOf=new Map(cfg.vpns.map(({id})=>[id,[]]));
    for (const lan of cfg.lans) {
      check(index.edges.has(lan.edge)&&index.vpns.has(lan.vpn),"LAN "+lan.id+" needs an existing edge and VPN.");
      const p=parsePrefix(lan.prefix);
      check(p&&p.network===p.ip,"LAN "+lan.id+": the prefix must look like 10.1.1.0/24.");
      for (const other of index.lansOf.get(lan.vpn)) {
        const q=parsePrefix(other.prefix);
        check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"LAN "+lan.id+" and "+other.id+" overlap in VPN "+index.vpns.get(lan.vpn).vpn+".");
      }
      index.lansOf.get(lan.vpn).push(lan);
    }
    for (const ep of cfg.endpoints) {
      const lan=index.lans.get(ep.lan);
      check(lan,ep.name+" needs an existing lan.");
      check(ipNumber(ep.ip)!==null&&inPrefix(parsePrefix(lan.prefix),ipNumber(ep.ip)),ep.name+": "+ep.ip+" must be inside "+lan.prefix+".");
    }
    unique(cfg.endpoints.map((ep)=>index.lans.get(ep.lan).vpn+"/"+ep.ip),"host address in one VPN");

    // Optional service-side BGP neighbors (a router on a LAN sub-interface, e.g. a data centre's L3Out). The routes they
    // advertise are redistributed into OMP in their VPN. index.routesOf: VPN → those routes, shaped like lans for the lookup.
    const neighbors=cfg.neighbors??[];
    check(Array.isArray(neighbors)&&neighbors.length<=16,"Use up to 16 neighbors.");
    for (const n of neighbors) check(n&&typeof n.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(n.id)&&text(n.name),"Each neighbors entry needs an ID and a name.");
    unique(neighbors.map(({id})=>id),"neighbors ID");
    index.neighbors=new Map(neighbors.map((n)=>[n.id,n]));
    index.routesOf=new Map(cfg.vpns.map(({id})=>[id,[]]));
    for (const n of neighbors) {
      check(index.edges.has(n.edge)&&index.vpns.has(n.vpn),"Neighbor "+n.id+" needs an existing edge and VPN.");
      check(text(n.interface)&&(n.vlan===undefined||integer(n.vlan,1,4094)),"Neighbor "+n.id+" needs an interface and, on a sub-interface, a VLAN 1–4094.");
      const own=parsePrefix(n.ip), peer=ipNumber(n.peer);
      check(/\//.test(n.ip??"")&&own&&own.length>=8&&own.length<=31&&peer!==null&&peer!==own.ip&&inPrefix(own,peer),
        "Neighbor "+n.id+" needs the edge's address with its prefix (for example 10.1.1.1/30) and a peer address in that subnet.");
      check(n.protocol==="BGP","Neighbor "+n.id+": service-side neighbors are BGP peers (protocol BGP).");
      check(Array.isArray(n.routes)&&n.routes.length>0&&n.routes.every((r)=>{const p=parsePrefix(r);return p&&p.network===p.ip;}),
        "Neighbor "+n.id+" needs the routes it advertises, as prefixes such as 198.51.100.0/24.");
      const vpnNo=index.vpns.get(n.vpn).vpn;
      for (const lan of index.lansOf.get(n.vpn)) {
        const q=parsePrefix(lan.prefix);
        check(!inPrefix(own,q.network)&&!inPrefix(q,own.network),"Neighbor "+n.id+": its subnet "+n.ip+" overlaps LAN "+lan.id+" in VPN "+vpnNo+".");
      }
      // A route may be shorter or longer than a LAN (longest prefix wins), but not the same prefix twice in one VPN.
      const taken=new Set([...index.lansOf.get(n.vpn),...index.routesOf.get(n.vpn)].map(({prefix})=>prefix));
      for (const r of n.routes) {
        check(!taken.has(r),"Neighbor "+n.id+": "+r+" is already a LAN or another neighbor's route in VPN "+vpnNo+".");
        taken.add(r);
        index.routesOf.get(n.vpn).push({id:n.id+":"+r,edge:n.edge,vpn:n.vpn,prefix:r,interface:n.interface+(n.vlan?"."+n.vlan:""),neighbor:n});
      }
    }

    const dp=cfg.dataPolicy;
    if (dp) {
      check(text(dp.name),"The data policy needs a name.");
      check(Array.isArray(dp.sites)&&dp.sites.every((id)=>index.edges.has(id)),"Every data-policy site must be an edge ID.");
      check(Array.isArray(dp.vpns)&&dp.vpns.every((id)=>index.vpns.has(id)),"Every data-policy VPN must be a VPN ID.");
      const action=(a)=>a==="accept"||a==="drop";
      check(dp.defaultAction===undefined||action(dp.defaultAction),"The data policy's default action is accept or drop (unset means drop).");
      check(Array.isArray(dp.sequences),"The data policy needs a sequences list.");
      unique(dp.sequences.map(({seq})=>seq),"data-policy sequence number");
      for (const s of dp.sequences) {
        const m=s.match??{};
        check(integer(s.seq,1,65535),"Sequence numbers are whole numbers 1–65535.");
        check([m.srcLan,m.dstLan].every((id)=>id===undefined||index.lans.has(id)),"Sequence "+s.seq+" matches a lan that does not exist.");
        check(m.protocol===undefined||["TCP","UDP","ICMP","any"].includes(m.protocol),"Sequence "+s.seq+": protocol is TCP, UDP, ICMP or any.");
        check(m.dstPort===undefined||integer(m.dstPort,1,65535),"Sequence "+s.seq+": dstPort is 1–65535.");
        check(action(s.action),"Sequence "+s.seq+": action is accept or drop.");
        check(s.count===undefined||/^[\w-]{1,32}$/.test(s.count),"Sequence "+s.seq+": count is a counter name (letters, digits, - and _).");
      }
    }
    return index;
  }

  return {demo,validate};
})();

if (typeof module!=="undefined") module.exports=SdwanConfig;
