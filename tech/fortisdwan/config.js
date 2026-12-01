"use strict";
// Fortinet SD-WAN pack: sample network and validation. FortiGates (FortiOS 7.x) with SD-WAN zones underlay (WAN ports) and overlay (IPsec tunnels),
// members on two transports, an IPsec overlay from each member to the hub (ADVPN), one performance SLA with measured
// values per member, SD-WAN rules (services) in order, and firewall policies whose dstintf is the SD-WAN zone.
const FortisdwanConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;

  const demo = {
    version:1, name:"ACME-FortiSDWAN",
    sites:[{id:"br1",name:"Branch-1",role:"spoke"},{id:"br2",name:"Branch-2",role:"spoke"},{id:"hub1",name:"Hub-1",role:"hub"}],
    transports:[{id:"mpls",name:"MPLS",internet:false},{id:"inet",name:"Internet",internet:true}],
    // Each entry is an underlay port (SD-WAN member in zone underlay) and its overlay tunnel over it (SD-WAN member in zone overlay):
    // the underlay interface, its overlay tunnel to the hub (spokes) or the dial-up tunnel (hub), the cost and
    // the values DC-SLA measures through the overlay (latency and jitter in ms, loss in %).
    members:[
      {id:"br1-p1",site:"br1",seq:1,interface:"port1",transport:"mpls",ip:"172.16.1.1",overlay:"H1_MPLS",cost:10,measured:{latency:20,jitter:2,loss:0}},
      {id:"br1-p2",site:"br1",seq:2,interface:"port2",transport:"inet",ip:"198.51.100.1",overlay:"H1_INET",cost:1,measured:{latency:45,jitter:6,loss:0.5}},
      {id:"br2-p1",site:"br2",seq:1,interface:"port1",transport:"mpls",ip:"172.16.2.1",overlay:"H1_MPLS",cost:10,measured:{latency:22,jitter:2,loss:0}},
      {id:"br2-p2",site:"br2",seq:2,interface:"port2",transport:"inet",ip:"198.51.100.2",overlay:"H1_INET",cost:1,measured:{latency:50,jitter:7,loss:0.4}},
      {id:"hub1-p1",site:"hub1",seq:1,interface:"port1",transport:"mpls",ip:"172.16.100.1",overlay:"EDGE_MPLS",cost:10,measured:{latency:1,jitter:0,loss:0}},
      {id:"hub1-p2",site:"hub1",seq:2,interface:"port2",transport:"inet",ip:"203.0.113.100",overlay:"EDGE_INET",cost:1,measured:{latency:1,jitter:0,loss:0}}],
    lans:[
      {id:"br1-lan",site:"br1",prefix:"10.10.1.0/24",interface:"port5"},
      {id:"br2-lan",site:"br2",prefix:"10.10.2.0/24",interface:"port5"},
      {id:"dc",site:"hub1",prefix:"10.100.0.0/16",interface:"port5"}],
    endpoints:[
      {id:"pc1",name:"PC-1",lan:"br1-lan",ip:"10.10.1.10"},
      {id:"phone1",name:"Phone-1",lan:"br1-lan",ip:"10.10.1.20"},
      {id:"pc2",name:"PC-2",lan:"br2-lan",ip:"10.10.2.10"},
      {id:"crm1",name:"CRM",lan:"dc",ip:"10.100.1.10"},
      {id:"pbx1",name:"PBX",lan:"dc",ip:"10.100.1.20"},
      {id:"o365",name:"Office365",internet:true,ip:"52.96.1.10"}],
    healthChecks:[{id:"dc-sla",name:"DC-SLA",server:"10.100.0.1",protocol:"ping",members:["H1_MPLS","H1_INET"],thresholds:{latency:150,jitter:30,loss:2}}],
    // SD-WAN rules (config system sdwan / config service), checked in order. mode: manual | priority (best quality) |
    // sla (lowest cost) | load-balance (maximize bandwidth). dst: LAN IDs; dstAddr: prefixes (an address object or ISDB entry).
    rules:[
      {id:1,name:"VoIP",dst:["dc"],protocol:"UDP",dstPort:5060,mode:"priority",healthCheck:"dc-sla",linkCostFactor:"latency",members:["H1_MPLS","H1_INET"]},
      {id:2,name:"CRM",dst:["dc"],protocol:"TCP",dstPort:443,mode:"sla",healthCheck:"dc-sla",members:["H1_INET","H1_MPLS"]},
      {id:3,name:"Office365",dstAddr:["52.96.0.0/14"],protocol:"TCP",dstPort:443,mode:"manual",members:["port2"]}],
    policies:[{id:1,name:"LAN-to-Overlay",srcintf:"port5",dstintf:"overlay",action:"accept",nat:false},
      {id:2,name:"LAN-to-Internet",srcintf:"port5",dstintf:"underlay",action:"accept",nat:true}]
  };

  function validate(cfg) {
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const num=(v,min,max)=>typeof v==="number"&&Number.isFinite(v)&&v>=min&&v<=max;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    check(cfg&&cfg.version===1&&text(cfg.name),"Use version 1 and a name.");
    const groups={sites:[2,24],transports:[1,4],members:[2,96],lans:[1,64],endpoints:[2,100],healthChecks:[0,8],rules:[0,64],policies:[0,64]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+".");
      if (key==="rules"||key==="policies") { check(items.every((r)=>integer(r?.id,1,4094)&&text(r.name)),"Each "+key+" entry needs a number ID and a name."); }
      else check(items.every((i)=>i&&typeof i.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(i.id)&&(["members","lans"].includes(key)||text(i.name))),"Each "+key+" entry needs an ID"+(["members","lans"].includes(key)?".":" and a name."));
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((i)=>[i.id,i]));
    }
    check(cfg.sites.every((s)=>s.role==="hub"||s.role==="spoke"),"Each site's role is hub or spoke.");
    const hubs=cfg.sites.filter((s)=>s.role==="hub");
    check(hubs.length===1,"Use exactly one hub site.");
    index.hub=hubs[0];
    index.membersOf=new Map(cfg.sites.map(({id})=>[id,[]]));
    for (const m of cfg.members) {
      check(index.sites.has(m.site)&&index.transports.has(m.transport),"Member "+m.id+" needs an existing site and transport.");
      check(text(m.interface)&&!index.membersOf.get(m.site).some((o)=>o.interface===m.interface),"Member "+m.id+" needs an interface not used by another member of "+m.site+".");
      check(!index.membersOf.get(m.site).some((o)=>o.transport===m.transport),"A site has one member per transport: "+m.site+" has two on "+m.transport+".");
      check(ipNumber(m.ip)!==null,"Member "+m.id+" needs its interface address as IPv4.");
      check(integer(m.cost,0,4294967295),"Member "+m.id+": cost is a whole number (0 or more).");
      check(integer(m.seq,1,512),"Member "+m.id+": seq-num is 1–512.");
      check(text(m.overlay),"Member "+m.id+" needs its overlay tunnel name.");
      const ms=m.measured;
      check(ms&&num(ms.latency,0,100000)&&num(ms.jitter,0,100000)&&num(ms.loss,0,100),"Member "+m.id+": measured latency and jitter (ms) and loss (0–100 %) are numbers.");
      index.membersOf.get(m.site).push(m);
    }
    unique(cfg.members.map(({ip})=>ip),"member address");
    for (const s of cfg.sites) { check(index.membersOf.get(s.id).length>0,s.name+" has no SD-WAN member."); index.membersOf.get(s.id).sort((a,b)=>a.seq-b.seq); }
    const lansSeen=[];
    for (const lan of cfg.lans) {
      check(index.sites.has(lan.site),"LAN "+lan.id+" needs an existing site.");
      const p=parsePrefix(lan.prefix);
      check(p&&p.network===p.ip,"LAN "+lan.id+": the prefix must look like 10.1.1.0/24.");
      for (const o of lansSeen) { const q=parsePrefix(o.prefix); check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"LAN "+lan.id+" and "+o.id+" overlap."); }
      lansSeen.push(lan);
    }
    for (const ep of cfg.endpoints) {
      check(ipNumber(ep.ip)!==null,ep.name+" needs an IPv4 address.");
      if (ep.internet) check(cfg.lans.every((l)=>!inPrefix(parsePrefix(l.prefix),ipNumber(ep.ip))),ep.name+" is on the Internet, so "+ep.ip+" must be outside every LAN.");
      else { const lan=index.lans.get(ep.lan); check(lan,ep.name+" needs an existing lan (or internet: true).");
        check(inPrefix(parsePrefix(lan.prefix),ipNumber(ep.ip)),ep.name+": "+ep.ip+" must be inside "+lan.prefix+"."); }
    }
    unique(cfg.endpoints.map(({ip})=>ip),"host address");
    const spokeIfs=new Set(cfg.members.filter((m)=>index.sites.get(m.site).role==="spoke").flatMap((m)=>[m.interface,m.overlay]));
    const overlays=new Set(cfg.members.map((m)=>m.overlay));
    for (const h of cfg.healthChecks) {
      const t=h.thresholds??{};
      check(ipNumber(h.server)!==null&&["ping","http","tcp-echo","udp-echo","dns","twamp"].includes(h.protocol),"Health check "+h.id+" needs a server (IPv4) and a protocol (ping, http, …).");
      check(num(t.latency,1,10000000)&&num(t.jitter,1,10000000)&&num(t.loss,0,100),"Health check "+h.id+": the SLA thresholds are latency and jitter (ms) and loss (%).");
      check(Array.isArray(h.members)&&h.members.every((i)=>overlays.has(i)),"Health check "+h.id+": every member is an overlay (the probes go through the tunnels).");
    }
    const modes=["manual","priority","sla","load-balance"];
    for (const r of cfg.rules) {
      check(modes.includes(r.mode),"Rule "+r.id+": mode is manual, priority, sla or load-balance.");
      check(Array.isArray(r.members)&&r.members.length>0&&r.members.every((i)=>spokeIfs.has(i)),"Rule "+r.id+": every member is an SD-WAN interface of the spokes.");
      check(r.mode==="manual"||index.healthChecks.has(r.healthCheck),"Rule "+r.id+" ("+r.mode+") needs an existing health check.");
      check(r.mode!=="priority"||["latency","jitter","packet-loss"].includes(r.linkCostFactor),"Rule "+r.id+": linkCostFactor is latency, jitter or packet-loss.");
      check((r.dst??[]).every((id)=>index.lans.has(id))&&(r.dstAddr??[]).every((p)=>{const q=parsePrefix(p);return q&&q.network===q.ip;}),"Rule "+r.id+": dst names LANs and dstAddr holds prefixes.");
      check(r.protocol===undefined||["TCP","UDP","ICMP","any"].includes(r.protocol),"Rule "+r.id+": protocol is TCP, UDP, ICMP or any.");
      check(r.dstPort===undefined||integer(r.dstPort,1,65535),"Rule "+r.id+": dstPort is 1–65535.");
    }
    for (const p of cfg.policies) {
      check(["accept","deny"].includes(p.action),"Policy "+p.id+": action is accept or deny.");
      check(text(p.srcintf)&&text(p.dstintf),"Policy "+p.id+" needs srcintf and dstintf.");
      check(["overlay","underlay","any"].includes(p.dstintf),"Policy "+p.id+": dstintf is the SD-WAN zone overlay or underlay.");
      check(p.dstPort===undefined||integer(p.dstPort,1,65535),"Policy "+p.id+": dstPort is 1–65535.");
    }
    return index;
  }

  return {demo,validate};
})();

if (typeof module!=="undefined") module.exports=FortisdwanConfig;
