"use strict";
// Campus flavor Multicast (PIM · IGMP), Cisco IOS XE: PIM sparse mode with a static RP, SSM, IGMP and IGMP snooping on
// the same lab as Routing (its routers, links and OSPF costs give the unicast RIB that RPF uses) and Switching (its
// access switches carry the receivers). The flavor owns one key, mcast; tech/campus/mcast-state.js computes the state.
const CampusMulticast = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,isMac,ipString}=Core.net;

  // ---- The sample: an RP on Core-2, sources in the data centre, receivers on the access switches ----
  const sample={mcast:{
    rps:[{id:"rp-core2",address:"10.255.0.4",groups:"239.1.0.0/16",acl:"MCAST-ASM"}],
    ssm:"232.0.0.0/8",
    mistakenRp:"10.255.0.3",
    groups:[
      {id:"video",name:"Video",address:"239.1.1.1",port:5004},{id:"ticker",name:"Ticker",address:"239.1.1.2",port:5004},
      {id:"trainer",name:"Trainer",address:"239.1.1.3",port:5004},{id:"lab",name:"Lab",address:"239.2.2.2",port:5004},
      {id:"feed",name:"Feed",address:"232.1.1.1",port:5004}],
    sources:[
      {id:"video-1",name:"Video-1",ip:"10.2.10.20",mac:"0050.56b2.1020",network:"srv-100",group:"video",ttl:32},
      {id:"ticker",name:"Ticker",ip:"10.2.10.21",mac:"0050.56b2.1021",network:"srv-100",group:"ticker",ttl:1},
      {id:"trainer",name:"Trainer",ip:"10.2.10.22",mac:"0050.56b2.1022",network:"srv-100",group:"trainer",ttl:8},
      {id:"feed-1",name:"Feed-1",ip:"10.2.10.23",mac:"0050.56b2.1023",network:"srv-100",group:"feed",ttl:32},
      {id:"lab-cam",name:"Lab-Cam",ip:"10.2.10.24",mac:"0050.56b2.1024",network:"srv-100",group:"lab",ttl:32}],
    receivers:[
      {id:"pc-a",name:"PC-A",ip:"10.1.10.10",mac:"0050.56a1.1010",switch:"acc1",port:"Gi1/0/7",vlan:10,network:"users-10",igmp:2,joins:["video","ticker","trainer","lab","feed"]},
      {id:"pc-c",name:"PC-C",ip:"10.1.10.13",mac:"0050.56a1.1013",switch:"acc1",port:"Gi1/0/8",vlan:10,network:"users-10",igmp:2,joins:["video"]},
      {id:"pc-b",name:"PC-B",ip:"10.1.20.10",mac:"0050.56a1.2010",switch:"acc2",port:"Gi1/0/9",vlan:20,network:"users-20",igmp:3,joins:["video","trainer",{group:"feed",sources:["feed-1"]}]}],
    thresholds:[{id:"d2-v20",network:"users-20",ttl:16}],
    mroutes:[{id:"d2-rp",router:"dist2",prefix:"10.255.0.4/32",nextHop:"10.0.0.10"}],
  }};

  // ---- Validation (index.mcast; null without the key) ----
  function validate(cfg,index) {
    if (cfg.mcast===undefined) { index.mcast=null; return; }
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const m=cfg.mcast, I=index.routing, W=index.switching;
    check(m&&typeof m==="object"&&!Array.isArray(m),"mcast is an object (rps, ssm, groups, sources, receivers, thresholds, mroutes).");
    check(I,"Multicast needs the routing part of the lab (routers, rlinks, networks): RPF uses its unicast routes.");
    check(W,"Multicast needs the switching part of the lab (switches, vlans, trunks): the receivers hang off its access switches.");
    const list=(k,max,need)=>{const v=m[k]??[];check(Array.isArray(v)&&v.length<=max&&(!need||v.length),"mcast."+k+" is a list"+(need?" with at least one entry":"")+" (at most "+max+").");return v;};
    const ids=(arr,what)=>{const s=new Set();for(const x of arr){check(x&&typeof x.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(x.id),"Each "+what+" needs an ID: a letter, then letters, digits, - or _.");check(!s.has(x.id),"Duplicate "+what+" ID "+x.id+".");s.add(x.id);}};
    const ip=(v,where)=>{check(ipNumber(v)!==null,where+" must be an IPv4 address ("+v+" is not).");return v;};
    const MC=parsePrefix("224.0.0.0/4");
    const prefix=(v,where)=>{const p=parsePrefix(v);check(p&&p.ip===p.network,where+": "+v+" is not a prefix (network/length with no host bits).");return ipString(p.network)+"/"+p.length;};
    const mprefix=(v,where)=>{const t=prefix(v,where), p=parsePrefix(t);check(p.length>=4&&inPrefix(MC,p.network),where+": "+v+" is not inside 224.0.0.0/4.");return t;};
    const int=(v,lo,hi,where)=>check(Number.isInteger(v)&&v>=lo&&v<=hi,where+" must be a whole number "+lo+"–"+hi+".");
    const name=(x,what)=>check(typeof x.name==="string"&&x.name.trim()&&x.name.length<=40,what+" "+x.id+" needs a name.");
    const routerOf=(addr)=>{const o=I.owner.get(addr);return o?.kind==="router"?o.id:null;};
    const ssm=mprefix(m.ssm??"232.0.0.0/8","mcast.ssm");
    const rps=list("rps",8).map((r)=>({...r})); ids(rps,"RP");
    for (const r of rps) {
      ip(r.address,"RP "+r.id+": address");
      check(routerOf(r.address),"RP "+r.address+" is not an address of any router (use a router's Loopback0, e.g. 10.255.0.4).");
      r.groups=mprefix(r.groups,"RP "+r.id+": groups");
      check(typeof r.acl==="string"&&/^[\w-]{1,40}$/.test(r.acl),"RP "+r.id+" needs an ACL name for its group range (e.g. MCAST-ASM).");
    }
    if (m.mistakenRp!==undefined) { ip(m.mistakenRp,"mcast.mistakenRp"); check(routerOf(m.mistakenRp),"mcast.mistakenRp "+m.mistakenRp+" is not an address of any router."); }
    const groups=list("groups",32,true); ids(groups,"group");
    const G=new Map(), byAddr=new Map();
    for (const g of groups) {
      name(g,"Group"); ip(g.address,"Group "+g.name+": address");
      check(inPrefix(MC,ipNumber(g.address)),"Group "+g.name+": "+g.address+" is not a multicast group address (224.0.0.0/4).");
      check(!inPrefix(parsePrefix("224.0.0.0/24"),ipNumber(g.address)),"Group "+g.name+": "+g.address+" is link-local (224.0.0.0/24): routers never forward it.");
      check(!byAddr.has(g.address),"Duplicate group "+g.address+" ("+byAddr.get(g.address)+" and "+g.name+").");
      int(g.port,1,65535,"Group "+g.name+": UDP port");
      G.set(g.id,g); byAddr.set(g.address,g.name);
    }
    const net=(id,where)=>{const n=I.nets.get(id);check(n&&!n.loopback,where+": unknown network "+id+".");return n;};
    const inNet=(n,addr)=>inPrefix(parsePrefix(n.prefix),ipNumber(addr))&&addr!==n.gw;
    const sources=list("sources",32); ids(sources,"source");
    for (const s of sources) {
      name(s,"Source"); const n=net(s.network,"Source "+s.name); ip(s.ip,"Source "+s.name+": ip");
      check(inNet(n,s.ip),"Source "+s.name+": "+s.ip+" is not in "+s.network+" ("+n.prefix+") or is its gateway.");
      check(isMac(s.mac),"Source "+s.name+": mac must look like 0050.56b2.1020.");
      check(G.has(s.group),"Source "+s.name+": unknown group "+s.group+".");
      int(s.ttl,1,255,"Source "+s.name+": TTL");
    }
    const receivers=list("receivers",32).map((r)=>({...r})); ids(receivers,"receiver");
    const ports=new Map();
    for (const h of W.hosts.values()) ports.set(h.switch+"|"+h.port,h.name);
    for (const t of W.trunks.values()) { ports.set(t.a+"|"+t.aPort,"trunk "+t.id); ports.set(t.b+"|"+t.bPort,"trunk "+t.id); }
    for (const r of receivers) {
      name(r,"Receiver"); const where="Receiver "+r.name, n=net(r.network,where); ip(r.ip,where+": ip");
      check(inNet(n,r.ip),where+": "+r.ip+" is not in "+r.network+" ("+n.prefix+") or is its gateway.");
      check(isMac(r.mac),where+": mac must look like 0050.56a1.1010.");
      const sw=W.switches.get(r.switch);
      check(sw&&sw.role==="access",where+": unknown access switch "+r.switch+".");
      check(typeof r.port==="string"&&r.port,where+" needs its access port (e.g. Gi1/0/7).");
      check(!ports.has(r.switch+"|"+r.port),where+": "+sw.name+" "+r.port+" is already used by "+ports.get(r.switch+"|"+r.port)+".");
      ports.set(r.switch+"|"+r.port,r.name);
      const v=[...W.vlans.values()].find((x)=>x.vlan===r.vlan);
      check(v&&v.subnet&&parsePrefix(v.subnet)?.network===parsePrefix(n.prefix).network,where+": VLAN "+r.vlan+" is not the VLAN of "+n.prefix+".");
      check([...W.trunks.values()].some((t)=>[t.a,t.b].includes(r.switch)&&[t.a,t.b].includes(n.router)&&W.allowed.get(t.id).has(r.vlan)),
        where+": "+sw.name+" has no trunk carrying VLAN "+r.vlan+" to "+I.R.get(n.router).name+", the router of "+n.prefix+".");
      check(r.igmp===2||r.igmp===3,where+": igmp is 2 or 3 (the IGMP version the host reports with).");
      check(Array.isArray(r.joins),where+": joins is a list of group IDs (or {group, sources} for IGMPv3 INCLUDE).");
      r.joins=r.joins.map((j)=>typeof j==="string"?{group:j}:j);
      for (const j of r.joins) {
        check(j&&G.has(j.group),where+": unknown group "+j?.group+".");
        if (j.sources!==undefined) {
          check(r.igmp===3,where+": a source list (INCLUDE) needs IGMPv3; only IGMPv3 names sources.");
          check(Array.isArray(j.sources)&&j.sources.length&&j.sources.every((s)=>sources.some((x)=>x.id===s)),where+": sources for "+j.group+" must be source IDs.");
          check(inPrefix(parsePrefix(ssm),ipNumber(G.get(j.group).address)),where+": INCLUDE source lists are modelled in the SSM range ("+ssm+") only.");
        }
      }
    }
    const thresholds=list("thresholds",32); ids(thresholds,"TTL threshold");
    for (const t of thresholds) { net(t.network,"TTL threshold "+t.id); int(t.ttl,0,255,"TTL threshold "+t.id+": ttl"); }
    const mroutes=list("mroutes",32); ids(mroutes,"static mroute");
    for (const x of mroutes) {
      check(I.R.has(x.router),"Static mroute "+x.id+": unknown router "+x.router+".");
      prefix(x.prefix,"Static mroute "+x.id); ip(x.nextHop,"Static mroute "+x.id+": nextHop");
      check([...I.links.values()].some((l)=>(l.a===x.router&&l.bIp===x.nextHop)||(l.b===x.router&&l.aIp===x.nextHop)),
        "Static mroute "+x.id+": "+x.nextHop+" is not a neighbour on one of "+I.R.get(x.router).name+"'s links.");
    }
    index.mcast={rps,ssm,mistakenRp:m.mistakenRp,groups:G,sources:new Map(sources.map((s)=>[s.id,s])),receivers:new Map(receivers.map((r)=>[r.id,r])),
      thresholds:new Map(thresholds.map((t)=>[t.network,t.ttl])),mroutes:mroutes.map((x)=>({...x,prefix:prefix(x.prefix,"")}))};
  }

  const flavor={id:"multicast",label:"Multicast (PIM · IGMP)",title:"Campus multicast: PIM-SM, SSM and IGMP",
    sample,validate,trace:()=>{throw new Error("Multicast walks are not built yet.");},packs:[],
    endpoints:(cfg)=>[...(cfg.mcast?.sources??[]).map((s)=>[s.id,s.name+" ("+s.ip+")"]),...(cfg.mcast?.receivers??[]).map((r)=>[r.id,r.name+" ("+r.ip+")"])],
    notes:[],aoscx:{unavailable:"Multicast is walked on Cisco IOS XE only for now: the AOS-CX PIM and IGMP commands and defaults are not modelled yet."}};
  Flavors.add(flavor);
  return flavor;
})();

if (typeof module!=="undefined") module.exports=CampusMulticast;
