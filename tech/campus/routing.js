"use strict";
// Campus flavor Routing (OSPF · BGP), Cisco IOS XE; in HPE Aruba AOS-CX (flow.dialect "aoscx") the same walks in AOS-CX
// words and commands (the aoscx block below). trace() is a pure function returning a Packet Walk run.
//
// What it models, per router:
// - The RIB: connected (AD 0), static (1, installed only when its next hop resolves; Null0 always), eBGP (20),
//   OSPF (110), iBGP (200). Forwarding is longest-prefix match first; AD only decides between routes for the same prefix.
// - OSPF: SPF per area on the interface costs (Dijkstra, equal-cost first hops kept: ECMP). Intra-area > inter-area
//   (Type-3 from each ABR: the ABR's own cost + the cost to the ABR; ABRs use backbone summaries only) > E1 > E2.
//   E1 = external metric + cost to the ASBR (via Type-4 when the ASBR is in another area); E2 = external metric,
//   ties broken by the forwarding cost to the ASBR. An ASBR originates its installed statics (redistribute static
//   subnets) and, with defaultInfo, a default route (default-information originate always).
// - BGP: eBGP sessions on directly connected links, iBGP between Loopback0 addresses (up when each loopback is in the
//   other's RIB). A router advertises only its best path to iBGP peers and never an iBGP-learned path (split horizon);
//   next-hop-self sets its loopback as next hop, otherwise the eBGP next hop is kept. Best path: next hop reachable,
//   weight, local-pref, locally originated, AS-path length, origin, MED (same neighbouring AS only), eBGP over iBGP,
//   IGP metric to the next hop, router ID, neighbour address.
// - Next hops resolve recursively (BGP and static) through the non-BGP RIB. ECMP: the walk follows the first next hop.
// - The x-ray: Ethernet rewritten at every routed hop (one MAC per router), IP TTL − 1 per router, L4 unchanged.
const CampusRouting = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const {ipNumber,parsePrefix,inPrefix,isMac,ipString}=Core.net;
  const ORIGIN={IGP:0,EGP:1,incomplete:2}, ORIGIN_CODE={IGP:"i",EGP:"e",incomplete:"?"}, ARRIVAL_TTL=64;
  const canon=(t)=>{const p=parsePrefix(t);return ipString(p.network)+"/"+p.length;};
  const linkOf=(cfg,text)=>cfg.rlinks?.find(({a,b})=>a+"-"+b===text||b+"-"+a===text);

  // ---- The sample: two distribution routers in area 1, two ABRs, a data-centre router and two Internet edges in area 0 ----
  const L=(id,a,b,area,cost,subnet,aIf,bIf)=>({id,a,b,area,cost,subnet,aIf,bIf});
  const sample={
    routers:[
      {id:"dist1",name:"Dist-1",rid:"10.255.0.1",role:"distribution",mac:"00ab.0001.0001"},
      {id:"dist2",name:"Dist-2",rid:"10.255.0.2",role:"distribution",mac:"00ab.0002.0001"},
      {id:"core1",name:"Core-1",rid:"10.255.0.3",role:"core",mac:"00ab.0003.0001"},
      {id:"core2",name:"Core-2",rid:"10.255.0.4",role:"core",mac:"00ab.0004.0001"},
      {id:"dc1",name:"DC-1",rid:"10.255.0.5",role:"datacenter",mac:"00ab.0005.0001"},
      {id:"edge1",name:"Edge-1",rid:"10.255.0.6",role:"edge",mac:"00ab.0006.0001",redistStatic:{type:"E2",metric:20},defaultInfo:{type:"E2",metric:1}},
      {id:"edge2",name:"Edge-2",rid:"10.255.0.7",role:"edge",mac:"00ab.0007.0001",redistStatic:{type:"E1",metric:5}}],
    rlinks:[
      L("dist1-core1","dist1","core1",1,10,"10.0.0.0/30","Te1/1/1","Te1/0/1"),L("dist1-core2","dist1","core2",1,10,"10.0.0.4/30","Te1/1/2","Te1/0/1"),
      L("dist2-core1","dist2","core1",1,10,"10.0.0.8/30","Te1/1/1","Te1/0/2"),L("dist2-core2","dist2","core2",1,10,"10.0.0.12/30","Te1/1/2","Te1/0/2"),
      L("dist1-dist2","dist1","dist2",1,30,"10.0.0.16/30","Te1/1/3","Te1/1/3"),L("core1-core2","core1","core2",0,10,"10.0.0.20/30","Te1/0/3","Te1/0/3"),
      L("core1-dc1","core1","dc1",0,10,"10.0.0.24/30","Te1/0/4","Te1/1/1"),L("core2-dc1","core2","dc1",0,15,"10.0.0.28/30","Te1/0/4","Te1/1/2"),
      L("core1-edge1","core1","edge1",0,10,"10.0.0.32/30","Te1/0/5","Gi0/0/0"),L("core2-edge2","core2","edge2",0,20,"10.0.0.36/30","Te1/0/5","Gi0/0/0"),
      L("edge1-edge2","edge1","edge2",0,20,"10.0.0.40/30","Gi0/0/3","Gi0/0/3")],
    networks:[
      {id:"users-10",router:"dist1",prefix:"10.1.10.0/24",gw:"10.1.10.1",interface:"Vlan10",area:1,cost:1},
      {id:"users-20",router:"dist2",prefix:"10.1.20.0/24",gw:"10.1.20.1",interface:"Vlan20",area:1,cost:1},
      {id:"srv-100",router:"dc1",prefix:"10.2.10.0/24",gw:"10.2.10.1",interface:"Vlan100",area:0,cost:1},
      {id:"srv-200",router:"dc1",prefix:"10.2.20.0/24",gw:"10.2.20.1",interface:"Vlan200",area:0,cost:1}],
    rhosts:[
      {id:"pc-a",name:"PC-A",ip:"10.1.10.10",mac:"0050.56a1.1010",network:"users-10"},
      {id:"pc-b",name:"PC-B",ip:"10.1.20.10",mac:"0050.56a1.2010",network:"users-20"},
      {id:"srv-app",name:"App server",ip:"10.2.10.10",mac:"0050.56b2.1010",network:"srv-100"},
      {id:"srv-db",name:"DB server",ip:"10.2.20.10",mac:"0050.56b2.2010",network:"srv-200"}],
    rtargets:[
      {id:"web-b",name:"Web B",ip:"203.0.113.10"},{id:"cdn",name:"CDN edge",ip:"198.51.100.10"},{id:"saas",name:"SaaS",ip:"198.18.10.10"},
      {id:"status",name:"Status page",ip:"198.18.20.10"},{id:"partner-app",name:"Partner app",ip:"172.20.5.10"}],
    statics:[
      {id:"d1-dc-summary",router:"dist1",prefix:"10.2.0.0/16",nextHop:"10.0.0.6"},
      {id:"d2-db",router:"dist2",prefix:"10.2.20.0/24",nextHop:"10.0.0.14"},
      {id:"e1-partner",router:"edge1",prefix:"172.20.0.0/16",nextHop:"192.0.2.13"},
      {id:"e2-partner",router:"edge2",prefix:"172.20.0.0/16",nextHop:"192.0.2.17"}],
    extRouters:[
      {id:"isp-a",name:"ISP-A",asn:64501,mac:"00cc.a000.0001"},{id:"isp-b",name:"ISP-B",asn:64502,mac:"00cc.b000.0001"},
      {id:"partner",name:"Partner",mac:"00cc.c000.0001",prefixes:["172.20.0.0/16"]}],
    extLinks:[
      {id:"e1-isp-a",router:"edge1",ext:"isp-a",interface:"Gi0/0/1",subnet:"192.0.2.0/30",routerIp:"192.0.2.2",extIp:"192.0.2.1"},
      {id:"e2-isp-b",router:"edge2",ext:"isp-b",interface:"Gi0/0/1",subnet:"192.0.2.4/30",routerIp:"192.0.2.6",extIp:"192.0.2.5"},
      {id:"e2-isp-a",router:"edge2",ext:"isp-a",interface:"Gi0/0/4",subnet:"192.0.2.8/30",routerIp:"192.0.2.10",extIp:"192.0.2.9"},
      {id:"e1-partner",router:"edge1",ext:"partner",interface:"Gi0/0/2",subnet:"192.0.2.12/30",routerIp:"192.0.2.14",extIp:"192.0.2.13"},
      {id:"e2-partner",router:"edge2",ext:"partner",interface:"Gi0/0/2",subnet:"192.0.2.16/30",routerIp:"192.0.2.18",extIp:"192.0.2.17"}],
    bgpAs:65000,
    bgpPeers:[
      {id:"e1-isp-a",router:"edge1",peer:"192.0.2.1",remoteAs:64501},
      {id:"e1-edge2",router:"edge1",peer:"10.255.0.7",remoteAs:65000,nextHopSelf:true},
      {id:"e2-isp-b",router:"edge2",peer:"192.0.2.5",remoteAs:64502},
      {id:"e2-isp-a",router:"edge2",peer:"192.0.2.9",remoteAs:64501},
      {id:"e2-edge1",router:"edge2",peer:"10.255.0.6",remoteAs:65000,nextHopSelf:true}],
    bgpRoutes:[
      {id:"a1-web",peer:"e1-isp-a",prefix:"203.0.113.0/24",asPath:[64501,64510]},
      {id:"a1-cdn",peer:"e1-isp-a",prefix:"198.51.100.0/24",asPath:[64501,64496],med:50},
      {id:"a1-saas",peer:"e1-isp-a",prefix:"198.18.10.0/24",asPath:[64501]},
      {id:"b-web",peer:"e2-isp-b",prefix:"203.0.113.0/24",asPath:[64502,64520,64510],localPref:200},
      {id:"b-cdn",peer:"e2-isp-b",prefix:"198.51.100.0/24",asPath:[64502,64499,64496]},
      {id:"b-status",peer:"e2-isp-b",prefix:"198.18.20.0/24",asPath:[64502]},
      {id:"a2-web",peer:"e2-isp-a",prefix:"203.0.113.0/24",asPath:[64501,64510]},
      {id:"a2-cdn",peer:"e2-isp-a",prefix:"198.51.100.0/24",asPath:[64501,64496],med:10},
      {id:"a2-saas",peer:"e2-isp-a",prefix:"198.18.10.0/24",asPath:[64501]}],
  };

  // ---- Validation (the routing keys; index.routing holds the lookups) ----
  function validate(cfg,index) {
    if (cfg.routers===undefined) { index.routing=null; return; }
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const list=(k,max,need)=>{const v=cfg[k]??[];check(Array.isArray(v)&&v.length<=max&&(!need||v.length),k+" is a list"+(need?" with at least one entry":"")+" (at most "+max+")."); return v;};
    const ids=(arr,what)=>{const s=new Set();for(const x of arr){check(x&&typeof x.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(x.id),"Each "+what+" needs an ID: a letter, then letters, digits, - or _.");check(!s.has(x.id),"Duplicate "+what+" ID "+x.id+".");s.add(x.id);}};
    const ip=(v,where)=>{check(ipNumber(v)!==null,where+" must be an IPv4 address ("+v+" is not).");return ipNumber(v);};
    const prefix=(v,where)=>{const p=parsePrefix(v);check(p&&p.ip===p.network,where+": "+v+" is not a prefix (network/length with no host bits).");return canon(v);};
    const int=(v,lo,hi,where)=>check(Number.isInteger(v)&&v>=lo&&v<=hi,where+" must be a whole number "+lo+"–"+hi+".");
    const routers=list("routers",32,true); ids(routers,"router");
    const R=new Map(), byRid=new Map();
    for (const r of routers) {
      check(typeof r.name==="string"&&r.name.trim()&&r.name.length<=40,"Router "+r.id+" needs a name.");
      ip(r.rid,"Router "+r.name+": the router ID (Loopback0)");
      check(!byRid.has(r.rid),"Duplicate router ID "+r.rid+" on "+R.get(byRid.get(r.rid))?.name+" and "+r.name+": OSPF and BGP need a unique router ID per router.");
      check(isMac(r.mac),"Router "+r.name+": mac must look like 00ab.0001.0001.");
      for (const k of ["redistStatic","defaultInfo"]) if (r[k]!==undefined) {
        check(["E1","E2"].includes(r[k].type),"Router "+r.name+": "+k+".type is E1 or E2."); int(r[k].metric,1,16777214,"Router "+r.name+": "+k+".metric");
      }
      R.set(r.id,r); byRid.set(r.rid,r.id);
    }
    const name=(id)=>R.get(id)?.name??id;
    const links=list("rlinks",128); ids(links,"link");
    const areas=new Map(routers.map(({id})=>[id,new Set()])), linkMap=new Map(), owner=new Map();
    for (const r of routers) owner.set(r.rid,{kind:"router",id:r.id,iface:"Loopback0"});
    for (const l of links) {
      for (const end of [l.a,l.b]) check(R.has(end),"Link "+l.id+": unknown router "+end+".");
      check(l.a!==l.b,"Link "+l.id+" joins "+name(l.a)+" to itself.");
      int(l.area,0,4294967295,"Link "+l.id+": area"); int(l.cost,1,65535,"Link "+l.id+": cost");
      if (l.costB!==undefined) int(l.costB,1,65535,"Link "+l.id+": costB");
      const p=parsePrefix(l.subnet);
      check(p&&p.ip===p.network&&(p.length===30||p.length===31),"Link "+l.id+": subnet must be a /30 or /31 ("+l.subnet+").");
      check(typeof l.aIf==="string"&&l.aIf&&typeof l.bIf==="string"&&l.bIf,"Link "+l.id+" needs both interface names (aIf, bIf).");
      const aIp=ipString(p.network+(p.length===31?0:1)), bIp=ipString(p.network+(p.length===31?1:2));
      linkMap.set(l.id,{...l,prefix:canon(l.subnet),aIp,bIp});
      owner.set(aIp,{kind:"router",id:l.a,iface:l.aIf}); owner.set(bIp,{kind:"router",id:l.b,iface:l.bIf});
      areas.get(l.a).add(l.area); areas.get(l.b).add(l.area);
    }
    const nets=list("networks",128); ids(nets,"network");
    const netMap=new Map();
    for (const n of nets) {
      check(R.has(n.router),"Network "+n.id+": unknown router "+n.router+".");
      const pre=prefix(n.prefix,"Network "+n.id); int(n.area,0,4294967295,"Network "+n.id+": area");
      if (n.cost!==undefined) int(n.cost,1,65535,"Network "+n.id+": cost");
      check(typeof n.interface==="string"&&n.interface,"Network "+n.id+" needs an interface (e.g. Vlan10).");
      check(inPrefix(parsePrefix(pre),ip(n.gw,"Network "+n.id+": gw")),"Network "+n.id+": gateway "+n.gw+" is outside "+pre+".");
      netMap.set(n.id,{...n,prefix:pre,cost:n.cost??1}); owner.set(n.gw,{kind:"router",id:n.router,iface:n.interface});
      areas.get(n.router).add(n.area);
    }
    for (const r of routers) {
      const a=[...areas.get(r.id)].sort((x,y)=>x-y);
      check(a.length,"Router "+r.name+" has no OSPF interface (a link or a network).");
      check(a.length<2||a.includes(0),r.name+" has interfaces in areas "+a.join(" and ")+" but none in area 0: it is not an ABR, and only an ABR (a router with an interface in area 0) may join two areas.");
      // Loopback0 is advertised in area 0 when the router has it, else in its only area.
      netMap.set("lo-"+r.id,{id:"lo-"+r.id,router:r.id,prefix:r.rid+"/32",gw:r.rid,interface:"Loopback0",area:a.includes(0)?0:a[0],cost:1,loopback:true});
    }
    const hosts=list("rhosts",64); ids(hosts,"host");
    for (const h of hosts) {
      const n=netMap.get(h.network); check(n&&!n.loopback,"Host "+h.id+": unknown network "+h.network+".");
      check(inPrefix(parsePrefix(n.prefix),ip(h.ip,"Host "+h.id+": ip"))&&h.ip!==n.gw,"Host "+h.id+": "+h.ip+" must be a host address in "+n.prefix+" other than the gateway.");
      check(isMac(h.mac),"Host "+h.id+": mac must look like 0050.56a1.1010.");
      owner.set(h.ip,{kind:"host",id:h.id});
    }
    const targets=list("rtargets",64); ids(targets,"outside host");
    for (const t of targets) { check(typeof t.name==="string"&&t.name,"Outside host "+t.id+" needs a name."); ip(t.ip,"Outside host "+t.id+": ip"); }
    const ext=list("extRouters",16); ids(ext,"outside router");
    for (const x of ext) { check(typeof x.name==="string"&&x.name,"Outside router "+x.id+" needs a name."); if (x.mac!==undefined) check(isMac(x.mac),"Outside router "+x.id+": bad mac."); for (const p of x.prefixes??[]) prefix(p,"Outside router "+x.id); }
    const extLinks=list("extLinks",32); ids(extLinks,"outside link");
    for (const x of extLinks) {
      check(R.has(x.router)&&ext.some(({id})=>id===x.ext),"Outside link "+x.id+": unknown router or outside router.");
      const p=parsePrefix(x.subnet); check(p&&p.ip===p.network,"Outside link "+x.id+": bad subnet "+x.subnet+".");
      check(inPrefix(p,ip(x.routerIp,"Outside link "+x.id+": routerIp"))&&inPrefix(p,ip(x.extIp,"Outside link "+x.id+": extIp")),"Outside link "+x.id+": both addresses must be in "+x.subnet+".");
      check(typeof x.interface==="string"&&x.interface,"Outside link "+x.id+" needs an interface.");
      owner.set(x.routerIp,{kind:"router",id:x.router,iface:x.interface}); owner.set(x.extIp,{kind:"ext",id:x.ext,link:x.id});
    }
    const statics=list("statics",128); ids(statics,"static route");
    for (const s of statics) {
      check(R.has(s.router),"Static route "+s.id+": unknown router "+s.router+"."); prefix(s.prefix,"Static route "+s.id);
      if (s.nextHop!=="Null0") ip(s.nextHop,"Static route "+s.id+": nextHop (or Null0)");
      if (s.ad!==undefined) int(s.ad,1,255,"Static route "+s.id+": ad");
    }
    const peers=list("bgpPeers",64); ids(peers,"BGP peer");
    if (peers.length) int(cfg.bgpAs,1,4294967295,"bgpAs (the local AS)");
    for (const p of peers) {
      check(R.has(p.router),"BGP peer "+p.id+": unknown router "+p.router+".");
      ip(p.peer,"BGP peer "+p.id+": peer"); int(p.remoteAs,1,4294967295,"BGP peer "+p.id+": remoteAs");
      if (p.remoteAs===cfg.bgpAs) check(byRid.has(p.peer)&&byRid.get(p.peer)!==p.router,"BGP peer "+p.id+" on "+name(p.router)+": "+p.peer+" is not the router ID (Loopback0) of another router, so the iBGP session has nowhere to go.");
      else check(extLinks.some((x)=>x.router===p.router&&x.extIp===p.peer),"BGP peer "+p.id+" on "+name(p.router)+": no outside link on "+name(p.router)+" reaches "+p.peer+" (an eBGP neighbour is directly connected in the twin).");
    }
    const routes=list("bgpRoutes",256); ids(routes,"BGP route");
    for (const r of routes) {
      const p=peers.find(({id})=>id===r.peer);
      check(p&&p.remoteAs!==cfg.bgpAs,"BGP route "+r.id+": "+r.peer+" is not an eBGP peer.");
      prefix(r.prefix,"BGP route "+r.id);
      check(Array.isArray(r.asPath)&&r.asPath.length&&r.asPath.every((a)=>Number.isInteger(a)&&a>0)&&r.asPath[0]===p.remoteAs,"BGP route "+r.id+": the AS path must start with the neighbour's AS "+p.remoteAs+".");
      check(r.origin===undefined||r.origin in ORIGIN,"BGP route "+r.id+": origin is IGP, EGP or incomplete.");
      for (const k of ["med","localPref","weight"]) if (r[k]!==undefined) int(r[k],0,4294967295,"BGP route "+r.id+": "+k);
    }
    index.routing={R,byRid,links:linkMap,nets:netMap,owner,areas,hosts:new Map(hosts.map((h)=>[h.id,h])),targets:new Map(targets.map((t)=>[t.id,t])),
      ext:new Map(ext.map((x)=>[x.id,x])),extLinks,statics:statics.map((s)=>({...s,prefix:canon(s.prefix)})),peers,routes:routes.map((r)=>({...r,prefix:canon(r.prefix)}))};
  }

  // ---- Control plane: every router's RIB for one state of the network ----
  function compute(cfg,I,{down,noNhs}) {
    const order=new Map(cfg.routers.map((r,i)=>[r.id,i])), linkOrder=new Map(cfg.rlinks.map((l,i)=>[l.id,i]));
    const downLink=typeof down==="string"&&down.startsWith("link:")?linkOf(cfg,down.slice(5)):null;
    const up=(id)=>id!==down;
    const links=[...I.links.values()].filter((l)=>l.id!==downLink?.id&&up(l.a)&&up(l.b));
    const live=cfg.routers.map(({id})=>id).filter(up);
    const nameOf=(id)=>I.R.get(id)?.name??I.ext.get(id)?.name??id;
    const sortHops=(hs)=>hs.sort((x,y)=>order.get(x.to)-order.get(y.to)||linkOrder.get(x.link)-linkOrder.get(y.link));
    const merge=(a,b)=>sortHops([...a,...b.filter((h)=>!a.some((x)=>x.link===h.link))]);
    const areasOf=(X)=>I.areas.get(X), isAbr=(X)=>areasOf(X).has(0)&&areasOf(X).size>1;
    const spfs=new Map();
    function spf(area,from) {
      const k=area+"|"+from;
      if (spfs.has(k)) return spfs.get(k);
      const dist=new Map([[from,0]]), hops=new Map([[from,[]]]), done=new Set(), adj=links.filter((l)=>l.area===area);
      for (;;) {
        let u=null;
        for (const [id,d] of dist) if (!done.has(id)&&(u===null||d<dist.get(u)||d===dist.get(u)&&order.get(id)<order.get(u))) u=id;
        if (u===null) break;
        done.add(u);
        for (const l of adj) {
          if (l.a!==u&&l.b!==u) continue;
          const v=l.a===u?l.b:l.a, c=l.a===u?l.cost:l.costB??l.cost;
          if (done.has(v)) continue;
          const nd=dist.get(u)+c, fh=u===from?[{to:v,link:l.id}]:hops.get(u);
          if (!dist.has(v)||nd<dist.get(v)) { dist.set(v,nd); hops.set(v,[...fh]); }
          else if (nd===dist.get(v)) hops.set(v,merge(hops.get(v),fh));
        }
      }
      const res={dist,hops}; spfs.set(k,res); return res;
    }
    const stubs=(area)=>[...links.filter((l)=>l.area===area).flatMap((l)=>[{prefix:l.prefix,router:l.a,cost:l.cost},{prefix:l.prefix,router:l.b,cost:l.costB??l.cost}]),
      ...[...I.nets.values()].filter((n)=>n.area===area&&up(n.router)).map((n)=>({prefix:n.prefix,router:n.router,cost:n.cost}))];
    const intras=new Map();
    function intra(X) {
      if (intras.has(X)) return intras.get(X);
      const out=new Map();
      for (const area of areasOf(X)) {
        const {dist,hops}=spf(area,X);
        for (const s of stubs(area)) {
          if (!dist.has(s.router)) continue;
          const cost=dist.get(s.router)+s.cost, cur=out.get(s.prefix);
          if (!cur||cost<cur.cost) out.set(s.prefix,{type:"intra",prefix:s.prefix,cost,area,hops:hops.get(s.router),adv:[s.router],stub:s.cost});
          else if (cost===cur.cost&&!cur.adv.includes(s.router)) { cur.hops=merge(cur.hops,hops.get(s.router)); cur.adv.push(s.router); }
        }
      }
      intras.set(X,out); return out;
    }
    const abrs=live.filter(isAbr), t3=new Map();
    const add3=(area,e)=>{if(!t3.has(area))t3.set(area,[]);t3.get(area).push(e);};
    for (const B of abrs) for (const [p,r] of intra(B)) if (r.area!==0) add3(0,{prefix:p,metric:r.cost,abr:B});
    // Inter-area routes from the Type-3s in one area, seen from X (an ABR uses the backbone's only).
    function inter(X,area) {
      const out=new Map(), own=intra(X), {dist,hops}=spf(area,X);
      for (const e of t3.get(area)??[]) {
        if (e.abr===X||own.has(e.prefix)||!dist.has(e.abr)) continue;
        const cost=dist.get(e.abr)+e.metric, cur=out.get(e.prefix), offer={abr:e.abr,metric:e.metric,to:dist.get(e.abr),cost};
        if (!cur||cost<cur.cost) out.set(e.prefix,{type:"inter",prefix:e.prefix,cost,area,hops:hops.get(e.abr),via:[e.abr],offers:[...(cur?.offers??[]),offer]});
        else { cur.offers.push(offer); if (cost===cur.cost) { cur.hops=merge(cur.hops,hops.get(e.abr)); cur.via.push(e.abr); } }
      }
      return out;
    }
    const abrInter=new Map(abrs.map((B)=>[B,inter(B,0)]));
    for (const B of abrs) for (const A of areasOf(B)) if (A!==0) {
      for (const [p,r] of intra(B)) if (r.area!==A) add3(A,{prefix:p,metric:r.cost,abr:B});
      for (const [p,r] of abrInter.get(B)) add3(A,{prefix:p,metric:r.cost,abr:B});
    }
    const interOf=(X)=>isAbr(X)?abrInter.get(X):inter(X,[...areasOf(X)][0]);
    // The cost from X to router Y (an ASBR): intra-area when they share an area, else through the ABRs (Type-4).
    function reach(X,Y) {
      if (X===Y) return {cost:0,hops:[],via:null};
      let best=null;
      const take=(cost,hops,via)=>{ if (!best||cost<best.cost) best={cost,hops,via}; else if (cost===best.cost) best={...best,hops:merge(best.hops,hops)}; };
      for (const A of areasOf(X)) if (areasOf(Y).has(A)) { const s=spf(A,X); if (s.dist.has(Y)) take(s.dist.get(Y),s.hops.get(Y),null); }
      if (best) return best;
      const A0=isAbr(X)?0:[...areasOf(X)][0], s=spf(A0,X);
      for (const B of abrs) if (B!==X&&s.dist.has(B)&&areasOf(B).has(A0)) {
        for (const A of areasOf(B)) if (areasOf(Y).has(A)) { const t=spf(A,B); if (t.dist.has(Y)) take(s.dist.get(B)+t.dist.get(Y),s.hops.get(B),B); }
      }
      return best;
    }
    // Connected and static routes (statics resolve through connected and intra/inter-area OSPF).
    const connected=(X)=>!up(X)?[]:[...links.filter((l)=>l.a===X||l.b===X).map((l)=>({prefix:l.prefix,iface:l.a===X?l.aIf:l.bIf,link:l.id})),
      ...[...I.nets.values()].filter((n)=>n.router===X).map((n)=>({prefix:n.prefix,iface:n.interface,net:n.id})),
      ...I.extLinks.filter((x)=>x.router===X).map((x)=>({prefix:canon(x.subnet),iface:x.interface,ext:x.id}))];
    const covers=(prefix,ip)=>inPrefix(parsePrefix(prefix),ipNumber(ip));
    const staticsOf=(X)=>I.statics.filter((s)=>s.router===X&&up(X)).map((s)=>{
      if (s.nextHop==="Null0") return {...s,installed:true};
      const viaC=connected(X).some((c)=>covers(c.prefix,s.nextHop));
      const viaO=[...intra(X).values(),...interOf(X).values()].some((r)=>r.hops.length&&covers(r.prefix,s.nextHop));
      return {...s,installed:viaC||viaO};
    });
    const t5=[];
    for (const Y of live) {
      const r=I.R.get(Y);
      if (r.defaultInfo) t5.push({prefix:"0.0.0.0/0",type:r.defaultInfo.type,metric:r.defaultInfo.metric,asbr:Y,source:"default-information originate always"});
      if (r.redistStatic) for (const s of staticsOf(Y).filter((x)=>x.installed)) t5.push({prefix:s.prefix,type:r.redistStatic.type,metric:r.redistStatic.metric,asbr:Y,source:"redistribute static subnets"});
    }
    function externals(X) {
      const out=new Map();
      for (const prefix of [...new Set(t5.map((e)=>e.prefix))]) {
        const offers=t5.filter((e)=>e.prefix===prefix&&e.asbr!==X).map((e)=>({...e,r:reach(X,e.asbr)})).filter((e)=>e.r)
          .map((e)=>({...e,fwd:e.r.cost,total:e.type==="E1"?e.metric+e.r.cost:e.metric}));
        if (!offers.length) continue;
        const e1=offers.filter((e)=>e.type==="E1"), pool=e1.length?e1:offers;
        const key=(e)=>e.type==="E1"?[e.total,0]:[e.metric,e.fwd];
        const cmp=(a,b)=>key(a)[0]-key(b)[0]||key(a)[1]-key(b)[1];
        const sorted=[...pool].sort(cmp), win=sorted.filter((e)=>cmp(e,sorted[0])===0);
        out.set(prefix,{type:win[0].type,prefix,cost:win[0].total,fwd:win[0].fwd,hops:win.reduce((h,e)=>merge(h,e.r.hops),[]),via:win.map((e)=>e.asbr),offers,win});
      }
      return out;
    }
    // The non-BGP RIB, then BGP on top.
    const ribs=new Map();
    function baseRib(X) {
      const all=[];
      for (const c of connected(X)) all.push({proto:"connected",code:"C",prefix:c.prefix,ad:0,metric:0,iface:c.iface,c});
      for (const s of staticsOf(X)) all.push({proto:"static",code:"S",prefix:s.prefix,ad:s.ad??1,metric:0,nh:s.nextHop,installed:s.installed,s});
      const ex=externals(X), ia=interOf(X), it=intra(X);
      for (const p of new Set([...it.keys(),...ia.keys(),...ex.keys()])) {
        const r=it.get(p)??ia.get(p)??ex.get(p);
        if (!r.hops.length) continue;   // the router's own stub: it is connected
        const code=r.type==="intra"?"O":r.type==="inter"?"O IA":(p==="0.0.0.0/0"?"O*":"O ")+r.type;
        all.push({proto:"ospf",code,prefix:p,ad:110,metric:r.cost,ospf:r,hidden:[...(it.has(p)?[]:[]),...(it.has(p)&&ia.has(p)?[ia.get(p)]:[]),...((it.has(p)||ia.has(p))&&ex.has(p)?[ex.get(p)]:[])]});
      }
      return all;
    }
    const pick=(all)=>{
      const best=new Map();
      for (const r of all) if (r.installed!==false&&(!best.has(r.prefix)||r.ad<best.get(r.prefix).ad)) best.set(r.prefix,r);
      return best;
    };
    const lpm=(best,ip)=>[...best.values()].filter((r)=>covers(r.prefix,ip)).sort((a,b)=>parsePrefix(b.prefix).length-parsePrefix(a.prefix).length)[0]??null;
    for (const X of live) { const all=baseRib(X); ribs.set(X,{all,base:pick(all)}); }
    // ---- BGP ----
    const bgpRouters=live.filter((X)=>I.peers.some((p)=>p.router===X));
    const ownerOf=(ip)=>I.owner.get(ip);
    const sessionUp=(p)=>{
      if (!up(p.router)) return false;
      if (p.remoteAs!==cfg.bgpAs) return I.extLinks.some((x)=>x.router===p.router&&x.extIp===p.peer);
      const T=I.byRid.get(p.peer), me=I.R.get(p.router);
      return up(T)&&I.peers.some((q)=>q.router===T&&q.peer===me.rid)&&Boolean(lpm(ribs.get(p.router).base,p.peer))&&Boolean(lpm(ribs.get(T).base,me.rid));
    };
    const ebgpIn=new Map(bgpRouters.map((X)=>[X,I.peers.filter((p)=>p.router===X&&p.remoteAs!==cfg.bgpAs&&sessionUp(p)).flatMap((p)=>
      I.routes.filter((r)=>r.peer===p.id).map((r)=>{const x=I.ext.get(ownerOf(p.peer)?.id);return {prefix:r.prefix,asPath:r.asPath,origin:r.origin??"IGP",med:r.med??0,lp:r.localPref??100,
        weight:r.weight??0,nh:p.peer,ebgp:true,peerIp:p.peer,fromRid:x?.rid??p.peer,from:(x?.name??p.peer),neighborAs:r.asPath[0],peerId:p.id};}))]));
    const STEPS=[["weight","Weight (highest)"],["local-pref","Local preference (highest)"],["local","Locally originated"],["as-path","AS-path length (shortest)"],
      ["origin","Origin (IGP < EGP < incomplete)"],["med","MED (lowest, same neighbouring AS)"],["ebgp","eBGP over iBGP"],["igp","IGP metric to the next hop (lowest)"],
      ["router-id","Router ID (lowest)"],["neighbor","Neighbour address (lowest)"]];
    const val={weight:(p)=>-p.weight,"local-pref":(p)=>-p.lp,local:()=>1,"as-path":(p)=>p.asPath.length,origin:(p)=>ORIGIN[p.origin],ebgp:(p)=>p.ebgp?0:1,
      igp:(p)=>p.igp,"router-id":(p)=>ipNumber(p.fromRid),neighbor:(p)=>ipNumber(p.peerIp)};
    function decide(X,paths) {
      const base=ribs.get(X).base;
      const scored=paths.map((p)=>{const r=lpm(base,p.nh);return {...p,valid:Boolean(r),igp:r?.metric??0};});
      let alive=scored.filter((p)=>p.valid), decided=alive.length?"only path":null;
      for (const p of scored) if (!p.valid) p.lost="next hop "+p.nh+" inaccessible";
      for (const [step,label] of STEPS) {
        if (alive.length<2) break;
        let keep;
        if (step==="med") keep=alive.filter((p)=>!alive.some((q)=>q.neighborAs===p.neighborAs&&q.med<p.med));
        else { const m=Math.min(...alive.map(val[step])); keep=alive.filter((p)=>val[step](p)===m); }
        for (const p of alive) if (!keep.includes(p)) p.lost=label;
        if (keep.length<alive.length) decided=step;
        alive=keep;
      }
      return {best:alive[0]??null,paths:scored,decided};
    }
    let bgp=new Map(bgpRouters.map((X)=>[X,new Map()]));
    for (let round=0;round<8;round++) {
      const next=new Map();
      for (const X of bgpRouters) {
        const me=I.R.get(X), cand=[...ebgpIn.get(X)];
        for (const p of I.peers.filter((q)=>q.router===X&&q.remoteAs===cfg.bgpAs&&sessionUp(q))) {
          const T=I.byRid.get(p.peer), back=I.peers.find((q)=>q.router===T&&q.peer===me.rid);
          for (const [prefix,d] of bgp.get(T)??[]) if (d.best?.ebgp) cand.push({...d.best,weight:0,ebgp:false,nh:back.nextHopSelf&&!noNhs?I.R.get(T).rid:d.best.nh,
            peerIp:p.peer,fromRid:I.R.get(T).rid,from:I.R.get(T).name,ibgpFrom:T,orig:d.best.from});
        }
        const per=new Map();
        for (const c of cand) { if (!per.has(c.prefix)) per.set(c.prefix,[]); per.get(c.prefix).push(c); }
        next.set(X,new Map([...per].map(([prefix,paths])=>[prefix,decide(X,paths)])));
      }
      const same=[...next].every(([X,m])=>[...m].every(([p,d])=>bgp.get(X).get(p)?.best?.peerIp===d.best?.peerIp&&bgp.get(X).get(p)?.best?.nh===d.best?.nh)&&m.size===bgp.get(X).size);
      bgp=next;
      if (same&&round>0) break;
    }
    for (const X of bgpRouters) {
      const rib=ribs.get(X);
      for (const [prefix,d] of bgp.get(X)) if (d.best) rib.all.push({proto:"bgp",code:"B",prefix,ad:d.best.ebgp?20:200,metric:d.best.med,nh:d.best.nh,bgp:d});
      rib.best=pick(rib.all);
    }
    for (const X of live) if (!ribs.get(X).best) ribs.get(X).best=ribs.get(X).base;
    // Direct next hops of a route at X: [{to, iface, ip, link?}], [] for Null0, null when unresolvable.
    function direct(X,route,depth=0) {
      if (route.proto==="ospf") return route.ospf.hops.map((h)=>{const l=I.links.get(h.link);return {to:h.to,link:h.link,iface:l.a===X?l.aIf:l.bIf,ip:l.a===X?l.bIp:l.aIp};});
      if (route.nh==="Null0") return [];
      const r=lpm(ribs.get(X).base,route.nh);
      if (!r||depth>4) return null;
      if (r.proto==="connected") return [{to:ownerOf(route.nh)?.id??null,iface:r.iface,ip:route.nh,ext:ownerOf(route.nh)?.kind==="ext"}];
      const via=direct(X,r,depth+1);
      return via&&via.map((h)=>({...h,recursive:r}));
    }
    return {ribs,bgp,lpm,direct,reach,nameOf,up,downLink,isAbr,intra,interOf,externals,spf,live};
  }

  // ---- Text helpers ----
  const via=(net,X,hs)=>hs.map((h)=>h.ip+" ("+net.nameOf(h.to)+", "+h.iface+")").join(", ");
  // AOS-CX words for a route's origin and type (show ip route prints them as words, not IOS codes).
  const ospfWord=(type)=>type==="intra"?"OSPF intra-area":type==="inter"?"OSPF inter-area":"OSPF external type "+String(type).slice(1);
  const kindOf=(r)=>r.proto==="connected"?"connected":r.proto==="static"?"static":r.proto==="ospf"?ospfWord(r.ospf.type):r.ad===20?"eBGP":"iBGP";
  const cxShort=(r)=>kindOf(r)+" "+r.prefix+(r.proto==="connected"?"":" ["+r.ad+"/"+r.metric+"]");
  function cxRouteText(net,X,r) {
    if (r.proto==="connected") return r.prefix+" connected, "+r.iface+" [0/0]";
    const head=r.prefix+" ["+r.ad+"/"+r.metric+"] "+kindOf(r);
    if (r.proto==="ospf") return head+" via "+via(net,X,net.direct(X,r));
    return head+(r.nh==="Null0"?", nullroute (discard)":" via "+r.nh);
  }
  function routeText(net,X,r,cx) {
    if (cx) return cxRouteText(net,X,r);
    if (r.proto==="connected") return "C "+r.prefix+" is directly connected, "+r.iface;
    const head=r.code+" "+r.prefix+" ["+r.ad+"/"+r.metric+"]";
    if (r.proto==="ospf") return head+" via "+via(net,X,net.direct(X,r));
    return head+(r.nh==="Null0"?" is directly connected, Null0":" via "+r.nh);
  }
  const asText=(p)=>p.asPath.join(" ")+" "+ORIGIN_CODE[p.origin];

  // ---- The walk ----
  function trace(cfg,index,flow) {
    const I=index.routing;
    if (!I) throw new Error("This lab has no routing part (routers, rlinks, …).");
    const {protocol="TCP",dstPort=443}=flow, srcPort=flow.srcPort??51000, down=flow.unavailableSpine, noNhs=Boolean(flow.noNextHopSelf);
    const net=compute(cfg,I,{down,noNhs}), R=(id)=>I.R.get(id);
    // AOS-CX: the same walk in AOS-CX words and commands; areas dotted, MACs in colon form (CampusLab.trace also puts the x-ray in colon form).
    const cx=flow.dialect==="aoscx", dx=(xe,aoscx)=>cx?aoscx:xe;
    const M=(mac)=>cx?Core.net.colonMac(mac):mac, area=(a)=>cx?ipString(a):String(a);
    const rt=(X,r)=>routeText(net,X,r,cx), short=(r)=>cx?cxShort(r):r.proto==="connected"?"C "+r.prefix:r.code+" "+r.prefix+" ["+r.ad+"/"+r.metric+"]";
    const src=I.hosts.get(flow.source), dstHost=I.hosts.get(flow.destination), target=I.targets.get(flow.destination);
    const dst=dstHost??target, dstIp=dst.ip, srcNet=src&&I.nets.get(src.network);
    const steps=[], hops=[], meta=new Map();
    const add=(at,id,label,title,detail,facts,check,extra={},x={})=>{steps.push({id,label,title,at,detail,facts,check:{approx:true,...check},...extra});meta.set(id,x);};
    const macOf=(id)=>R(id)?.mac??I.ext.get(id)?.mac??I.hosts.get(id)?.mac;
    let at=srcNet.router, ttl=ARRIVAL_TTL, outcome="deliver", end=null, stopText, k=1;
    const visited=[];
    const sfx=()=>k===1?"":"-"+k;
    add(at,"ingress","Gateway","Arrive on "+srcNet.interface+" of "+R(at).name,
      src.name+" ("+src.ip+") sends to "+dstIp+". It is not in "+srcNet.prefix+", so the host sends the frame to its default gateway "+srcNet.gw+": "+R(at).name+" "+srcNet.interface+", MAC "+M(R(at).mac)+" (learned by ARP). The "+dx("router","switch")+" accepts the frame because the destination MAC is its own, strips the Ethernet header and routes the IP packet.",
      [["Interface",srcNet.interface+" · "+srcNet.gw],["Source",src.name+" · "+src.ip],["Destination",dstIp]],
      cx?{on:R(at).name,cmd:"show arp",why:src.ip+" · "+M(src.mac)+" · "+srcNet.interface+" · reachable: "+R(at).name+" knows "+src.name+"'s MAC; the frame arrived addressed to "+M(R(at).mac)+"."}:
      {on:R(at).name,cmd:"show ip arp "+src.ip,why:"Internet  "+src.ip+"  "+src.mac+"  ARPA  "+srcNet.interface+": "+R(at).name+" knows "+src.name+"'s MAC; the frame arrived addressed to "+R(at).mac+"."},{},{read:{eth:["dst"]}});
    for (;;) {
      const X=at, rib=net.ribs.get(X), name=R(X).name;
      visited.push(X);
      const matches=rib.all.filter((r)=>inPrefix(parsePrefix(r.prefix),ipNumber(dstIp))).sort((a,b)=>parsePrefix(b.prefix).length-parsePrefix(a.prefix).length||a.ad-b.ad);
      const route=net.lpm(rib.best,dstIp);
      const hop={router:X,route:route&&{code:route.code,prefix:route.prefix,ad:route.ad,metric:route.metric}};
      hops.push(hop);
      const others=matches.filter((r)=>r!==route).map((r)=>[r.prefix===route?.prefix?"Not installed":"Also matches",short(r)+
        (r.installed===false?" · inactive: next hop "+r.nh+" not reachable":r.prefix===route?.prefix?" · not installed: AD "+r.ad+" > "+route.ad:" · less specific (/"+r.prefix.split("/")[1]+" < /"+route.prefix.split("/")[1]+")")]);
      const lid="lookup"+sfx(), lhop=k>1?{hop:true}:{};
      if (!route) {
        add(X,lid,"Lookup","No route to "+dstIp,name+" has no route that covers "+dstIp+(rib.all.some((r)=>r.proto==="bgp")||net.bgp.has(X)?" in its RIB: BGP installed nothing usable for it":"")+", and no default route. ",
          [["Destination",dstIp],["Route","None"],...others],{on:name,cmd:"show ip route "+dstIp,why:dx("% Network not in table.","No route covers "+dstIp+".")},lhop,{read:{ip:["dst"]}});
        const d=net.bgp.get(X)&&[...net.bgp.get(X)].find(([p])=>inPrefix(parsePrefix(p),ipNumber(dstIp)));
        const lostPaths=d?d[1].paths.map((p)=>p.from+" via "+p.nh+" · "+(p.lost??"")).join("; "):"";
        add(X,"stop","No route","Dropped on "+name,name+" drops the packet (and sends ICMP unreachable): nothing in its routing table covers "+dstIp+"."+(d?" BGP has "+d[1].paths.length+" path(s) for "+d[0]+", none usable: "+lostPaths+". Without next-hop-self the iBGP peer keeps the eBGP next hop, which is not in "+name+"'s IGP: set neighbor … next-hop-self on the other edge"+dx("",", under router bgp "+cfg.bgpAs+" address-family ipv4 unicast")+", or advertise the ISP link into OSPF.":""),
          [["Result","No route → drop"],...(d?[["BGP paths",lostPaths]]:[])],
          d?(cx?{on:name,cmd:"show bgp ipv4 unicast "+d[0],why:d[0]+": "+d[1].paths.length+" path(s), next hop "+d[1].paths[0].nh+" not reachable: no best path, nothing installed."}:
            {on:name,cmd:"show ip bgp "+d[0],why:"The path is listed, but with next hop "+d[1].paths[0].nh+" (inaccessible) and no '>': it is not best and not installed."}):{on:name,cmd:"show ip route "+dstIp,why:dx("% Network not in table.","No route covers "+dstIp+".")},
          {drop:true,badge:{text:"no route to "+dstIp,tone:"deny"}},{read:{ip:["dst"]}});
        outcome="unreachable"; stopText="No route on "+name; break;
      }
      // ---- explain the chosen route ----
      let why="", rf=[], cmd="show ip route "+route.prefix, cwhy="";
      const o=route.ospf;
      const lessSpecific=matches.some((r)=>parsePrefix(r.prefix).length<parsePrefix(route.prefix).length);
      if (route.proto==="connected") { why=dstIp+" is in "+route.prefix+", directly connected on "+route.iface+"."; cwhy=dx("Known via \"connected\", distance 0, metric 0, via "+route.iface+".",route.prefix+", "+route.iface+", connected, distance/metric 0/0."); }
      else if (route.proto==="static") { why="A static route (AD "+route.ad+") to "+route.prefix+(cx&&route.nh==="Null0"?", a nullroute":" via "+route.nh)+"."; cwhy=dx("Known via \"static\", distance "+route.ad+", metric 0; Routing Descriptor Blocks: * "+route.nh+".",route.prefix+(route.nh==="Null0"?", nullroute":" via "+route.nh)+", static, distance/metric "+route.ad+"/0."); }
      else if (route.proto==="ospf") {
        const ds=net.direct(X,route);
        if (o.type==="intra") {
          const area=o.area, sp=net.spf(area,X);
          const nbrs=[...I.links.values()].filter((l)=>l.area===area&&(l.a===X||l.b===X)&&(!net.downLink||l.id!==net.downLink.id)&&net.up(l.a)&&net.up(l.b));
          rf=nbrs.map((l)=>{const v=l.a===X?l.b:l.a, c=l.a===X?l.cost:l.costB??l.cost;const t=Math.min(...o.adv.map((a)=>(a===v?0:net.spf(o.area,v).dist.get(a)??Infinity)+(o.stub??0)));
            return ["Via "+R(v).name+" ("+(l.a===X?l.aIf:l.bIf)+")",c+" + "+t+" = "+(c+t)+(c+t===o.cost?(ds.some((h)=>h.to===v)?" · chosen":""):" · higher cost")];});
          why="Intra-area (area "+(cx?ipString(area):area)+"): SPF gives cost "+o.cost+" to "+route.prefix+" ("+o.adv.map((a)=>R(a).name).join(", ")+" advertises it). Intra-area routes beat inter-area and external ones. "+(sp?"":"");
          cwhy=dx("Known via \"ospf 1\", distance 110, metric "+o.cost+", type intra area; Routing Descriptor Blocks: "+ds.map((h)=>"* "+h.ip+", via "+h.iface).join(" "),
            route.prefix+": "+ds.map((h)=>"via "+h.ip+", "+h.iface).join("; ")+", OSPF intra-area, distance/metric 110/"+o.cost+".");
        } else if (o.type==="inter") {
          rf=o.offers.map((f)=>["Type-3 from "+R(f.abr).name,f.to+" to the ABR + "+f.metric+" = "+f.cost+(f.cost===o.cost?" · chosen":" · higher cost")]);
          why="Inter-area: "+route.prefix+" is in another area; each ABR advertises it into area "+area(o.area)+" as a Type-3 summary with its own cost, and "+name+" adds its cost to that ABR. Lowest total: "+o.cost+" via "+o.via.map((a)=>R(a).name).join(", ")+".";
          cmd=dx("show ip ospf database summary "+route.prefix.split("/")[0],"show ip ospf lsdb");
          cwhy=dx("Summary Net Link States: "+o.offers.map((f)=>"Advertising Router "+R(f.abr).rid+" Metric: "+f.metric).join("; ")+". The route table shows O IA ["+"110/"+o.cost+"].",
            "Inter-area summary (Type-3) LSAs for "+route.prefix.split("/")[0]+": "+o.offers.map((f)=>"advertising router "+R(f.abr).rid+", metric "+f.metric).join("; ")+". show ip route lists it as OSPF inter-area, 110/"+o.cost+".");
        } else {
          rf=o.offers.map((f)=>[dx(f.type,"Type "+f.type.slice(1))+" from "+R(f.asbr).name,f.type==="E1"?f.metric+" + "+f.fwd+" to the ASBR = "+f.total+(o.win.includes(f)?" · chosen":o.type==="E1"?" · higher cost":""):
            "metric "+f.metric+", forward cost "+f.fwd+(o.win.includes(f)?" · chosen":o.type==="E1"?dx(" · E2 loses to any E1"," · type 2 loses to any type 1"):" · "+(f.metric>o.cost?"higher metric":"higher forward cost"))]);
          why=(route.prefix==="0.0.0.0/0"?"The default route":route.prefix)+" is external (Type-5 from "+o.via.map((a)=>R(a).name).join(", ")+"). "+(o.type==="E1"?dx("E1","External type 1")+": the cost is the external metric plus the cost to the ASBR ("+o.cost+"). "+dx("An E1 route always beats an E2 route","A type 1 route always beats a type 2 route")+" for the same prefix, whatever the numbers.":
            dx("E2","External type 2")+": the cost stays the external metric ("+o.cost+") everywhere; only when two "+dx("E2 routes","type 2 routes")+" tie does the forwarding cost to the ASBR ("+o.fwd+" here) decide.");
          cmd=route.prefix==="0.0.0.0/0"?dx("show ip route 0.0.0.0","show ip route 0.0.0.0/0"):dx("show ip ospf database external "+route.prefix.split("/")[0],"show ip ospf lsdb");
          cwhy=cx?(route.prefix==="0.0.0.0/0"?"0.0.0.0/0 via "+ds.map((h)=>h.ip).join(", ")+", OSPF external type "+o.type.slice(1)+", distance/metric 110/"+o.cost+" (forwarding cost "+o.fwd+").":
              "AS external (Type-5) LSAs for "+route.prefix.split("/")[0]+": "+o.offers.map((f)=>"advertising router "+R(f.asbr).rid+", metric type "+f.type.slice(1)+", metric "+f.metric).join("; ")+"."):
            route.prefix==="0.0.0.0/0"?"Known via \"ospf 1\", distance 110, metric "+o.cost+", candidate default path, type extern "+o.type.slice(1)+", forward metric "+o.fwd+".":
            "AS External Link States: "+o.offers.map((f)=>"Advertising Router "+R(f.asbr).rid+" Metric Type: "+f.type.slice(1)+" Metric: "+f.metric).join("; ")+".";
        }
        if (ds.length>1) { hop.ecmp=ds.map((h)=>net.nameOf(h.to)); rf.push(["ECMP",ds.length+" equal-cost paths ("+hop.ecmp.join(", ")+"): "+dx("CEF hashes","the switch hashes")+" each flow onto one; the twin follows the first"]); }
        for (const h of o.hidden??[]) rf.push(["Not used",(cx?ospfWord(h.type):h.type==="inter"?"O IA":"O "+h.type)+" "+route.prefix+" · "+(h.type==="inter"?"inter-area loses to intra-area":"external loses to an intra/inter-area route")]);
      } else {
        why="BGP best path for "+route.prefix+" ("+(route.ad===20?"eBGP, AD 20":"iBGP, AD 200")+"), next hop "+route.nh+".";
        cwhy=dx("Known via \"bgp "+cfg.bgpAs+"\", distance "+route.ad+", metric "+route.metric+(route.ad===200?", type internal":"; Tag "+route.bgp.best.neighborAs+", type external")+"; Routing Descriptor Blocks: * "+route.nh+", from "+route.bgp.best.peerIp+".",
          route.prefix+" via "+route.nh+", BGP ("+(route.ad===200?"iBGP":"eBGP")+"), distance/metric "+route.ad+"/"+route.metric+".");
      }
      if (lessSpecific||others.some(([k])=>k==="Not installed")) { cmd="show ip route "+dstIp; cwhy="Longest match first: the "+dx("router","switch")+" prints the entry for "+route.prefix+". "+cwhy; }
      add(X,lid,"Lookup","Look up "+dstIp+": "+(cx?kindOf(route):route.code)+" "+route.prefix,
        why+(others.length?" Longest-prefix match comes first; administrative distance only decides between routes to the same prefix.":""),
        [["Destination",dstIp],["Chosen",rt(X,route)],...rf,...others],{on:name,cmd,why:cwhy},lhop,{read:{ip:["dst"]}});
      // ---- deliver on a connected network ----
      if (route.proto==="connected") {
        const h=[...I.hosts.values()].find((x)=>x.ip===dstIp&&I.nets.get(x.network)?.prefix===route.prefix);
        ttl--;
        if (!h) { add(X,"stop","No host","Nothing answers at "+dstIp,"ARP for "+dstIp+" on "+route.iface+" gets no reply: no host has that address.",[["Interface",route.iface]],dx({on:name,cmd:"show ip arp "+dstIp,why:"Incomplete."},{on:name,cmd:"show arp",why:"No resolved entry for "+dstIp+"."}),{drop:true},{});outcome="unreachable";stopText="No host at "+dstIp;break; }
        add(X,"deliver","Deliver","Deliver to "+h.name,name+" rewrites the frame: source MAC "+M(R(X).mac)+" (its own), destination MAC "+M(h.mac)+" ("+h.name+", from ARP), decrements the TTL to "+ttl+" and sends it out of "+route.iface+".",
          [["Interface",route.iface],["Host",h.name+" · "+h.ip+" · "+M(h.mac)],["TTL",String(ttl)]],dx({on:name,cmd:"show ip arp "+dstIp,why:"Internet  "+dstIp+"  "+h.mac+"  ARPA  "+route.iface+"."},
            {on:name,cmd:"show arp",why:dstIp+" · "+M(h.mac)+" · "+route.iface+" · reachable."}),{},{eth:[R(X).mac,h.mac],ttl});
        end={kind:"host",id:h.id}; break;
      }
      if (route.nh==="Null0") { const nr=dx("Null0","nullroute"); add(X,"stop",nr,"Dropped: route to "+nr,"The longest match points at "+dx("Null0","a nullroute (ip route "+route.prefix+" nullroute)")+": "+name+" discards the packet.",[["Route",route.prefix]],{on:name,cmd:"show ip route "+route.prefix,why:dx("directly connected, Null0",route.prefix+", nullroute, static.")},{drop:true,badge:{text:nr,tone:"deny"}},{});outcome="unreachable";stopText=nr+" on "+name;break; }
      if (route.proto==="bgp") {
        const d=route.bgp, lab=(p)=>p.from+(p.ebgp?" (eBGP)":" (iBGP, "+p.orig+")");
        hop.decided=d.decided;
        const winText={"local-pref":"local preference "+d.best.lp,"as-path":"the shorter AS path ("+d.best.asPath.length+")",med:"the lower MED ("+d.best.med+") from AS "+d.best.neighborAs,ebgp:"eBGP over iBGP",igp:"the IGP metric to the next hop","router-id":"the lowest router ID",neighbor:"the lowest neighbour address",weight:"weight","only path":"the only usable path",origin:"origin"}[d.decided]??d.decided;
        add(X,"bestpath"+sfx(),"Best path","BGP best path: "+winText,
          name+" has "+d.paths.length+" path(s) for "+route.prefix+". The decision process runs in order (weight, local preference, locally originated, AS-path length, origin, MED, eBGP over iBGP, IGP metric to the next hop, router ID) and stops at the first step that leaves one path. Decided by "+winText+": "+lab(d.best)+". "+
          (d.paths.some((p)=>!p.valid)?"Paths whose next hop is not in the RIB are inaccessible and never compared. ":"")+"MED (compared only between paths whose first AS is the same, unless bgp always-compare-med; a missing MED counts as 0). "+
            dx("The twin groups paths by neighbouring AS, so its result does not depend on arrival order; IOS XE gives that result with bgp deterministic-med, while by default it compares paths in arrival order (newest first).","The twin groups paths by neighbouring AS, so its result does not depend on the order the paths arrived in."),
          [...d.paths.map((p)=>["Path from "+lab(p),"LP "+p.lp+" · AS path "+asText(p)+" · MED "+p.med+" · next hop "+p.nh+(p===d.best?" · best":" · lost: "+(p.lost??""))]),["Decided by",d.decided]],
          cx?{on:name,cmd:"show bgp ipv4 unicast "+route.prefix,why:d.paths.length+" path(s) for "+route.prefix+"; best: AS path "+d.best.asPath.join(" ")+" from "+d.best.peerIp+". "+d.paths.map((p)=>"AS path "+p.asPath.join(" ")+", next hop "+p.nh+(p.valid?"":" (not reachable)")+", local preference "+p.lp+(p.med?", MED "+p.med:"")).join(" | ")}:
          {on:name,cmd:"show ip bgp "+route.prefix,why:"Paths: ("+d.paths.length+" available, best #"+(d.paths.indexOf(d.best)+1)+"). "+d.paths.map((p)=>p.asPath.join(" ")+", from "+p.peerIp+(p.valid?"":" (inaccessible)")+", localpref "+p.lp+(p.med?", metric "+p.med:"")).join(" | ")},{},{});
      }
      const ds=net.direct(X,route);
      if (!ds||!ds.length) { add(X,"stop","No next hop","Dropped: next hop "+route.nh+" unresolved",name+" cannot resolve "+route.nh+".",[],{on:name,cmd:"show ip route "+route.nh,why:dx("% Network not in table.","No route covers "+route.nh+".")},{drop:true},{});outcome="unreachable";stopText="Next hop unresolved on "+name;break; }
      const h=ds[0];
      if (h.recursive) add(X,"resolve"+sfx(),"Resolve","Resolve next hop "+route.nh,"The route's next hop "+route.nh+" is not on a connected subnet, so "+name+" looks it up again (recursive lookup): "+rt(X,h.recursive)+". "+dx("CEF stores the result","The forwarding table (FIB) stores the result")+", so each packet needs one lookup.",
        [["Next hop",route.nh],["Resolved by",rt(X,h.recursive)],["Out",h.iface+" → "+h.ip]],
        cx?{on:name,cmd:"show ip route "+route.nh,why:route.nh+" is reached via "+h.ip+", "+h.iface+" ("+kindOf(h.recursive)+"): the BGP route "+route.prefix+" forwards there."}:
        {on:name,cmd:"show ip cef "+route.prefix+" detail",why:route.prefix+": recursive via "+route.nh+", nexthop "+h.ip+" "+h.iface+"."},{},{});
      ttl--;
      const nextName=net.nameOf(h.to), nmac=macOf(h.to);
      const loop=I.R.has(h.to)&&visited.includes(h.to)&&visited.indexOf(X)<visited.length-1;
      add(X,"forward"+sfx(),"Forward","Forward to "+nextName+" ("+h.ip+")",name+" sends the packet out of "+h.iface+" to "+nextName+": new source MAC "+M(R(X).mac)+", destination MAC "+(M(nmac)??"of "+h.ip+" (ARP)")+", TTL "+(ttl+1)+" → "+ttl+". The IP addresses do not change."+(ds.length>1?" ECMP: "+dx("CEF hashes","the switch hashes")+" the flow's addresses onto one of "+ds.length+" next hops; another flow may take "+ds.slice(1).map((x)=>net.nameOf(x.to)).join(", ")+".":""),
        [["Out",h.iface],["Next hop",h.ip+" · "+nextName],["TTL",String(ttl)]],
        cx?{on:name,cmd:"show ip route "+route.prefix,why:route.prefix+": "+ds.map((x)=>"via "+x.ip+", "+x.iface).join("; ")+(ds.length>1?" (equal cost: the hardware hashes each flow onto one; this flow's is "+h.iface+")":"")+"."}:
        ds.length>1?{on:name,cmd:"show ip cef exact-route "+src.ip+" "+dstIp,why:src.ip+" -> "+dstIp+" => IP adj out of "+h.iface+", addr "+h.ip+" (this flow's hash; others may use "+ds.slice(1).map((x)=>x.iface).join(", ")+")."}:
          {on:name,cmd:"show ip cef "+dstIp,why:"nexthop "+h.ip+" "+h.iface+"."},
        loop?{badge:{text:"back to "+nextName,tone:"deny"}}:{},{eth:[R(X).mac,nmac??null],ttl});
      if (loop) {
        add(X,"stop","Loop","Routing loop: back to "+nextName,name+" sends the packet back to "+nextName+", which already forwarded it here: "+nextName+" will send it to "+name+" again, until the TTL reaches 0 and a router returns ICMP time exceeded. "+
          (I.peers.some((p)=>p.router===X)?"":name+" runs no BGP: its best match is "+rt(X,route)+". ")+"When iBGP peers reach each other through routers that do not run BGP, those routers must know the destinations (full-mesh iBGP or redistribution) or the edges must tunnel (MPLS, GRE).",
          [["Loop",visited.map((v)=>R(v).name).join(" → ")+" → "+nextName]],{on:R(visited[0]).name,cmd:"traceroute "+dstIp+" source "+dx(srcNet.interface,srcNet.gw),why:"The hops alternate between "+name+" and "+nextName+" until the trace gives up."},{drop:true,badge:{text:"routing loop",tone:"deny"}},{read:{ip:["TTL"]}});
        outcome="unreachable"; stopText="Routing loop between "+name+" and "+nextName; break;
      }
      if (h.ext) {
        const x=I.ext.get(h.to), lnk=I.extLinks.find((e)=>e.extIp===h.ip);
        const reaches=[...(x.prefixes??[]),...I.routes.filter((r)=>I.peers.find((p)=>p.id===r.peer&&p.peer===lnk.extIp)).map((r)=>r.prefix)];
        const p=reaches.find((q)=>inPrefix(parsePrefix(q),ipNumber(dstIp)));
        const bgpR=I.routes.find((r)=>r.prefix===p&&I.peers.find((q)=>q.id===r.peer&&q.peer===lnk.extIp));
        if (!p||!target) { add(h.to,"stop","Outside","Handed to "+x.name,x.name+" receives the packet; the twin does not model what lies beyond it.",[["Outside router",x.name]],{on:name,cmd:"traceroute "+dstIp,why:"The trace leaves the network at "+x.name+"."},{},{});outcome="unreachable";stopText="Handed to "+x.name;end={kind:"ext",id:h.to};break; }
        add(h.to,"deliver","Outside","Handed to "+x.name+(x.asn?" (AS "+x.asn+")":""),x.name+" "+(bgpR?"advertised "+p+" (AS path "+bgpR.asPath.join(" ")+") and carries the packet on":"has "+p+" behind it and delivers it")+" to "+target.name+" ("+dstIp+"). The twin does not model the network beyond "+x.name+".",
          [["Outside router",x.name+(x.asn?" · AS "+x.asn:"")],["Prefix",p],["Destination",target.name+" · "+dstIp]],
          cx?(bgpR?{on:name,cmd:"show bgp ipv4 unicast "+p,why:p+" from "+lnk.extIp+", AS path "+bgpR.asPath.join(" ")+"."}:{on:name,cmd:"show arp",why:lnk.extIp+" · "+M(x.mac)+" · "+lnk.interface+": "+x.name+"'s MAC."}):
          bgpR?{on:name,cmd:"show ip bgp neighbors "+lnk.extIp+" received-routes",why:p+" from "+lnk.extIp+", path "+bgpR.asPath.join(" ")+" (needs soft-reconfiguration inbound on the neighbour)."}:{on:name,cmd:"show ip arp "+lnk.extIp,why:x.name+"'s MAC on "+lnk.interface+"."},
          {badge:{text:"→ "+x.name,tone:"permit"}},{read:{ip:["dst"]}});
        end={kind:"ext",id:h.to}; break;
      }
      at=h.to; k++;
      if (k>30) { outcome="unreachable"; break; }
    }

    // ---- Nodes and links ----
    const leaves=cfg.routers.filter((r)=>r.role!=="core").map(({id})=>id), spines=cfg.routers.filter((r)=>r.role==="core").map(({id})=>id);
    const dstRouter=dstHost?I.nets.get(dstHost.network).router:null;
    const focus=[...new Set([...visited,...(dstRouter?[dstRouter]:[])])].filter((id)=>leaves.includes(id));
    const plan=Core.layout.fabric(leaves,spines,focus), xyz=plan.xyz, nodes={};
    const tagOf=(r)=>{const a=[...I.areas.get(r.id)].sort((x,y)=>x-y).map(area);return (net.isAbr(r.id)?"ABR "+a.join(dx("/"," + ")):"area "+a.join("/"))+(r.redistStatic||r.defaultInfo?" · ASBR":"")+(I.peers.some((p)=>p.router===r.id)?" · BGP":"");};
    for (const r of cfg.routers) nodes[r.id]={type:"Router",label:r.name,xyz:xyz[r.id],
      ...(plan.compact.has(r.id)?{compact:true}:r.id===down?{}:{pipeline:true,standby:["Lookup","Forward"],tag:tagOf(r),...(spines.includes(r.id)?{size:"slim"}:{})})};
    const open=(id)=>nodes[id]&&!nodes[id].compact;
    const placed=[];
    for (const x of I.ext.values()) {
      const att=I.extLinks.filter((e)=>e.ext===x.id&&open(e.router)).map((e)=>xyz[e.router][0]);
      if (!att.length&&end?.id!==x.id) continue;
      let px=att.length?att.reduce((a,b)=>a+b,0)/att.length:0;
      while (placed.some((q)=>Math.abs(q-px)<2.4)) px+=2.6;
      placed.push(px);
      nodes[x.id]={type:"Router",label:x.name+(x.asn?" · AS "+x.asn:""),xyz:[px,0,3.2]};
    }
    const gwX=xyz[srcNet.router][0];
    const same=dstRouter===srcNet.router;
    nodes.web={type:"Endpoint",label:src.name,port:srcNet.interface+" · "+srcNet.gw,xyz:[gwX+(same?-1.5:0),0,3.5]};
    const links=[["web",srcNet.router]];
    if (dstHost) { const n=I.nets.get(dstHost.network); nodes.app={type:"Endpoint",label:dstHost.name,port:n.interface+" · "+n.gw,xyz:[xyz[n.router][0]+(same?1.5:0),0,3.5]}; links.push(["app",n.router]); }
    else {
      const e=end?.kind==="ext"?end.id:null, base=e?nodes[e].xyz:[xyz[visited.at(-1)][0]+2.4,0,3.2];
      nodes.app={type:"Endpoint",label:target.name,shape:"cloud",xyz:[base[0],0,base[2]+1.7],...(e?{port:target.ip}:{})};
      links.push(["app",e??visited.at(-1)]);
    }
    for (const l of I.links.values()) links.push(l.id===net.downLink?.id?[l.a,l.b,{kind:"down",label:R(l.a).name+"–"+R(l.b).name+" down"}]:[l.a,l.b]);
    for (const x of I.extLinks) if (nodes[x.ext]) links.push([x.router,x.ext]);

    // ---- Packet x-ray ----
    const ORIG="Original packet", ETH="Ethernet · rewritten per hop";
    const l4=protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:{id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
    const ip=(t)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src.ip],["dst",dstIp],["TTL",String(t)]],approx:["TTL"]});
    const eth=(s,d)=>({id:"eth",name:"Ethernet",group:ETH,fields:[["src",s],["dst",d??"next hop's MAC (ARP)"],["type","0x0800 IPv4"]],...(d?{}:{desc:["dst"]})});
    const packet=Xray.walk(steps,[eth(src.mac,R(srcNet.router).mac),ip(ARRIVAL_TTL),l4],(s,stack)=>{
      const m=meta.get(s.id)??{};
      if (m.eth) return {stack:[eth(m.eth[0],m.eth[1]),ip(m.ttl),l4]};
      return {read:m.read};
    });
    const pathText=[...visited.map((v)=>R(v).name),...(end?.kind==="ext"?[net.nameOf(end.id)]:[])].join(" → ");
    const appLabel=dstHost?dstHost.name:target.name;
    return {nodes,links,steps,packet,outcome,unavailableSpine:down,protocol,dstPort,srcPort,source:src,destination:dst,host:appLabel,hops,pathText,
      ...(stopText?{stopText}:{}),...(end?.kind==="ext"&&outcome==="deliver"?{deliverText:"Delivered to "+net.nameOf(end.id)+" for "+target.name}:{}),
      failure:down?(down.startsWith("link:")?"Link "+down.slice(5)+" down":R(down)?.name+" down"):"None",nhs:noNhs?"Off (option)":"On"};
  }

  // ---- Use cases ----
  const packs=[
    {id:"intra",group:"OSPF",title:"Intra-area by cost, ECMP",
      summary:"PC-A to PC-B inside area 1. The direct Dist-1–Dist-2 link (cost 30) is one hop, but two hops through either core cost 10 + 10: the cheaper, longer path wins, and both cores tie (ECMP). CEF hashes each flow onto one of them; the twin follows the first.",
      presets:[{id:"a-b",label:"PC-A → PC-B",flow:{source:"pc-a",destination:"pc-b"}},{id:"b-a",label:"PC-B → PC-A",flow:{source:"pc-b",destination:"pc-a",srcPort:443,dstPort:51000}}],
      verify:["show ip route {rhosts.pc-b.ip}  ({routers.dist1.name}: two Routing Descriptor Blocks, via {routers.core1.name} and {routers.core2.name}, metric 21)","show ip ospf interface brief  ({routers.dist1.name}: the cost of each interface)",
        "show ip cef exact-route {rhosts.pc-a.ip} {rhosts.pc-b.ip}  ({routers.dist1.name}: the interface this flow hashes to)","show ip ospf database router {routers.dist2.rid}  (the stub link for Vlan20 and the link costs)"]},
    {id:"inter",group:"OSPF",title:"Inter-area via the ABR",
      summary:"PC-B in area 1 reaches the App server in area 0. Both ABRs advertise 10.2.10.0/24 into area 1 as Type-3 summaries: Core-1 with cost 11, Core-2 with 16. Dist-2 adds its cost to each ABR and picks Core-1 (21 against 26).",
      presets:[{id:"b-app",label:"PC-B → App server",flow:{source:"pc-b",destination:"srv-app"}}],
      verify:["show ip ospf database summary 10.2.10.0  ({routers.dist2.name}: one Type-3 per ABR, with its metric)","show ip ospf border-routers  ({routers.dist2.name}: the ABRs and ASBRs and the cost to each)","show ip route ospf  ({routers.dist2.name}: O IA routes)"]},
    {id:"external",group:"OSPF",title:"External routes: E1 against E2",
      summary:"Both edges redistribute a static route to the partner's 172.20.0.0/16: Edge-1 as E2 metric 20, Edge-2 as E1 metric 5. From Dist-1 the E1 route costs 35 (5 + 30 to Edge-2) and the E2 route only 20, yet E1 wins: OSPF prefers type 1 over type 2 whatever the numbers.",
      presets:[{id:"a-partner",label:"PC-A → Partner app",flow:{source:"pc-a",destination:"partner-app"}}],
      verify:["show ip ospf database external 172.20.0.0  (any router: two Type-5 LSAs, Metric Type 1 from {routers.edge2.rid}, Metric Type 2 from {routers.edge1.rid})","show ip ospf border-routers  ({routers.dist1.name}: the cost to each ASBR, learned from Type-4 summaries)",
        "show ip protocols  ({routers.edge2.name}: redistributing static, metric-type 1)"]},
    {id:"lpm",group:"Route selection",title:"Longest match beats AD",
      summary:"Dist-1 has a static 10.2.0.0/16 toward Core-2 (AD 1) and an OSPF 10.2.20.0/24 (AD 110). For 10.2.20.10 the /24 wins: the longest match is chosen first; administrative distance only compares routes to the same prefix.",
      presets:[{id:"a-db",label:"PC-A → DB server",flow:{source:"pc-a",destination:"srv-db"}}],
      verify:["show ip route {rhosts.srv-db.ip}  ({routers.dist1.name}: the /24, Known via ospf)","show ip route static  ({routers.dist1.name}: the /16 is still installed, used for other 10.2.x addresses)"]},
    {id:"ad",group:"Route selection",title:"Static against OSPF: administrative distance",
      summary:"Dist-2 has a static route to 10.2.20.0/24 via Core-2 and learns the same /24 from OSPF via Core-1 (cost 21). Same prefix, so AD decides: static 1 beats OSPF 110, and the OSPF route is not installed even though its path is cheaper.",
      presets:[{id:"b-db",label:"PC-B → DB server",flow:{source:"pc-b",destination:"srv-db"}}],
      verify:["show ip route {rhosts.srv-db.ip}  ({routers.dist2.name}: Known via static, distance 1)","show ip ospf rib 10.2.20.0  ({routers.dist2.name}: OSPF still has its path; it is not in the RIB)"]},
    {id:"bgp-lp",group:"BGP",title:"Local preference beats AS-path",
      summary:"203.0.113.0/24 comes from ISP-A (AS path 64501 64510) and ISP-B (64502 64520 64510, one AS longer). Edge-2 sets local preference 200 on ISP-B's route, and iBGP carries it to Edge-1: local preference is compared before AS-path length, so both edges send the traffic to ISP-B.",
      presets:[{id:"a-web",label:"PC-A → Web B",flow:{source:"pc-a",destination:"web-b"}}],
      verify:["show ip bgp 203.0.113.0  ({routers.edge1.name}: best path via {routers.edge2.rid}, localpref 200, internal)","show ip bgp neighbors 192.0.2.5 received-routes  ({routers.edge2.name}: the route as ISP-B sent it, before the route-map)",
        "show ip cef 203.0.113.0 detail  ({routers.edge1.name}: recursive via {routers.edge2.rid})"]},
    {id:"bgp-med",group:"BGP",title:"AS-path, then MED",
      summary:"198.51.100.0/24: ISP-B's path is one AS longer and loses on AS-path at Edge-2. ISP-A sends it on both links, MED 50 to Edge-1 and MED 10 to Edge-2: same neighbouring AS, so Edge-1 compares MED and prefers Edge-2's path even though its own is eBGP (MED comes before eBGP over iBGP).",
      presets:[{id:"a-cdn",label:"PC-A → CDN edge",flow:{source:"pc-a",destination:"cdn"}}],
      verify:["show ip bgp 198.51.100.0  ({routers.edge1.name}: metric 10 via {routers.edge2.rid} is best, metric 50 from 192.0.2.1 is not)","show ip bgp 198.51.100.0  ({routers.edge2.name}: the ISP-B path has the longer AS path)"]},
    {id:"bgp-ebgp",group:"BGP",title:"eBGP over iBGP",
      summary:"198.18.10.0/24 arrives from ISP-A on both edges with the same attributes. At Edge-1 everything ties until the path type: an eBGP path beats an iBGP path, so the traffic leaves on Edge-1's own link.",
      presets:[{id:"a-saas",label:"PC-A → SaaS",flow:{source:"pc-a",destination:"saas"}}],
      verify:["show ip bgp 198.18.10.0  ({routers.edge1.name}: best #1, external; the internal path from {routers.edge2.rid} is not best)"]},
    {id:"bgp-nh",group:"BGP",title:"Unreachable BGP next hop",
      summary:"Without next-hop-self an iBGP peer keeps the eBGP next hop (ISP-B's 192.0.2.5). Edge-1 has no route to it, so those paths are inaccessible: the local-preference policy silently fails and Web B leaves via ISP-A, and the Status page, which only ISP-B announces, is dropped.",
      presets:[{id:"no-nhs-web",label:"PC-A → Web B, no next-hop-self",flow:{source:"pc-a",destination:"web-b",noNextHopSelf:true}},
        {id:"no-nhs-status",label:"PC-A → Status page, no next-hop-self",flow:{source:"pc-a",destination:"status",noNextHopSelf:true}},
        {id:"nhs-status",label:"PC-A → Status page (next-hop-self)",flow:{source:"pc-a",destination:"status"}}],
      verify:["show ip bgp 198.18.20.0  ({routers.edge1.name}: next hop 192.0.2.5 (inaccessible), no best path)","show ip route 192.0.2.5  ({routers.edge1.name}: % Network not in table)","show running-config | section router bgp  ({routers.edge2.name}: neighbor {routers.edge1.rid} next-hop-self)"]},
    {id:"failure",group:"Failure",title:"A link goes down",
      summary:"Core-1–DC-1 fails: Core-1's Type-3 for 10.2.10.0/24 rises to 26, so Dist-1 now goes via Core-2. If Edge-1–Edge-2 fails instead, the iBGP session survives over the cores, but Core-1 runs no BGP: its only route for Web B is the default back to Edge-1, a routing loop.",
      presets:[{id:"core1-dc1",label:"PC-A → App server, Core-1–DC-1 down",flow:{source:"pc-a",destination:"srv-app",unavailableSpine:"link:core1-dc1"}},
        {id:"edge-link",label:"PC-A → Web B, Edge-1–Edge-2 down",flow:{source:"pc-a",destination:"web-b",unavailableSpine:"link:edge1-edge2"}}],
      verify:["show ip ospf interface brief  ({routers.core1.name}: the link to {routers.dc1.name} is gone)","show ip route {rhosts.srv-app.ip}  ({routers.dist1.name}: O IA via {routers.core2.name}, metric 26)","traceroute 203.0.113.10  (from {rhosts.pc-a.name}: hops alternate between {routers.edge1.name} and {routers.core1.name})"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",noNextHopSelf:false,...preset.flow});
  const available=(preset,cfg)=>{
    const {source,destination,unavailableSpine:u}=preset.flow;
    if (!cfg.routers||!find(cfg,"rhosts",source)||!(find(cfg,"rhosts",destination)||find(cfg,"rtargets",destination))||source===destination) return false;
    return !u||(u.startsWith("link:")?Boolean(linkOf(cfg,u.slice(5))):cfg.routers.some(({id})=>id===u));
  };
  function entitiesFor(pack,cfg) {
    const out=[], seen=new Set(), push=(type,id)=>{if(!seen.has(type+id)&&find(cfg,type,id)){seen.add(type+id);out.push({type,id});}};
    for (const p of pack.presets.filter((x)=>available(x,cfg))) for (const id of [p.flow.source,p.flow.destination]) { push("rhosts",id); push("rtargets",id); }
    if (pack.group==="BGP") for (const r of cfg.bgpRoutes??[]) push("bgpRoutes",r.id);
    else for (const l of cfg.rlinks??[]) push("rlinks",l.id);
    for (const r of cfg.routers??[]) push("routers",r.id);
    return out;
  }
  const schema={rhosts:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"},{key:"mac",label:"MAC",type:"text"}],
    rtargets:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    routers:[{key:"name",label:"Name",type:"text"},{key:"rid",label:"Router ID (Loopback0)",type:"text"}],
    rlinks:[{key:"cost",label:"OSPF cost",type:"int"}],
    bgpRoutes:[{key:"localPref",label:"Local preference (inbound)",type:"int",optional:true},{key:"med",label:"MED",type:"int",optional:true}]};

  // ---- Routing summary, per dialect ----
  const summaryIn=(cx)=>(cfg)=>({title:cfg.name+" · OSPF + BGP AS "+cfg.bgpAs+" · "+(cfg.routers??[]).length+(cx?" switches":" routers"),
    cards:(cfg.routers??[]).map((r)=>({title:r.name,info:"Router ID "+r.rid+(r.redistStatic?" · redistributes static as "+(cx?"external type "+r.redistStatic.type.slice(1):r.redistStatic.type):"")+
      (r.defaultInfo?" · originates a default ("+(cx?"external type "+r.defaultInfo.type.slice(1):r.defaultInfo.type)+")":"")}))});
  // ---- HPE Aruba AOS-CX: the same network on CX switches (CX 8360/8400 core and edge, routing to the ISPs) ----
  const aoscx={title:"Campus routing: OSPF and BGP path selection (AOS-CX)",summary:summaryIn(true),
    schemaLabels:{routers:{rid:"Router ID (loopback0)"}},typeLabels:{routers:"Switch"},
    packs:{
      intra:{summary:"PC-A to PC-B inside area 0.0.0.1. The direct Dist-1–Dist-2 link (cost 30) is one hop, but two hops through either core cost 10 + 10: the cheaper, longer path wins, and both cores tie (ECMP). The switch hashes each flow onto one of them; the twin follows the first.",
        verify:["show ip route {rhosts.pc-b.ip}  ({routers.dist1.name}: two next hops, via {routers.core1.name} and {routers.core2.name}, 110/21)","show ip ospf interface  ({routers.dist1.name}: the cost of each interface)",
          "show ip ospf neighbors  ({routers.dist1.name}: full adjacencies with both cores and {routers.dist2.name})","show ip ospf lsdb  (the router LSA of {routers.dist2.rid}: the stub network for vlan20 and the link costs)"]},
      inter:{summary:"PC-B in area 0.0.0.1 reaches the App server in area 0.0.0.0. Both ABRs advertise 10.2.10.0/24 into area 0.0.0.1 as Type-3 summaries: Core-1 with cost 11, Core-2 with 16. Dist-2 adds its cost to each ABR and picks Core-1 (21 against 26).",
        verify:["show ip ospf lsdb  ({routers.dist2.name}: one inter-area summary LSA for 10.2.10.0 per ABR, with its metric)","show ip ospf border-routers  ({routers.dist2.name}: the ABRs and ASBRs and the cost to each)","show ip route ospf  ({routers.dist2.name}: the inter-area routes)"]},
      external:{summary:"Both edges redistribute a static route to the partner's 172.20.0.0/16: Edge-1 as external type 2, metric 20, Edge-2 as external type 1, metric 5. From Dist-1 the type 1 route costs 35 (5 + 30 to Edge-2) and the type 2 route only 20, yet type 1 wins: OSPF prefers external type 1 over type 2 whatever the numbers.",
        verify:["show ip ospf lsdb  (any switch: two AS external LSAs for 172.20.0.0, metric type 1 from {routers.edge2.rid}, metric type 2 from {routers.edge1.rid})","show ip ospf border-routers  ({routers.dist1.name}: the cost to each ASBR, learned from Type-4 summaries)",
        "show running-config  ({routers.edge2.name}: under router ospf 1, redistribute static route-map PARTNER-E1; the route-map has set metric-type type-1)"]},
      lpm:{verify:["show ip route {rhosts.srv-db.ip}  ({routers.dist1.name}: the /24, OSPF)","show ip route static  ({routers.dist1.name}: the /16 is still installed, used for other 10.2.x addresses)"]},
      ad:{verify:["show ip route {rhosts.srv-db.ip}  ({routers.dist2.name}: static, distance 1)","show ip ospf routes  ({routers.dist2.name}: OSPF still has its path; it is not in the route table)"]},
      "bgp-lp":{verify:["show bgp ipv4 unicast 203.0.113.0/24  ({routers.edge1.name}: best path via {routers.edge2.rid}, local preference 200, internal)","show bgp ipv4 unicast summary  ({routers.edge2.name}: the sessions to ISP-A, ISP-B and {routers.edge1.name} established)",
        "show ip route 203.0.113.0/24  ({routers.edge1.name}: via {routers.edge2.rid}, resolved through OSPF)"]},
      "bgp-med":{verify:["show bgp ipv4 unicast 198.51.100.0/24  ({routers.edge1.name}: MED 10 via {routers.edge2.rid} is best, MED 50 from 192.0.2.1 is not)","show bgp ipv4 unicast 198.51.100.0/24  ({routers.edge2.name}: the ISP-B path has the longer AS path)"]},
      "bgp-ebgp":{verify:["show bgp ipv4 unicast 198.18.10.0/24  ({routers.edge1.name}: the external path is best; the internal path from {routers.edge2.rid} is not)"]},
      "bgp-nh":{verify:["show bgp ipv4 unicast 198.18.20.0/24  ({routers.edge1.name}: next hop 192.0.2.5, not reachable, no best path)","show ip route 192.0.2.5  ({routers.edge1.name}: no route)",
        "show running-config  ({routers.edge2.name}: under router bgp, neighbor {routers.edge1.rid} next-hop-self in address-family ipv4 unicast)"]},
      failure:{verify:["show ip ospf neighbors  ({routers.core1.name}: the adjacency with {routers.dc1.name} is gone)","show ip route {rhosts.srv-app.ip}  ({routers.dist1.name}: OSPF inter-area via {routers.core2.name}, 110/26)","traceroute 203.0.113.10  (from {rhosts.pc-a.name}: hops alternate between {routers.edge1.name} and {routers.core1.name})"]}},
    notes:["In HPE Aruba AOS-CX mode every router of this network is an AOS-CX switch routing in hardware (aggregation, core and data centre, and the two edges that route to the ISPs), one IPv4 routing table (VRF default) each. The walks, the route choices and the packets are the same as in the Cisco walk: the AOS-CX default administrative distances are equal (connected 0, static 1, eBGP 20, OSPF 110, iBGP 200). "+
      "Forwarding is longest-prefix match first; administrative distance only chooses between routes to the same prefix. Next hops of static and BGP routes resolve recursively through the non-BGP routes, a default route included; the forwarding table holds the result. A discard static is ip route <prefix> nullroute.",
      "OSPF (router ospf 1, area 0.0.0.1, ip ospf 1 area 0.0.0.1 and ip ospf cost 10 on each routed interface): one SPF per area on the interface costs (point-to-point links). Areas are written dotted, as AOS-CX shows them. Intra-area routes beat inter-area (Type-3 summaries: the ABR's cost plus the cost to the ABR; an ABR uses backbone summaries only), which beat external type 1, which beat external type 2. "+
      "Type 1 adds the cost to the ASBR (through Type-4 summaries when the ASBR is in another area); type 2 keeps the external metric and uses the forwarding cost only to break ties. Equal costs give ECMP: the switch hashes each flow onto one next hop and the twin follows the first. loopback0 (the router ID) is advertised as a /32. The edges redistribute static routes (redistribute static route-map …, the route-map setting the metric and set metric-type type-1 or type-2) and Edge-1 originates the default (default-information originate always).",
      "BGP (router bgp 65000, neighbors activated under address-family ipv4 unicast): eBGP to directly connected neighbours, iBGP between loopback0 addresses (update-source loopback0; up while each loopback is in the other's table). Only the best path is advertised to iBGP peers, and never an iBGP-learned one. "+
      "Best path: next hop reachable, weight, local preference, locally originated, AS-path length, origin, MED (compared only between paths whose first AS is the same, unless always-compare-med; a missing MED counts as 0), eBGP over iBGP, IGP metric to the next hop, router ID, neighbour address. The twin groups paths by neighbouring AS, so its result does not depend on arrival order. Inbound route-maps appear only as the local preference, MED and weight a route arrives with.",
      "The x-ray rewrites the Ethernet header at each routed hop with one MAC per switch (real switches use the system MAC or one per VLAN interface) and decrements the TTL (64 from the host, illustrative). ARP is assumed resolved. The twin stops at the ISP or partner router: nothing beyond it is modelled.",
      "Not modelled: VSX and active-gateway, IS-IS, RIP, stub/totally stubby/NSSA areas, virtual links, area summarisation, OSPF forwarding addresses, DR/BDR on broadcast segments, route maps beyond local preference/MED/weight, redistribution into BGP, BGP multipath, route reflectors and confederations, policy-based routing, VRFs, IPv6. "+
      "Commands follow AOS-CX 10.x (show ip route, show ip ospf neighbors, show ip ospf lsdb, show ip ospf border-routers, show bgp ipv4 unicast, show bgp ipv4 unicast summary, show arp); output differs between releases and is quoted from memory (≈)."],
    links:[["RFC 2328: OSPF Version 2","https://www.rfc-editor.org/rfc/rfc2328"],["RFC 4271: BGP-4","https://www.rfc-editor.org/rfc/rfc4271"],
      ["HPE Aruba Networking AOS-CX documentation","https://arubanetworking.hpe.com/techdocs/AOS-CX/help_portal/Content/home.htm"]],
    editorIntro:"The routing part of the lab: routers (each an AOS-CX switch here), rlinks (OSPF area and cost; interface names are shown as AOS-CX names), networks, rhosts, rtargets, statics (a discard static is shown as a nullroute), extRouters/extLinks (ISPs and partners), bgpAs, bgpPeers and bgpRoutes."};

  const flavor={id:"routing",label:"Routing (OSPF · BGP)",title:"Campus routing: OSPF and BGP path selection",
    tagline:"Follow a packet router by router and see why each one chose its route: longest match, administrative distance, OSPF route type and cost, and the BGP best-path step that decided.",
    sample,validate,trace,packs,schema,typeLabels:{rhosts:"Host",rtargets:"Outside host",routers:"Router",rlinks:"Link",bgpRoutes:"BGP route"},available,resolveFlow,entitiesFor,
    ports:[["rlinks","aIf","a"],["rlinks","bIf","b"],["networks","interface","router"],["extLinks","interface","router"]],
    endpoints:(cfg)=>[...(cfg.rhosts??[]).map((h)=>[h.id,h.name+" ("+h.ip+")"]),...(cfg.rtargets??[]).map((t)=>[t.id,t.name+" ("+t.ip+")"])],
    summary:summaryIn(false),
    focusTargets:(cfg)=>(cfg.routers??[]).map(({id,name})=>[id,name]),
    failable:{label:"Unavailable router or link",choices:(cfg)=>[...(cfg.routers??[]).map(({id,name})=>[id,name]),
      ...(cfg.rlinks??[]).map(({a,b})=>["link:"+a+"-"+b,"Link "+(cfg.routers.find((r)=>r.id===a)?.name??a)+"–"+(cfg.routers.find((r)=>r.id===b)?.name??b)])]},
    options:[{key:"noNextHopSelf",label:"No next-hop-self on iBGP",default:false,title:"Remove neighbor … next-hop-self on both edges: iBGP paths keep the ISP's address as next hop"}],
    flowFacts:(run)=>[["Source",run.source.name+" · "+run.source.ip],["Destination",run.host+" · "+run.destination.ip],["Path",run.pathText],["Failure",run.failure],["iBGP next-hop-self",run.nhs]],
    notes:["Routing (OSPF · BGP) models one IPv4 routing table (global, no VRFs) per Cisco IOS XE router. Each router builds its RIB from connected routes (AD 0), static routes (AD 1, installed only while the next hop resolves; Null0 always), eBGP (20), OSPF (110) and iBGP (200). "+
      "Forwarding is longest-prefix match first; administrative distance only chooses between routes to the same prefix. Next hops of static and BGP routes resolve recursively through the non-BGP RIB, a default route included (as on IOS XE unless bgp nexthop route-map restricts it; resolving through other BGP routes is not modelled); CEF holds the result.",
      "OSPF: one SPF per area on the interface costs (point-to-point links, no DR/BDR). Intra-area routes beat inter-area (Type-3 summaries: the ABR's cost plus the cost to the ABR; an ABR uses backbone summaries only), which beat E1, which beat E2. "+
      "E1 adds the cost to the ASBR (through Type-4 summaries when the ASBR is in another area); E2 keeps the external metric and uses the forwarding cost only to break ties. Equal costs give ECMP: CEF hashes each flow onto one next hop and the twin follows the first. Loopback0 (the router ID) is advertised as a /32.",
      "BGP: eBGP to directly connected neighbours, iBGP between Loopback0 addresses (up while each loopback is in the other's RIB). Only the best path is advertised to iBGP peers, and never an iBGP-learned one. "+
      "Best path: next hop reachable, weight, local preference, locally originated, AS-path length, origin, MED (compared only between paths whose first AS is the same, unless bgp always-compare-med; a missing MED counts as 0). The twin groups paths by neighbouring AS, so its result does not depend on arrival order; IOS XE gives that result with bgp deterministic-med, while by default it compares paths in arrival order (newest first), eBGP over iBGP, IGP metric to the next hop, router ID, neighbour address. The oldest-eBGP-path step is skipped (the twin has no path age). Inbound route-maps appear only as the local preference, MED and weight a route arrives with.",
      "The x-ray rewrites the Ethernet header at each routed hop with one MAC per router (real routers use one per interface) and decrements the TTL (64 from the host, illustrative). ARP is assumed resolved. The twin stops at the ISP or partner router: nothing beyond it is modelled.",
      "Not modelled: EIGRP, IS-IS, RIP, stub/totally stubby/NSSA areas, virtual links, area summarisation, OSPF forwarding addresses, DR/BDR on broadcast segments, route maps beyond local preference/MED/weight, redistribution into BGP and redistribution loops, BGP multipath, route reflectors and confederations, PBR, uRPF, VRFs, IPv6. "+
      "Commands follow IOS XE; output differs between releases."],
    links:[["RFC 2328: OSPF Version 2","https://www.rfc-editor.org/rfc/rfc2328"],["RFC 4271: BGP-4","https://www.rfc-editor.org/rfc/rfc4271"],
      ["Cisco: BGP best path selection algorithm","https://www.cisco.com/c/en/us/support/docs/ip/border-gateway-protocol-bgp/13753-25.html"]],
    mapperIntro:"Give the hosts, router IDs, link costs and BGP attributes the values of your lab; IDs stay as they are, so every trace keeps working.",
    editorIntro:"The routing part of the lab: routers, rlinks (OSPF area and cost), networks, rhosts, rtargets, statics, extRouters/extLinks (ISPs and partners), bgpAs, bgpPeers and bgpRoutes.",
    aoscx};
  // Read-only, for other campus flavors (Multicast's RPF uses the unicast RIB): compute(cfg,index.routing,{down}) and lpm(best,ip).
  flavor.lib={compute,lpm:(best,ip)=>[...best.values()].filter((r)=>inPrefix(parsePrefix(r.prefix),ipNumber(ip))).sort((a,b)=>parsePrefix(b.prefix).length-parsePrefix(a.prefix).length)[0]??null};
  Flavors.add(flavor);
  return flavor;
})();

if (typeof module!=="undefined") module.exports=CampusRouting;
