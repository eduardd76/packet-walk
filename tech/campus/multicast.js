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
    rps:[{id:"rp-core2",name:"RP Core-2 Loopback0",address:"10.255.0.4",groups:"239.1.0.0/16",acl:"MCAST-ASM"}],
    drPriority:[{id:"d1-v10",router:"dist1",vlan:10,priority:200},{id:"d2-v20",router:"dist2",vlan:20,priority:200}],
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
    // Each receiver VLAN: PIM on every router SVI in it (Switching's svis on a Routing router); the DR is the highest
    // ip pim dr-priority (default 1), then the highest address; the IGMP querier is the lowest address.
    const drp=list("drPriority",64); ids(drp,"DR priority");
    const sviIp=(s)=>String(s.ip).split("/");
    for (const d of drp) {
      check(I.R.has(d.router),"DR priority "+d.id+": unknown router "+d.router+".");
      check([...W.svis.values()].some((s)=>s.switch===d.router&&s.vlan===d.vlan),"DR priority "+d.id+": "+I.R.get(d.router).name+" has no SVI in VLAN "+d.vlan+".");
      int(d.priority,0,4294967295,"DR priority "+d.id+": priority");
    }
    const lans=new Map();
    const lanOf=(vlan,n)=>{
      if (lans.has(vlan)) return lans.get(vlan);
      const pim=[...W.svis.values()].filter((s)=>s.vlan===vlan&&I.R.has(s.switch)).map((s)=>({router:s.switch,ip:sviIp(s)[0],length:Number(sviIp(s)[1]),
        priority:drp.find((d)=>d.router===s.switch&&d.vlan===vlan)?.priority??1})).sort((a,b)=>ipNumber(a.ip)-ipNumber(b.ip));
      if (!pim.length) pim.push({router:n.router,ip:n.gw,length:Number(n.prefix.split("/")[1]),priority:1});
      const dr=[...pim].sort((a,b)=>b.priority-a.priority||ipNumber(b.ip)-ipNumber(a.ip))[0];
      const lan={vlan,iface:n.interface,prefix:n.prefix,pim,dr,querier:pim[0]};
      lans.set(vlan,lan); return lan;
    };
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
      const dr=lanOf(r.vlan,n).dr.router;
      check([...W.trunks.values()].some((t)=>[t.a,t.b].includes(r.switch)&&[t.a,t.b].includes(dr)&&W.allowed.get(t.id).has(r.vlan)),
        where+": "+sw.name+" has no trunk carrying VLAN "+r.vlan+" to "+I.R.get(dr).name+", the PIM DR of VLAN "+r.vlan+".");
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
    index.mcast={lans,rps,ssm,mistakenRp:m.mistakenRp,groups:G,sources:new Map(sources.map((s)=>[s.id,s])),receivers:new Map(receivers.map((r)=>[r.id,r])),
      thresholds:new Map(thresholds.map((t)=>[t.network,t.ttl])),mroutes:mroutes.map((x)=>({...x,prefix:prefix(x.prefix,"")}))};
  }

  // ---- The walks ----
  const State = typeof CampusMcast!=="undefined" ? CampusMcast : require("./mcast-state.js");
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const ORIG="Original packet", ETH="Ethernet · source MAC rewritten per routed hop", REG="PIM Register · unicast to the RP", CTL="Control packet";
  const ALL_PIM="0100.5e00.000d", ALL_IGMPV3="0100.5e00.0016";
  const ethL=(src,dst,group=ETH)=>({id:"eth",name:"Ethernet",group,fields:[["src",src],["dst",dst],["type","0x0800 IPv4"]]});
  const ipL=(src,dst,ttl,group=ORIG,extra=[])=>({id:"ip",name:"IP",group,fields:[["src",src],["dst",dst],["TTL",String(ttl)],...extra]});
  const udpL=(sp,dp)=>({id:"l4",name:"UDP",group:ORIG,fields:[["ports",sp+" → "+dp]]});
  const andList=(a)=>a.length<2?a.join(""):a.slice(0,-1).join(", ")+" and "+a.at(-1);
  const LEGS=[{label:"Multicast data · native, replicated along the OILs"},{label:"PIM Register · unicast to the RP",color:"#f0b48c"},
    {label:"PIM control · joins, prunes, Register-Stop",color:"#b28cff"}];
  const JOIN_LEGS=[{label:"IGMP · receiver to its router"},{label:"PIM Join/Prune · hop by hop upstream",color:"#b28cff"}];

  function trace(cfg,index,flow) {
    const I=index.routing, M=index.mcast, W=index.switching;
    if (!M) throw new Error("This lab has no multicast part (mcast).");
    const st=State.state(cfg,index,flow), net=st.net, R=(id)=>I.R.get(id), N=(id)=>R(id)?.name??W.switches.get(id)?.name??id;
    const rcv0=M.receivers.get(flow.source), src=M.sources.get(flow.source);
    if (!rcv0&&!src) throw new Error("Pick a multicast source (data) or a receiver (IGMP join) as the source.");
    const g=M.groups.get(String(flow.destination??"").replace(/^g:/,""))??(src&&M.groups.get(src.group));
    if (!g) throw new Error("Pick a group as the destination.");
    const G=g.address, gmac=State.groupMac(G), srcPort=flow.srcPort??51000, ssm=State.covers(M.ssm,G);
    const steps=[], meta=new Map(), counts={}, rpfStepOf=new Map();
    const nid=(k)=>{counts[k]=(counts[k]??0)+1;return counts[k]===1?k:k+"-"+counts[k];};
    const add=(s,stack,read)=>{const step={facts:[],...s,check:{approx:true,...s.check}};steps.push(step);meta.set(step.id,{stack,read});return step;};
    const linkAt=(X,iface)=>[...I.links.values()].find((l)=>(l.a===X&&l.aIf===iface)||(l.b===X&&l.bIf===iface));
    const other=(l,X)=>l.a===X?{id:l.b,iface:l.bIf,ip:l.bIp,mine:l.aIp}:{id:l.a,iface:l.aIf,ip:l.aIp,mine:l.bIp};
    const routeText=(r)=>r.via==="mroute"?"static mroute "+r.route.prefix+" via "+r.route.nextHop+" (AD 0)":r.route.code+" "+r.route.prefix+" ["+r.route.ad+"/"+r.route.metric+"]";
    const rpfFact=(r)=>!r?"none (router down)":r.self?"this router is the RP (Loopback0)":r.connected?"directly connected on "+r.iface:r.none?"no route":
      r.iface+" · neighbour "+(r.neighbor??"none")+" ("+N(r.nbrRouter)+") · "+routeText(r);
    const rpfWhy=(addr,r)=>"RPF information for ? ("+addr+"): RPF interface: "+(r?.iface??"none")+", RPF neighbor: ? ("+(r?.neighbor??"0.0.0.0")+"), RPF route/mask: "+
      (r?.via==="mroute"?r.route.prefix:r?.route?.prefix??addr+"/32")+", RPF type: "+(r?.via==="mroute"?"multicast (static)":r?.connected?"unicast (connected)":"unicast ("+(r?.route?.proto==="ospf"?"ospf 1":r?.route?.proto??"none")+")")+".";
    const ecmpText=(r)=>r?.ecmp?" Equal-cost paths via "+andList(r.ecmp.map((h)=>h.ip+" ("+N(h.to)+")"))+": for RPF IOS XE takes the highest PIM neighbour address, "+r.neighbor+" (not the first next hop, and not a per-flow hash).":"";
    const oilText=(e)=>e.oil.length?e.oil.map((o)=>o.iface+", Forward/Sparse").join("; "):"Null";
    const entryText=(e,kind,S)=>(kind==="sg"?"("+S+", "+G+"), flags: "+e.flags:"(*, "+G+"), RP "+(e.rp??"0.0.0.0")+", flags: "+e.flags)+
      "; Incoming interface: "+(e.iif??"Null")+", RPF nbr "+(e.rpfNbr??"0.0.0.0")+"; Outgoing interface list: "+oilText(e);
    const pimPkt=(X,ownIp,upIp,fields,group=CTL)=>[ethL(R(X).mac,ALL_PIM,group),ipL(ownIp,"224.0.0.13",1,group,[["protocol","103 PIM"]]),
      {id:"pim",name:"PIM Join/Prune",group,fields:[["upstream neighbor",upIp],["group",G],...fields,["holdtime","210 s"]]}];
    const lanOfNet=(n)=>[...M.lans.values()].find((l)=>l.prefix===n.prefix);
    const sviOf=(X,n)=>{const p=lanOfNet(n)?.pim.find((x)=>x.router===X);return p?p.ip+"/"+p.length:n.gw+"/"+n.prefix.split("/")[1];};
    const pimList=(lan)=>andList(lan.pim.map((p)=>N(p.router)+" "+p.ip+" (DR priority "+p.priority+")"));
    const lanText=(lan)=>[["PIM on "+lan.iface,pimList(lan)],["DR",N(lan.dr.router)+" "+lan.dr.ip+(lan.dr.priority>1?" (ip pim dr-priority "+lan.dr.priority+")":" (highest address)")],
      ["IGMP querier",N(lan.querier.router)+" "+lan.querier.ip+" (lowest address)"+(lan.querier.router!==lan.dr.router?"; querier ≠ DR is normal":"")],
      ...lan.pim.filter((p)=>p.router!==lan.dr.router).map((p)=>["Not DR on "+lan.iface,N(p.router)+": hears the reports, holds the IGMP group, no OIL for "+lan.iface+", no join"])];
    const lanFacts=(node)=>node.outs.filter((o)=>o.net).flatMap((o)=>{const lan=lanOfNet(o.net);return lan?lanText(lan).filter(([k])=>k.startsWith("DR")||k.startsWith("Not DR")||k.startsWith("IGMP")):[];});
    const igmpIfWhy=(lan,X)=>{const me=lan.pim.find((p)=>p.router===X), v3=[...M.receivers.values()].some((r)=>r.vlan===lan.vlan&&r.igmp===3);
      return lan.iface+" is up, line protocol is up; Internet address is "+me.ip+"/"+me.length+"; IGMP is enabled on interface; Current IGMP host version is "+(v3?3:2)+"; IGMP querying router is "+lan.querier.ip+(lan.querier.router===X?" (this system)":"")+
        "; Multicast designated router (DR) is "+lan.dr.ip+(lan.dr.router===X?" (this system)":"")+".";};
    let outcome="deliver", stopText, deliverText, legs, mainRcv=null, appEnd=null, receivers=[], mode, treeText;
    const used=new Set(), extra=[];   // access switches drawn; extra receivers (rcv-<id>)

    // ---------------- data: a source sends to the group ----------------
    function dataWalk() {
      const srcNet=I.nets.get(src.network), S=src.ip, fhr=srcNet.router, t=st.tree(G,S);
      mode=t.mode;
      const joined=[...M.receivers.values()].filter((r)=>st.igmp(r.id,G).joined);
      const arrival=[ethL(src.mac,gmac),ipL(S,G,src.ttl),udpL(srcPort,g.port)];
      const out=(X,ttl)=>[ethL(R(X).mac,gmac),ipL(S,G,ttl),udpL(srcPort,g.port)];
      // The forwarding tree along the OILs (mode spt: (S,G) where it exists; rpt: the shared tree before the switchover).
      function build(X,inIface,ttlIn,T,how,seen=new Set()) {
        const e=T.routers[X]??{}, kind=how==="spt"&&e.sg?"sg":e.starG?"starG":e.sg?"sg":null, entry=kind?e[kind]:null;
        const node={router:X,inIface,ttlIn,kind,entry,outs:[]};
        if (!net.up(X)||seen.has(X)) { node.down=true; return node; }
        seen.add(X);
        if (!entry) { node.noState=true; return node; }
        node.rpfOk=entry.iif===inIface||(how==="rpt"&&X===T.rp?.router);
        if (!node.rpfOk) return node;
        if (ttlIn<=1) { node.expired=true; return node; }
        for (const o of entry.oil) {
          const n=I.nets.get(o.to);
          if (n) {
            const thr=M.thresholds.get(n.id), lhr=T.lhrs.find((l)=>l.router===X);
            const rs=(lhr?.receivers??[]).map((id)=>M.receivers.get(id)).filter((r)=>r.network===n.id);
            node.outs.push({iface:o.iface,net:n,thr,blocked:thr!==undefined&&ttlIn-1<=thr,
              access:[...new Set(rs.map((r)=>r.switch))].map((sw)=>({sw,rcvs:rs.filter((r)=>r.switch===sw)}))});
          } else {
            const l=linkAt(X,o.iface);
            if (l) { const nb=other(l,X); node.outs.push({iface:o.iface,to:nb.id,why:o.why,child:build(nb.id,nb.iface,ttlIn-1,T,how,seen)}); }
          }
        }
        return node;
      }
      const reach=(node,acc=[])=>{
        if (node.rpfOk&&!node.expired) for (const o of node.outs) { if (o.child) reach(o.child,acc); else if (!o.blocked) for (const a of o.access) acc.push(...a.rcvs.map((r)=>r.id)); }
        return acc;
      };
      const has=(node,id)=>node.outs.some((o)=>o.child?has(o.child,id):o.access.some((a)=>a.rcvs.some((r)=>r.id===id)));
      const order=(node,id)=>{ node.outs.sort((a,b)=>(a.child?has(a.child,id):a.access.some((x)=>x.rcvs.some((r)=>r.id===id)))?-1:0);
        for (const o of node.outs) { if (o.child) { order(o.child,id); continue; } for (const a of o.access) a.rcvs.sort((x,y)=>(y.id===id)-(x.id===id)); o.access.sort((x,y)=>y.rcvs.some((r)=>r.id===id)-x.rcvs.some((r)=>r.id===id)); } };

      const T=t, first=Boolean(flow.first)&&t.mode==="asm";
      const rptT=first?State.state(cfg,index,{...flow,sptInfinity:true}).tree(G,S):null;
      const root=first?null:build(fhr,srcNet.interface,src.ttl,T,"spt");
      const rpNode=first&&t.rp?build(t.rp.router,"Tunnel (Register decapsulation)",src.ttl-1,rptT,"rpt"):null;
      const reached=reach(root??rpNode??{outs:[]});
      const lhrIds=t.lhrs.flatMap((l)=>l.receivers);
      mainRcv=joined.find((r)=>reached.includes(r.id))??joined.find((r)=>lhrIds.includes(r.id))??joined[0]??null;
      if (mainRcv) order(root??rpNode,mainRcv.id);
      const sgFhr=t.routers[fhr]?.sg;
      const leg=(n)=>first?{leg:n}:{};
      // Ingress and the first-hop router's RPF check.
      add({id:"ingress",at:fhr,label:"Ingress",title:src.name+" sends to "+G+" on "+srcNet.interface,
        detail:src.name+" ("+S+") sends UDP to group "+G+" ("+g.name+", port "+g.port+") with TTL "+src.ttl+". A multicast frame is addressed to the group MAC "+gmac+
          ": 01:00:5e plus the low 23 bits of the group, so 32 groups share each MAC (the 5 high-order bits of the low 28 are lost). "+N(fhr)+" is the only PIM router on "+srcNet.interface+", so it is the source's designated router (DR).",
        facts:[["Source",src.name+" · "+S],["Group",g.name+" · "+G+(ssm?" (SSM range "+M.ssm+")":"")],["Group MAC",gmac+" · 32 groups share it (e.g. "+ipString(((ipNumber(G)&0x007fffff)|(ipNumber(G)>>>23===0x1c0?0x08000000:0)|0xe0000000)>>>0)+")"],["TTL from the source",String(src.ttl)]],
        check:{on:N(fhr),cmd:"show ip pim interface "+srcNet.interface,why:"Address "+srcNet.gw+", Interface "+srcNet.interface+", Ver/Mode v2/S, Nbr Count 0, DR "+srcNet.gw+": "+N(fhr)+" is the DR on the source's segment."},...leg(1)},
        arrival,{eth:["dst"],ip:["dst"]});
      const rpfFhrId=nid("rpf"); rpfStepOf.set(fhr,rpfFhrId);
      const rpCfg=t.rp, rpAddr=rpCfg?.address;
      add({id:rpfFhrId,at:fhr,label:"RPF",title:"RPF check on "+N(fhr)+": the source is directly connected",
        detail:N(fhr)+" accepts the packet only if it arrived on the interface it would use to reach the source (the RPF check is on the source, never on the group). "+
          S+" is directly connected on "+srcNet.interface+", so the check passes and "+N(fhr)+" is the first-hop router. "+
          (ssm?"In the SSM range there is no RP: the (S,G) entry exists because receivers joined ("+S+", "+G+") straight to this router.":
           t.mode==="none"?"No RP is configured for "+G+": it is outside every ip pim rp-address group list.":
           "The RP for "+G+" is "+rpAddr+" (ip pim rp-address "+rpAddr+" "+rpCfg.acl+"). "+(first?"This is the first packet: no receiver has joined the source tree yet, so the (S,G) entry's OIL is empty and the F flag says it must register.":
             "In steady state the entry is ("+S+", "+G+") with flags "+(sgFhr?.flags??"F")+" (F: register flag, the DR of a directly connected source; T: forwarding on the source tree).")),
        facts:[["RPF",rpfFact({connected:true,iface:srcNet.interface})],["Entry",sgFhr?entryText(first?{...sgFhr,flags:"F",oil:[]}:sgFhr,"sg",S):"none"],
          ["RP for "+G,ssm?"none (SSM "+M.ssm+")":rpAddr?rpAddr+" ("+N(rpCfg.router)+", ACL "+rpCfg.acl+")":"none"]],
        check:ssm||!rpAddr?{on:N(fhr),cmd:"show ip mroute "+G+" "+S,why:sgFhr?entryText(sgFhr,"sg",S)+".":"No entry."}:{on:N(fhr),cmd:"show ip pim rp mapping "+G,why:"Acl: "+rpCfg.acl+", Static; RP: "+rpAddr+" (?) (the ACL permits "+rpCfg.groups+")."},...leg(1)},
        arrival,{ip:["src"]});
      receivers=joined.map((r)=>({id:r.id,name:r.name,outcome:"unreachable",at:null,why:""}));
      const rcvOut=(id,outcomeR,at,why)=>{const x=receivers.find((r)=>r.id===id);if (x) Object.assign(x,{outcome:outcomeR,at,why});};
      for (const f of t.failures) if (f.receiver) rcvOut(f.receiver,"unreachable",f.router,f.why??f.kind);
      // No RP: the DR cannot register, and no (*,G) tree exists.
      if (t.mode==="none") {
        add({id:"register",at:fhr,label:"No RP",title:"No RP for "+G+": nothing to register to",
          detail:G+" is outside every RP group range (ip pim rp-address "+M.rps.map((r)=>r.address+" "+r.acl+" = "+r.groups).join(", ")+"). In sparse mode the DR registers a new source to the RP of its group; with no RP there is no Register and no shared tree, and the receivers' routers hold (*, "+G+") with RP 0.0.0.0 and send no join. "+
            "IOS XE does not fall back to dense mode on sparse-mode interfaces: "+N(fhr)+" drops the packet.",
          facts:[["RP mapping","none for "+G],["Result","dropped: no RP, no register"]],drop:true,result:"Dropped on "+N(fhr)+": no RP for "+G,badge:{text:"no RP for "+G,tone:"deny"},
          check:{on:N(fhr),cmd:"show ip pim rp mapping "+G,why:"No RP is listed for "+G+" (the static RP covers "+M.rps.map((r)=>r.groups).join(", ")+" only); show ip mroute "+G+" shows RP 0.0.0.0."}},
          arrival,{ip:["dst"]});
        for (const r of receivers) if (!r.why) Object.assign(r,{at:fhr,why:"no RP for "+G});
        outcome="unreachable"; treeText="None: no RP for "+G; return {fhr,srcNet};
      }
      // One router: its RPF step, then its replicate step (the copies), then each copy's branch.
      const emitChildren=(node,repId,stack,lg)=>{
        let firstChild=true;
        for (const o of node.outs) {
          if (o.blocked) continue;
          const link=firstChild?{hop:true}:{from:repId};
          if (o.child) emitRouter(o.child,link,stack,lg);
          else for (const a of o.access) { emitAccess(node.router,o,a,firstChild?{hop:true}:{from:repId},stack,lg); firstChild=false; }
          firstChild=false;
        }
      };
      const replicate=(node,stackIn,lg,link,idKind="replicate",extraStep={})=>{
        const X=node.router, e=node.entry, kind=node.kind, ttlOut=node.ttlIn-1, id=nid(idKind);
        if (node.expired) {
          add({id,at:X,label:"TTL",title:"TTL "+node.ttlIn+" expires on "+N(X),
            detail:src.name+" sends with TTL "+src.ttl+". A router forwards a multicast packet only if its TTL is still above zero after the decrement: arriving with TTL "+node.ttlIn+", it would leave with 0. "+N(X)+" drops it, so no copy leaves, whatever the OIL says ("+oilText(e)+"). Raise the TTL on the source (applications often default multicast to TTL 1, to stay on the local subnet).",
            facts:[["TTL",node.ttlIn+" → 0"],["OIL",oilText(e)],["Result","dropped: TTL expired"]],drop:true,result:"Dropped on "+N(X)+": TTL "+node.ttlIn+" expires",badge:{text:"TTL "+node.ttlIn+" · expires",tone:"deny"},
            check:{on:N(X),cmd:"show ip mfib "+G+" "+(kind==="sg"?src.ip:""),why:"("+src.ip+","+G+") Flags: … SW Forwarding: 0/0/0/0, Other: n/n/0: the packets are counted as received and dropped (TTL), none forwarded."},...link,...lg,...extraStep},
            stackIn,{ip:["TTL"]});
          return null;
        }
        const live=node.outs.filter((o)=>!o.blocked), blocked=node.outs.filter((o)=>o.blocked);
        const stack=out(X,ttlOut), n=node.outs.length;
        const what=(o)=>o.child?o.iface+" → "+N(o.to)+" ("+(o.why??"PIM join")+")":o.iface+" → "+o.net.prefix+" (IGMP: "+andList(o.access.flatMap((a)=>a.rcvs.map((r)=>r.name)))+")";
        const nothing=!n;
        const allBlocked=n&&!live.length;
        const b=blocked[0];
        add({id,at:X,label:idKind==="rp-decap"?"Decap":"Replicate",title:idKind==="rp-decap"?"RP "+N(X)+": decapsulate and forward down the shared tree":nothing?"OIL Null on "+N(X):allBlocked?"Not forwarded out "+b.iface+": TTL "+ttlOut+" not above "+b.thr:"Forward out "+andList(live.map((o)=>o.iface)),
          detail:(idKind==="rp-decap"?N(X)+" is the RP for "+G+". It removes the Register header and forwards the inner packet natively down the shared tree, out of its (*, "+G+") OIL. (It also joins ("+src.ip+", "+G+") toward the source: once native packets arrive it no longer needs the Registers.) ":"")+
            (nothing?"The "+(kind==="sg"?"(S,G)":"(*,G)")+" entry has an empty outgoing interface list: no downstream router joined and no receiver is directly connected, so "+N(X)+" forwards nothing.":
            "The "+(kind==="sg"?"("+src.ip+", "+G+")":"(*, "+G+")")+" entry lists "+n+" outgoing interface"+(n>1?"s":"")+": "+node.outs.map(what).join("; ")+". "+
            "The router makes one copy per OIL interface, not one per receiver, and never sends one back out of the incoming interface "+node.inIface+". "+
            (allBlocked?"A copy would leave with TTL ":"Each copy leaves with TTL ")+node.ttlIn+" → "+ttlOut+", the group MAC "+gmac+" as destination and "+N(X)+"'s MAC as source."+
            (blocked.length?" "+blocked.map((o)=>o.iface+" has ip multicast ttl-threshold "+o.thr+": the packet would leave with TTL "+ttlOut+", not above the threshold, so it is not forwarded there (only packets with a TTL greater than the threshold are)").join("; ")+" (the threshold applies on the outgoing interface only).":"")),
          facts:[["Entry",entryText(e,kind,src.ip)],...node.outs.map((o)=>["OIL "+o.iface,(o.child?"→ "+N(o.to):"→ "+o.net.prefix+" ("+andList(o.access.flatMap((a)=>a.rcvs.map((r)=>r.name)))+")")+(o.blocked?" · not forwarded: TTL "+ttlOut+" not above threshold "+o.thr:"")]),...lanFacts(node),
            ["TTL",node.ttlIn+" → "+ttlOut]],
          ...(n>1?{badge:{text:"OIL ×"+n}}:{}),
          ...(nothing||allBlocked?{drop:true,result:nothing?"Not forwarded on "+N(X)+": OIL Null":"Not forwarded on "+b.iface+": TTL "+ttlOut+" not above threshold "+b.thr,badge:{text:nothing?"OIL Null":"TTL "+ttlOut+" ≤ threshold "+b.thr,tone:"deny"}}:{}),
          check:allBlocked?{on:N(X),cmd:"show ip multicast interface "+b.iface,why:b.iface+" is up, line protocol is up; Internet address is "+sviOf(X,b.net)+"; Multicast routing: enabled; Multicast TTL threshold: "+b.thr+"."}:
            {on:N(X),cmd:"show ip mroute "+G+(kind==="sg"?" "+src.ip:""),why:entryText(e,kind,src.ip)+"."},...link,...lg,...extraStep},
          stack,{ip:["TTL"]});
        for (const o of blocked) for (const a of o.access) for (const r of a.rcvs) rcvOut(r.id,"unreachable",X,"TTL "+ttlOut+" not above threshold "+o.thr+" on "+o.iface);
        return nothing||allBlocked?null:{id,stack};
      };
      function emitRouter(node,link,stackIn,lg) {
        const X=node.router, e=node.entry, kind=node.kind, id=nid("rpf");
        if (!rpfStepOf.has(X)) rpfStepOf.set(X,id);
        const r=kind==="sg"?e?.rpf:e?.rpf, target=kind==="sg"?src.ip:e?.rp;
        const fail=node.down||node.noState||!node.rpfOk;
        add({id,at:X,label:"RPF",title:fail?"RPF check fails on "+N(X):"RPF check on "+N(X)+": "+(kind==="sg"?src.ip:"RP "+target)+" via "+node.inIface,
          detail:fail?N(X)+" has no matching state or the packet arrived on "+node.inIface+" instead of its RPF interface "+(e?.iif??"(none)")+": the RPF check fails and the packet is dropped.":
            (kind==="sg"?"A router forwards multicast only if it arrived on the interface it would use to reach the source. "+N(X)+" looks "+src.ip+" up "+(r?.via==="mroute"?"in its static mroutes first: ":"in its unicast routing table (the longest match): ")+routeText(r)+
              " → RPF interface "+r.iface+", RPF neighbour "+r.neighbor+" ("+N(r.nbrRouter)+")."+ecmpText(r)+" The packet arrived on "+node.inIface+": the check passes, and ("+src.ip+", "+G+") forwards it (flags "+e.flags+").":
             "On the shared tree the RPF check is on the RP, not the source: (*, "+G+") points at RP "+e.rp+", and "+N(X)+" reaches it "+(r?.via==="mroute"?"by its static mroute ":"by ")+routeText(r)+" → RPF interface "+r.iface+
              ", neighbour "+r.neighbor+" ("+N(r.nbrRouter)+")."+ecmpText(r)+" The packet arrived on "+node.inIface+": the check passes."),
          facts:fail?[["Arrived on",node.inIface],["RPF interface",e?.iif??"none"],["Result","RPF failure: dropped"]]:
            [["Arrived on",node.inIface],["RPF "+(kind==="sg"?"(source "+src.ip+")":"(RP "+e.rp+")"),rpfFact(r)],["Entry",entryText(e,kind,src.ip)]],
          ...(fail?{drop:true,result:"Dropped on "+N(X)+": RPF failure"}:{}),
          check:{on:N(X),cmd:"show ip rpf "+(kind==="sg"?src.ip:e?.rp??src.ip),why:fail?"The RPF interface is "+(e?.iif??"none")+"; packets arriving elsewhere fail the RPF check (show ip mfib counts them as RPF failures).":rpfWhy(target,r)},...link,...lg},
          stackIn,{ip:[kind==="sg"?"src":"dst"]});
        if (fail) return;
        const rep=replicate(node,stackIn,lg,{});
        if (rep) emitChildren(node,rep.id,rep.stack,lg);
      }
      function emitAccess(X,o,a,link,stack,lg) {
        const sw=W.switches.get(a.sw), v=a.rcvs[0].vlan, id=nid("snoop"), up=[...W.trunks.values()].find((t)=>[t.a,t.b].includes(a.sw)&&[t.a,t.b].includes(X));
        const upPort=up.a===a.sw?up.aPort:up.bPort;
        used.add(a.sw);
        const snooped=a.rcvs.map((r)=>r.port+" ("+r.name+")");
        const flood=[...[...W.hosts.values()].filter((h)=>h.switch===a.sw&&h.vlan===v).map((h)=>[h.port,h.name]),
          ...[...M.receivers.values()].filter((r)=>r.switch===a.sw&&r.vlan===v).map((r)=>[r.port,r.name])].sort((p,q)=>p[0].localeCompare(q[0],undefined,{numeric:true}))
          .map(([p,nm])=>p+" ("+nm+")");
        const trunks=[...W.trunks.values()].filter((t)=>t!==up&&[t.a,t.b].includes(a.sw)&&W.allowed.get(t.id).has(v)).map((t)=>(t.a===a.sw?t.aPort:t.bPort)+" (trunk to "+N(t.a===a.sw?t.b:t.a)+": flooded if spanning tree forwards VLAN "+v+" there)");
        const off=Boolean(flow.noSnooping), n=off?flood.length+trunks.length:a.rcvs.length;
        add({id,at:a.sw,label:off?"Flood":"Snooping",title:off?sw.name+" floods VLAN "+v+" (no IGMP snooping)":sw.name+": IGMP snooping → "+andList(a.rcvs.map((r)=>r.port)),
          detail:off?"IGMP snooping is off for VLAN "+v+" (no ip igmp snooping vlan "+v+"), so "+sw.name+" treats the frame to "+gmac+" like a broadcast: it floods it out of every forwarding port of VLAN "+v+" except the one it came in on ("+upPort+"): "+andList([...flood,...trunks])+". Hosts that never joined receive it too; the frame is not changed (L2: same MACs, same TTL).":
            sw.name+" switches the frame in VLAN "+v+" at layer 2, so nothing in it changes (same MACs, TTL "+(Number(stack[1].fields[2][1]))+"). IGMP snooping learned "+andList(snooped)+" from the receivers' reports, and the mrouter port "+upPort+" from "+N(X)+"'s PIM hellos and IGMP queries. "+
            "The group MAC "+gmac+" goes only to the snooped ports, never to the other ports of the VLAN.",
          facts:off?[["VLAN",String(v)],["Flooded to",andList([...flood,...trunks])],["Came in on",upPort]]:[["VLAN",String(v)],["Snooped ports",andList(snooped)],["mrouter port",upPort+" ("+N(X)+")"]],
          ...(n>1?{badge:{text:off?"flood ×"+n:n+" ports · snooping"}}:{}),
          check:off?{on:sw.name,cmd:"show ip igmp snooping vlan "+v,why:"Global IGMP Snooping configuration: enabled; Vlan "+v+": IGMP snooping: Disabled."}:
            {on:sw.name,cmd:"show ip igmp snooping groups vlan "+v+" "+G,why:"Vlan  Group  Type  Version  Port List: "+v+"  "+G+"  igmp  v"+Math.max(...a.rcvs.map((r)=>r.igmp))+"  "+a.rcvs.map((r)=>r.port).join(", ")+"."},...link,...lg},
          stack,{eth:["dst"]});
        let firstR=true;
        for (const r of a.rcvs) {
          const main=r.id===mainRcv?.id, did=main?"deliver":nid("deliver");
          if (main) counts.deliver=(counts.deliver??0)+1;
          if (!main) extra.push(r);
          add({id:did,at:a.sw,label:"Deliver",title:"To "+r.name+" on "+r.port,
            detail:sw.name+" sends the copy out of "+r.port+" (VLAN "+v+", untagged) to "+r.name+" ("+r.ip+"), which joined "+G+" with an IGMPv"+r.igmp+" report. It arrives with TTL "+stack[1].fields[2][1]+".",
            facts:[["Receiver",r.name+" · "+r.ip],["Port",r.port+" · VLAN "+v],["TTL on arrival",stack[1].fields[2][1]],["IGMP group on "+N(X),o.iface+" · "+G+" · "+(st.igmp(r.id,G).mode==="include"?"INCLUDE":"EXCLUDE")+" · last reporter "+r.ip]],
            ...(main?{}:{to:"rcv-"+r.id,result:"Delivered to "+r.name}),...(firstR?{}:{from:id}),
            check:{on:N(X),cmd:"show ip igmp interface "+o.iface,why:igmpIfWhy(lanOfNet(o.net),X)},...lg},
            stack,{});
          rcvOut(r.id,"deliver",a.sw,"TTL "+stack[1].fields[2][1]);
          firstR=false;
        }
      }
      if (!first) {
        const rep=replicate(root,arrival,{},{});
        if (rep) emitChildren(root,rep.id,rep.stack,{});
      } else {
        // First packet: Register to the RP, decapsulation, the shared tree; then the switchover (control leg).
        const toRp=st.rpf(fhr,rpAddr), regSrc=toRp.ownIp, ttl1=src.ttl-1;
        const inner=[ipL(src.ip,G,ttl1),udpL(srcPort,g.port)];
        const regStack=[{...ethL(R(fhr).mac,R(toRp.nbrRouter).mac,REG),id:"outer-eth",name:"Outer Ethernet"},{id:"outer-ip",name:"Outer IP",group:REG,fields:[["src",regSrc],["dst",rpAddr],["TTL","255"],["protocol","103 PIM"]]},
          {id:"pim",name:"PIM Register",group:REG,fields:[["type","Register"],["border bit","0"],["null-register bit","0"]]},...inner];
        add({id:"register",at:fhr,label:"Register",title:N(fhr)+" registers the source to the RP "+rpAddr,
          detail:"No router has joined ("+src.ip+", "+G+") yet, and the receivers sit on the shared tree rooted at the RP. As the DR of a new source, "+N(fhr)+" routes the packet into its PIM register tunnel (Tunnel0, encapsulation): the IP packet (TTL "+src.ttl+" → "+ttl1+", decremented as it is routed into the tunnel) "+
            "is carried unchanged inside a PIM Register message, unicast from "+regSrc+" ("+toRp.iface+", its interface toward the RP) to "+rpAddr+". The Register is not native multicast: no router on the way looks at the group.",
          facts:[["Register","unicast "+regSrc+" → "+rpAddr],["Inner packet",src.ip+" → "+G+" · TTL "+ttl1+" (unchanged by the encapsulation)"],["Toward the RP",rpfFact(toRp)]],
          check:{on:N(fhr),cmd:"show ip pim tunnel",why:"Tunnel0  Type: PIM Encap  RP: "+rpAddr+"  Source: "+regSrc+": the register tunnel to the RP."},leg:2},
          regStack,{"outer-ip":["dst"]});
        const rpX=rpCfg.router;
        const dec=replicate(rpNode,regStack,{leg:2},{hop:true},"rp-decap");
        if (dec) emitChildren(rpNode,dec.id,dec.stack,{leg:1});
        // The OILs as they change during the switchover (the steady-state flags, the interfaces of this moment).
        const live=new Map(), liveOf=(X)=>live.get(X)??(live.set(X,[]),live.get(X));
        const addLive=(X,iface)=>{const l=liveOf(X);if (!l.includes(iface)) {l.push(iface);l.sort((a,b)=>a.localeCompare(b,undefined,{numeric:true}));}};
        const dropLive=(X,iface)=>{const l=liveOf(X), i=l.indexOf(iface);if (i>=0) l.splice(i,1);};
        const liveEntry=(X,flags)=>{const sg=t.routers[X]?.sg??{iif:null,rpfNbr:null,flags:""};return entryText({...sg,flags:flags??sg.flags,oil:liveOf(X).map((iface)=>({iface}))},"sg",src.ip);};
        const sgJoin=[["joins","("+src.ip+", "+G+") · S-bit"]];
        // 1. The RP joins the source tree as soon as the first Register arrives.
        const rpHops=st.joinPath(rpX,G,src.ip), rpRpf=st.rpf(rpX,src.ip);
        for (let i=0;i<rpHops.length;i++) {
          const h=rpHops[i], X=h.router, prev=rpHops[i-1], id=nid("rp-join");
          if (prev) addLive(X,prev.upIface);
          add({id,at:X,label:i===0?"RP join":h.final?"Join":"Join",title:i===0?"RP "+N(X)+" joins ("+src.ip+", "+G+") toward the source: "+h.neighbor:h.final?N(X)+" adds "+prev.upIface+": the RP is on the source tree":N(X)+" joins toward the source for the RP",
            detail:i===0?"The Register told the RP that "+src.ip+" sends to "+G+" and the (*,G) OIL is not empty, so "+N(X)+" joins ("+src.ip+", "+G+") toward the source at once: RPF "+routeText(h.rpf)+" → "+h.rpf.iface+", a PIM Join/Prune out of "+h.rpf.iface+" to 224.0.0.13, upstream neighbour "+h.neighbor+" ("+N(h.up)+"). Until the native packets arrive it keeps decapsulating Registers.":
              "The RP's join arrives on "+prev.upIface+": "+N(X)+" adds it to ("+src.ip+", "+G+")'s OIL"+(h.final?". The native packets now flow to the RP, alongside the Registers.":" and joins further toward the source."),
            facts:prev?[["Join from",prev.ownIp+" ("+N(prev.router)+") on "+prev.upIface],["Entry",liveEntry(X)]]:[["Join to",h.neighbor+" ("+N(h.up)+") out of "+h.rpf.iface],["(*, "+G+") OIL",oilText(t.routers[X]?.starG??{oil:[]})]],
            check:{on:N(X),cmd:i===0?"show ip rpf "+src.ip:"show ip mroute "+G+" "+src.ip,why:i===0?rpfWhy(src.ip,h.rpf):liveEntry(X)+"."},...(i===0?{from:"rp-decap"}:{hop:true}),leg:3},
            prev?pimPkt(prev.router,prev.ownIp,prev.neighbor,sgJoin):pimPkt(X,h.ownIp,h.neighbor,sgJoin),{pim:["upstream neighbor"]});
          if (h.final) break;
        }
        // 2. The native (S,G) packet reaches the RP down that branch.
        const rpOil=(t.routers[rpX]?.starG?.oil??[]).map((o)=>o.iface);
        for (const iface of rpOil) addLive(rpX,iface);
        const hopsToRp=Math.max(rpHops.length-1,1), nativeTtl=src.ttl-hopsToRp, nativeId=nid("rpf");
        add({id:nativeId,at:rpX,label:"RPF",title:"Native ("+src.ip+", "+G+") reaches the RP on "+rpRpf.iface,
          detail:"The first packets that follow the RP's join arrive natively on "+rpRpf.iface+", the RP's RPF interface for "+src.ip+" ("+routeText(rpRpf)+"): the RPF check passes and ("+src.ip+", "+G+") on "+N(rpX)+" forwards them out of the OIL it inherits from (*, "+G+"): "+andList(rpOil)+". The same packets still arrive inside Registers too, so the RP now stops them.",
          facts:[["Arrived on",rpRpf.iface],["RPF (source "+src.ip+")",rpfFact(rpRpf)],["Entry",liveEntry(rpX,"T")]],
          check:{on:N(rpX),cmd:"show ip mroute "+G+" "+src.ip,why:liveEntry(rpX,"T")+"."},hop:true,leg:1},
          out(rpRpf.nbrRouter,nativeTtl),{ip:["src"]});
        // 3. Register-Stop.
        add({id:"register-stop",at:fhr,label:"Reg-Stop",title:"RP "+N(rpX)+" sends Register-Stop to "+N(fhr),
          detail:"Native packets arrive on the source tree, so the Registers are no longer needed: "+N(rpX)+" sends a Register-Stop, unicast from "+rpAddr+" to the register source "+regSrc+", and "+N(fhr)+" stops encapsulating (it keeps sending Null-Registers now and then to probe). "+N(fhr)+"'s OIL is now "+liveOf(fhr).join(", ")+" (toward the RP).",
          result:"Register-Stop: "+N(fhr)+" stops registering",
          facts:[["Register-Stop",rpAddr+" → "+regSrc],["Entry",liveEntry(fhr)]],
          check:{on:N(fhr),cmd:"show ip mroute "+G+" "+src.ip,why:liveEntry(fhr)+": no Tunnel0 (register) in the OIL any more."},hop:true,leg:3},
          [ethL(R(rpX).mac,R(fhr).mac,CTL),ipL(rpAddr,regSrc,255,CTL,[["protocol","103 PIM"]]),{id:"pim",name:"PIM Register-Stop",group:CTL,fields:[["type","Register-Stop"],["group",G],["source",src.ip]]}],{pim:["type"]});
        // 4. Each last-hop router on the shared tree switches to the source tree (spt-threshold 0).
        const joinedUp=new Set([...rpHops.map((h)=>h.router)]), pruneFrom=[];
        for (const l of t.lhrs) {
          if (!rpfStepOf.has(l.router)||l.router===rpX) continue;
          const hops=st.joinPath(l.router,G,src.ip);
          let firstId=null;
          for (let i=0;i<hops.length;i++) {
            const h=hops[i], X=h.router, id=nid("spt-join"), prev=hops[i-1];
            firstId=firstId??id;
            if (i===0) for (const n of l.nets) addLive(X,n.interface);
            if (prev) addLive(X,prev.upIface);
            const already=i>0&&joinedUp.has(X), fin=h.final||already;
            add({id,at:X,label:"SPT join",title:i===0?N(X)+" switches to the source tree: (S,G) join to "+h.neighbor:fin?N(X)+(h.final?" adds the interface: it is the source's router":" already joined: adds the interface"):N(X)+" joins toward the source: "+h.neighbor,
              detail:i===0?"The first packet arrived on the shared tree, and IOS XE's default spt-threshold is 0: "+N(X)+" switches to the source tree at once. It creates ("+src.ip+", "+G+"), looks the source up for RPF ("+routeText(h.rpf)+" → "+h.rpf.iface+")"+ecmpText(h.rpf)+
                ", and sends a PIM Join/Prune out of "+h.rpf.iface+" only, to 224.0.0.13 with TTL 1, naming "+h.neighbor+" ("+N(h.up)+") as upstream neighbour. Joins go hop by hop toward the source, never from it.":
                "The join arrives on "+prev.upIface+": "+N(X)+" adds "+prev.upIface+" to ("+src.ip+", "+G+")'s OIL"+(h.final?". "+src.ip+" is directly connected here, so the join stops: the source tree reaches "+N(hops[0].router)+".":already?". It is already on the source tree, so no new join leaves.":
                  " and, having no state yet, joins further toward the source: RPF "+routeText(h.rpf)+" → "+h.rpf.iface+", upstream neighbour "+h.neighbor+" ("+N(h.up)+")."),
              facts:[...(prev?[["Join from",prev.ownIp+" ("+N(prev.router)+") on "+prev.upIface]]:[]),...(h.up&&!already?[["Join to",h.neighbor+" ("+N(h.up)+") out of "+h.rpf.iface]]:[]),["Entry",liveEntry(X)]],
              check:{on:N(X),cmd:i===0?"show ip rpf "+src.ip:"show ip mroute "+G+" "+src.ip,why:i===0?rpfWhy(src.ip,h.rpf):liveEntry(X)+"."},
              ...(i===0?{from:rpfStepOf.get(X)}:{hop:true}),leg:3},
              fin?pimPkt(prev.router,prev.ownIp,prev.neighbor,sgJoin):pimPkt(X,h.ownIp,h.neighbor,sgJoin),{pim:["upstream neighbor"]});
            if (fin) break;
            joinedUp.add(X);
          }
          const sg=t.routers[l.router]?.sg, sg0=t.routers[l.router]?.starG;
          if (sg0?.rptPrune) pruneFrom.push({lhr:l.router,firstId,rpf:sg0.rpf,sg});
        }
        // 5. (S,G,rpt) prunes toward the RP once the source tree delivers.
        for (const p of pruneFrom) {
          const X=p.rpf.nbrRouter, id=nid("rpt-prune");
          dropLive(X,p.rpf.nbrIface);
          const flags=X===rpX?(liveOf(X).length?"T":"PT"):undefined;
          add({id,at:X,label:"RPT prune",title:N(p.lhr)+" prunes ("+src.ip+", "+G+", rpt) off the shared tree",
            detail:"Once ("+src.ip+", "+G+") packets arrive on the source tree (the T flag is set), "+N(p.lhr)+" still gets a copy down the shared tree. Its RPF neighbour for the source ("+p.sg?.rpfNbr+") differs from the one for the RP ("+p.rpf.neighbor+"), so it sends an (S,G,rpt) prune toward the RP, out of "+p.rpf.iface+": "+
              N(X)+" stops sending this source's packets out of "+p.rpf.nbrIface+" but keeps (*, "+G+") for every other source. Only now, with the source tree delivering, is the shared tree pruned."+(flags==="PT"?" "+N(X)+"'s ("+src.ip+", "+G+") OIL is now Null (flags PT).":""),
            facts:[["Prune",p.rpf.ownIp+" → "+p.rpf.neighbor+" ("+N(X)+") on "+p.rpf.nbrIface],["Pruned","("+src.ip+", "+G+", rpt) on "+p.rpf.nbrIface],["Entry now",liveEntry(X,flags)]],
            check:{on:N(X),cmd:"show ip mroute "+G+" "+src.ip,why:liveEntry(X,flags)+"."},from:p.firstId,leg:3},
            pimPkt(p.lhr,p.rpf.ownIp,p.rpf.neighbor,[["prunes","("+src.ip+", "+G+") · RPT-bit (S,G,rpt)"]]),{pim:["prunes"]});
        }
        // 6. The RP, with a Null (S,G) OIL, prunes itself off the source tree.
        if (!liveOf(rpX).length&&rpRpf?.neighbor) {
          const Y=rpRpf.nbrRouter, last=steps.at(-1);
          dropLive(Y,rpRpf.nbrIface);
          add({id:"sg-prune",at:Y,label:"(S,G) prune",title:"RP "+N(rpX)+" prunes ("+src.ip+", "+G+") toward "+N(Y),
            detail:"Every last-hop router left the shared tree for this source, so "+N(rpX)+"'s ("+src.ip+", "+G+") OIL is Null (flags PT): it sends an (S,G) prune out of its RPF interface "+rpRpf.iface+" to "+rpRpf.neighbor+". "+
              N(Y)+" removes "+rpRpf.nbrIface+" from the OIL: the source tree now runs "+N(Y)+" → "+andList(liveOf(Y))+" only, and the RP keeps (*, "+G+") for the next source.",
            result:"Source tree in place: "+N(Y)+" → "+liveOf(Y).join(", "),
            facts:[["Prune",rpRpf.ownIp+" ("+N(rpX)+") → "+rpRpf.neighbor+" on "+rpRpf.nbrIface],["Entry",liveEntry(Y)]],
            check:{on:N(Y),cmd:"show ip mroute "+G+" "+src.ip,why:liveEntry(Y)+"."},...(last?.at===rpX?{hop:true}:{from:nativeId}),leg:3},
            pimPkt(rpX,rpRpf.ownIp,rpRpf.neighbor,[["prunes","("+src.ip+", "+G+")"]]),{pim:["prunes"]});
        }
        legs=LEGS;
      }
      if (!receivers.some((r)=>r.outcome==="deliver")) outcome="unreachable";
      treeText=first?"Register → shared tree → source tree":t.mode==="ssm"?"Source tree (SSM)":flow.sptInfinity?"Shared tree via RP "+rpAddr+" (spt-threshold infinity)":"Source tree after the SPT switchover";
      return {fhr,srcNet};
    }

    // ---------------- join: a receiver joins the group (IGMP, then PIM hop by hop) ----------------
    let target=null;   // what the join walks toward: {kind:"rp"|"source"|"none", router, label, port}
    function joinWalk() {
      const r=rcv0, n=I.nets.get(r.network), lan=M.lans.get(r.vlan), X0=lan.dr.router, sw=W.switches.get(r.switch), v=r.vlan;
      const up=[...W.trunks.values()].find((t)=>[t.a,t.b].includes(r.switch)&&[t.a,t.b].includes(X0)), upPort=up.a===r.switch?up.aPort:up.bPort;
      const j=r.joins.find((x)=>x.group===g.id), sources=(j?.sources??[]).map((id)=>M.sources.get(id));
      const v3=r.igmp===3, include=v3&&sources.length;
      const rp=ssm?null:st.rpOf(X0,G), S=ssm&&include?sources[0].ip:null;
      mode=ssm?"ssm":rp?"asm":"none"; mainRcv=r; used.add(r.switch);
      receivers=[{id:r.id,name:r.name,outcome:"unreachable",at:null,why:""}];
      const done=(o,at,why)=>Object.assign(receivers[0],{outcome:o,at,why});
      const record=include?"INCLUDE {"+sources.map((s)=>s.ip).join(", ")+"}":v3?"EXCLUDE {} (any source)":"—";
      const report=[ethL(r.mac,v3?ALL_IGMPV3:gmac,CTL),ipL(r.ip,v3?"224.0.0.22":G,1,CTL,[["options","Router Alert"]]),
        {id:"igmp",name:"IGMPv"+r.igmp+" Membership Report",group:CTL,fields:[["type",v3?"0x22 v3 Membership Report":"0x16 v2 Membership Report"],["group",G],...(v3?[["record",record]]:[])]}];
      const lg1={leg:1}, lg2={leg:2};
      add({id:"ingress",at:r.switch,label:"Report",title:r.name+" sends an IGMPv"+r.igmp+" report for "+G,
        detail:r.name+" ("+r.ip+") wants "+g.name+" ("+G+"). It sends an IGMPv"+r.igmp+" Membership Report "+(v3?"to 224.0.0.22 (all IGMPv3 routers) with the record "+G+" "+record:"to the group itself, "+G)+", TTL 1 with the Router Alert option: IGMP never leaves the subnet. "+
          "Receivers pull: nothing flows until this report starts the joins toward "+(ssm?"the source":"the RP")+".",
        facts:[["Receiver",r.name+" · "+r.ip],["Report","IGMPv"+r.igmp+" · "+G+(v3?" · "+record:"")],["Port",r.port+" · VLAN "+v]],
        check:{on:sw.name,cmd:"show ip igmp snooping vlan "+v,why:"Vlan "+v+": IGMP snooping: Enabled; IGMPv3 explicit host tracking: Enabled; the report is snooped on "+r.port+"."},...lg1},
        report,{igmp:["group"]});
      add({id:"snoop",at:r.switch,label:flow.noSnooping?"Flood":"Snooping",title:flow.noSnooping?sw.name+" floods the report in VLAN "+v:sw.name+" snoops the report: "+r.port+" joins "+G,
        detail:flow.noSnooping?"IGMP snooping is off for VLAN "+v+": "+sw.name+" floods the report like any multicast frame, and later floods the group's traffic to every port of VLAN "+v+".":
          "IGMP snooping reads the report: "+sw.name+" adds "+r.port+" to "+G+" in VLAN "+v+" (layer 2 state, no routing) and forwards the report only to its mrouter port "+upPort+" (toward "+N(X0)+", learned from its PIM hellos and queries), not to the other hosts.",
        facts:[["Learned",G+" · VLAN "+v+" · "+r.port],["Forwarded to","mrouter port "+upPort+" ("+N(X0)+")"]],
        check:flow.noSnooping?{on:sw.name,cmd:"show ip igmp snooping vlan "+v,why:"Vlan "+v+": IGMP snooping: Disabled."}:
          {on:sw.name,cmd:"show ip igmp snooping groups vlan "+v+" "+G,why:"Vlan  Group  Type  Version  Port List: "+v+"  "+G+"  igmp  v"+r.igmp+"  "+r.port+"."},...lg1},
        report,{igmp:["group"]});
      const ignored=ssm&&!include;
      const lhrEntry=ssm?"("+(S??"S")+", "+G+"), flags: sTI":"(*, "+G+"), RP "+(rp?.address??"0.0.0.0")+", flags: SJC";
      add({id:"igmp",at:X0,label:"IGMP",title:ignored?N(X0)+" ignores the report: "+G+" is in the SSM range":N(X0)+" creates "+(ssm?"("+S+", "+G+")":"(*, "+G+")")+" for "+n.interface,
        detail:ignored?N(X0)+" receives the report on "+n.interface+". "+G+" is in the SSM range "+M.ssm+" (ip pim ssm default): only (S,G) joins exist there, and "+(v3?"an IGMPv3 EXCLUDE report names no source":"an IGMPv2 report cannot name a source")+
            ". Without ip igmp ssm-map, IOS XE ignores it: no IGMP group, no mroute state, no join. Use IGMPv3 (ip igmp version 3 on "+n.interface+" and on the host) with the source, e.g. INCLUDE {"+[...M.sources.values()].filter((s)=>s.group===g.id).map((s)=>s.ip).join(", ")+"}.":
          "PIM runs on every SVI in VLAN "+v+": "+pimList(lan)+". Both hear the report. "+N(lan.querier.router)+" ("+lan.querier.ip+", the lowest address) is the IGMP querier"+(lan.querier.router!==lan.dr.router?", "+N(lan.dr.router)+" the DR (ip pim dr-priority "+lan.dr.priority+", set so the router that routes "+n.prefix+" is the DR); querier ≠ DR is normal":" and, by ip pim dr-priority "+lan.dr.priority+", the DR")+
            ". Only the DR acts for the VLAN: "+N(X0)+" records "+G+" on "+n.interface+" and creates "+lhrEntry+" with "+n.interface+" in the OIL"+(lan.pim.length>1?"; "+andList(lan.pim.filter((p)=>p.router!==X0).map((p)=>N(p.router)))+" keeps the IGMP group but adds no OIL entry and sends no join":"")+". "+
            (ssm?"In the SSM range there is no RP: the join goes straight toward the source "+S+".":rp?"The RP for "+G+" is "+rp.address+(rp.wrong?" (this router's mapping; the network's RP is "+M.rps.find((x)=>State.covers(x.groups,G))?.address+")":"")+": the (*,G) join goes toward it.":"No RP is configured for "+G+" (outside every ip pim rp-address group range): the entry holds RP 0.0.0.0."),
        facts:ignored?[["Report","IGMPv"+r.igmp+" · "+G+(v3?" · "+record:"")],["SSM range",M.ssm],["Result","ignored: no state"]]:[["Interface",n.interface+" · "+lan.dr.ip],...lanText(lan),["Entry",lhrEntry],["RP for "+G,ssm?"none (SSM)":rp?.address??"none"]],
        check:ignored?{on:N(X0),cmd:"show ip igmp groups "+G,why:"No group "+G+" on "+n.interface+": the IGMPv"+r.igmp+" report in the SSM range was ignored (show ip mroute "+G+" is empty)."}:
          {on:N(X0),cmd:"show ip pim interface "+lan.iface,why:"Address "+lan.dr.ip+", Interface "+lan.iface+", Ver/Mode v2/S, Nbr Count "+(lan.pim.length-1)+", Query Intvl 30, DR Prior "+lan.dr.priority+", DR "+lan.dr.ip+" (this system)."},hop:true,...lg1},
        report,{igmp:v3?["group","record"]:["group"]});
      if (ignored) {
        target={kind:"none",router:X0,label:"No state for "+G};
        add({id:"stop",at:X0,label:"Stop",title:"Nothing joins: "+r.name+" gets no "+g.name,
          detail:"No IGMP group and no (S,G) state on "+N(X0)+", so no PIM join leaves and "+r.name+" never receives "+G+", while the source sends.",
          facts:[["Result","no state, no join"]],check:{on:N(X0),cmd:"show ip mroute "+G,why:"No entry for "+G+"."},...lg1},report,{});
        done("unreachable",X0,"IGMPv"+r.igmp+" report in the SSM range ignored"); outcome="unreachable"; stopText="Ignored on "+N(X0)+": IGMPv"+r.igmp+" in the SSM range"; return;
      }
      if (!ssm&&!rp) {
        target={kind:"none",router:X0,label:"No RP for "+G};
        add({id:"join",at:X0,label:"No join",title:"No RP for "+G+": no (*,G) join leaves "+N(X0),
          detail:"A (*,G) join goes toward the RP; with no RP for "+G+" there is no RPF neighbour to send it to, so "+N(X0)+" sends nothing upstream. Sparse-mode interfaces on IOS XE do not fall back to dense mode. Configure an RP for "+G+" (extend the ACL of ip pim rp-address) or use SSM.",
          facts:[["Entry",lhrEntry],["Result","no RP: no join"]],drop:true,result:"No join from "+N(X0)+": no RP for "+G,badge:{text:"no RP for "+G,tone:"deny"},
          check:{on:N(X0),cmd:"show ip mroute "+G,why:"(*, "+G+"), RP 0.0.0.0, flags: SJC; Incoming interface: Null, RPF nbr 0.0.0.0; Outgoing interface list: "+n.interface+", Forward/Sparse."},...lg2},report,{});
        done("unreachable",X0,"no RP for "+G); outcome="unreachable"; return;
      }
      const hops=st.joinPath(X0,G,S??undefined), tAddr=S??rp.address;
      const tRouter=S?I.nets.get(sources[0].network).router:st.ownerRouter(rp.address);
      target=S?{kind:"source",router:tRouter,label:sources[0].name+" · "+S,port:I.nets.get(sources[0].network).interface}:{kind:"rp",router:tRouter,label:"RP "+rp.address+" · Loopback0",port:"Loopback0"};
      const what=S?"("+S+", "+G+")":"(*, "+G+")";
      const joinFields=[["joins",S?what+" · S-bit":what+" · RP "+rp.address+" · WC, RPT bits"]];
      for (let i=0;i<hops.length;i++) {
        const h=hops[i], X=h.router, prev=hops[i-1];
        const recvd=prev?pimPkt(prev.router,prev.ownIp,prev.neighbor,joinFields):report;
        if (h.fail==="rpf-none") {
          const rr=h.rpf;
          add({id:nid("join"),at:X,label:"No join",title:"No RPF neighbour on "+N(X)+": the join is never sent",
            detail:N(X)+" looks up "+tAddr+" for RPF: "+(rr?.route?routeText(rr):"no route")+" → RPF interface "+(rr?.iface??"none")+". "+(rr?.iface?"PIM is not enabled on "+rr.iface+" (no ip pim sparse-mode), so "+N(rr.nbrRouter)+" is not a PIM neighbour there: the RPF neighbour is none. ":"")+
              "A join is sent only to the RPF neighbour, out of the RPF interface, never to another PIM neighbour, so "+N(X)+" sends nothing and "+what+" stays without an upstream. Enable PIM on "+(rr?.iface??"the interface")+", or point RPF elsewhere with a static mroute (ip mroute "+tAddr+" 255.255.255.255 <neighbour>).",
            facts:[["RPF",rpfFact(rr)],["PIM neighbour on "+(rr?.iface??"—"),"none"],["Result","no RPF neighbour: no join"]],drop:true,result:"No join from "+N(X)+": no PIM neighbour on "+(rr?.iface??"the RPF interface"),
            badge:{text:"RPF nbr none",tone:"deny"},
            check:{on:N(X),cmd:"show ip rpf "+tAddr,why:"RPF interface: "+(rr?.iface??"none")+", RPF neighbor: ? (0.0.0.0); show ip pim neighbor "+(rr?.iface??"")+" lists no neighbour: PIM is not enabled on that link."},...(i===0?{}:{hop:true}),...lg2},
            recvd,{});
          done("unreachable",X,"no PIM neighbour on the RPF interface "+(rr?.iface??"")); outcome="unreachable"; stopText="No join from "+N(X)+": RPF neighbour none"; return;
        }
        if (h.fail==="invalid-rp") {
          add({id:nid("join"),at:X,label:"Invalid RP",title:N(X)+" drops the join: it names RP "+h.rp+", not "+h.own,
            detail:"The (*, "+G+") join from "+h.from+" names RP "+h.rp+" (the downstream router's mapping), but "+N(X)+" maps "+G+" to RP "+h.own+". A (*,G) join is valid only toward the router's own RP for the group (RFC 7761, 4.5.1: a join whose RP differs from the RP the router has for G is dropped), so "+N(X)+" drops it and logs %PIM-6-INVALID_RP_JOIN. "+
              "Every router must map "+G+" to the same RP: fix ip pim rp-address on "+N(prev?.router)+".",
            facts:[["Join","from "+h.from+" ("+N(prev?.router)+") for RP "+h.rp],["RP here",h.own??"none"],["Result","dropped: invalid RP"]],drop:true,result:"Join dropped on "+N(X)+": invalid RP "+h.rp,badge:{text:"INVALID_RP_JOIN",tone:"deny"},
            check:{on:N(X),cmd:"show logging | include INVALID_RP_JOIN",why:"%PIM-6-INVALID_RP_JOIN: Received (*, "+G+") Join from "+h.from+" for invalid RP "+h.rp+"."},hop:true,...lg2},
            recvd,{pim:["joins"]});
          done("unreachable",X,"(*,G) join dropped: invalid RP "+h.rp); outcome="unreachable"; stopText="Join dropped on "+N(X)+": invalid RP"; return;
        }
        if (h.fail==="loop") { add({id:nid("join"),at:X,label:"Loop",title:"RPF loop at "+N(X),detail:"The join came back to "+N(X)+": the RPF paths form a loop.",facts:[],drop:true,
          check:{on:N(X),cmd:"show ip rpf "+tAddr,why:"The RPF neighbour points back downstream."},hop:true,...lg2},recvd,{}); outcome="unreachable"; return; }
        if (h.final) {
          add({id:"deliver",at:X,label:S?"Source":"RP",title:S?N(X)+" is the source's router: the (S,G) tree is complete":N(X)+" is the RP: the (*,G) join stops here",
            detail:(prev?"The join arrives on "+prev.upIface+" from "+prev.ownIp+" ("+N(prev.router)+"). ":"")+(S?S+" is directly connected on "+target.port+": "+N(X)+" adds "+(prev?.upIface??"the interface")+" to ("+S+", "+G+")'s OIL and the join goes no further. Data now flows down the source tree; no RP, no Register.":
              N(X)+" owns "+rp.address+": it is the RP for "+G+". It adds "+(prev?.upIface??"the interface")+" to (*, "+G+")'s OIL (incoming interface Null: the shared tree is rooted here). Joins go toward the RP and stop there; the RP never joins the receivers. When a source registers, the RP forwards down this OIL."),
            facts:[...(prev?[["Join from",prev.ownIp+" ("+N(prev.router)+") on "+prev.upIface]]:[]),["Entry",S?"("+S+", "+G+"), flags: sT; Incoming "+target.port+"; OIL "+(prev?.upIface??"—"):"(*, "+G+"), RP "+rp.address+", flags: S; Incoming Null; OIL "+(prev?.upIface??"—")]],
            result:S?"Join reached the source's router "+N(X):"Join reached the RP "+N(X)+" ("+rp.address+")",
            check:{on:N(X),cmd:"show ip mroute "+G+(S?" "+S:""),why:(S?"("+S+", "+G+"), flags: sT; Incoming interface: "+target.port+", RPF nbr 0.0.0.0":"(*, "+G+"), RP "+rp.address+", flags: S; Incoming interface: Null, RPF nbr 0.0.0.0")+"; Outgoing interface list: "+(prev?.upIface??"")+", Forward/Sparse."},
            ...(i===0?{}:{hop:true}),...lg2},
            recvd,{pim:["joins"]});
          done("deliver",X,S?"(S,G) joined to the source's router":"(*,G) joined to the RP");
          deliverText=S?"Joined ("+S+", "+G+") up to "+N(X):"Joined (*, "+G+") up to the RP "+N(X);
          return;
        }
        const rr=h.rpf;
        add({id:nid("join"),at:X,label:"Join",title:i===0?N(X)+" sends a PIM join for "+what+" to "+h.neighbor:N(X)+" adds "+prev.upIface+" and joins upstream to "+h.neighbor,
          detail:(i===0?"":"The join arrives on "+prev.upIface+" from "+prev.ownIp+" ("+N(prev.router)+"): "+N(X)+" creates "+what+" with "+prev.upIface+" in its OIL. ")+
            N(X)+" looks "+tAddr+" up for RPF"+(rr.via==="mroute"?" (its static mroute comes first)":"")+": "+routeText(rr)+" → RPF interface "+rr.iface+", RPF neighbour "+rr.neighbor+" ("+N(rr.nbrRouter)+")."+ecmpText(rr)+
            " It sends a PIM Join/Prune out of "+rr.iface+" only: to 224.0.0.13 (all PIM routers), TTL 1, with "+rr.neighbor+" as upstream neighbour, so only "+N(rr.nbrRouter)+" acts on it.",
          facts:[...(prev?[["Join from",prev.ownIp+" ("+N(prev.router)+") on "+prev.upIface]]:[]),["RPF "+(S?"(source "+S+")":"(RP "+rp.address+")"),rpfFact(rr)],["Join to",rr.neighbor+" ("+N(rr.nbrRouter)+") out of "+rr.iface]],
          check:{on:N(X),cmd:i===0?"show ip rpf "+tAddr:"show ip pim neighbor "+rr.iface,why:i===0?rpfWhy(tAddr,rr):"Neighbor "+rr.neighbor+" on "+rr.iface+", Ver v2, DR priority 1: the upstream PIM neighbour."},
          ...(i===0?{}:{hop:true}),...lg2},
          pimPkt(X,h.ownIp,h.neighbor,joinFields),{pim:["upstream neighbor"]});
      }
    }

    // ---------------- dispatch, scene, x-ray ----------------
    const ctx=rcv0?(joinWalk(),{}):dataWalk();
    if (rcv0) legs=JOIN_LEGS;
    const leaves=cfg.routers.filter((r)=>r.role!=="core").map(({id})=>id), spines=cfg.routers.filter((r)=>r.role==="core").map(({id})=>id);
    const on=new Set(steps.map((s)=>s.at));
    const accRouter=(sw)=>{const r=[...M.receivers.values()].find((x)=>x.switch===sw);return r?M.lans.get(r.vlan).dr.router:null;};
    if (mainRcv) used.add(mainRcv.switch);
    const focus=leaves.filter((id)=>on.has(id)||[...used].some((sw)=>accRouter(sw)===id)||id===target?.router);
    const plan=Core.layout.fabric(leaves,spines,focus), xyz=plan.xyz, nodes={};
    const tData=src?st.tree(G,src.ip):null, rpR=st.rpOf(cfg.routers[0].id,G)?.router;
    const tagOf=(X)=>[...(X===rpR&&!ssm?["RP "+st.rpOf(X,G)?.address]:[]),...(tData&&X===tData.fhr?["first hop · DR"]:[]),
      ...((tData?tData.lhrs.some((l)=>l.router===X):mainRcv&&M.lans.get(mainRcv.vlan).dr.router===X)?["last hop"]:[])].join(" · ");
    for (const r of cfg.routers) {
      const tag=tagOf(r.id);
      nodes[r.id]={type:"Router",label:r.name,xyz:xyz[r.id],...(plan.compact.has(r.id)?{compact:true}:!net.up(r.id)?{}:
        {pipeline:true,standby:["RPF","Replicate"],...(tag?{tag}:{}),...(spines.includes(r.id)?{size:"slim"}:{})})};
    }
    const links=[];
    const accs=[...used].filter((sw)=>accRouter(sw));
    const byRouter=new Map();
    for (const sw of accs) { const X=accRouter(sw); if (!byRouter.has(X)) byRouter.set(X,[]); byRouter.get(X).push(sw); }
    for (const [X,list] of byRouter) list.forEach((sw,i)=>{
      nodes[sw]={type:"Switch",label:W.switches.get(sw).name,xyz:[xyz[X][0]+(i-(list.length-1)/2)*3.4,0,5],pipeline:true,size:"slim",tag:flow.noSnooping?"snooping off":"IGMP snooping"};
      links.push([sw,X]);
    });
    // Receivers in front of their access switch: the main one is app (data) or web (join).
    const place=(r,id)=>{
      const mates=[mainRcv,...extra].filter((x)=>x&&x.switch===r.switch), i=mates.findIndex((x)=>x.id===r.id), base=nodes[r.switch].xyz;
      nodes[id]={type:"Endpoint",label:r.name,port:r.port+" · VLAN "+r.vlan,xyz:[base[0]+(i-(mates.length-1)/2)*3,0,8]};
      links.push([id,r.switch]);
    };
    if (src) {
      const n=ctx.srcNet;
      nodes.web={type:"Endpoint",label:src.name,port:n.interface+" · "+n.gw,xyz:[xyz[ctx.fhr][0],0,3.4]};
      links.push(["web",ctx.fhr]);
      if (mainRcv) place(mainRcv,"app");
      else { nodes.app={type:"Endpoint",label:"No receiver for "+G,shape:"cloud",xyz:[xyz[ctx.fhr][0]+2.6,0,3.4]}; links.push(["app",ctx.fhr]); }
      for (const r of extra) place(r,"rcv-"+r.id);
    } else {
      place(rcv0,"web");
      const X=target.router, p=xyz[X];
      nodes.app=target.kind==="none"?{type:"Endpoint",label:target.label,shape:"cloud",xyz:[p[0]+2.6,0,p[2]+2.2]}:
        target.kind==="source"?{type:"Endpoint",label:target.label,port:target.port,xyz:[p[0],0,3.4]}:{type:"Endpoint",label:target.label,port:target.port,xyz:[p[0]+(p[0]>0?4:-4),p[1],p[2]-1.4]};
      links.push(["app",X]);
    }
    for (const l of I.links.values()) links.push(l.id===net.downLink?.id?[l.a,l.b,{kind:"down",label:N(l.a)+"–"+N(l.b)+" down"}]:
      l.id===st.pimOff?[l.a,l.b,{kind:"blocked",label:"no PIM: "+N(l.a)+" "+l.aIf+" – "+N(l.b)+" "+l.bIf}]:[l.a,l.b]);
    const first=steps[0];
    const packet=Xray.walk(steps,meta.get(first.id).stack,(s)=>meta.get(s.id));
    const down=st.down&&I.R.has(st.down)?st.down:undefined;
    const failure=st.pimOff?"No PIM on "+(()=>{const l=I.links.get(st.pimOff);return l?N(l.a)+"–"+N(l.b):st.pimOff;})():st.wrongRp?N(st.wrongRp)+" maps the RP to "+M.mistakenRp:
      st.down?(st.down.startsWith("link:")?"Link "+st.down.slice(5)+" down":N(st.down)+" down"):"None";
    return {nodes,links,steps,packet,outcome,receivers,...(legs?{legs}:{}),mode,treeText,failure,unavailableSpine:down,
      source:src?{name:src.name,ip:src.ip}:{name:rcv0.name,ip:rcv0.ip},destination:{name:g.name,ip:G},group:{name:g.name,address:G,mac:gmac},
      host:nodes.app.label,protocol:"UDP",dstPort:g.port,srcPort,traffic:rcv0?"join":"data",mroute:Boolean(flow.mroute),
      ...(deliverText?{deliverText}:{}),...(stopText?{stopText}:{})};
  }

  // ---- Use cases ----
  const d=(source,group,extra={})=>({source,destination:"g:"+group,traffic:"data",...extra});
  const j=(source,group,extra={})=>({source,destination:"g:"+group,traffic:"join",...extra});
  const packs=[
    {id:"spt",group:"Source tree and replication",title:"One packet in, several out: the source tree",
      summary:"Video-1 sends to 239.1.1.1. Steady state after the SPT switchover: DC-1 → Core-1 (Dist-1 and Dist-2 reach 10.2.10.0/24 via Core-1, O IA [110/21]), Core-1 copies it out of both OIL interfaces, each distribution router out of its receivers' VLAN, and Acc-1 sends it only to the two snooped ports. One copy per OIL interface, never one per receiver; TTL 32 → 29.",
      presets:[{id:"video",label:"Video-1 → 239.1.1.1 (steady)",flow:d("video-1","video")},
        {id:"first",label:"First packet: Register, shared tree, switchover",flow:d("video-1","video",{first:true})},
        {id:"infinity",label:"spt-threshold infinity: via the RP",flow:d("video-1","video",{sptInfinity:true})}],
      verify:["show ip mroute 239.1.1.1  ({routers.core1.name}: (10.2.10.20, 239.1.1.1) flags T, OIL Te1/0/1 and Te1/0/2)","show ip rpf 10.2.10.20  ({routers.dist1.name}: RPF interface toward {routers.core1.name})",
        "show ip pim rp mapping 239.1.1.1  (every router: RP 10.255.0.4)","show ip mfib 239.1.1.1 10.2.10.20  (forwarding counters per OIL interface)","show ip pim tunnel  ({routers.dc1.name}: the register tunnel to the RP)"]},
    {id:"ttl",group:"TTL",title:"TTL: the source's TTL and ip multicast ttl-threshold",
      summary:"Ticker sends with TTL 1 (a common application default): DC-1 drops it at once. Trainer sends with TTL 8: PC-A gets it with 5, but Dist-2 has ip multicast ttl-threshold 16 on Vlan20, so that one branch is not forwarded while the others are.",
      presets:[{id:"ticker",label:"Ticker → 239.1.1.2 (TTL 1)",flow:d("ticker","ticker")},{id:"trainer",label:"Trainer → 239.1.1.3 (TTL 8, threshold 16)",flow:d("trainer","trainer")}],
      verify:["show ip mfib 239.1.1.2  ({routers.dc1.name}: packets counted, none forwarded)","show ip multicast interface Vlan20  ({routers.dist2.name}: Multicast TTL threshold 16)"]},
    {id:"join",group:"Receivers join",title:"Receivers pull: IGMP, then PIM joins toward the RP",
      summary:"PC-B reports 239.1.1.1 with IGMPv3; Acc-2's snooping learns Gi1/0/9 and passes the report to its mrouter port; Dist-2 creates (*,G) and joins toward the RP: RPF for 10.255.0.4 is Te1/1/2 (Core-2), so the PIM join goes out of that interface only, to 224.0.0.13 with upstream neighbour 10.0.0.14. Core-2 is the RP: the join stops there.",
      presets:[{id:"pc-b-video",label:"PC-B joins 239.1.1.1",flow:j("pc-b","video")},{id:"pc-a-video",label:"PC-A joins 239.1.1.1 (IGMPv2)",flow:j("pc-a","video")}],
      verify:["show ip igmp snooping groups vlan 20 239.1.1.1  ({switches.acc2.name}: Gi1/0/9)","show ip igmp groups 239.1.1.1 detail  ({routers.dist2.name}: Vlan20, last reporter PC-B)",
        "show ip rpf 10.255.0.4  ({routers.dist2.name}: RPF interface Te1/1/2, neighbour 10.0.0.14)","show ip pim neighbor  ({routers.dist2.name}: Core-1 and Core-2)","show ip mroute 239.1.1.1  ({routers.core2.name}: (*,G), incoming Null, OIL toward both dists)"]},
    {id:"ssm",group:"SSM",title:"Source-specific multicast: no RP, IGMPv3 only",
      summary:"In 232/8 (ip pim ssm default) a receiver names the source: PC-B's IGMPv3 INCLUDE {10.2.10.23} makes Dist-2 join (10.2.10.23, 232.1.1.1) straight toward the source (RPF via Core-1 to DC-1). No RP, no Register, no shared tree. PC-A reports with IGMPv2, which cannot name a source: Dist-1 ignores it and PC-A gets nothing.",
      presets:[{id:"pc-b-feed",label:"PC-B joins (10.2.10.23, 232.1.1.1)",flow:j("pc-b","feed")},{id:"feed-data",label:"Feed-1 → 232.1.1.1",flow:d("feed-1","feed")},
        {id:"pc-a-feed",label:"PC-A joins 232.1.1.1 with IGMPv2",flow:j("pc-a","feed")}],
      verify:["show ip mroute 232.1.1.1  ({routers.core1.name}: (10.2.10.23, 232.1.1.1) flags sT, OIL Te1/0/2)","show ip igmp groups 232.1.1.1 detail  ({routers.dist2.name}: INCLUDE, source 10.2.10.23)",
        "show ip igmp groups 232.1.1.1  ({routers.dist1.name}: nothing: the IGMPv2 report was ignored)"]},
    {id:"die",group:"Where did my multicast die",title:"Where did my multicast die: RPF without PIM, no RP, the wrong RP",
      summary:"Each failure dies where IOS XE says it does. PIM off on Dist-2–Core-2: Dist-2's RPF interface toward the RP has no PIM neighbour, so its (*,G) join is never sent and PC-B gets nothing while PC-A and PC-C do; a static mroute via Core-1 fixes it. 239.2.2.2 has no RP: the DR cannot register and no (*,G) join leaves. Dist-2 mapping the RP to 10.255.0.3: Core-1 drops the join for the wrong RP.",
      presets:[{id:"pim-off-join",label:"PC-B joins 239.1.1.1, no PIM Dist-2–Core-2",flow:j("pc-b","video",{pimOff:"dist2-core2"})},
        {id:"pim-off-data",label:"Video-1 → 239.1.1.1, no PIM Dist-2–Core-2",flow:d("video-1","video",{pimOff:"dist2-core2"})},
        {id:"pim-off-mroute",label:"…fixed by a static mroute on Dist-2",flow:j("pc-b","video",{pimOff:"dist2-core2",mroute:true})},
        {id:"lab-data",label:"Lab-Cam → 239.2.2.2 (no RP)",flow:d("lab-cam","lab")},{id:"lab-join",label:"PC-A joins 239.2.2.2 (no RP)",flow:j("pc-a","lab")},
        {id:"wrong-rp",label:"PC-B joins 239.1.1.1, Dist-2 maps the RP to 10.255.0.3",flow:j("pc-b","video",{wrongRp:"dist2"})}],
      verify:["show ip rpf 10.255.0.4  ({routers.dist2.name}: RPF neighbour 0.0.0.0 when PIM is off on the RPF interface)","show ip pim neighbor Te1/1/2  ({routers.dist2.name}: empty)",
        "show ip mroute 239.2.2.2  ({routers.dist1.name}: RP 0.0.0.0, incoming Null)","show ip pim rp mapping 239.1.1.1  (on every router: the same RP)","show logging | include INVALID_RP_JOIN  ({routers.core1.name})"]},
    {id:"snooping",group:"IGMP snooping",title:"IGMP snooping: only the ports that asked",
      summary:"With snooping (the default) Acc-1 sends the group's frames only to Gi1/0/7 and Gi1/0/8, the ports PC-A and PC-C reported on; PC-1 on Gi1/0/5 in the same VLAN gets nothing. Without it the frame is flooded like a broadcast to every port of VLAN 10. Snooping is layer 2: the frame and its TTL do not change.",
      presets:[{id:"snoop-on",label:"Video-1 → 239.1.1.1 (snooping on)",flow:d("video-1","video")},{id:"snoop-off",label:"Video-1 → 239.1.1.1 (snooping off)",flow:d("video-1","video",{noSnooping:true})}],
      verify:["show ip igmp snooping groups vlan 10  ({switches.acc1.name}: 239.1.1.1 on Gi1/0/7, Gi1/0/8)","show ip igmp snooping mrouter vlan 10  ({switches.acc1.name}: Te1/1/1 toward Dist-1)"]},
  ];
  const available=(p,cfg)=>{
    const m=cfg.mcast; if (!m) return false;
    const gid=String(p.flow.destination).replace(/^g:/,"");
    return (m.sources??[]).concat(m.receivers??[]).some((x)=>x.id===p.flow.source)&&(m.groups??[]).some((x)=>x.id===gid)&&
      (!p.flow.pimOff||(cfg.rlinks??[]).some((l)=>l.id===p.flow.pimOff))&&(!p.flow.wrongRp||(cfg.routers??[]).some((r)=>r.id===p.flow.wrongRp));
  };
  // The failure select shows a preset's PIM fault (pimOff / wrongRp) as unavailableSpine pim:<link> / rp:<router>.
  const resolveFlow=(p)=>{const {pimOff,wrongRp,...f}=p.flow;return {protocol:"UDP",dstPort:5004,traffic:"data",...f,
    ...(pimOff?{unavailableSpine:"pim:"+pimOff}:wrongRp?{unavailableSpine:"rp:"+wrongRp}:{})};};
  const schema={"mcast/sources":[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"},{key:"ttl",label:"TTL it sends with",type:"int"}],
    "mcast/receivers":[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"},{key:"port",label:"Access port",type:"text"}],
    "mcast/groups":[{key:"name",label:"Name",type:"text"},{key:"address",label:"Group address",type:"text"},{key:"port",label:"UDP port",type:"int"}],
    "mcast/rps":[{key:"address",label:"RP address (a router's Loopback0)",type:"text"},{key:"groups",label:"Group range",type:"text"}]};
  const typeLabels={"mcast/sources":"Source","mcast/receivers":"Receiver","mcast/groups":"Group","mcast/rps":"RP"};
  function entitiesFor(pack,cfg) {
    const m=cfg.mcast??{}, out=[], seen=new Set(), push=(type,id)=>{const l=m[type.split("/")[1]]??[];if(!seen.has(type+id)&&l.some((x)=>x.id===id)){seen.add(type+id);out.push({type,id});}};
    for (const p of pack.presets.filter((x)=>available(x,cfg))) {
      const gid=String(p.flow.destination).replace(/^g:/,"");
      push("mcast/sources",p.flow.source); push("mcast/receivers",p.flow.source); push("mcast/groups",gid);
      for (const r of m.receivers??[]) if ((r.joins??[]).some((x)=>(x.group??x)===gid)) push("mcast/receivers",r.id);
    }
    for (const r of m.rps??[]) push("mcast/rps",r.id);
    return out;
  }
  const summary=(cfg)=>{
    const m=cfg.mcast??{};
    return {title:cfg.name+" · PIM-SM, static RP "+(m.rps??[]).map((r)=>r.address).join(", ")+" · SSM "+(m.ssm??"232.0.0.0/8"),
      cards:[...(m.groups??[]).map((g)=>({title:g.name+" · "+g.address,info:"Sources: "+((m.sources??[]).filter((s)=>s.group===g.id).map((s)=>s.name+" (TTL "+s.ttl+")").join(", ")||"none")+
        " · receivers: "+((m.receivers??[]).filter((r)=>(r.joins??[]).some((x)=>(x.group??x)===g.id)).map((r)=>r.name+" (IGMPv"+r.igmp+")").join(", ")||"none")}))]};
  };
  const notes=[
    "Multicast (PIM · IGMP) walks IPv4 multicast on the Routing flavor's routers (Cisco IOS XE): ip multicast-routing, ip pim sparse-mode on every routed interface and SVI, a static RP (ip pim rp-address 10.255.0.4 MCAST-ASM, the ACL permitting 239.1.0.0/16) and ip pim ssm default (232/8). "+
      "The access switches are the Switching flavor's (IGMP snooping on, the default). The default walk is the steady state, what show ip mroute holds once the receivers have joined and the source has sent for a while.",
    "RPF is checked against the unicast table the Routing flavor computes (OSPF costs, longest match): on the source for (S,G), on the RP for (*,G). A static mroute (option) is consulted first (AD 0 wins). On equal-cost paths IOS XE takes the highest PIM neighbour address. An RPF interface without PIM has no RPF neighbour, so no join leaves.",
    "Sparse mode: the last-hop router joins (*,G) toward the RP; the DR of a new source registers it to the RP (PIM Register, unicast, the IP packet inside unchanged; the twin decrements its TTL as it is routed into the register tunnel); the RP forwards down the shared tree, joins the source, and sends Register-Stop once native packets arrive. "+
      "With spt-threshold 0 (the IOS XE default) the last-hop routers switch to the source tree on the first packet, then prune (S,G,rpt) off the shared tree; the RP, left with a Null (S,G) OIL (flags PT), prunes itself off the source tree. Interfaces are sparse-mode only: there is no dense-mode fallback when a group has no RP.",
    "Receiver VLANs: PIM runs on both distribution SVIs of each VLAN (their own addresses, never the HSRP virtual IP). ip pim dr-priority 200 makes Dist-1 the DR on Vlan10 and Dist-2 on Vlan20 (the router that routes the subnet); the IGMP querier is the lowest address, Dist-1 on both, so querier ≠ DR on Vlan20, which is normal. Only the DR adds the VLAN to an OIL and joins; the other router keeps the IGMP group and does nothing with it. The lab's mcast.drPriority sets the priorities.",
    "One copy per OIL interface, never one per receiver, never out of the incoming interface; TTL − 1 per router; ip multicast ttl-threshold applies on the outgoing interface: only a packet whose TTL is greater than the threshold is forwarded (the twin compares the TTL it would leave with). IGMP snooping forwards a group's frames only to the ports that reported it and the mrouter port; without it the frame is flooded in the VLAN. The group MAC is 01:00:5e plus the low 23 bits of the group.",
    "Not modelled: Anycast RP and MSDP (next), Auto-RP and BSR, dense mode, Bidir-PIM, PIM assert, IGMP querier timers and the querier's IGMP version negotiation, MLD/IPv6, mVPN, multicast in VXLAN/ACI/SD-Access, multicast boundaries, ip multicast multipath, MBGP, rate limits. Timers (join/prune 60 s, (S,G) expiry 210 s) are text only.",
    "Commands follow IOS XE (show ip mroute, show ip mfib, show ip rpf, show ip pim neighbor, show ip pim rp mapping, show ip pim tunnel, show ip igmp groups, show ip igmp snooping groups, show ip multicast interface); their output is abbreviated and differs between releases (≈)."];
  const flavor={id:"multicast",label:"Multicast (PIM · IGMP)",title:"Campus multicast: PIM-SM, SSM and IGMP",
    tagline:"Follow one multicast packet through the replication tree: the RPF check at every router, the (S,G) and (*,G) entries and their outgoing interface lists, the Register to the RP, IGMP snooping, and where a copy dies.",
    sample,validate,trace,packs,schema,typeLabels,available,resolveFlow,entitiesFor,summary,
    traffic:[["data","Multicast data (source → group)"],["join","Receiver joins (IGMP → PIM)"]],noPorts:["data","join"],
    checkFlow:(flow)=>!String(flow.destination).startsWith("g:")?"Pick a group as the destination.":String(flow.source).startsWith("g:")?"Pick a source (multicast data) or a receiver (IGMP join) as the source.":"",
    endpoints:(cfg)=>[...(cfg.mcast?.sources??[]).map((s)=>[s.id,s.name+" · "+s.ip+" (source, TTL "+s.ttl+")"]),...(cfg.mcast?.receivers??[]).map((r)=>[r.id,r.name+" · "+r.ip+" (receiver, IGMPv"+r.igmp+")"]),
      ...(cfg.mcast?.groups??[]).map((g)=>["g:"+g.id,"Group "+g.name+" · "+g.address])],
    focusTargets:(cfg)=>(cfg.routers??[]).map(({id,name})=>[id,name]),
    failable:{label:"Unavailable router or link, or a PIM fault",choices:(cfg)=>{const N=(id)=>(cfg.routers??[]).find((r)=>r.id===id)?.name??id;
      return [...(cfg.routers??[]).map(({id,name})=>[id,name+" down"]),...(cfg.rlinks??[]).map(({a,b})=>["link:"+a+"-"+b,"Link "+N(a)+"–"+N(b)+" down"]),
        ...(cfg.rlinks??[]).map(({id,a,b})=>["pim:"+id,"No PIM on "+N(a)+"–"+N(b)]),...(cfg.mcast?.mistakenRp?(cfg.routers??[]).map(({id,name})=>["rp:"+id,name+" maps the RP to "+cfg.mcast.mistakenRp]):[])];}},
    options:[{key:"first",label:"First packet (Register, switchover)",default:false,title:"The first packet of a new source: Register to the RP, the shared tree, then the SPT switchover, prunes and Register-Stop"},
      {key:"sptInfinity",label:"spt-threshold infinity",default:false,title:"ip pim spt-threshold infinity on the last-hop routers: the data stays on the shared tree through the RP"},
      {key:"noSnooping",label:"IGMP snooping off",default:false,title:"no ip igmp snooping on the access switches: the group's frames are flooded in the VLAN"},
      {key:"mroute",label:"Static mroute on Dist-2",default:false,title:"ip mroute 10.255.0.4 255.255.255.255 10.0.0.10: RPF toward the RP via Core-1"}],
    flowFacts:(run)=>[["Source",run.source.name+" · "+run.source.ip],["Group",run.group.name+" · "+run.group.address+" · MAC "+run.group.mac],
      ["Mode",run.mode==="ssm"?"SSM (no RP)":run.mode==="asm"?"PIM-SM, static RP":"No RP for the group"],...(run.treeText?[["Tree",run.treeText]]:[]),
      ["Receivers",run.receivers.map((r)=>r.name+(r.outcome==="deliver"?" ✓":" ✗ "+(r.why||"not reached"))).join(" · ")||"none joined"],["Fault",run.failure]],
    notes,links:[["RFC 7761: PIM-SM","https://www.rfc-editor.org/rfc/rfc7761"],["RFC 4607: Source-Specific Multicast","https://www.rfc-editor.org/rfc/rfc4607"],["RFC 3376: IGMPv3","https://www.rfc-editor.org/rfc/rfc3376"],
      ["RFC 4541: IGMP snooping considerations","https://www.rfc-editor.org/rfc/rfc4541"]],
    mapperIntro:"Give the sources, groups, receivers and the RP the values of your lab; IDs stay as they are, so every trace keeps working.",
    editorIntro:"The multicast part of the lab is the mcast key: rps (address, group range, ACL), ssm, groups, sources (network, TTL), receivers (access switch and port, VLAN, IGMP version, joins), thresholds and mroutes. It uses the routing part (routers, rlinks, networks) and the switching part (switches, vlans, trunks).",
    aoscx:{unavailable:"Multicast is walked on Cisco IOS XE only for now: the AOS-CX PIM and IGMP commands and defaults are not modelled yet."}};
  Flavors.add(flavor);
  return flavor;
})();

if (typeof module!=="undefined") module.exports=CampusMulticast;
