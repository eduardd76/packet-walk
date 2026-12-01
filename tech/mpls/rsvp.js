"use strict";
// MPLS RSVP-TE + fast reroute flavor (IOS XR). trace() is a pure function returning a Packet Walk run.
//
// What it models:
// - tunnels [{id, name, headend, tail, path: [routerIds] | "dynamic", dynamicFallback?, frr: link|node|none, autoroute?}]:
//   the headend signals an LSP with RSVP Path messages along the ERO; each downstream router answers with a Resv
//   carrying the label it wants to receive (local, illustrative: 24100 + 100 × router order + a slot per LSP); the
//   tail asks for implicit-null (PHP). With autoroute announce the IGP uses the tunnel for the tail and everything
//   behind it, so a VPNv4 route whose next hop is the tail rides the tunnel: tunnel label on top, VPN label below.
// - Failure: flow.failLink [a, b], or flow.unavailableSpine = a router or "link:a-b". flow.converged false (default)
//   is the repair phase; true is after the headend re-signalled (make-before-break).
// - FRR facility backup with automatic bypass tunnels: the point of local repair (PLR) is the router just before
//   the failure on the LSP. With node protection it prefers an NNHOP bypass (to the next-next hop, avoiding the
//   next hop), else an NHOP bypass (to the next hop, avoiding the link; useless when the next hop itself failed).
//   The PLR swaps the LSP label to the label the merge point expects (the NNHOP's label comes from the RRO, label
//   recording) and pushes the bypass label; the bypass's penultimate hop pops it; the merge point continues the LSP.
// - The headend keeps sending on the same LSP until it re-signals: after convergence, a new LSP (LSP 2, fresh
//   labels) over CSPF's path avoiding the failure (an explicit path that crosses it falls back to path-option 20
//   dynamic), and no bypass.
// - No tunnel from the ingress PE to the BGP next hop: the L3VPN + SR walk (IGP label path) runs unchanged.
// Simplifications are listed in the flavor's notes.
const MplsRsvp = (() => {
  const Flavors = typeof MplsFlavors!=="undefined" ? MplsFlavors : require("./flavors.js");
  const Dialects = typeof MplsDialects!=="undefined" ? MplsDialects : require("./dialects.js");
  const Lab = typeof MplsLab!=="undefined" ? MplsLab : require("./model.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {spf,vrfLookup,sidLabel,Xray}=Lab.lib;
  const ARRIVAL_TTL=64;
  const key=(a,b)=>[a,b].sort().join("|");

  // ---- Validation (runs after the base checks; a lab without tunnels is fine) ----
  function validate(cfg,index) {
    if (cfg.tunnels===undefined) return;
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const name=(id)=>index.routers.get(id)?.name??id;
    check(Array.isArray(cfg.tunnels)&&cfg.tunnels.length<=32,"tunnels is a list of up to 32 RSVP-TE tunnels.");
    const ids=new Set();
    for (const t of cfg.tunnels) {
      check(t&&typeof t.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(t.id)&&typeof t.name==="string"&&t.name.trim().length>0&&t.name.length<=80,
        "Each tunnel needs an ID and a name (such as tunnel-te1).");
      check(!ids.has(t.id),"Duplicate tunnel ID "+t.id+".");
      ids.add(t.id);
      const pe=(id)=>index.routers.get(id)?.role==="PE";
      check(pe(t.headend),"Tunnel "+t.name+": the headend must be an existing PE.");
      check(pe(t.tail),"Tunnel "+t.name+": the tail must be an existing PE.");
      check(t.headend!==t.tail,"Tunnel "+t.name+": the headend and the tail must differ.");
      check(["link","node","none"].includes(t.frr??"none"),"Tunnel "+t.name+": frr is link, node or none.");
      check(t.autoroute===undefined||typeof t.autoroute==="boolean","Tunnel "+t.name+": autoroute is true or false.");
      check(t.dynamicFallback===undefined||typeof t.dynamicFallback==="boolean","Tunnel "+t.name+": dynamicFallback is true or false.");
      if (t.path==="dynamic") continue;
      check(Array.isArray(t.path)&&t.path.length>=2,"Tunnel "+t.name+": path is \"dynamic\" or a list of router IDs from the headend to the tail.");
      for (const id of t.path) check(index.routers.has(id),"Tunnel "+t.name+": the explicit path names unknown router "+id+".");
      check(t.path[0]===t.headend&&t.path.at(-1)===t.tail,"Tunnel "+t.name+": the explicit path starts at the headend and ends at the tail.");
      check(new Set(t.path).size===t.path.length,"Tunnel "+t.name+": the explicit path loops (a router appears twice).");
      for (let i=0;i+1<t.path.length;i++) check(index.adjacent.get(t.path[i]).some(({to})=>to===t.path[i+1]),
        "Tunnel "+t.name+": "+name(t.path[i])+" and "+name(t.path[i+1])+" are not adjacent (a strict explicit path needs a link for every hop).");
    }
    index.tunnels=new Map(cfg.tunnels.map((t)=>[t.id,t]));
  }

  // ---- Helpers ----
  // The failure the flow asks for: a router, or a link (flow.failLink, or unavailableSpine "link:a-b").
  function failureOf(cfg,index,flow) {
    const v=flow.unavailableSpine;
    const node=typeof v==="string"&&index.routers.has(v)?v:null;
    let link=null;
    if (Array.isArray(flow.failLink)) link=cfg.links.find((l)=>key(l.a,l.b)===key(...flow.failLink))??null;
    else if (typeof v==="string"&&v.startsWith("link:")) link=cfg.links.find((l)=>v==="link:"+l.a+"-"+l.b||v==="link:"+l.b+"-"+l.a)??null;
    return {node,link:link?[link.a,link.b]:null};
  }
  // SPF that avoids routers and/or links (both are filtered out of a copy of the index; the shared SPF does the rest).
  function spfAvoid(cfg,index,from,{nodes=[],links=[]}={}) {
    const cut=new Set(links.map(([a,b])=>key(a,b))), gone=new Set(nodes.filter(Boolean));
    const adjacent=new Map([...index.adjacent].map(([id,adj])=>[id,adj.filter(({to})=>!cut.has(key(id,to))&&!gone.has(to))]));
    return spf(cfg,{...index,adjacent},from,null);
  }
  const metricOf=(index,path)=>path.slice(1).reduce((sum,id,i)=>sum+index.adjacent.get(path[i]).find(({to})=>to===id).metric,0);
  const crosses=(path,fail)=>path.findIndex((id,i)=>i+1<path.length&&(path[i+1]===fail.node||fail.link&&key(id,path[i+1])===key(...fail.link)));
  // RSVP labels: local to each router, from its dynamic range; illustrative but deterministic per router and LSP.
  const rsvpLabel=(cfg,id,slot)=>24100+100*cfg.routers.findIndex((r)=>r.id===id)+slot;
  const tunnelNumber=(t)=>/(\d+)$/.exec(t.name)?.[1]??t.name;

  // The LSP the headend signals: instance 1 on the intact network; instance 2 after re-optimization around fail.
  function signal(cfg,index,t,ti,instance,fail) {
    const avoid={nodes:[fail?.node],links:fail?.link?[fail.link]:[]};
    const dyn=(how)=>{
      const p=spfAvoid(cfg,index,t.headend,avoid).path(t.tail);
      return p&&{path:p,how,metric:metricOf(index,p)};
    };
    let lsp=null;
    if (Array.isArray(t.path)) lsp=!fail||crosses(t.path,fail)<0?{path:t.path,how:"explicit",metric:metricOf(index,t.path)}:t.dynamicFallback?dyn("fallback"):null;
    else lsp=dyn("dynamic");
    if (!lsp) return null;
    const slot=2*ti+instance-1;
    // out(i): the label router i sends toward router i+1, which that router asked for in its Resv.
    const out=(i)=>i+1===lsp.path.length-1?"pop":rsvpLabel(cfg,lsp.path[i+1],slot);
    return {...lsp,instance,slot,out};
  }

  // ---- The walk ----
  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443}=flow, srcPort=flow.srcPort??51000;
    // Arista EOS and Juniper Junos words and commands (flow.dialect); IOS XR is the default. dx(IOS XR, EOS, Junos).
    // Junos installs every RSVP LSP in inet.3 by default, so the lab's autoroute: true is plain Junos, false is no-install-to-address.
    // SR OS (dx's 4th text) puts every RSVP LSP in the tunnel table: a VPRN with rsvp in its auto-bind-tunnel resolution filter uses it (autoroute: true).
    const eos=flow.dialect==="eos", junos=flow.dialect==="junos", sros=flow.dialect==="sros", dx=Dialects.picker(flow.dialect);
    const src=index.hosts.get(flow.source), dstEp=index.hosts.get(flow.destination);
    const srcSite=index.sites.get(src.site), vrf=index.vrfs.get(srcSite.vrf), srcPe=index.routers.get(vrf.pe);
    const dstIp=dstEp.ip, fail=failureOf(cfg,index,flow);
    const R=(id)=>index.routers.get(id), N=(id)=>R(id).name;
    const route=fail.node===srcPe.id?null:vrfLookup(cfg,index,vrf,dstIp).best;
    const host=route&&cfg.hosts.find((h)=>h.site===route.site.id&&h.ip===dstIp);
    const ti=route?(cfg.tunnels??[]).findIndex((t)=>t.headend===srcPe.id&&t.tail===route.pe.id&&t.autoroute===true):-1;
    if (!route||route.pe.id===srcPe.id||!host||ti<0) return viaIgp(cfg,index,flow,fail,route,srcPe);
    const tunnel=cfg.tunnels[ti], tail=route.pe, converged=Boolean(flow.converged);
    const failText=fail.link?"Link "+N(fail.link[0])+"–"+N(fail.link[1]):fail.node?N(fail.node):null, failLow=failText&&fail.link?"link"+failText.slice(4):failText;

    // Which LSP carries the packet, and whether FRR is repairing it.
    const lsp1=signal(cfg,index,tunnel,ti,1,null), hit=failText?crosses(lsp1.path,fail):-1;
    const repair=hit>=0&&!converged, reopt=hit>=0&&converged;
    const lsp=reopt?signal(cfg,index,tunnel,ti,2,fail):lsp1;
    // The bypass a PLR has for hop j of an LSP, chosen before any failure (the PLR cannot tell a link failure from a
    // node failure): NNHOP with node protection when a path avoids the next hop, else NHOP avoiding the link.
    // avoid: elements already down (re-optimized LSPs are protected only by bypasses that avoid the failure too).
    const ix=(id)=>cfg.routers.findIndex((r)=>r.id===id);
    function bypassFor(P,j,avoid={nodes:[],links:[]}) {
      const plr=P[j], nh=P[j+1], k=P.length-1;
      const make=(kind,merge,path)=>{
        const num=(kind==="NNHOP"?2000:1000)+100*ix(plr)+ix(nh), b={kind,merge,path,prot:nh,num,name:dx("tunnel-te"+num,"the automatic "+kind+" bypass from "+N(plr)+" ≈","Bypass->"+N(nh)+(kind==="NNHOP"?"->"+N(merge):"")+" ≈",(kind==="NNHOP"?"bypass-node":"bypass-link")+R(nh).loopback+" ≈"),slot:50+ix(nh)+(kind==="NNHOP"?16:0)};
        b.out=(i)=>i+1===path.length-1?"pop":rsvpLabel(cfg,path[i+1],b.slot);
        return b;
      };
      if (tunnel.frr==="none") return {why:tunnel.name+" does not request fast reroute, so "+N(plr)+" has no backup for it."};
      let nnWhy="";
      if (tunnel.frr==="node") {
        const p=j+2<=k?spfAvoid(cfg,index,plr,{nodes:[nh,...avoid.nodes],links:avoid.links}).path(P[j+2]):null;
        if (p) return {bypass:make("NNHOP",P[j+2],p)};
        nnWhy=j+2>k?N(nh)+" is the tail: no NNHOP bypass can protect the tail (that is BGP PIC edge's job). ":"No path from "+N(plr)+" to "+N(P[j+2])+" avoids "+N(nh)+", so there is no NNHOP bypass. ";
      }
      const p=spfAvoid(cfg,index,plr,{nodes:avoid.nodes,links:[[plr,nh],...avoid.links]}).path(nh);
      if (p) return {bypass:make("NHOP",nh,p),nnWhy};
      return {nnWhy,why:nnWhy+"No path from "+N(plr)+" to "+N(nh)+" avoids the link between them, so there is no NHOP bypass"+(nnWhy?" either.":".")};
    }
    let bypass=null, why="", nnWhy="", lost=false;
    if (repair) {
      const b=bypassFor(lsp1.path,hit);
      bypass=b.bypass??null; why=b.why??""; nnWhy=b.nnWhy??"";
      // An NHOP bypass ends on the next hop: when that router is the failure, the repair cannot work.
      lost=Boolean(bypass)&&bypass.merge===fail.node;
    }
    const failAvoid={nodes:[fail.node],links:fail.link?[fail.link]:[]};
    const unprotected=reopt&&lsp&&tunnel.frr!=="none"?lsp.path.slice(0,-1).filter((id,j)=>!bypassFor(lsp.path,j,failAvoid).bypass):[];
    const legged=repair&&bypass&&!lost;

    // ---- Nodes and links ----
    const pes=cfg.routers.filter((r)=>r.role==="PE").map(({id})=>id), ps=cfg.routers.filter((r)=>r.role==="P").map(({id})=>id);
    const touched=[srcPe.id,tail.id,...(lsp?.path??lsp1.path),...(bypass?.path??[])];
    const plan=Core.layout.fabric(pes,ps,[...new Set(touched)].filter((id)=>pes.includes(id))), xyz=plan.xyz;
    const nodes={};
    for (const r of cfg.routers) {
      const pe=r.role==="PE";
      nodes[r.id]={type:pe?"PE router":"P router",label:r.name,xyz:xyz[r.id],
        ...(plan.compact.has(r.id)?{compact:true}:r.id===fail.node?{}:pe?{pipeline:true,standby:["VRF lookup","Push","VPN label"]}:{pipeline:true,standby:["Swap"],size:"slim"})};
    }
    const port=(site)=>site.interface+(junos?" · ":sros?" · vprn ":" · vrf ")+index.vrfs.get(site.vrf).name;
    // SR OS: the VPRN's service ID (the RD's number) and the CE interface bound to the SAP.
    const svc=(v)=>Dialects.srosServiceId(cfg,"vprn",v.id);
    nodes.web={type:"Endpoint",label:src.name,port:port(srcSite),xyz:[xyz[srcPe.id][0],0,3.5]};
    nodes.app={type:"Endpoint",label:host.name,port:port(route.site),xyz:[xyz[tail.id][0],0,3.5]};
    const links=[["web",srcPe.id],["app",tail.id],...cfg.links.map(({a,b})=>fail.link&&key(a,b)===key(...fail.link)?[a,b,{kind:"down",label:N(a)+"–"+N(b)+" down"}]:[a,b])];

    // ---- Packet x-ray layers ----
    const O="Original packet", G="MPLS label stack", ttl0=ARRIVAL_TTL-1;
    const l4=protocol==="ICMP"?{id:"l4",name:"ICMP",group:O,fields:[["type","echo request"]]}:{id:"l4",name:protocol,group:O,fields:[["ports",srcPort+" → "+dstPort]]};
    const ip=(ttl)=>({id:"ip",name:"IP",group:O,fields:[["src",src.ip],["dst",dstIp],["TTL",String(ttl)]],approx:["TTL"]});
    const mk=(id,name,bos)=>(label,ttl)=>({id,name,group:G,fields:[["label",String(label)],["TC","0"],["S",bos?"1":"0"],["TTL",String(ttl)]],approx:["label","TC","TTL"]});
    const lspL=mk("lsp","RSVP-TE label ("+tunnel.name+" LSP "+(lsp?.instance??1)+")",false), vpnL=mk("vpn","VPN label",true), byL=mk("bypass","Bypass label ("+(bypass?.name??"")+")",false);
    // Uniform TTL model: only the top label's TTL moves; a label below keeps its TTL until a pop copies the TTL down.
    const stackOf=(top,ttl,under=ttl0)=>[...top,vpnL(route.label,top.length?under:ttl),ip(ttl0),l4];
    const lspTop=(label,ttl)=>label==="pop"?[]:[lspL(label,ttl)];

    // ---- Steps ----
    const steps=[], xray=new Map();
    const add=(at,id,label,title,detail,facts,check,x,extra)=>{
      const prev=steps.at(-1);
      steps.push({id,label,title,at,detail,facts,check:{on:N(at),approx:true,...check},...(prev&&prev.at!==at?{hop:true}:{}),...(legged?{leg:1}:{}),...extra});
      if (x) xray.set(id,x);
    };
    const show=(v)=>v==="pop"?"Pop":String(v);
    const tun=tunnelNumber(tunnel), lspNo=(l)=>"LSP "+l.instance;
    // A midpoint never sees the headend's interface name: it knows the LSP by its signalled identity.
    // EOS signals the configured tunnel name as the session name.
    // Junos signals the LSP name too, and shows tunnel and LSP IDs as numbers of their own.
    // SR OS signals the LSP name as well (show router rsvp session: LSP name, LSP ID).
    const lspName=dx(srcPe.name+"_t"+tun,tunnel.name,tunnel.name,tunnel.name), lspShort=(l)=>lspName+" ("+lspNo(l)+")",
      lspId=(l)=>junos||sros?lspName+" (LSP-ID "+l.instance+", source "+srcPe.loopback+")":lspName+" (tunnel-ID "+tun+", LSP-ID "+l.instance+", source "+srcPe.loopback+")";
    const protect=tunnel.frr==="node"?"node-link-protection":"link-protection";
    const srFrr="fast-reroute frr-method facility with node-protect "+(tunnel.frr==="node"?"true":"false");
    const rts=(list)=>list.length?list.join(", "):"none";
    const result=(outcome,extra={})=>{
      const packet=Xray.walk(steps,[ip(ARRIVAL_TTL),l4],(s)=>xray.get(s.id)??null);
      const phase=!failText?"Steady state":hit<0?"Failure off the LSP":repair?"FRR repair (before re-optimization)":"Re-optimized (make-before-break)";
      return {nodes,links,steps,outcome,unavailableSpine:fail.node??undefined,local:false,protocol,dstPort,srcPort,source:src,destination:dstEp,host:host.name,
        vrfName:vrf.name,rd:vrf.rd,importRts:rts(vrf.import),exportRts:rts(vrf.export),srcPeName:srcPe.name,transport:"RSVP-TE",
        tunnel:tunnel.name+(lsp?" · "+lspNo(lsp):" · down")+(bypass?dx(" → bypass "," → "," → "," → ")+bypass.name:""),phase,packet,...extra};
    };

    add(srcPe.id,"ingress","CE port","Put the packet in VRF "+vrf.name,
      src.name+" ("+src.ip+") sends a packet to "+dstIp+". It arrives from the CE on "+srcPe.name+" "+srcSite.interface+", an interface in VRF "+vrf.name+": the interface picks the routing table.",
      [["Interface",srcSite.interface],["VRF",vrf.name+" on "+srcPe.name],["Source",src.ip]],
      sros?{cmd:"show service id "+svc(vrf)+" base",why:"VPRN "+svc(vrf)+" ("+vrf.name+", customer 1): interface \"to-ce-"+srcSite.id+"\" with sap "+srcSite.interface+", so packets from this CE are looked up in the VPRN's route table. The VPRN is configured under configure service vprn \""+vrf.name+"\" (service-id "+svc(vrf)+", route-distinguisher "+vrf.rd+", vrf-target or vrf-import and vrf-export policies, bgp-ipvpn mpls).",approx:false}:
      junos?{cmd:"show route instance "+vrf.name+" detail",why:vrf.name+": Type vrf, Interfaces: "+srcSite.interface+". The interface is listed in routing-instances "+vrf.name+", so packets from this CE are looked up in "+vrf.name+".inet.0.",approx:false}:
      {cmd:dx("show running-config interface ","show running-config interfaces ")+srcSite.interface,why:dx("","no switchport and ")+"vrf "+vrf.name+" under the interface: packets from this CE are looked up in VRF "+vrf.name+".",approx:false});
    add(srcPe.id,"lookup","VRF lookup","VPNv4 route "+route.prefix,
      dstIp+" matches "+route.prefix+" in VRF "+vrf.name+": "+tail.name+" advertised it as VPNv4 route "+route.rd+":"+route.prefix+" with RT "+route.export.join(", ")+", next hop its loopback "+route.nh+" and VPN label "+route.label+
      ". The VPN route is the same whatever carries it across the core; only the resolution of the next hop changes with RSVP-TE.",
      [["Route",route.prefix],["RD",route.rd],["Route target",route.export.join(", ")],["Next hop",route.nh+" ("+tail.name+")"],["VPN label",route.label+" (illustrative)"]],
      dx({cmd:"show bgp vpnv4 unicast vrf "+vrf.name+" "+route.prefix,why:"One path from "+route.nh+", Received Label "+route.label+", Extended community RT:"+route.export.join(" RT:")+"."},
        {cmd:"show bgp vpn-ipv4 "+route.prefix+" detail",why:"Route distinguisher "+route.rd+": one path from "+route.nh+", remote label "+route.label+", Extended Community: "+route.export.map((rt)=>(/^\d+:/.test(rt)?"Route-Target-AS:":"Route-Target-IP:")+rt).join(" ")+"."},
        {cmd:"show route table "+vrf.name+".inet.0 "+dstIp+" detail",why:route.prefix+" *[BGP/170] from "+route.nh+": Route Distinguisher: "+route.rd+", Protocol next hop "+route.nh+", VPN Label: "+route.label+", Communities: "+route.export.map((rt)=>"target:"+rt).join(" ")+
          ". The protocol next hop resolves in inet.3, where the RSVP LSP to "+route.nh+" is the preferred route (next step)."},
        {cmd:"show router "+svc(vrf)+" route-table "+route.prefix+" extensive",why:route.prefix+" from BGP VPN-IPv4: Next hop "+route.nh+" (tunneled:RSVP-TE) ≈, route distinguisher "+route.rd+", VPN label "+route.label+", communities "+route.export.map((rt)=>"target:"+rt).join(" ")+
          ". The VPRN resolves the next hop only through the tunnel table (auto-bind-tunnel), never the route table: here the RSVP LSP to "+route.nh+" (next step). show router bgp routes vpn-ipv4 lists the received route."}),
      {stack:[ip(ttl0),l4],read:{ip:["dst"]}});

    // Autoroute and the LSP the headend uses.
    const pathText=(p)=>p.map(N).join(" → ");
    const howText=(l)=>l.how==="explicit"?dx("explicit (path-option 10)","explicit (primary path)","explicit (primary path, strict hops)","explicit (primary path, strict hops)"):l.how==="fallback"?dx("dynamic (path-option 20, metric ","dynamic (secondary path, metric ","dynamic (secondary path, metric ","dynamic (secondary path, CSPF, metric ")+l.metric+")":"dynamic (CSPF, metric "+l.metric+")";
    const resv=(l)=>l.path.slice(1).map((id,i)=>N(id)+" "+(l.out(i)==="pop"?"implicit-null":l.out(i))).join(" · ");
    const sr=sidLabel(cfg,tail);
    const compare="SR: "+(sr===null?"none (no prefix-SID on "+tail.name+")":sr+" on every router")+" · LDP: one local label per router for the FEC · RSVP-TE: one label per router per LSP";
    const frrText=tunnel.frr==="node"?"node protection requested":tunnel.frr==="link"?"link protection requested":"none";
    const signalText=(l)=>srcPe.name+" sent an RSVP Path message along the path "+pathText(l.path)+" (ERO: "+l.path.slice(1).map(N).join(", ")+"); each router answered upstream with a Resv carrying the label it wants to receive ("+resv(l)+"). "+
      tail.name+", the tail, asked for implicit-null, so the penultimate hop pops the tunnel label (PHP)."+
      (tunnel.frr!=="none"?" Because fast reroute is requested, the SESSION_ATTRIBUTE asks for local protection and label recording: every hop's label is recorded in the RRO, which is how a PLR learns the label its next-next hop expects.":"");
    const autoFacts=(l)=>[["Tunnel",tunnel.name+" · "+srcPe.name+" → "+tail.name+" ("+tail.loopback+")"],["Path",pathText(l.path)+" · "+howText(l)],
      ["LSP",l.instance===1?"LSP 1":"LSP 2 (make-before-break; LSP 1 torn down)"],["Resv labels",resv(l)],["FRR",frrText+(l.instance===2&&unprotected.length?" · unprotected at "+unprotected.map(N).join(", "):"")],["Compare",compare]];
    const autoIntro="The BGP next hop "+route.nh+" is "+tail.name+"'s "+(sros?"system address":"loopback")+", the tail of "+tunnel.name+". "+(sros?"SR OS puts every RSVP LSP in the tunnel table as a tunnel to its far end (owner rsvp, preference 7), and VPRN "+svc(vrf)+" resolves its VPN-IPv4 next hops only there, through auto-bind-tunnel: "+
      "with resolution-filter rsvp true (the lab's tunnel is in use) the route rides "+tunnel.name+" rather than LDP (9 ≈) or SR-ISIS (11): the lowest preference wins. No IGP shortcut is involved: igp-shortcut only changes the base routing table, not VPRN resolution. ":junos?"Junos installs every RSVP LSP in inet.3 as a route to its egress address (RSVP, preference 7) with no knob, and BGP resolves the VPN route's protocol next hop in inet.3, so the VPN route rides "+tunnel.name+" instead of the SR or LDP route (RSVP/7 beats LDP/9 and L-ISIS/14). traffic-engineering shortcuts would matter only for traffic resolved in inet.0. ":
      dx("With autoroute announce, IS-IS on ","With an IGP shortcut (igp shortcut under the tunnel), IS-IS on ")+srcPe.name+" uses the tunnel as the next hop for the tail and every prefix behind it, so the VPN route resolves over "+tunnel.name+" instead of the SR or LDP label path. ");
    const autoCheck=sros?{cmd:"show router tunnel-table "+route.nh+"/32",why:Dialects.srosTunnel(cfg,tail,"rsvp",7,lsp?N(lsp.path[1]):"—",lsp?.metric??"—")+" (the LSP "+tunnel.name+"); "+(lsp?"the LSP is Up on its "+(lsp.how==="fallback"?"secondary (dynamic) path":"primary path"):"the LSP is Down: no path can be signalled")+
      ". VPRN "+svc(vrf)+" has auto-bind-tunnel resolution filter with resolution-filter rsvp true, so "+route.nh+" resolves here; "+(tunnel.frr==="none"?"no fast reroute is configured on the LSP":"the LSP asks for protection with "+srFrr)+". show router mpls lsp \""+tunnel.name+"\" path detail shows the path and the labels."+(repair?" During the repair the LSP stays Up and the path shows a bypass in use downstream.":"")}:
      junos?{cmd:"show mpls lsp ingress name "+tunnel.name+" extensive",why:tunnel.name+", To: "+tail.loopback+", State: "+(lsp?"Up, ActivePath: "+(lsp.how==="fallback"?"secondary (dynamic)":"primary"):"Dn: no path can be signalled")+
      "; "+(tunnel.frr==="none"?"no protection requested":protect+" requested on the LSP")+". RSVP LSP "+tunnel.name+" installed in inet.3 (RSVP/7); BGP resolves "+route.nh+" over it: show route table inet.3 "+route.nh+"/32 lists it."+(repair?" During the repair the LSP stays Up and the headend logs that a downstream router is using its bypass.":"")}:
      dx({cmd:"show mpls traffic-eng tunnels "+tun+" detail",why:"Admin up, Oper up; "+(lsp?"path option "+(lsp.how==="explicit"?"10, type explicit":lsp.how==="fallback"?"20, type dynamic":"10, type dynamic")+" (Basis for Setup)":"no path option can be signalled")+
      "; Autoroute announce: enabled; Fast Reroute: "+(tunnel.frr==="none"?"Disabled":"Enabled, Protection Desired: "+(tunnel.frr==="node"?"Node":"Any"))+". show route "+route.nh+"/32 lists it via "+tunnel.name+"."+(repair?" During the repair the headend shows the LSP as rerouted (FRR active at the PLR).":"")},
      {cmd:"show traffic-engineering rsvp tunnel "+tunnel.name+" detail",why:"State "+(lsp?"up; active path "+(lsp.how==="explicit"?"primary (explicit)":lsp.how==="fallback"?"secondary (dynamic)":"dynamic"):"down: no path can be signalled")+
        "; IGP shortcut enabled; fast reroute "+(tunnel.frr==="none"?"off":"mode "+(tunnel.frr==="node"?"node-protection":"link-protection"))+". show ip route "+route.nh+"/32 lists it via the RSVP tunnel "+tunnel.name+"."+(repair?" During the repair the headend shows the LSP as locally repaired (FRR active at the PLR).":"")});
    const pathOption20=dx("no path-option 20 dynamic","no secondary dynamic path","no secondary path","no secondary path");
    if (reopt&&!lsp) {
      add(srcPe.id,"autoroute",dx("Autoroute","Shortcut","inet.3","tunnel table"),"Tunnel "+tunnel.name+" is down",
        autoIntro+failText+" is on the path "+pathText(lsp1.path)+", and "+(Array.isArray(tunnel.path)&&!tunnel.dynamicFallback?"the tunnel has no other path option ("+pathOption20+"), so it cannot be re-signalled.":"CSPF finds no path from "+srcPe.name+" to "+tail.name+" that avoids it."),
        [["Tunnel",tunnel.name+" · down"],["Failure",failText]],autoCheck);
      add(srcPe.id,"stop","No LSP","Tunnel "+tunnel.name+" down",
        "With the tunnel down, "+dx("autoroute withdraws it","the IGP shortcut is withdrawn","its inet.3 route is withdrawn","its tunnel-table entry is removed")+" and the IGP would resolve "+route.nh+" over its own label path (SR or LDP) if one survives; the twin stops here to show the tunnel's state. Give the tunnel a dynamic path option so the headend can re-signal around failures.",
        [["Result","No LSP → stop"]],sros?{cmd:"show router mpls lsp \""+tunnel.name+"\" path detail",why:"Oper State Down: no path can be signalled, so the LSP has no tunnel-table entry ≈."}:junos?{cmd:"show mpls lsp ingress name "+tunnel.name,why:"State: Dn: no path can be signalled."}:dx({cmd:"show mpls traffic-eng tunnels "+tun,why:"Oper: down, no path option can be signalled."},{cmd:"show traffic-engineering rsvp tunnel "+tunnel.name,why:"State down: no path can be signalled."}),null,{badge:{text:tunnel.name+" down",tone:"deny"}});
      return result("unreachable",{stopText:tunnel.name+" is down"});
    }
    const failNote=!failText?"":hit<0?" The failed "+failLow+" is not on this LSP: nothing changes for it.":repair?
      " "+failText+" fails on this LSP. "+(hit===0?srcPe.name+" is itself the point of local repair: "+(legged?"it switches to its bypass within tens of milliseconds (no PathErr needed) and keeps sending on "+lspNo(lsp1)+" until it re-signals.":
        lost?"it switches to a bypass that cannot reach the next hop.":"it has no usable bypass, so it drops until it re-signals."):
        legged?"The point of local repair reroutes within tens of milliseconds; "+srcPe.name+" learns of it from a PathErr (tunnel locally repaired) and keeps sending on "+lspNo(lsp1)+" until it re-signals.":
        (lost?N(lsp1.path[hit])+" switches to a bypass that cannot reach the next hop.":N(lsp1.path[hit])+" has no bypass for it.")+" "+srcPe.name+" learns of the failure from a PathErr and re-signals."):
      " After the failure ("+failLow+") "+srcPe.name+" received a PathErr, ran CSPF again and signalled LSP 2"+(lsp.how==="fallback"?dx(" with path-option 20 (dynamic)"," with its secondary path (dynamic)"," with its secondary path (dynamic)"," with its secondary path (dynamic)")+", because the explicit path crosses the failure":"")+
      ". Make-before-break: LSP 2 is set up with shared-explicit reservations while LSP 1 still carries traffic, traffic moves to LSP 2, then LSP 1 is torn down. New LSP, new Resv labels."+dx("",""," On Junos make-before-break with shared-explicit reservations needs adaptive on the LSP ≈."," On SR OS make-before-break comes from adaptive on the LSP, on by default ≈.")+
      (unprotected.length?" LSP 2 is unprotected at "+unprotected.map(N).join(", ")+": with the failure still present, no bypass there avoids the next hop or the link to it, so a second failure would not be repaired.":"");
    add(srcPe.id,"autoroute",dx("Autoroute","Shortcut","inet.3","tunnel table"),"Next hop "+route.nh+" via "+tunnel.name,autoIntro+signalText(lsp)+failNote,autoFacts(lsp),autoCheck);
    const out0=lsp.out(0);
    add(srcPe.id,"impose","Push","Push "+(out0==="pop"?"the VPN label":"two labels"),
      srcPe.name+" pushes the VPN label "+route.label+" (S=1) and"+(out0==="pop"?", since "+tail.name+" is the next hop and asked for implicit-null, no tunnel label.":" the tunnel label "+out0+" on top: the label "+N(lsp.path[1])+" asked for in its Resv for "+lspNo(lsp)+"."),
      [["Label stack",(out0==="pop"?"":out0+" | ")+route.label+" (top first)"],["Next hop",N(lsp.path[1])],["Tunnel",tunnel.name+" "+lspNo(lsp)]],
      sros?{cmd:"show router fp-tunnel-table 1 "+route.nh+"/32",why:route.nh+"/32 over RSVP-TE ("+tunnel.name+"), next hop "+N(lsp.path[1])+", label "+(out0==="pop"?"3 (implicit-null: none pushed)":out0)+(out0==="pop"?" (the tail is the next hop and asked for implicit-null)":": the label "+N(lsp.path[1])+" asked for in its Resv")+
        "; the VPN label "+route.label+" goes below it (S=1). show router bgp routes vpn-ipv4 "+route.prefix+" shows the VPN label ≈."}:
      junos?{cmd:"show route forwarding-table vpn "+vrf.name+" destination "+dstIp+" extensive",why:"Destination "+route.prefix+": via the RSVP LSP "+tunnel.name+", to "+N(lsp.path[1])+", Label operation: "+(out0==="pop"?"Push "+route.label:"Push "+route.label+", Push "+out0+"(top)")+
        (out0==="pop"?" (the tail is the next hop and asked for implicit-null)":": "+out0+" is the label "+N(lsp.path[1])+" asked for in its Resv (show rsvp session ingress detail)")+"."}:
      dx({cmd:"show cef vrf "+vrf.name+" "+dstIp,why:"via "+route.nh+"/32, next hop "+tunnel.name+", labels imposed {"+route.label+"}; the tunnel interface adds its Resv label "+(out0==="pop"?"(implicit-null: none)":out0)+" (show mpls traffic-eng tunnels "+tun+" detail: Resv label)."},
        {cmd:"show ip route vrf "+vrf.name+" "+dstIp,why:"B I "+route.prefix+" via "+route.nh+"/32, RSVP tunnel "+tunnel.name+", label "+route.label+"; the tunnel adds its Resv label "+(out0==="pop"?"(implicit-null: none)":out0)+" (show mpls rsvp session detail: the label from downstream; show tunnel fib lists the tunnel)."}),
      {stack:stackOf(lspTop(out0,ttl0),ttl0)},{badge:{text:"push "+(out0==="pop"?"":out0+" | ")+route.label,tone:"rewrite"}});

    // Hops along the LSP: i from `from` to the router before the tail.
    let ttl=ttl0, swaps=0;
    const P=lsp.path, k=P.length-1;
    const fwdCheck=(at,inL,outL,what)=>sros?{cmd:"show router rsvp session detail",why:"In label "+inL+" (the label "+N(at)+" asked for in its Resv), Out label "+(outL==="pop"?"3 (implicit-null: pop)":outL)+", "+what+". show router mpls-labels label "+inL+" lists the label in use by RSVP ≈."}:junos?{cmd:"show rsvp session transit detail",why:"Resv label "+inL+" (the label "+N(at)+" asked for), Label out "+(outL==="pop"?"3 (implicit-null: pop)":outL)+", "+what+". show route table mpls.0 label "+inL+" lists it as RSVP/7, "+(outL==="pop"?"Pop":"Swap "+outL)+"."}:dx({cmd:"show mpls forwarding labels "+inL+" detail",why:"Local Label "+inL+", Outgoing Label "+show(outL)+", "+what+". IOS XE: show mpls forwarding-table labels "+inL+"; Junos: show route table mpls.0 label "+inL+"."},
      {cmd:"show mpls lfib route "+inL,why:"In label "+inL+": "+(outL==="pop"?"pop":"swap to "+outL)+", "+what+". show mpls rsvp session detail lists the session with its in and out labels."});
    const lspHop=(i,id,merge=false)=>{
      const at=P[i], inL=lsp.out(i-1), outL=lsp.out(i), pen=i===k-1, next=N(P[i+1]);
      ttl--;
      add(at,id,merge?"Merge":pen?"PHP":"Swap",merge?N(at)+" is the merge point: "+(pen?"pop (PHP)":"swap "+inL+" → "+outL):pen?"Pop the tunnel label (PHP)":"Swap "+inL+" → "+outL,
        (merge?N(at)+" receives label "+inL+", its own label for the LSP "+lspShort(lsp)+", now arriving from the bypass on another interface. Labels are per platform, so the interface does not matter: it switches the packet exactly as before the failure and never learns about the repair. ":
          N(at)+" switches on the top label "+inL+": the label it allocated for the LSP "+lspShort(lsp)+" in its Resv. ")+
        (pen?tail.name+" asked for implicit-null, so "+N(at)+" pops the tunnel label and sends the packet with only the VPN label.":"It swaps to "+outL+", the label "+next+" asked for: RSVP labels are local, so the value changes at every hop.")+
        " The label TTL is decremented; the IP TTL is not.",
        [["Incoming label",String(inL)],["Outgoing label",pen?"Pop (implicit-null from "+tail.name+")":String(outL)],["Next hop",next]],
        fwdCheck(at,inL,outL,(merge?"the same entry as before the failure; ":"")+dx("Prefix or ID: ","","","")+"the LSP "+lspId(lsp)+", next hop "+next),
        {stack:stackOf(lspTop(outL,ttl),ttl),read:{lsp:["label"]}},
        {badge:{text:merge?"merge: "+(pen?"pop (PHP)":"swap "+inL+"→"+outL):pen?"pop (PHP)":"swap "+inL+"→"+outL,tone:merge?"permit":"rewrite"}});
    };
    let from=1;
    if (repair) {
      for (let i=1;i<hit;i++) lspHop(i,i===k-1?"penultimate":"swap-"+(++swaps));
      const plr=P[hit], plrName=N(plr), inL=lsp.out(hit===0?0:hit-1);
      if (!bypass) {
        add(plr,"stop","No bypass","Dropped at "+plrName+": no bypass",
          plrName+" is the point of local repair for the failure of "+failLow+", but it has no bypass for "+tunnel.name+": "+why.replace(/^No /,"no ")+" Packets are dropped until "+srcPe.name+" re-signals the LSP (After re-optimization) or, if no path is left, the VPN route's next hop disappears.",
          [["PLR",plrName],["Failure",failText],["Result","No bypass → drop"]],
          sros?{cmd:"show router mpls bypass-tunnel detail",why:"No bypass on "+plrName+" protects "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1))+" for this failure: no bypass tunnel lists it as protected."}:
          junos?{cmd:"show rsvp session detail",why:"No bypass on "+plrName+" protects "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1))+" for this failure: the session lists no bypass in use."}:
          dx({cmd:"show mpls traffic-eng tunnels backup",why:"No bypass on "+plrName+" protects "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1))+" for this failure: no entry for the LSP in show mpls traffic-eng fast-reroute database (no backup assigned)."},
            {cmd:"show mpls rsvp session detail",why:"No bypass on "+plrName+" protects "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1))+" for this failure: the session has no bypass assigned."}),
          null,{badge:{text:"no bypass at "+plrName,tone:"deny"}});
        return result("unreachable",{stopText:"No bypass at "+plrName});
      }
      const m=P.indexOf(bypass.merge), mergeL=lsp.out(m-1), bTop=bypass.out(0), mergeName=N(bypass.merge);
      if (hit>0) ttl--;
      const plrTtl=ttl, under=mergeL==="pop"?plrTtl:ttl0;
      const frrTop=(t)=>[...(bTop==="pop"?[]:[byL(bTop,t)]),...lspTop(mergeL,t)];
      if (lost) {
        const nhName=N(P[hit+1]), left=signal(cfg,index,tunnel,ti,2,fail);
        const lostText="lost: bypass ends on "+nhName;
        add(plr,"stop","Lost","Lost: "+bypass.name+" ends on "+nhName,
          plrName+" only sees its link to "+nhName+" go down and cannot tell a link failure from a node failure. "+
          (tunnel.frr==="node"&&hit+2<=k?"No path to "+N(P[hit+2])+" avoids "+nhName+", so its":nnWhy+"Its")+" only backup is the NHOP bypass"+dx(" "+bypass.name,""," "+bypass.name," "+bypass.name)+" ("+pathText(bypass.path)+"). "+
          plrName+" switches to it, but it ends on "+nhName+", which is down: the traffic is lost until "+srcPe.name+" re-signals"+(left?".":", and here no path is left."),
          [["PLR",plrName],["Bypass",bypass.name+dx(" (NHOP)",""," (NHOP)"," (NHOP)")+" · "+pathText(bypass.path)],["Merge point",nhName+" · down"],["Result","Lost in the bypass"]],
          sros?{cmd:"show router mpls bypass-tunnel detail",why:bypass.name+" (to "+nhName+") is in use for "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1))+" with label "+show(mergeL)+", but its egress "+nhName+" is down."}:
          junos?{cmd:"show mpls lsp bypass",why:bypass.name+" (to "+nhName+") carries "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1))+" with label "+show(mergeL)+", but its egress "+nhName+" is down."}:
          dx({cmd:"show mpls traffic-eng fast-reroute database",why:(hit===0?"Tunnel head entry "+tunnel.name:"Protected LSP "+lspId(lsp1))+": FRR intf/label "+bypass.name+":"+show(mergeL)+", Status Active, but the merge point "+nhName+" is down."},
            {cmd:"show mpls rsvp session detail",why:(hit===0?"Tunnel "+tunnel.name:"The LSP "+lspId(lsp1))+": "+bypass.name+" in use, label "+show(mergeL)+" toward the merge point, but the merge point "+nhName+" is down."}),
          {stack:stackOf(frrTop(ttl),ttl,under),read:{lsp:["label"]}},{badge:{text:lostText,tone:"deny"}});
        return result("unreachable",{stopText:lostText});
      }
      add(plr,"frr","FRR",plrName+" repairs: "+(hit===0?"impose the merge point's label on the bypass":"swap to the merge point's label, push the bypass"),
        failText+" is down and "+plrName+" is the point of local repair. "+(bypass.kind==="NNHOP"?
          "Node protection: "+plrName+" uses its NNHOP bypass"+dx(" "+bypass.name,""," "+bypass.name," "+bypass.name)+" to "+mergeName+", the next-next hop, avoiding "+N(bypass.prot)+". "+mergeName+" expects label "+show(mergeL)+" for this LSP: "+plrName+" learned it from the RRO in the Resv (label recording). ":
          (tunnel.frr==="node"?"Node protection was requested, but "+nnWhy.replace(/^No /,"no ")+plrName+dx(" falls back to link protection: "," falls back to link protection where the release does ≈: "," falls back to link protection: "," falls back to link protection: "):"Link protection: ")+
          plrName+" uses its NHOP bypass"+dx(" "+bypass.name,""," "+bypass.name," "+bypass.name)+" to "+mergeName+", the next hop, avoiding the failed link. "+mergeName+" expects label "+show(mergeL)+" for this LSP, the label "+plrName+" was already sending. ")+
        plrName+(hit===0?" imposes "+show(mergeL)+" instead of "+inL+" and ":" swaps "+inL+" → "+show(mergeL)+" and ")+(bTop==="pop"?"would push the bypass label on top, but the bypass is one hop and "+mergeName+" asked for implicit-null, so no extra label is added: the packet simply leaves on the bypass's interface.":"pushes the bypass label "+bTop+" on top (the label "+N(bypass.path[1])+" asked for in the bypass's Resv).")+
        (hit===0?" In hardware this is a single rewrite: the headend's tunnel adjacency switches to its pre-installed backup.":"")+
        " Facility backup: the same bypass protects every LSP that "+(bypass.kind==="NNHOP"?"goes through "+N(bypass.prot)+" to "+mergeName:"crosses this link")+".",
        [["PLR",plrName],["Bypass",bypass.name+dx(" ("+bypass.kind+")",""," ("+bypass.kind+")"," ("+bypass.kind+")")+" · "+pathText(bypass.path)],["Merge point",mergeName+" · expects "+show(mergeL)+(bypass.kind==="NNHOP"?" (from the RRO)":"")],
          ["Label stack",[...(bTop==="pop"?[]:[bTop]),...(mergeL==="pop"?[]:[mergeL]),route.label].join(" | ")+" (top first)"],
          ["Headend",srcPe.name+" keeps sending on "+lspNo(lsp1)+" until it re-signals"]],
        sros?{cmd:"show router mpls bypass-tunnel detail",why:bypass.name+" ("+pathText(bypass.path)+", "+(bypass.kind==="NNHOP"?"node":"link")+" protection) is in use for "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1)+", in label "+inL)+"; the label toward "+N(P[hit+1])+" was "+show(lsp.out(hit))+", the merge label is "+show(mergeL)+". "+
          "The LSP asks for protection with "+srFrr+"; the PLR signals the bypass itself, dynamically (facility backup, one bypass for every LSP it protects); the name stands for the protected next hop's address, which the lab gives as its system address ≈."}:
        junos?{cmd:"show mpls lsp bypass",why:bypass.name+" ("+pathText(bypass.path)+") is in use for "+(hit===0?tunnel.name:"the LSP "+lspId(lsp1)+", in label "+inL)+"; the label toward "+N(P[hit+1])+" was "+show(lsp.out(hit))+", the merge label is "+show(mergeL)+". "+
          "The LSP asks for protection with "+protect+", and link-protection under protocols rsvp interface on "+plrName+"'s core interfaces builds the automatic bypass (facility backup); the name stands for Bypass-> the protected neighbour's interface address, which the lab does not hold ≈."}:
        dx({cmd:"show mpls traffic-eng fast-reroute database",why:(hit===0?"Tunnel head entry "+tunnel.name+":":"Protected LSP "+lspId(lsp1)+": In-label "+inL+",")+" Out intf/label toward "+N(P[hit+1])+":"+show(lsp.out(hit))+", FRR intf/label "+bypass.name+":"+show(mergeL)+", Status Active. show mpls traffic-eng tunnels backup lists "+bypass.name+" protecting it."},
          {cmd:"show mpls rsvp session detail",why:(hit===0?"Tunnel "+tunnel.name+":":"The LSP "+lspId(lsp1)+": in label "+inL+",")+" out label toward "+N(P[hit+1])+" "+show(lsp.out(hit))+"; "+bypass.name+" in use, merge label "+show(mergeL)+
            ". The tunnel asks for it with fast-reroute mode "+(tunnel.frr==="node"?"node-protection":"link-protection")+"; the bypass itself is built automatically at the PLR (the protection mode can be set per tunnel or on the PLR under mpls rsvp (fast-reroute mode …) ≈)."}),
        {stack:stackOf(frrTop(ttl),ttl,under),read:{lsp:["label"]}},
        {leg:2,badge:{text:hit===0?"impose "+(bTop==="pop"?"":bTop+" | ")+show(mergeL):"swap "+inL+"→"+show(mergeL)+(bTop==="pop"?" (bypass PHP)":", push "+bTop),tone:"rewrite"}});
      // Through the bypass: swaps, then its penultimate hop pops the bypass label.
      let bs=0;
      const byId=dx(plrName+"_t"+bypass.num+" (tunnel-ID "+bypass.num+", source "+R(plr).loopback+")",bypass.name+" (source "+R(plr).loopback+")",bypass.name+" (source "+R(plr).loopback+")",bypass.name+" (source "+R(plr).loopback+")");
      for (let b=1;b<bypass.path.length-1;b++) {
        const at=bypass.path[b], bin=bypass.out(b-1), bout=bypass.out(b), pen=b===bypass.path.length-2;
        ttl--;
        add(at,pen?"bypass-pop":"bypass-"+(++bs),pen?"PHP":"Swap",pen?"Pop the bypass label (PHP)":"Swap bypass label "+bin+" → "+bout,
          N(at)+" switches on the bypass label "+bin+" ("+dx("the bypass LSP "+plrName+"_t"+bypass.num,bypass.name,bypass.name,bypass.name)+"), unaware of the LSP underneath. "+(pen?mergeName+", the bypass tail, asked for implicit-null, so "+N(at)+" pops the bypass label: the merge point's label "+show(mergeL)+" is on top again.":"It swaps to "+bout+".")+
          " The label TTL is decremented.",
          [["Incoming label",bin+" ("+dx("bypass "+plrName+"_t"+bypass.num,bypass.name,bypass.name,bypass.name)+")"],["Outgoing label",pen?"Pop":String(bout)],["Next hop",N(bypass.path[b+1])]],
          fwdCheck(at,bin,bout,dx("Prefix or ID: the bypass LSP ","","the bypass LSP ","the bypass LSP ")+byId+", next hop "+N(bypass.path[b+1])),
          {stack:pen?stackOf(lspTop(mergeL,ttl),ttl,under):stackOf([byL(bout,ttl),...lspTop(mergeL,plrTtl)],ttl,under),read:{bypass:["label"]}},
          {leg:2,badge:{text:pen?"pop bypass (PHP)":"swap "+bin+"→"+bout,tone:"rewrite"}});
      }
      if (m<k) lspHop(m,"merge",true);
      from=m+1;
    }
    for (let i=from;i<k;i++) lspHop(i,i===k-1?"penultimate":"swap-"+(++swaps));
    const mergeTail=repair&&bypass.merge===tail.id;
    ttl--;
    add(tail.id,"vpn-label","VPN label","Read VPN label "+route.label,
      (mergeTail?tail.name+" is the merge point: the PLR popped the tunnel label (implicit-null) before the bypass. ":"")+
      tail.name+" receives VPN label "+route.label+" alone and looks it up: the label it allocated for "+(route.vrf.labelMode==="per-vrf"?"VRF "+route.vrf.name+", so it pops it and does an IP lookup.":route.prefix+" in VRF "+route.vrf.name+", so it pops it and forwards straight to the CE.")+
      " The IP TTL is set from the label TTL.",
      [["VPN label",route.label+" (illustrative)"],["Result",route.prefix+" → CE on "+route.site.interface]],
      sros?{cmd:"show router "+svc(route.vrf)+" route-table "+route.prefix+" extensive",why:route.vrf.labelMode==="per-vrf"?"VPRN "+svc(route.vrf)+" ("+route.vrf.name+") allocates one service label for the whole VPRN: label-mode vrf, the SR OS default. "+route.label+" selects the VPRN, then an IP lookup ≈.":
        "label-mode next-hop under VPRN "+svc(route.vrf)+" ("+route.vrf.name+"): one service label per CE next hop, so "+route.label+" points straight at the CE on "+route.site.interface+", no IP lookup (SR OS's default is label-mode vrf) ≈."}:
      junos?{cmd:"show route table mpls.0 label "+route.label,why:route.vrf.labelMode==="per-vrf"?route.label+" *[VPN/0] to table "+route.vrf.name+".inet.0 via an lsi interface, Pop: vrf-table-label, then an IP lookup.":
        route.label+" *[VPN/170] Pop, to the CE via "+route.site.interface+": the default per-next-hop VPN label (one per CE), no IP lookup."}:
      dx({cmd:"show mpls forwarding labels "+route.label,why:route.vrf.labelMode==="per-vrf"?"Per-VRF Aggr[V] for "+route.vrf.name+".":"Outgoing Label Unlabelled, Prefix or ID "+route.prefix+"[V], via the CE on "+route.site.interface+"."},
        {cmd:"show mpls lfib route "+route.label,why:route.vrf.labelMode==="per-vrf"?"BGP VPN label for VRF "+route.vrf.name+" (one label per VRF): pop, then an IP lookup.":"BGP VPN label for "+route.prefix+" in VRF "+route.vrf.name+": pop and forward to the CE on "+route.site.interface+" (the twin's per-prefix mode; EOS allocates one VPN label per VRF by default: show mpls lfib route lists it as B3 … via I, ipv4, vrf "+route.vrf.name+")."}),
      {stack:[ip(ttl),l4]},{badge:{text:route.label+" → "+route.vrf.name,tone:"permit"}});
    add(tail.id,"deliver","Deliver","Deliver to "+host.name,tail.name+" sends the IP packet out of "+route.site.interface+" (VRF "+route.vrf.name+") to the CE, which delivers it to "+host.name+".",
      [["Interface",route.site.interface],["Host",host.name+" · "+dstIp]],
      sros?{cmd:"show router "+svc(route.vrf)+" arp",why:"The CE's address on interface \"to-ce-"+route.site.id+"\" (sap "+route.site.interface+"), dynamic (the twin does not hold the CE's addresses)."}:{cmd:(junos?"show arp vpn ":"show arp vrf ")+route.vrf.name,why:"The CE's address on "+route.site.interface+dx(" is Dynamic ARPA","","")+" (the twin does not hold the CE's addresses)."});
    return result("deliver",repair?{legs:[{label:"Primary LSP · "+tunnel.name},{label:"Bypass · "+bypass.name}]}:{});
  }

  // No tunnel toward the BGP next hop (or nothing to carry): the L3VPN walk, with a note saying why.
  function viaIgp(cfg,index,flow,fail,route,srcPe) {
    const run=Lab.traceL3vpn(cfg,index,{...flow,unavailableSpine:fail.node??undefined});
    const resolve=run.steps.find((s)=>s.id==="resolve");
    if (resolve&&route) {
      const quiet=flow.dialect==="junos"||flow.dialect==="sros"?(cfg.tunnels??[]).find((t)=>t.headend===srcPe.id&&t.tail===route.pe.id):null;
      resolve.detail=(flow.dialect==="sros"?quiet?"The RSVP LSP "+quiet.name+" to "+route.nh+" is in the tunnel table, but the VPRN's auto-bind-tunnel resolution-filter leaves rsvp out (the lab's autoroute: false; an admin-tag policy that excludes the LSP has the same effect ≈), so the VPN route resolves over the IGP's own label path. ":
        "No RSVP LSP from "+srcPe.name+" to "+route.nh+" is in the tunnel table, so the VPN route resolves over the IGP's own label path. ":flow.dialect==="junos"?quiet?"The RSVP LSP "+quiet.name+" to "+route.nh+" has no-install-to-address (the lab's autoroute: false), so it is not in inet.3 and the VPN route resolves over the IGP's own label path. ":
        "No RSVP LSP from "+srcPe.name+" to "+route.nh+" is in inet.3, so the VPN route resolves over the IGP's own label path. ":
        "No RSVP-TE tunnel from "+srcPe.name+" to "+route.nh+(flow.dialect==="eos"?" is an IGP shortcut":" announces autoroute")+", so the VPN route resolves over the IGP's own label path. ")+resolve.detail+
        (fail.link?" (The twin's IGP walk models router failures only: the failed link is ignored here.)":"");
      resolve.facts=[...resolve.facts,["RSVP-TE","No tunnel from "+srcPe.name+" to "+route.nh]];
    }
    return {...run,tunnel:resolve?"None: "+run.transport+" (IGP)":"None",phase:"No tunnel"};
  }

  // ---- Use cases ----
  const a1a2={source:"ha1",destination:"ha2"}, a1a3={source:"ha1",destination:"ha3"};
  const packs=[
    {id:"rsvp-explicit",group:"RSVP-TE",title:"Explicit path and autoroute",
      summary:"tunnel-te1 runs from PE1 to PE2 over the strict explicit path PE1 → P1 → P2 → PE2. RSVP Resv messages hand each router a label for this LSP, local and different at every hop; PE2 asks for implicit-null. Autoroute announce makes the VPN route to A2 resolve over the tunnel: tunnel label on top, VPN label below. PE2 heads no tunnel, so the reply rides the IGP's SR label.",
      presets:[{id:"te1",label:"A1 → A2 (tunnel-te1)",flow:a1a2},{id:"no-tunnel",label:"Reply A2 → A1 (no tunnel)",flow:{source:"ha2",destination:"ha1",dstPort:51000,srcPort:443}}],
      verify:["show mpls traffic-eng tunnels 1 detail  ({routers.pe1.name}: {tunnels.te1.name} up, path option 10 explicit, Autoroute announce, Resv label from {routers.p1.name})",
        "show route {routers.pe2.loopback}/32  ({routers.pe1.name}: via {tunnels.te1.name}, autoroute announce)",
        "show rsvp session destination {routers.pe2.loopback} detail  ({routers.p1.name}: the Path state and the label {routers.p2.name} sent in its Resv)",
        "show mpls forwarding labels  ({routers.p1.name}: one swap entry for {tunnels.te1.name}; on {routers.p2.name}: Pop)",
        "show cef vrf {vrfs.a-pe1.name} {hosts.ha2.ip}  ({routers.pe1.name}: via {routers.pe2.loopback}/32 over {tunnels.te1.name}, VPN label imposed)"]},
    {id:"rsvp-dynamic",group:"RSVP-TE",title:"Dynamic path: no LDP or prefix-SID needed",
      summary:"tunnel-te2 to PE3 uses a dynamic path (CSPF): PE1 → P1 → P2 → P3 → PE3. In the L3VPN + SR walk A1 → A3 fails (PE3 has no prefix-SID, P3 runs no LDP); RSVP-TE signals its own labels hop by hop, so neither is needed.",
      presets:[{id:"te2",label:"A1 → A3 (tunnel-te2)",flow:a1a3}],
      verify:["show mpls traffic-eng tunnels 2 detail  ({routers.pe1.name}: {tunnels.te2.name}, path option dynamic, the RRO lists every hop)",
        "show rsvp session  ({routers.p3.name}: an RSVP session to {routers.pe3.loopback}, though it runs no LDP)",
        "show mpls forwarding labels  ({routers.p3.name}: Pop for {tunnels.te2.name})"]},
    {id:"frr-link",group:"Fast reroute",title:"Link protection: NHOP bypass",
      summary:"The P1–P2 link fails. P1, the point of local repair, swaps to the label P2 expects and pushes the label of its automatic NHOP bypass P1 → PE1 → P2. PE1 pops the bypass label (PHP); P2, the merge point, sees its own LSP label and carries on. The headend keeps using the same LSP. One bypass protects both tunnels (facility backup).",
      presets:[{id:"link-te1",label:"A1 → A2, P1–P2 down",flow:{...a1a2,unavailableSpine:"link:p1-p2"}},
        {id:"link-te2",label:"A1 → A3, same bypass",flow:{...a1a3,unavailableSpine:"link:p1-p2"}}],
      verify:["show mpls traffic-eng fast-reroute database  ({routers.p1.name}: {tunnels.te1.name} and {tunnels.te2.name}, FRR intf/label: the bypass and {routers.p2.name}'s label, Status Active)",
        "show mpls traffic-eng tunnels backup  ({routers.p1.name}: the auto-tunnel backup to {routers.p2.name}, NHOP, protecting both LSPs)",
        "show mpls traffic-eng tunnels 1 detail  ({routers.pe1.name}: FRR active downstream, still the same LSP ID)",
        "show running-config mpls traffic-eng  ({routers.p1.name}: auto-tunnel backup; interfaces with auto-tunnel backup)"]},
    {id:"frr-node",group:"Fast reroute",title:"Node protection: NNHOP bypass",
      summary:"P1 fails. PE1 is the point of local repair: its NNHOP bypass goes straight to P2 over the PE1–P2 link, avoiding P1. PE1 swaps to the label P2 expects, learned from the RRO (label recording); the bypass is one hop, so its implicit-null adds no label. When P2 fails, P1 only sees its link to P2 go down and cannot tell a link failure from a node failure: no path to PE2 avoids P2, so it switches to its NHOP bypass, which ends on P2 itself. The traffic is lost until PE1 re-signals, and here no path is left.",
      presets:[{id:"node-p1",label:"A1 → A2, P1 down",flow:{...a1a2,unavailableSpine:"p1"}},
        {id:"node-p2",label:"A1 → A2, P2 down (lost)",flow:{...a1a2,unavailableSpine:"p2"}}],
      verify:["show mpls traffic-eng fast-reroute database  ({routers.pe1.name}: {tunnels.te1.name} protected by the NNHOP bypass to {routers.p2.name})",
        "show rsvp session destination {routers.pe2.loopback} detail  ({routers.pe1.name}: the RRO with labels: {routers.p2.name}'s label is the one the PLR swaps to)",
        "show mpls traffic-eng tunnels backup  ({routers.pe1.name}: auto-tunnel backup avoiding {routers.p1.name}, NNHOP)"]},
    {id:"reopt",group:"Fast reroute",title:"After re-optimization (make-before-break)",
      summary:"Once the headend learns of the failure (PathErr), it re-signals tunnel-te1: the explicit path crosses the failure, so path-option 20 (dynamic) gives PE1 → P2 → PE2. LSP 2 is set up before LSP 1 is torn down, with fresh Resv labels, and the bypass is no longer used. On this topology LSP 2 is unprotected: with the failure still present, no bypass avoids P2 or the PE1–P2 link.",
      presets:[{id:"reopt-link",label:"A1 → A2, P1–P2 down, re-optimized",flow:{...a1a2,unavailableSpine:"link:p1-p2",converged:true}},
        {id:"reopt-node",label:"A1 → A2, P1 down, re-optimized",flow:{...a1a2,unavailableSpine:"p1",converged:true}}],
      verify:["show mpls traffic-eng tunnels 1 detail  ({routers.pe1.name}: path option 20 dynamic in use, a new LSP ID, reoptimization history)",
        "show mpls traffic-eng tunnels 1 detail  ({routers.pe1.name}: the Resv label from {routers.p2.name} is new: a new LSP gets new labels)",
        "show mpls traffic-eng fast-reroute database  ({routers.p1.name}: no longer Active for {tunnels.te1.name})"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const failOk=(cfg,v)=>v===undefined||cfg.routers.some(({id})=>id===v)||typeof v==="string"&&cfg.links.some((l)=>v==="link:"+l.a+"-"+l.b||v==="link:"+l.b+"-"+l.a);
  const available=(preset,cfg)=>Array.isArray(cfg.tunnels)&&cfg.tunnels.length>0&&preset.flow.source!==preset.flow.destination&&
    Boolean(find(cfg,"hosts",preset.flow.source))&&Boolean(find(cfg,"hosts",preset.flow.destination))&&failOk(cfg,preset.flow.unavailableSpine);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",converged:false,...preset.flow});
  // The config a use case needs: its hosts → sites → VRFs, every tunnel, and every router.
  function entitiesFor(pack,cfg) {
    const ids={hosts:new Set(),sites:new Set(),vrfs:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const host=find(cfg,"hosts",id), site=host&&find(cfg,"sites",host.site);
        if (host) ids.hosts.add(host.id);
        if (site) { ids.sites.add(site.id); ids.vrfs.add(site.vrf); }
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),
      ...(cfg.tunnels??[]).map(({id})=>({type:"tunnels",id})),...cfg.routers.map(({id})=>({type:"routers",id}))];
  }

  const flavor={
    id:"rsvp", label:"RSVP-TE + FRR", title:"MPLS RSVP-TE and Fast Reroute",
    tagline:"Follow a VPN packet through an RSVP-TE tunnel: the labels each router hands out in its Resv, autoroute steering, then a failure: the point of local repair swaps to the merge point's label and pushes the bypass label, until the headend re-signals.",
    trace, validate, packs, available, resolveFlow, entitiesFor,
    schema:{tunnels:[{key:"name",label:"Tunnel name",type:"text"}]}, typeLabels:{tunnels:"RSVP-TE tunnel"},
    options:[{key:"converged",label:"After re-optimization",default:false,
      title:"Off: the repair phase, the first tens of milliseconds after the failure, when the point of local repair sends traffic into its bypass. On: after the headend has re-signalled the LSP around the failure (make-before-break)"}],
    failable:{label:"Unavailable router or link",choices:(cfg)=>[...cfg.routers.map(({id,name,role})=>[id,name+" ("+role+")"]),
      ...cfg.links.map(({a,b})=>["link:"+a+"-"+b,"Link "+(cfg.routers.find((r)=>r.id===a)?.name??a)+"–"+(cfg.routers.find((r)=>r.id===b)?.name??b)])]},
    flowFacts:(run)=>[["VRF",run.vrfName+" on "+run.srcPeName+" · RD "+run.rd],["Tunnel",run.tunnel??"None"],["Phase",run.phase??"—"],["Destination",run.host]],
    notes:["The RSVP-TE flavor models IOS XR traffic engineering over the same lab. A tunnel (interface tunnel-te) has a headend, a tail, a path (strict explicit, or dynamic: CSPF on IGP metrics) and optionally fast reroute. "+
      "The headend sends RSVP Path messages along the ERO; each router answers upstream with a Resv carrying the label it wants to receive for that LSP, so labels are local and change at every hop, like LDP but per LSP. The tail asks for implicit-null (PHP). "+
      "Autoroute announce (off by default on IOS XR: autoroute announce under the tunnel; autoroute: true in the lab) lets the IGP use the tunnel for the tail and everything behind it, so a VPNv4 route whose next hop is the tail rides the tunnel: tunnel label on top, VPN label below. A PE that heads no tunnel to the next hop uses the IGP's label path (the L3VPN + SR walk). "+
      "Fast reroute is facility backup with automatic bypass tunnels (auto-tunnel backup) at every point of local repair (PLR): an NHOP bypass to the next hop avoiding the link (link protection) and, with node protection, an NNHOP bypass to the next-next hop avoiding the next hop; an LSP that asks for node protection uses the NNHOP bypass when one exists, else the NHOP bypass. A PLR only sees its link go down and cannot tell a link failure from a node failure, so an NHOP bypass used when the next hop itself failed ends on a dead router and the traffic is lost. "+
      "On a failure the PLR swaps the LSP label to the label the merge point expects (for an NNHOP bypass it learned that label from the RRO, label recording) and pushes the bypass label; the bypass's penultimate hop pops it, and the merge point switches the packet as if nothing had happened. "+
      "The headend keeps sending on the same LSP until it re-signals: the After re-optimization option shows the new LSP (make-before-break, new labels, no bypass); an explicit path that crosses the failure falls back to path-option 20 (dynamic).",
      "Simplifications: no CSPF constraints (bandwidth, affinity, SRLG, admin weights): CSPF here is IS-IS SPF on metrics, ties keep the first path found. No bandwidth admission or preemption, no LDP over RSVP, no one-to-one backup (detour LSPs), no auto-tunnel mesh, no forwarding adjacency, no soft preemption or path-protection. "+
      "Bypasses are assumed to exist everywhere (auto-tunnel backup on every interface) and are computed on the network before the failure, avoiding the protected element. Only one failure at a time. "+
      "RSVP label values are deterministic but illustrative (24100 + 100 × the router's order + a slot per LSP), as are bypass tunnel numbers (auto-tunnel backup range) and VPN labels; push, swap, pop, PHP and the label stack order are exact. TTLs follow the uniform model and are illustrative. "+
      "A link failure applies only to traffic that rides a tunnel; the IGP walk without a tunnel models router failures only. Commands follow IOS XR (show mpls traffic-eng tunnels, show mpls traffic-eng fast-reroute database, show rsvp session, show mpls forwarding); output differs between releases."],
    // Arista EOS: the same walks and presets; EOS notes, use-case texts (tunnel names as EOS shows them) and verify commands.
    eos:{
      notes:["In Arista EOS mode the RSVP-TE flavor shows the same traffic engineering with EOS words and commands. A tunnel is configured under router traffic-engineering, rsvp (tunnel TE1: destination, a primary path that is strict explicit or dynamic, optionally a secondary dynamic path, fast-reroute) and has a headend, a tail and a path (strict explicit, or dynamic: CSPF on IGP metrics). "+
        "The headend sends RSVP Path messages along the ERO; each router answers upstream with a Resv carrying the label it wants to receive for that LSP, so labels are local and change at every hop, like LDP but per LSP. The tail asks for implicit-null (PHP). "+
        "An IGP shortcut (igp shortcut under the tunnel; autoroute: true in the lab) lets IS-IS use the tunnel for the tail and everything behind it, so a VPN-IPv4 route whose next hop is the tail rides the tunnel: tunnel label on top, VPN label below. A PE that heads no tunnel to the next hop uses the IGP's label path (the L3VPN + SR walk). "+
        "Fast reroute is facility backup with automatic bypass tunnels at every point of local repair (PLR), requested with fast-reroute mode link-protection or node-protection (the protection mode can be set per tunnel or on the PLR under mpls rsvp (fast-reroute mode …) ≈): an NHOP bypass to the next hop avoiding the link and, with node protection, an NNHOP bypass to the next-next hop avoiding the next hop; an LSP that asks for node protection uses the NNHOP bypass when one exists, and falls back to link protection where the release does ≈ (the NHOP bypass). A PLR only sees its link go down and cannot tell a link failure from a node failure, so an NHOP bypass used when the next hop itself failed ends on a dead router and the traffic is lost. "+
        "On a failure the PLR swaps the LSP label to the label the merge point expects (for an NNHOP bypass it learned that label from the RRO, label recording) and pushes the bypass label; the bypass's penultimate hop pops it, and the merge point switches the packet as if nothing had happened. "+
        "The headend keeps sending on the same LSP until it re-signals: the After re-optimization option shows the new LSP (make-before-break, new labels, no bypass); an explicit path that crosses the failure falls back to the secondary dynamic path.",
        "Simplifications: no CSPF constraints (bandwidth, affinity, SRLG, admin weights): CSPF here is IS-IS SPF on metrics, ties keep the first path found. No bandwidth admission or preemption, no LDP over RSVP, no one-to-one backup (detour LSPs), no auto-mesh, no forwarding adjacency, no path protection. "+
        "Bypasses are assumed to exist everywhere and are computed on the network before the failure, avoiding the protected element. Only one failure at a time. "+
        "RSVP label values are deterministic but illustrative (24100 + 100 × the router's order + a slot per LSP; EOS allocates dynamic labels from 100000), as are VPN labels; bypasses are named by what they are (the automatic NHOP bypass from P1 ≈); push, swap, pop, PHP and the label stack order are exact. TTLs follow the uniform model and are illustrative. Interface names follow EOS (Ethernet1), tunnel names too (TE1 for a lab tunnel named for another vendor). "+
        "A link failure applies only to traffic that rides a tunnel; the IGP walk without a tunnel models router failures only. Commands follow EOS (show traffic-engineering rsvp tunnel, show mpls rsvp session, show mpls lfib route, show ip route vrf); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        "rsvp-explicit":{title:"Explicit path and IGP shortcut",
          summary:"TE1 runs from PE1 to PE2 over the strict explicit path PE1 → P1 → P2 → PE2. RSVP Resv messages hand each router a label for this LSP, local and different at every hop; PE2 asks for implicit-null. The IGP shortcut makes the VPN route to A2 resolve over the tunnel: tunnel label on top, VPN label below. PE2 heads no tunnel, so the reply rides the IGP's SR label.",
          labels:{te1:"A1 → A2 (TE1)"},
          verify:["show traffic-engineering rsvp tunnel {tunnels.te1.name} detail  ({routers.pe1.name}: up, primary path explicit, IGP shortcut, the Resv label from {routers.p1.name})",
            "show ip route {routers.pe2.loopback}/32  ({routers.pe1.name}: via the RSVP tunnel {tunnels.te1.name})",
            "show mpls rsvp session detail  ({routers.p1.name}: the session to {routers.pe2.loopback}, and the label {routers.p2.name} sent in its Resv)",
            "show mpls lfib route  ({routers.p1.name}: one swap entry for {tunnels.te1.name}; on {routers.p2.name}: pop)",
            "show ip route vrf {vrfs.a-pe1.name} {hosts.ha2.ip}  ({routers.pe1.name}: via {routers.pe2.loopback}/32 over {tunnels.te1.name}, VPN label imposed)"]},
        "rsvp-dynamic":{summary:"TE2 to PE3 uses a dynamic path (CSPF): PE1 → P1 → P2 → P3 → PE3. In the L3VPN + SR walk A1 → A3 fails (PE3 has no prefix-SID, P3 runs no LDP); RSVP-TE signals its own labels hop by hop, so neither is needed.",
          labels:{te2:"A1 → A3 (TE2)"},
          verify:["show traffic-engineering rsvp tunnel {tunnels.te2.name} detail  ({routers.pe1.name}: dynamic path, every hop of the recorded route)",
            "show mpls rsvp session  ({routers.p3.name}: an RSVP session to {routers.pe3.loopback}, though it runs no LDP)",
            "show mpls lfib route  ({routers.p3.name}: pop for {tunnels.te2.name})"]},
        "frr-link":{verify:["show mpls rsvp session detail  ({routers.p1.name}: {tunnels.te1.name} and {tunnels.te2.name} protected by one bypass to {routers.p2.name}, in use)",
            "show traffic-engineering rsvp tunnel  ({routers.p1.name}: the automatic bypass to {routers.p2.name}, NHOP, protecting both LSPs)",
            "show traffic-engineering rsvp tunnel {tunnels.te1.name} detail  ({routers.pe1.name}: locally repaired downstream, still the same LSP)",
            "show running-config section router traffic-engineering  ({routers.pe1.name}: fast-reroute mode under each tunnel; the protection mode can be set per tunnel or on the PLR under mpls rsvp (fast-reroute mode …) ≈)"]},
        "frr-node":{verify:["show mpls rsvp session detail  ({routers.pe1.name}: {tunnels.te1.name} protected by the NNHOP bypass to {routers.p2.name})",
            "show mpls rsvp session detail  ({routers.pe1.name}: the recorded route with labels: {routers.p2.name}'s label is the one the PLR swaps to)",
            "show traffic-engineering rsvp tunnel  ({routers.pe1.name}: the automatic bypass avoiding {routers.p1.name}, NNHOP)"]},
        "reopt":{summary:"Once the headend learns of the failure (PathErr), it re-signals TE1: the explicit path crosses the failure, so the secondary dynamic path gives PE1 → P2 → PE2. LSP 2 is set up before LSP 1 is torn down, with fresh Resv labels, and the bypass is no longer used. On this topology LSP 2 is unprotected: with the failure still present, no bypass avoids P2 or the PE1–P2 link.",
          verify:["show traffic-engineering rsvp tunnel {tunnels.te1.name} detail  ({routers.pe1.name}: the secondary dynamic path in use, a new LSP)",
            "show mpls rsvp session detail  ({routers.pe1.name}: the Resv label from {routers.p2.name} is new: a new LSP gets new labels)",
            "show mpls rsvp session detail  ({routers.p1.name}: the bypass is no longer in use for {tunnels.te1.name})"]}}},
    // Juniper Junos: the same walks and presets; Junos notes, use-case texts (LSP names) and verify commands.
    junos:{
      notes:["In Juniper Junos mode the RSVP-TE flavor shows the same traffic engineering with Junos words and commands. An LSP is configured under protocols mpls label-switched-path (to, a primary path with strict hops or none for CSPF, optionally a secondary path) and has a headend, a tail and a path; the twin names lab tunnels by their routers (PE1-to-PE2). "+
        "The headend sends RSVP Path messages along the ERO; each router answers upstream with a Resv carrying the label it wants to receive for that LSP, so labels are local and change at every hop, like LDP but per LSP. The tail asks for implicit-null (PHP). "+
        "Junos installs every RSVP LSP in inet.3 as a route to its egress address (RSVP, preference 7, ahead of LDP/9 and L-ISIS/14), and BGP resolves VPN routes in inet.3, so a VPN route whose protocol next hop is the tail rides the LSP with no knob: tunnel label on top, VPN label below. The lab's autoroute: true is that default; autoroute: false reads as no-install-to-address on the LSP, so the VPN route resolves over the IGP's label path (the L3VPN + SR walk). traffic-engineering shortcuts would matter only for traffic resolved in inet.0. "+
        "Fast reroute here is facility backup: link-protection (or node-link-protection) on the LSP, and link-protection under protocols rsvp interface on every point of local repair (PLR), which builds automatic bypass LSPs (show mpls lsp bypass; named Bypass-> the protected neighbour's address, which the lab does not hold, so the twin writes router names ≈): an NHOP bypass to the next hop avoiding the link and, with node-link-protection, an NNHOP bypass to the next-next hop avoiding the next hop; when none exists the PLR falls back to the NHOP bypass. "+
        "fast-reroute on the LSP is a different mechanism, one-to-one detours (one detour per protected LSP per hop), which the twin does not walk. A PLR only sees its link go down and cannot tell a link failure from a node failure, so an NHOP bypass used when the next hop itself failed ends on a dead router and the traffic is lost. "+
        "On a failure the PLR swaps the LSP label to the label the merge point expects (for an NNHOP bypass it learned that label from the RRO, label recording) and pushes the bypass label; the bypass's penultimate hop pops it, and the merge point switches the packet as if nothing had happened. "+
        "The headend keeps sending on the same LSP until it re-signals: the After re-optimization option shows the new LSP (make-before-break with shared-explicit reservations, which needs adaptive on the LSP ≈; new labels, no bypass); an explicit path that crosses the failure falls back to the secondary path (CSPF).",
        "Simplifications: no CSPF constraints (bandwidth, admin groups, SRLG): CSPF here is IS-IS SPF on metrics, ties keep the first path found. No bandwidth admission or preemption, no LDP tunneling over RSVP, no one-to-one detours, no auto-mesh, no standby secondary paths, no path protection. "+
        "Bypasses are assumed to exist everywhere (link-protection on every RSVP interface) and are computed on the network before the failure, avoiding the protected element. Only one failure at a time. "+
        "RSVP label values are deterministic but illustrative (24100 + 100 × the router's order + a slot per LSP; an MX allocates them from its dynamic pool, 299776 and up ≈), as are VPN labels; push, swap, pop, PHP and the label stack order are exact. TTLs follow the uniform model and are illustrative. Interface names follow Junos (ge-0/0/1.0). "+
        "A link failure applies only to traffic that rides an LSP; the IGP walk without an LSP models router failures only. Commands follow Junos operational mode (show mpls lsp ingress extensive, show rsvp session transit detail, show mpls lsp bypass, show route table inet.3, show route table mpls.0); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        "rsvp-explicit":{title:"Explicit path, installed in inet.3",
          summary:"PE1-to-PE2 runs from PE1 to PE2 over the strict explicit path PE1 → P1 → P2 → PE2. RSVP Resv messages hand each router a label for this LSP, local and different at every hop; PE2 asks for implicit-null. Junos installs the LSP in inet.3 (RSVP/7), so the VPN route to A2 resolves over it with no extra knob: LSP label on top, VPN label below. PE2 heads no LSP, so the reply rides the IGP's SR label.",
          labels:{te1:"A1 → A2 (PE1-to-PE2)"},
          verify:["show mpls lsp ingress name {tunnels.te1.name} extensive  ({routers.pe1.name}: Up, the primary path with strict hops, the Resv label from {routers.p1.name})",
            "show route table inet.3 {routers.pe2.loopback}/32  ({routers.pe1.name}: RSVP/7 via {tunnels.te1.name}, ahead of L-ISIS/14)",
            "show rsvp session transit detail  ({routers.p1.name}: {tunnels.te1.name}, the Resv label it asked for and the label {routers.p2.name} sent)",
            "show route table mpls.0  ({routers.p1.name}: one Swap entry for {tunnels.te1.name}; on {routers.p2.name}: Pop)",
            "show route forwarding-table vpn {vrfs.a-pe1.name} destination {hosts.ha2.ip} extensive  ({routers.pe1.name}: via {tunnels.te1.name}, the VPN label below the LSP label)"]},
        "rsvp-dynamic":{summary:"PE1-to-PE3 uses no strict hops, so CSPF computes the path: PE1 → P1 → P2 → P3 → PE3. In the L3VPN + SR walk A1 → A3 fails (PE3 has no prefix-SID, P3 runs no LDP); RSVP-TE signals its own labels hop by hop, so neither is needed.",
          labels:{te2:"A1 → A3 (PE1-to-PE3)"},
          verify:["show mpls lsp ingress name {tunnels.te2.name} extensive  ({routers.pe1.name}: the path CSPF computed, every hop in the record route)",
            "show rsvp session transit  ({routers.p3.name}: an RSVP session to {routers.pe3.loopback}, though it runs no LDP)",
            "show route table mpls.0  ({routers.p3.name}: Pop for {tunnels.te2.name})"]},
        "frr-link":{summary:"The P1–P2 link fails. P1, the point of local repair, swaps to the label P2 expects and pushes the label of its automatic bypass (link-protection) P1 → PE1 → P2. PE1 pops the bypass label (PHP); P2, the merge point, sees its own LSP label and carries on. The headend keeps using the same LSP. One bypass protects both LSPs (facility backup).",
          verify:["show mpls lsp bypass  ({routers.p1.name}: the bypass to {routers.p2.name}, protecting {tunnels.te1.name} and {tunnels.te2.name})",
            "show rsvp session transit detail  ({routers.p1.name}: both LSPs with a bypass in use)",
            "show configuration protocols rsvp  ({routers.p1.name}: link-protection under the core interfaces)",
            "show mpls lsp ingress name {tunnels.te1.name} extensive  ({routers.pe1.name}: link-protection requested, still the same LSP)"]},
        "frr-node":{verify:["show mpls lsp bypass  ({routers.pe1.name}: the NNHOP bypass to {routers.p2.name}, avoiding {routers.p1.name})",
            "show rsvp session ingress detail  ({routers.pe1.name}: the record route with labels: {routers.p2.name}'s label is the one the PLR swaps to)",
            "show mpls lsp ingress name {tunnels.te1.name} extensive  ({routers.pe1.name}: node-link-protection requested)"]},
        "reopt":{summary:"Once the headend learns of the failure (PathErr), it re-signals PE1-to-PE2: the explicit path crosses the failure, so the secondary path (CSPF) gives PE1 → P2 → PE2. With adaptive on the LSP (shared explicit) LSP 2 is set up before LSP 1 is torn down, with fresh Resv labels, and the bypass is no longer used. On this topology LSP 2 is unprotected: with the failure still present, no bypass avoids P2 or the PE1–P2 link.",
          verify:["show mpls lsp ingress name {tunnels.te1.name} extensive  ({routers.pe1.name}: the secondary path active, a new LSP ID)",
            "show rsvp session ingress detail  ({routers.pe1.name}: the Resv label from {routers.p2.name} is new: a new LSP gets new labels)",
            "show mpls lsp bypass  ({routers.p1.name}: the bypass is no longer in use for {tunnels.te1.name})"]}}},
    // Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): the same walks and presets; SR OS notes, use-case texts (LSP names) and show commands.
    sros:{
      tagline:"Follow a VPN packet through an RSVP-TE LSP: the labels each router hands out in its Resv, the tunnel table that resolves the VPRN next hop over the LSP, then a failure: the point of local repair swaps to the merge point's label and pushes the facility bypass label, until the headend re-signals.",
      notes:["In Nokia SR OS mode the RSVP-TE flavor shows the same traffic engineering with SR OS words and commands. An LSP is configured under configure router mpls (lsp \"PE1-to-PE2\" type p2p-rsvp to 10.0.0.4, primary \"…\" naming a path with strict hops, or a path with none for CSPF, optionally a secondary path) and has a headend, a tail and a path; the twin names lab tunnels by their routers (mpls lsp \"PE1-to-PE2\" type p2p-rsvp). "+
        "The headend sends RSVP Path messages along the ERO; each router answers upstream with a Resv carrying the label it wants to receive for that LSP, so labels are local and change at every hop, like LDP but per LSP. The tail asks for implicit-null (PHP; the lab's choice, which on SR OS needs implicit-null-label enabled under rsvp, off by default). "+
        "SR OS puts every RSVP LSP in the tunnel table as a tunnel to its far end (owner rsvp, preference 7, ahead of LDP 9 and SR-ISIS 11), and a VPRN resolves its VPN-IPv4 next hops only through the tunnel table, with auto-bind-tunnel resolution filter: resolution-filter rsvp true lets a VPN route whose next hop is the tail ride the LSP, with no further knob: LSP label on top, VPN label below. "+
        "The lab's autoroute: true is that filter; autoroute: false reads as rsvp left out of the VPRN's resolution filter (or an admin-tag policy that excludes the LSP ≈), so the VPN route resolves over the IGP's label path (the L3VPN + SR walk). igp-shortcut under the IGP would matter only for traffic resolved in the base routing table. "+
        "Fast reroute here is facility backup: fast-reroute frr-method facility on the LSP, with node-protect true (the lab's frr: node) or false (frr: link). Every point of local repair (PLR) then signals dynamic bypass tunnels (show router mpls bypass-tunnel; named like bypass-link10.0.0.3 or bypass-node10.0.0.2 after the protected next hop's address; the lab holds no interface addresses, so the twin uses the system address ≈): an NHOP bypass to the next hop avoiding the link and, with node-protect true, an NNHOP bypass to the next-next hop avoiding the next hop; when none exists the PLR falls back to the NHOP bypass. "+
        "frr-method one-to-one is a different mechanism (one detour per protected LSP per hop), which the twin does not walk. A PLR only sees its link go down and cannot tell a link failure from a node failure, so an NHOP bypass used when the next hop itself failed ends on a dead router and the traffic is lost. "+
        "On a failure the PLR swaps the LSP label to the label the merge point expects (for an NNHOP bypass it learned that label from the RRO, label recording) and pushes the bypass label; the bypass's penultimate hop pops it, and the merge point switches the packet as if nothing had happened. "+
        "The headend keeps sending on the same LSP until it re-signals: the After re-optimization option shows the new LSP (make-before-break with shared-explicit reservations, from adaptive on the LSP, on by default ≈; new labels, no bypass); an explicit path that crosses the failure falls back to the secondary path (CSPF).",
        "Simplifications: no CSPF constraints (bandwidth, admin groups, SRLG): CSPF here is IS-IS SPF on metrics, ties keep the first path found. No bandwidth admission or preemption, no LDP over RSVP, no one-to-one detours, no auto-lsp mesh, no standby secondary paths, no path protection. "+
        "Bypasses are assumed to exist everywhere and are computed on the network before the failure, avoiding the protected element. Only one failure at a time. "+
        "RSVP label values are deterministic but illustrative (SR OS allocates dynamic labels downward from 524287; the twin numbers them 524287 − (100 + 100 × the router's order + a slot per LSP) ≈), as are VPN labels; push, swap, pop, PHP and the label stack order are exact. TTLs follow the uniform model and are illustrative. Ports follow SR OS connector form (1/1/c1/1, a SAP with :tag for a subinterface). "+
        "A link failure applies only to traffic that rides an LSP; the IGP walk without an LSP models router failures only. Commands follow SR OS MD-CLI show commands (show router mpls lsp path detail, show router rsvp session detail, show router mpls bypass-tunnel detail, show router tunnel-table, show router fp-tunnel-table); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        "rsvp-explicit":{title:"Explicit path, in the tunnel table",
          summary:"PE1-to-PE2 runs from PE1 to PE2 over the strict explicit path PE1 → P1 → P2 → PE2. RSVP Resv messages hand each router a label for this LSP, local and different at every hop; PE2 asks for implicit-null. The LSP is in the tunnel table (owner rsvp, preference 7), and VPRN 100 has rsvp in its auto-bind-tunnel resolution filter, so the VPN route to A2 resolves over it with no IGP shortcut: LSP label on top, VPN label below. PE2 heads no LSP, so the reply rides the IGP's SR tunnel.",
          labels:{te1:"A1 → A2 (PE1-to-PE2)"},
          verify:["show router mpls lsp \"{tunnels.te1.name}\" path detail  ({routers.pe1.name}: Oper Up, the primary path with strict hops, the Resv label from {routers.p1.name})",
            "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: owner rsvp, preference 7, the LSP {tunnels.te1.name})",
            "show router rsvp session detail  ({routers.p1.name}: {tunnels.te1.name}, the label it asked for and the label {routers.p2.name} sent)",
            "show router rsvp session detail  ({routers.p2.name}: {tunnels.te1.name}, out label 3: implicit-null from {routers.pe2.name}, so it pops)",
            "show router fp-tunnel-table 1 {routers.pe2.loopback}/32  ({routers.pe1.name}: the RSVP tunnel to {routers.pe2.loopback} and its outgoing label)"]},
        "rsvp-dynamic":{summary:"PE1-to-PE3 uses a path with no hops, so CSPF computes it: PE1 → P1 → P2 → P3 → PE3. In the L3VPN + SR walk A1 → A3 fails (PE3 has no prefix-SID, P3 runs no LDP); RSVP-TE signals its own labels hop by hop, so neither is needed.",
          labels:{te2:"A1 → A3 (PE1-to-PE3)"},
          verify:["show router mpls lsp \"{tunnels.te2.name}\" path detail  ({routers.pe1.name}: the path CSPF computed, every hop in the record route)",
            "show router rsvp session  ({routers.p3.name}: an RSVP session to {routers.pe3.loopback}, though it runs no LDP)",
            "show router tunnel-table {routers.pe3.loopback}/32  ({routers.pe1.name}: owner rsvp: the only tunnel to {routers.pe3.loopback})"]},
        "frr-link":{summary:"The P1–P2 link fails. P1, the point of local repair, swaps to the label P2 expects and pushes the label of its dynamic bypass P1 → PE1 → P2 (frr-method facility). PE1 pops the bypass label (PHP); P2, the merge point, sees its own LSP label and carries on. The headend keeps using the same LSP. One bypass protects both LSPs (facility backup).",
          verify:["show router mpls bypass-tunnel detail  ({routers.p1.name}: the bypass to {routers.p2.name}, protecting {tunnels.te1.name} and {tunnels.te2.name}, in use)",
            "show router rsvp session detail  ({routers.p1.name}: both LSPs with a bypass in use)",
            "show router mpls lsp \"{tunnels.te2.name}\" detail  ({routers.pe1.name}: fast-reroute frr-method facility, node-protect false)",
            "show router mpls lsp \"{tunnels.te1.name}\" path detail  ({routers.pe1.name}: still the same LSP, a bypass in use downstream)"]},
        "frr-node":{verify:["show router mpls bypass-tunnel detail  ({routers.pe1.name}: the node bypass to {routers.p2.name}, avoiding {routers.p1.name})",
            "show router rsvp session detail  ({routers.pe1.name}: the record route with labels: {routers.p2.name}'s label is the one the PLR swaps to)",
            "show router mpls lsp \"{tunnels.te1.name}\" detail  ({routers.pe1.name}: fast-reroute frr-method facility, node-protect true)"]},
        "reopt":{summary:"Once the headend learns of the failure (PathErr), it re-signals PE1-to-PE2: the explicit path crosses the failure, so the secondary path (CSPF) gives PE1 → P2 → PE2. With adaptive on the LSP (on by default ≈) LSP 2 is set up before LSP 1 is torn down, with fresh Resv labels, and the bypass is no longer used. On this topology LSP 2 is unprotected: with the failure still present, no bypass avoids P2 or the PE1–P2 link.",
          verify:["show router mpls lsp \"{tunnels.te1.name}\" path detail  ({routers.pe1.name}: the secondary path active, a new LSP ID)",
            "show router rsvp session detail  ({routers.pe1.name}: the Resv label from {routers.p2.name} is new: a new LSP gets new labels)",
            "show router mpls bypass-tunnel detail  ({routers.p1.name}: the bypass is no longer in use for {tunnels.te1.name})"]}}},
    links:[["RFC 3209: RSVP-TE extensions for LSP tunnels","https://www.rfc-editor.org/rfc/rfc3209"],
      ["RFC 4090: Fast reroute extensions to RSVP-TE","https://www.rfc-editor.org/rfc/rfc4090"],
      ["RFC 4364: BGP/MPLS IP Virtual Private Networks","https://www.rfc-editor.org/rfc/rfc4364"],
      ["RFC 3032: MPLS label stack encoding","https://www.rfc-editor.org/rfc/rfc3032"]],
  };
  return Flavors.add(flavor);
})();

if (typeof module!=="undefined") module.exports=MplsRsvp;
