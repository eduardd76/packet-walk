"use strict";
// MPLS flavor SR-TE + TI-LFA (IOS XR). The same lab as L3VPN + SR, with optional SR policies and site colors.
//
// What it models:
// - Automated steering: a VPNv4 route whose site has a color (the BGP color extended community) and whose next hop is
//   the endpoint of an SR policy on the ingress PE (headend, color, endpoint) is installed via that policy; otherwise it
//   resolves over the IGP shortest path (the L3VPN walk). After convergence a policy whose segments use the failed
//   element is invalid and the route falls back to the IGP path.
// - Segments: a router (its prefix-SID, SRGB base + index, exact) or {adj:[a,b]} (a's adjacency SID to b, local and
//   dynamic: illustrative, 24100 + the position of b in a's adjacency list). Every router acts on the top label only:
//   its own node SID → pop and look at the next one; its own adjacency SID → pop and send on that link; another node
//   SID → swap (same label) toward the IGP next hop, or pop when that next hop owns it (PHP). A headend never puts its
//   own adjacency SID on the wire: it picks the outgoing interface.
// - TI-LFA: a failed link (flow.failLink [a,b] or unavailableSpine "link:a-b") or router (unavailableSpine). Before
//   convergence (default) every router forwards on its pre-failure FIB; the point of local repair (PLR) is the router
//   whose next hop for the top label is the failed element. It pushes a repair list encoding its post-convergence path:
//   from each point, the node SID of the farthest node whose pre-failure shortest path (from every router on the way)
//   is that stretch of the path, else the adjacency SID of the next link. The original label stays below (uniform SRGB:
//   the label the repair endpoint expects is the same). flow.converged: every router has run SPF without the failure.
const MplsTe = (() => {
  const Flavors = typeof MplsFlavors!=="undefined" ? MplsFlavors : require("./flavors.js");
  const Dialects = typeof MplsDialects!=="undefined" ? MplsDialects : require("./dialects.js");
  const Lab = typeof MplsLab!=="undefined" ? MplsLab : require("./model.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {spf,vrfLookup,sidLabel,Xray}=Lab.lib;
  const ADJ_BASE=24100, ARRIVAL_TTL=64, MPLS="MPLS label stack", ORIG="Original packet";
  const standbyPE=["VRF lookup","Push","VPN label"], standbyP=["Swap"];
  const key=(a,b)=>[a,b].sort().join("|");
  const adjSid=(index,a,b)=>ADJ_BASE+index.adjacent.get(a).findIndex(({to})=>to===b);
  const linkOf=(cfg,text)=>cfg.links.find(({a,b})=>a+"-"+b===text||b+"-"+a===text);
  const isColor=(v)=>Number.isInteger(v)&&v>=1&&v<=4294967295;

  // ---- Validation of the optional keys (runs after the base checks) ----
  function validate(cfg,index) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const R=(id)=>typeof id==="string"?index.routers.get(id):undefined;
    for (const s of cfg.sites) check(s.color===undefined||isColor(s.color),"Site "+s.id+": color is a BGP color extended community, a whole number 1–4294967295.");
    if (cfg.policies===undefined) return;
    check(Array.isArray(cfg.policies)&&cfg.policies.length<=32,"policies is a list of SR-TE policies (at most 32).");
    const ids=new Set(), keys=new Set();
    for (const p of cfg.policies) {
      check(p&&typeof p.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(p.id)&&typeof p.name==="string"&&p.name.trim()&&p.name.length<=80,"Each SR policy needs an ID and a name.");
      check(!ids.has(p.id),"Duplicate SR policy ID "+p.id+".");
      ids.add(p.id);
      const where="SR policy "+p.name;
      check(R(p.headend)?.role==="PE",where+": the headend must be an existing PE ("+p.headend+" is not).");
      check(R(p.endpoint)?.role==="PE",where+": the endpoint must be an existing PE, the BGP next hop of the routes it carries ("+p.endpoint+" is not).");
      check(p.headend!==p.endpoint,where+": the headend and the endpoint are the same PE.");
      check(isColor(p.color),where+": color is a whole number 1–4294967295.");
      const k=p.headend+"|"+p.color+"|"+p.endpoint;
      check(!keys.has(k),where+": color "+p.color+" to "+R(p.endpoint).name+" is defined twice on "+R(p.headend).name+" (a policy is identified by headend, color and endpoint).");
      keys.add(k);
      check(Array.isArray(p.segments)&&p.segments.length>=1&&p.segments.length<=10,where+" needs at least one segment (at most 10): a router ID or {adj:[a,b]}.");
      let at=p.headend;
      for (const s of p.segments) {
        if (typeof s==="string") {
          check(R(s),where+": segment "+s+" is not a router.");
          check(sidLabel(cfg,R(s))!==null,where+": "+R(s).name+" has no prefix-SID, so it cannot be a node segment (use an adjacency SID to reach it).");
          at=s;
          continue;
        }
        const adj=s?.adj;
        check(Array.isArray(adj)&&adj.length===2&&R(adj[0])&&R(adj[1]),where+": an adjacency segment is {adj:[a,b]} with two router IDs ("+JSON.stringify(adj)+" is not).");
        check(index.adjacent.get(adj[0]).some(({to})=>to===adj[1]),where+": "+adj[0]+"–"+adj[1]+" is not a link, so it has no adjacency SID.");
        check(adj[0]===at,where+": the adjacency segment "+R(adj[0]).name+"→"+R(adj[1]).name+" is processed where the previous segment ends, "+R(at).name+", but it starts at "+R(adj[0]).name+".");
        at=adj[1];
      }
      check(at===p.endpoint,where+": the segment list ends at "+R(at).name+", not at the endpoint "+R(p.endpoint).name+".");
    }
  }

  // The failed element: {link:[a,b]} or {router}; throws when a link is named that the lab does not have.
  function failureOf(cfg,index,flow) {
    let link=null, router=null;
    if (flow.failLink!==undefined) {
      const l=Array.isArray(flow.failLink)&&cfg.links.find(({a,b})=>key(a,b)===key(flow.failLink[0],flow.failLink[1]));
      if (!l) throw new Error("failLink "+JSON.stringify(flow.failLink)+" is not a link in this lab.");
      link=[l.a,l.b];
    }
    const u=flow.unavailableSpine;
    if (typeof u==="string"&&u.startsWith("link:")) {
      const l=linkOf(cfg,u.slice(5));
      if (!l) throw new Error(u.slice(5)+" is not a link in this lab.");
      link=[l.a,l.b];
    } else if (u) {
      if (!index.routers.has(u)) throw new Error(u+" is not a router in this lab.");
      router=u;
    }
    return {link,router};
  }

  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443}=flow, srcPort=flow.srcPort??51000, converged=Boolean(flow.converged);
    // Arista EOS, Juniper Junos and Nokia SR OS words and commands (flow.dialect); IOS XR is the default. dx(IOS XR, EOS,
    // Junos, SR OS); where a whole command differs, sros?ck(SR OS):junos?ck(Junos):dx(ck(IOS XR),ck(EOS)).
    const eos=flow.dialect==="eos", junos=flow.dialect==="junos", sros=flow.dialect==="sros", dx=Dialects.picker(flow.dialect);
    // SR OS: a VRF is a VPRN with a service-id (its RD's assigned number); show commands name it by that number.
    const svc=(v)=>Dialects.srosServiceId(cfg,"vprn",v.id);
    const {link:cut,router:down}=failureOf(cfg,index,flow);
    const R=(id)=>index.routers.get(id), N=(id)=>R(id).name;
    const failed=(a,b)=>a===down||b===down||Boolean(cut)&&key(a,b)===key(cut[0],cut[1]);
    const failText=cut?"Link "+N(cut[0])+"–"+N(cut[1]):down?"Node "+N(down):null;
    const memo=(f)=>{const m=new Map();return (id)=>{if(!m.has(id))m.set(id,f(id));return m.get(id);};};
    const postIndex=cut?{...index,adjacent:new Map([...index.adjacent].map(([id,adj])=>[id,adj.filter(({to})=>key(id,to)!==key(cut[0],cut[1]))]))}:index;
    const pre=memo((id)=>spf(cfg,index,id)), post=memo((id)=>spf(cfg,postIndex,id,down));
    const fib=converged?post:pre;
    const pathText=(p)=>p.map(N).join(" → ");

    const src=index.hosts.get(flow.source), dstEp=index.hosts.get(flow.destination);
    const srcSite=index.sites.get(src.site), vrf=index.vrfs.get(srcSite.vrf), srcPe=R(vrf.pe);
    const dstIp=dstEp.ip, srcDown=srcPe.id===down;
    const {best:route,rejected}=srcDown?{best:null,rejected:[]}:vrfLookup(cfg,index,vrf,dstIp);
    const local=Boolean(route)&&route.pe.id===srcPe.id;
    const nhDown=Boolean(route)&&!local&&(route.pe.id===down||converged&&!post(srcPe.id).dist.has(route.pe.id));
    const dstPe=route?route.pe:R(index.vrfs.get(index.sites.get(dstEp.site).vrf).pe);
    const host=route&&cfg.hosts.find((h)=>h.site===route.site.id&&h.ip===dstIp);
    const hostLabel=route?host?host.name:dstIp+" (no host)":dstEp.name;
    const perVrf=route?.vrf.labelMode==="per-vrf";
    const color=route&&!local?route.site.color:undefined;
    const policy=color!==undefined?(cfg.policies??[]).find((p)=>p.headend===srcPe.id&&p.endpoint===route.pe.id&&p.color===color)??null:null;
    // After convergence the headend knows the topology: a segment that needs the failed element makes the policy invalid.
    // The headend sees its own first-hop link fail and invalidates the segment list at once; other failures after convergence.
    const headLocal=Boolean(policy)&&typeof policy.segments[0]!=="string"&&failed(policy.headend,policy.segments[0].adj[1]);
    const broken=policy&&(converged||headLocal)?policy.segments.find((s)=>typeof s==="string"?s===down:failed(s.adj[0],s.adj[1]))??null:null;
    const steered=Boolean(policy)&&!broken;
    // The policy's binding SID: dynamic on IOS XR, illustrative here.
    const bsid=policy?24200+cfg.policies.indexOf(policy):null;
    const phase=!failText?"No failure":converged?"After IGP convergence":"TI-LFA repair (before IGP convergence)";

    // ---- Label stack entries (top first; the VPN label is the last one) ----
    const nodeE=(owner,id,name)=>({kind:"node",owner,label:sidLabel(cfg,R(owner)),id,name});
    const adjE=(a,b,id,name)=>({kind:"adj",a,b,label:adjSid(index,a,b),id,name});
    const segName=(s)=>s.kind==="node"?s.label+" ("+N(s.owner)+")":"Adj "+N(s.a)+"→"+N(s.b)+" "+s.label+" ≈";
    const popTop=(st)=>{const [t,next,...rest]=st;return [{...next,ttl:t.ttl},...rest];};
    // The repair list for the PLR's post-convergence path pc to target: fewest segments that pre-failure FIBs forward correctly.
    function repairList(pc,target) {
      const segs=[], why=[];
      for (let i=0;i<pc.length-1;) {
        let best=-1;
        for (let j=pc.length-1;j>i&&best<0;j--) {
          if (sidLabel(cfg,R(pc[j]))===null) continue;
          let ok=true;
          for (let k=(i===0?1:i);k<j&&ok;k++) ok=pre(pc[k]).path(pc[j])?.join()===pc.slice(k,j+1).join();
          if (ok) best=j;
        }
        if (best>=0) {
          segs.push({kind:"node",owner:pc[best]});
          why.push({node:pc[best],from:pc[i],path:pc.slice(i,best+1)});
          i=best;
        } else {
          segs.push({kind:"adj",a:pc[i],b:pc[i+1]});
          why.push({adj:[pc[i],pc[i+1]],pre:pre(pc[i]).path(pc[i+1])});
          i++;
        }
      }
      if (segs.at(-1)?.kind==="node"&&segs.at(-1).owner===target) { segs.pop(); why.pop(); }
      return {segs:segs.map((s,i)=>s.kind==="node"?nodeE(s.owner,"rep"+(i+1),"Repair · node SID "+N(s.owner)):adjE(s.a,s.b,"rep"+(i+1),"Repair · adj SID "+N(s.a)+"→"+N(s.b))),why};
    }
    // What router at does with the stack st: a list of actions, then the router it sends to (out), or a stop.
    function processAt(at,st,noRepair) {
      const acts=[];
      let repair=null;
      for (let guard=0;guard<24;guard++) {
        const top=st[0];
        if (top.kind==="vpn") return {acts,out:null,st,repair};
        if (top.kind==="node"&&top.owner===at) { acts.push({op:"pop-own",e:top}); st=popTop(st); continue; }
        if (top.kind==="adj") {
          if (top.a!==at||failed(at,top.b)&&!noRepair) return {acts,st,repair,stop:{kind:"adj-down",e:top}};
          acts.push({op:"pop-adj",e:top,to:top.b});
          return {acts,out:top.b,st:popTop(st),repair};
        }
        const path=fib(at).path(top.owner);
        if (!path) return {acts,st,repair,stop:{kind:"no-path",e:top}};
        // After a repair, the original label leaves toward the first hop of the post-convergence path.
        const nh=repair&&top.owner===repair.target?repair.post[1]:path[1];
        if (!noRepair&&!converged&&!repair&&failed(at,nh)) {
          const pc=post(at).path(top.owner);
          if (!pc) return {acts,st,repair,stop:{kind:"no-repair",e:top,primary:nh}};
          const {segs,why}=repairList(pc,top.owner);
          repair={plr:at,target:top.owner,e:top,primary:nh,post:pc,segs,why};
          st=[...segs.map((s)=>({...s,ttl:top.ttl})),...st];
          acts.push({op:"repair"});
          continue;
        }
        if (nh===top.owner) { acts.push({op:"php",e:top,to:nh}); return {acts,out:nh,st:popTop(st),repair}; }
        acts.push({op:"swap",e:top,to:nh});
        return {acts,out:nh,st,repair};
      }
      return {acts,st,repair,stop:{kind:"loop"}};
    }

    // ---- Nodes and links (filled once the path is known) ----
    const steps=[];
    const add=(at,id,label,title,detail,facts,check,extra)=>steps.push({id,label,title,at,detail,facts,check:{on:N(at),approx:true,...check},...extra});
    const ck=(cmd,why,approx=true)=>({cmd,why,approx});
    let visited=[srcPe.id];
    const result=(extra)=>{
      const pes=cfg.routers.filter((r)=>r.role==="PE").map(({id})=>id), ps=cfg.routers.filter((r)=>r.role==="P").map(({id})=>id);
      const focus=[...new Set([srcPe.id,dstPe.id,...visited])].filter((id)=>pes.includes(id));
      const plan=Core.layout.fabric(pes,ps,focus), xyz=plan.xyz, nodes={};
      for (const r of cfg.routers) {
        const pe=r.role==="PE";
        nodes[r.id]={type:pe?"PE router":"P router",label:r.name,xyz:xyz[r.id],
          ...(plan.compact.has(r.id)?{compact:true}:r.id===down&&r.id!==srcPe.id?{}:pe?{pipeline:true,standby:standbyPE}:{pipeline:true,standby:standbyP,size:"slim"})};
      }
      const port=(site)=>site.interface+(junos?" · ":sros?" · vprn ":" · vrf ")+index.vrfs.get(site.vrf).name;
      nodes.web={type:"Endpoint",label:src.name,port:port(srcSite),xyz:[xyz[srcPe.id][0]+(local?-1.5:0),0,3.5]};
      nodes.app={type:"Endpoint",label:hostLabel,port:port(route?route.site:index.sites.get(dstEp.site)),xyz:[xyz[dstPe.id][0]+(local?1.5:0),0,3.5]};
      const links=[["web",srcPe.id],["app",dstPe.id],...cfg.links.map(({a,b})=>cut&&key(a,b)===key(cut[0],cut[1])?[a,b,{kind:"down",label:N(a)+"–"+N(b)+" down"}]:[a,b])];
      const repairAt=steps.findIndex((s)=>s.id==="repair");
      if (repairAt>=0) steps.forEach((s,i)=>{s.leg=i<repairAt?1:2;});
      // Packet x-ray: the customer's IP packet, then the label stack (each label keeps its layer ID from push to pop).
      const l4=protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:{id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
      const ip=(ttl)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src.ip],["dst",dstIp],["TTL",String(ttl)]],approx:["TTL"]});
      const layer=(e,bottom)=>({id:e.id,name:e.name,group:MPLS,fields:[["label",String(e.label)],["TC","0"],["S",bottom?"1":"0"],["TTL",String(e.ttl)]],
        approx:e.kind==="node"?["TC","TTL"]:["label","TC","TTL"]});
      const packet=Xray.walk(steps,[ip(ARRIVAL_TTL),l4],(s)=>{
        const w=s.wire, read=s.readTop;
        delete s.wire; delete s.readTop;
        if (s.id==="lookup") return {stack:route&&!nhDown?[ip(ttl0),l4]:undefined,read:{ip:["dst"]}};
        if (s.id==="egress-lookup") return {read:{ip:["dst"]}};
        if (w===undefined) return null;
        return {stack:[...w.labels.map((e,i)=>layer(e,i===w.labels.length-1)),ip(w.ipTtl),l4],...(read?{read:{[read]:["label"]}}:{})};
      });
      return {nodes,links,steps,outcome:"deliver",unavailableSpine:down??undefined,local,protocol,dstPort,srcPort,source:src,destination:dstEp,host:hostLabel,
        vrfName:vrf.name,rd:vrf.rd,srcPeName:srcPe.name,steering:steered?"SR policy "+policy.name+" (color "+color+")":route&&!local?"IGP shortest path":"—",
        failure:failText??"None",phase,packet,...(repairAt>=0?{legs:[{label:"Primary path"},{label:"TI-LFA repair at "+steps[repairAt].facts[0][1]}]}:{}),...extra};
    };
    const stopRun=(stopText)=>result({outcome:"unreachable",stopText});
    const ttl0=ARRIVAL_TTL-1;

    add(srcPe.id,"ingress","CE port","Put the packet in VRF "+vrf.name,
      src.name+" ("+src.ip+") sends a packet to "+dstIp+". It arrives from the CE on "+srcPe.name+" "+srcSite.interface+", an interface in VRF "+vrf.name+". The incoming interface alone picks the routing table.",
      [["Interface",srcSite.interface],["VRF",vrf.name+" on "+srcPe.name],["RD",vrf.rd],["Source",src.ip]],
      sros?ck("show service id "+svc(vrf)+" base","VPRN "+vrf.name+", service-id "+svc(vrf)+", customer \"1\": sap "+srcSite.interface+" is bound to interface \"to-ce-"+srcSite.id+"\", so packets from this CE are looked up in this VPRN's route table. "+
        "The VPRN carries route-distinguisher "+vrf.rd+" and its vrf-target (or vrf-import and vrf-export policies) under bgp-ipvpn mpls.",false):
      junos?ck("show route instance "+vrf.name+" detail",vrf.name+": Type vrf, Interfaces: "+srcSite.interface+", Route-distinguisher: "+vrf.rd+". The interface is listed in routing-instances "+vrf.name+", so packets from this CE are looked up in "+vrf.name+".inet.0.",false):
      ck(dx("show running-config interface ","show running-config interfaces ")+srcSite.interface,dx("","no switchport and ")+"vrf "+vrf.name+" under the interface: packets from this CE are looked up in VRF "+vrf.name+".",false));
    if (srcDown) {
      add(srcPe.id,"stop","PE down",srcPe.name+" is unavailable",srcPe.name+" is down, so nothing from this site enters the provider network. No fast reroute can help: the failure is the ingress PE itself.",
        [["PE",srcPe.name+" · down"]],ck(sros?"show router isis adjacency":junos?"show isis adjacency":"show isis neighbors","On a neighbour: no adjacency to "+srcPe.name+" any more."),{badge:{text:srcPe.name+" down",tone:"deny"}});
      return stopRun(srcPe.name+" is down");
    }
    const lookupTitle="Look up "+dstIp+" in VRF "+vrf.name;
    const routeCmd=(v,o=vrf)=>sros?"show router "+svc(o)+" route-table "+dstIp:junos?"show route table "+v+".inet.0 "+dstIp:dx("show route vrf ","show ip route vrf ")+v+" "+dstIp;
    const lfib=(label)=>dx("show mpls forwarding labels ","show mpls lfib route ","show route table mpls.0 label ","show router mpls-labels label ")+label;
    // Junos label operations as the forwarding table prints them: the bottom label first, the top one marked (top).
    const pushOps=(labels,afterSwap)=>[...labels].reverse().map((l,i,a)=>"Push "+l+(i===a.length-1&&(a.length>1||afterSwap)?"(top)":"")).join(", ");
    const noRoute=()=>sros?ck(routeCmd(vrf.name),"Nothing is listed: no route in VPRN "+vrf.name+" (service "+svc(vrf)+") covers "+dstIp+"."):junos?ck(routeCmd(vrf.name),"Nothing is listed: no route in "+vrf.name+".inet.0 covers "+dstIp+"."):dx(ck(routeCmd(vrf.name),"% Network not in table.",false),ck(routeCmd(vrf.name),"No route in VRF "+vrf.name+" covers "+dstIp+"."));
    if (!route) {
      add(srcPe.id,"lookup","VRF lookup",lookupTitle,"VRF "+vrf.name+" on "+srcPe.name+" has no route that covers "+dstIp+(rejected.length?": "+rejected[0].prefix+" exists in VPNv4 with RT "+rejected[0].export.join(", ")+", which "+vrf.name+" does not import.":". Separate VRFs are separate tables."),
        [["VRF",vrf.name],["Destination",dstIp],["Route","None"]],noRoute());
      add(srcPe.id,"stop","No route","Dropped: no route in VRF "+vrf.name,srcPe.name+" drops the packet: VRF "+vrf.name+" has no route for "+dstIp+". The L3VPN flavor explains route targets in detail.",
        [["VRF",vrf.name],["Result","No route → drop"]],noRoute(),{badge:{text:"no route in "+vrf.name,tone:"deny"}});
      return stopRun("No route in VRF "+vrf.name);
    }
    const colorText=color!==undefined?"Color:"+color+" ":"";
    // Junos: a VPN route whose next hop has no colored LSP and no inet.3 route is hidden, never active in the instance.
    const jHidden=junos&&!local&&!nhDown&&!steered&&sidLabel(cfg,route.pe)===null;
    // SR OS: the same case: the VPRN resolves VPN-IPv4 next hops in the tunnel table only (auto-bind-tunnel), and there is none.
    const sUnresolved=sros&&!local&&!nhDown&&!steered&&sidLabel(cfg,route.pe)===null;
    const targets=(list)=>list.map((rt)=>"target:"+rt).join(" ");
    if (local) {
      add(srcPe.id,"lookup","VRF lookup",lookupTitle,dstIp+" matches "+route.prefix+", learned from the CE on "+route.site.interface+" of this PE. The packet never enters the core, so neither SR-TE nor TI-LFA plays a part.",
        [["VRF",vrf.name],["Route",route.prefix],["Learned via","CE on "+route.site.interface]],ck(routeCmd(vrf.name),route.prefix+" learned from the CE on "+route.site.interface+"."));
    } else {
      add(srcPe.id,"lookup","VRF lookup","VPNv4 route "+route.prefix,
        dstIp+" matches "+route.prefix+" in VRF "+vrf.name+": "+route.pe.name+" advertised it in MP-BGP with RT "+route.export.join(", ")+", next hop its loopback "+route.nh+" and VPN label "+route.label+". "+
        (color!==undefined?"It also carries the color extended community "+color+", attached here on export by "+route.pe.name+" ("+dx("route-policy set extcommunity color","a route map with set extcommunity color","an export policy that adds a community with members color:0:"+color,"a vrf-export policy that adds a color extended community, color:00:"+color+" ≈")+"; it can also be set on import at the headend). The color states an intent (here: a path), and automated steering matches it with an SR policy of the same color to the same next hop.":
          "It carries no color extended community, so automated steering leaves it alone: its next hop resolves over the IGP shortest path.")+
        (jHidden?" But BGP resolves its protocol next hop in inetcolor.0 or inet.3 only, and neither has a route to "+route.nh+" (next step): the route stays hidden (Next hop type: Unusable).":"")+
        (sUnresolved?" But the VPRN resolves its next hop in the tunnel table only (auto-bind-tunnel), and no tunnel leads to "+route.nh+" (next step): the route stays unresolved and is not used.":"")+
        (nhDown?" But the next hop "+route.nh+" is unreachable: "+(route.pe.id===down?route.pe.name+" is down":"after convergence no IGP path leads to it")+dx(", so BGP marks the path inaccessible.",", so BGP marks the path inaccessible.",", so its protocol next hop no longer resolves: the route is hidden (Next hop type: Unusable).",
          ", so the tunnel table has no tunnel to it: the route is unresolved and not used in the VPRN."):""),
        [["VRF",vrf.name],["Route",route.prefix],["Next hop",route.nh+" ("+route.pe.name+")"],["Color",color!==undefined?String(color):"None"],["VPN label",route.label+" (illustrative)"],["Route target",route.export.join(", ")]],
        sros?ck("show router bgp routes vpn-ipv4 "+route.prefix+" hunt","RIB In from "+route.nh+": Route Dist. "+route.rd+", Nexthop "+route.nh+", VPRN label "+route.label+", Community: "+(color!==undefined?"color:00:"+color+" ":"")+targets(route.export)+" ≈. "+
          (nhDown?"The next hop "+route.nh+" has no tunnel in the tunnel table any more, so the route is unresolved and nothing for "+route.prefix+" is used in VPRN "+vrf.name+".":
          sUnresolved?"No tunnel to "+route.nh+" (next step): the route is in RIB In but stays unresolved, never used in VPRN "+vrf.name+".":
          steered?"The VPRN resolves it through the static SR policy with color "+color+" and endpoint "+route.nh+" (owner sr-policy in the tunnel table), because its auto-bind-tunnel resolution-filter has sr-policy true ≈.":
          "The VPRN resolves the next hop "+route.nh+" in the tunnel table (auto-bind-tunnel), never in the route table"+(color!==undefined?"; no SR policy matches color "+color+" and endpoint "+route.nh:"")+".")):
        junos?ck(nhDown?"show route table bgp.l3vpn.0 "+route.rd+":"+route.prefix+" hidden extensive":jHidden?"show route table "+vrf.name+".inet.0 "+dstIp+" hidden detail":"show route table "+vrf.name+".inet.0 "+dstIp+" detail",
          nhDown?"Next hop type: Unusable: the protocol next hop "+route.nh+" no longer resolves in inet.3 or inetcolor.0, so nothing for "+route.prefix+" is active in "+vrf.name+".inet.0.":
          jHidden?route.prefix+" from "+route.nh+" is listed only with hidden: Protocol next hop "+route.nh+", Next hop type: Unusable, VPN Label: "+route.label+". No colored LSP and no inet.3 route lead to "+route.nh+" (next step), so show route table "+vrf.name+".inet.0 "+dstIp+" lists nothing.":
          route.prefix+" *[BGP/170] from "+route.nh+": Route Distinguisher: "+route.rd+", Protocol next hop "+route.nh+", VPN Label: "+route.label+", Communities: "+(color!==undefined?"color:0:"+color+" ":"")+route.export.map((rt)=>"target:"+rt).join(" ")+". "+
          (steered?"The colored protocol next hop resolves over the SR-TE LSP "+policy.name+" ("+route.nh+"-"+color+"<c>/64 in inetcolor.0), because routing-options resolution rib bgp.l3vpn.0 resolution-ribs [inetcolor.0 inet.3] lets colored routes look there first (transport classes on newer releases ≈).":
            "The protocol next hop resolves in inet.3"+(color!==undefined?" (no colored LSP in inetcolor.0 matches)":"")+".")):
        dx(ck("show bgp vpnv4 unicast vrf "+vrf.name+" "+route.prefix+" detail","Source RD "+route.rd+", next hop "+route.nh+", Received Label "+route.label+", Extended community: "+colorText+"RT:"+route.export.join(" RT:")+
          (steered?". The next hop line names the SR policy: color "+color+", endpoint "+route.nh+" (an SR policy binding SID is used to resolve it).":".")),
          ck("show bgp vpn-ipv4 "+route.prefix+" detail","Route distinguisher "+route.rd+": next hop "+route.nh+", remote label "+route.label+", Extended Community: "+(color!==undefined?"Color:CO(00):"+color+" ":"")+
            route.export.map((rt)=>(/^\d+:/.test(rt)?"Route-Target-AS:":"Route-Target-IP:")+rt).join(" ")+
            (steered?". show ip route vrf "+vrf.name+" "+dstIp+" resolves it through the SR policy (endpoint "+route.nh+", color "+color+").":"."))));
      if (nhDown) {
        add(srcPe.id,"stop","NH down","Dropped: next hop "+route.nh+" unreachable",srcPe.name+" drops the packet: the only path to "+route.prefix+" is via "+route.nh+", which is not reachable. Fast reroute protects links and transit routers, never the destination PE itself; that needs a second PE for the site (multihoming, BGP PIC edge).",
          [["Next hop",route.nh],["Result","Next hop unreachable → drop"]],sros?ck("show router tunnel-table "+route.nh+"/32","No entry: "+route.nh+" is not reachable, so there is no tunnel to it and the VPN-IPv4 route stays unresolved."):junos?ck("show route table inet.3 "+route.nh+"/32","No route: the next hop "+route.nh+" is not reachable, so there is no LSP to it."):dx(ck("show route "+route.nh+"/32","% Network not in table: the next hop "+route.nh+" is not reachable in the IGP."),ck("show ip route "+route.nh+"/32","No route: the next hop "+route.nh+" is not reachable in the IGP.")),{badge:{text:"next hop "+route.nh+" down",tone:"deny"}});
        return stopRun("Next hop "+route.nh+" unreachable");
      }
    }
    const finish=(at,extraHop)=>{
      if (!host) {
        add(at,"stop","No host","Unreachable: nothing at "+dstIp,"The route "+route.prefix+" covers "+dstIp+", but no host in the twin has that address.",
          [["Result","No host → drop"]],ck(routeCmd(route.vrf.name,route.vrf),"The route points at the CE, but no host has that address."),{...extraHop,badge:{text:"no host at "+dstIp,tone:"deny"}});
        return stopRun("No host at "+dstIp);
      }
      add(at,"deliver","Deliver","Deliver to "+hostLabel,N(at)+" sends the IP packet out of "+route.site.interface+" (VRF "+route.vrf.name+") to the CE, which delivers it to "+hostLabel+".",
        [["Interface",route.site.interface],["VRF",route.vrf.name],["Host",hostLabel+" · "+dstIp]],
        ck(sros?"show router "+svc(route.vrf)+" arp":(junos?"show arp vpn ":"show arp vrf ")+route.vrf.name,"The CE's address on "+route.site.interface+dx(" is Dynamic ARPA: ",": ",": ",": ")+N(at)+" rewrites the Ethernet header to the CE's MAC."),extraHop);
      return result(host.id!==dstEp.id?{deliverText:"Delivered to "+host.name+" in "+vrf.name+" (not "+dstEp.name+")"}:{});
    };
    if (local) return finish(srcPe.id);

    // ---- The headend: an SR policy (automated steering) or the IGP path to the next hop's prefix-SID ----
    const vpnE={kind:"vpn",id:"vpn",name:"VPN label",label:route.label};
    const nhSid=sidLabel(cfg,route.pe);
    const segs=steered?policy.segments.map((s,i)=>typeof s==="string"?nodeE(s,"seg"+(i+1),"Segment "+(i+1)+" · node SID "+N(s)):adjE(s.adj[0],s.adj[1],"seg"+(i+1),"Segment "+(i+1)+" · adj SID "+N(s.adj[0])+"→"+N(s.adj[1]))):
      nhSid===null?null:[nodeE(route.pe.id,"lsp","Transport label (SR)")];
    const igpPath=fib(srcPe.id).path(route.pe.id), cost=fib(srcPe.id).dist.get(route.pe.id);
    const failNote=!failText?"":converged?" After IGP convergence: every router has run SPF without "+failText+", so this is the new shortest path and no repair labels are needed.":
      " "+failText+" is down, but the IGP has not converged: every router still forwards on its pre-failure table, and the router just before the failure (the point of local repair) switches to its pre-computed TI-LFA backup within about 50 ms.";
    if (steered) {
      const first=policy.segments[0], localAdj=typeof first!=="string";
      add(srcPe.id,"steer","Steer","Steer into SR policy "+policy.name,
        "Automated steering: the route's color "+color+" and its BGP next hop "+route.nh+" match SR policy "+policy.name+" on "+srcPe.name+" (headend "+srcPe.name+", color "+color+", endpoint "+route.nh+"), so the VPN route resolves through the policy instead of the IGP path. "+
        "Its explicit segment list is "+segs.map(segName).join(", then ")+". SR-TE needs no signalling along the path: the headend pushes the list and every router acts on the top label alone, so the core keeps no per-policy state. "+
        (localAdj?"The first segment is "+srcPe.name+"'s own adjacency SID to "+N(first.adj[1])+": a headend never pushes its own adjacency SID, it uses it to choose the outgoing interface. "+
          dx("","","In a Junos segment list the first hop may be given as that label or as the neighbour's address: either way "+srcPe.name+" only picks the outgoing interface toward "+N(first.adj[1])+" (the lab's core links have no interface names). ",
            "In an SR OS static policy every segment is an mpls-label; "+srcPe.name+" resolves the first one against its own adjacency SIDs and only picks the outgoing interface toward "+N(first.adj[1])+" (≈; the lab's core links have no port names). "):"")+
        "A route without a color, or with a color no policy here matches, keeps the IGP path."+(failText&&!converged?failNote:""),
        [["SR policy",policy.name+" · color "+color+" · endpoint "+route.nh],["Segment list",segs.map(segName).join(" | ")],["IGP path instead",pathText(igpPath??[srcPe.id])]],
        sros?ck("show router segment-routing sr-policies static color "+color+" end-point "+route.nh,"Static policy "+policy.name+": color "+color+", endpoint "+route.nh+", admin up, active; segment-list 1: "+segs.map(segName).join(", ")+" (adjacency SIDs are dynamic labels, illustrative ≈; in practice configure a static adjacency SID (ipv4-adjacency-sid label … from the reserved label block) ≈). "+
          "Configured as segment-routing sr-policies static-policy \""+policy.name+"\" color "+color+" endpoint "+route.nh+" segment-list 1 "+segs.map((s,i)=>"segment "+(i+1)+" mpls-label "+s.label).join(" ")+". "+
          "The policy enters the tunnel table as owner sr-policy, and the VPRN resolves the colored VPN-IPv4 route to the policy that matches its color and next hop because its auto-bind-tunnel resolution-filter has sr-policy true ≈. "+
          "A binding SID, if configured, comes from the reserved label block (the twin shows "+bsid+", illustrative ≈)."):
        junos?ck("show spring-traffic-engineering lsp name "+policy.name+" detail","To: "+route.nh+"-"+color+"<c>, State: Up, color "+color+"; the primary segment list carries "+segs.map(segName).join(", ")+" (adjacency SIDs are dynamic labels, illustrative ≈). "+
          "It is a static SR-TE LSP: source-packet-routing source-routing-path "+policy.name+" to "+route.nh+" color "+color+" primary, over a source-packet-routing segment-list. It installs "+route.nh+"-"+color+"<c>/64 in inetcolor.0, where the colored VPN route resolves. "+
          "A binding SID, if configured, comes from the static label range (1000000 and up ≈; the twin shows "+bsid+", illustrative). Junos validates a static segment list by its first hop; the twin, like a headend that also verifies the later segments (BFD on the LSP or a computed path ≈), invalidates it after convergence."):
        dx(ck("show segment-routing traffic-eng policy color "+color+" endpoint ipv4 "+route.nh,"Admin: up, Operational: up; candidate path (explicit segment list): "+segs.map(segName).join(", ")+". show segment-routing traffic-eng forwarding policy color "+color+" shows the labels pushed and the outgoing interface."),
          ck("show traffic-engineering segment-routing policy endpoint "+route.nh+" color "+color,"Active; candidate path (explicit), segment list label-stack "+segs.map((s)=>s.label).join(" ")+" (adjacency SIDs: dynamic (100000 and up) or from the SRLB ≈; the twin's values are illustrative); binding SID from the SRLB (965536 and up by default; the twin shows "+bsid+", illustrative). "+
            "It is configured under router traffic-engineering, segment-routing, policy endpoint "+route.nh+" color "+color+".")),
        {badge:{text:"color "+color+" → "+policy.name,tone:"rewrite"}});
    } else {
      const policyWhy=broken?"SR policy "+policy.name+" is down: its segment "+(typeof broken==="string"?N(broken)+" (node SID)":N(broken.adj[0])+"→"+N(broken.adj[1])+" (adjacency SID)")+" needs "+failText+". The headend invalidates the candidate path (at once when its own first-hop link fails, otherwise after IGP convergence) and, by default, the colored route falls back to its IGP path, which TI-LFA protects. ":
        color!==undefined?"The route has color "+color+", but no SR policy on "+srcPe.name+" has color "+color+" and endpoint "+route.nh+", so it falls back to the IGP path. ":"";
      const spfText=igpPath?"IS-IS SPF gives "+pathText(igpPath)+" (metric "+cost+"). ":"";
      if (!segs) {
        add(srcPe.id,"resolve","Resolve","No transport label for "+route.nh,policyWhy+spfText+route.pe.name+" advertises no prefix-SID for its loopback "+route.nh+", so no router has an SR label for it. An SR policy ending with an adjacency SID into "+route.pe.name+" would still reach it.",
          [["BGP next hop",route.nh+"/32"],["Transport label","None"]],sros?ck("show router tunnel-table "+route.nh+"/32","No entry: "+route.pe.name+" configures no ipv4-node-sid on its system interface, so there is no sr-isis tunnel to "+route.nh+" (show router isis prefix-sids lists none). The VPRN's auto-bind-tunnel finds nothing to resolve the route with."):junos?ck("show route table inet.3 "+route.nh+"/32","No route: "+route.pe.name+" advertises no prefix-SID, so there is no L-ISIS route to "+route.nh+" in inet.3."):ck(dx("show isis segment-routing label table","show isis segment-routing prefix-segments"),"No entry for "+route.nh+"/32: "+route.pe.name+" advertises no prefix-SID."));
        add(srcPe.id,"stop","No label","Dropped: no labelled path to "+route.pe.name,srcPe.name+" has a VPN route to "+route.prefix+" but no LSP to its next hop "+route.nh+"."+
          dx("",""," BGP resolves it in inet.3 (or inetcolor.0) only, so the route is hidden (Next hop type: Unusable) and never active in "+vrf.name+".inet.0: "+srcPe.name+" drops the packet itself.",
            " The VPRN resolves VPN-IPv4 next hops in the tunnel table only (auto-bind-tunnel), never in the route table, so the route stays unresolved and "+srcPe.name+" drops the packet itself."),
          [["Next hop",route.nh],["Result","No transport label → drop"]],sros?ck("show router bgp routes vpn-ipv4 "+route.prefix+" hunt","RIB In from "+route.nh+": the route is received but unresolved: its next hop has no tunnel in the tunnel table ≈."):junos?ck("show route table bgp.l3vpn.0 "+route.rd+":"+route.prefix+" hidden extensive","Next hop type: Unusable: the protocol next hop "+route.nh+" has no route in inet.3."):dx(ck("show cef vrf "+vrf.name+" "+dstIp,"No transport label in labels imposed."),ck(routeCmd(vrf.name),"No tunnel to "+route.nh+"/32: the route has no labelled next hop.")),{badge:{text:"no label for "+route.nh,tone:"deny"}});
        return stopRun("No transport label for "+route.nh);
      }
      add(srcPe.id,"resolve","Resolve","Resolve next hop "+route.nh,
        policyWhy+spfText+"With SR the label is the SRGB base "+cfg.srgb.base+" + "+route.pe.name+"'s prefix-SID index "+route.pe.sidIndex+" = "+nhSid+", the same on every router."+failNote,
        [["BGP next hop",route.nh+"/32"],["IGP path",igpPath?pathText(igpPath)+" · metric "+cost:"None"],["Transport label",String(nhSid)],["Phase",phase]],
        sros?ck("show router tunnel-table "+route.nh+"/32",Dialects.srosTunnel(cfg,route.pe,"isis (0)",11,igpPath?N(igpPath[1]):"—",cost??"—")+", label "+(igpPath?.[1]===route.pe.id?"none (implicit-null from "+route.pe.name+")":nhSid)+
          " (ipv4-node-sid index "+route.pe.sidIndex+" of "+route.pe.name+"'s system interface) ≈: an sr-isis tunnel, which the VPRN uses because its auto-bind-tunnel resolution filter has sr-isis true (resolution-filter sr-isis true), never the route table"+
          (failText?converged?". This is the tunnel after convergence; show router isis lfa-coverage shows the backups TI-LFA computed for the new topology ≈.":". show router fp-tunnel-table 1 lists the TI-LFA backup NHLFE beside the primary ≈.":".")):
        junos?ck("show route table inet.3 "+route.nh+"/32",route.nh+"/32 *[L-ISIS/14] to "+(igpPath?N(igpPath[1]):"—")+", "+(igpPath?.[1]===route.pe.id?"no label pushed (implicit-null)":"Push "+nhSid)+" (index "+route.pe.sidIndex+")"+
          (failText?converged?": the route after convergence; show isis backup coverage shows the new backups TI-LFA computed for the new topology.":"; show route table inet.3 "+route.nh+"/32 extensive lists the TI-LFA backup next hop (weight 0xf000 ≈).":".")):
        dx(ck("show mpls forwarding prefix "+route.nh+"/32","Outgoing Label "+(igpPath?.[1]===route.pe.id?"Pop":nhSid)+" toward "+(igpPath?N(igpPath[1]):"—")+" (SR Pfx, index "+route.pe.sidIndex+")"+(failText?converged?": the entry after convergence.":"; with TI-LFA a backup line marked (!) follows the primary.":".")),
          ck("show isis segment-routing tunnel","Endpoint "+route.nh+"/32 via "+(igpPath?N(igpPath[1]):"—")+", labels "+(igpPath?.[1]===route.pe.id?"[ ] (implicit-null)":"["+nhSid+"]")+" (index "+route.pe.sidIndex+")"+
            (failText?converged?": the tunnel after convergence.":"; with TI-LFA, show isis ti-lfa tunnel lists its backup.":"."))));
    }

    // ---- Walk the label stack router by router ----
    const visits=[];
    const st0=[...segs,vpnE].map((e)=>({...e,ttl:ttl0}));
    let res=processAt(srcPe.id,st0);
    visits.push({at:srcPe.id,head:true,res,primary:res.repair?processAt(srcPe.id,st0,true):null});
    for (let guard=0;!res.stop&&res.out&&guard<32;guard++) {
      const at=res.out, arrive=[{...res.st[0],ttl:res.st[0].ttl-1},...res.st.slice(1)];
      res=processAt(at,arrive);
      visits.push({at,inTop:arrive[0],res});
      if (guard===31&&res.out) res={...res,stop:{kind:"loop"}};
    }
    visited=visits.map(({at})=>at);
    const labelsOf=(st)=>st.filter((e)=>e.kind!=="vpn").map((e)=>e.label);
    const wireText=(st)=>st.map((e)=>e.label).join(" | ")+" (top first)";
    const wire=(st)=>({labels:st,ipTtl:ttl0});

    // The headend's push (the primary result when the headend is the PLR, so the repair shows as its own step).
    const head=visits[0], headRes=head.primary??head.res;
    const pushed=labelsOf(headRes.st), headOut=headRes.out;
    add(srcPe.id,"impose","Push",pushed.length?"Push "+(pushed.length+1)+" labels":"Push the VPN label",
      srcPe.name+" pushes the VPN label "+route.label+" (bottom of stack, S=1)"+(pushed.length?" and "+(pushed.length===1?"the transport label "+pushed[0]:"the segment list "+pushed.join(", ")+" (top first)")+" above it":" only")+". "+
      (headRes.acts.some((a)=>a.op==="pop-adj")?"Its own adjacency SID is not pushed: it sends the packet out of the link to "+N(headOut)+". ":"")+
      (headRes.acts.some((a)=>a.op==="php")?N(headOut)+" is the next hop and owns the first node SID, so it is not pushed (implicit-null). ":"")+
      "In the uniform TTL model every label copies the IP TTL.",
      [["Label stack",wireText(headRes.st)],["Next hop",headOut?N(headOut):"—"],["VPN label",route.label+" → "+route.vrf.name+" on "+route.pe.name]],
      sros?ck("show router fp-tunnel-table 1 "+route.nh+"/32",(steered?"The sr-policy tunnel to "+route.nh+" (color "+color+", "+policy.name+")":"The sr-isis tunnel to "+route.nh)+": next hop "+(headOut?N(headOut):"—")+", labels pushed "+(pushed.length?pushed.join(" "):"none")+" (top first) ≈. "+
        "Under them goes the VPN label "+route.label+", the label show router bgp routes vpn-ipv4 "+route.prefix+" lists for the route, at the bottom of the stack (S=1)."):
      junos?ck("show route forwarding-table vpn "+vrf.name+" destination "+dstIp+" extensive","Destination "+route.prefix+": "+(steered?"via the SR-TE LSP "+policy.name+" (color "+color+")":"via "+route.nh)+", to "+(headOut?N(headOut):"—")+", Label operation: "+pushOps([...pushed,route.label])+"."):
      dx(ck("show cef vrf "+vrf.name+" "+dstIp,steered?"via local-label "+bsid+" (SR policy color "+color+", endpoint "+route.nh+"), labels imposed {"+route.label+"}; show segment-routing traffic-eng forwarding policy color "+color+" shows "+(pushed.length?pushed.join(" "):"no label")+" out of the "+srcPe.name+"–"+(headOut?N(headOut):"—")+" interface. The binding SID "+bsid+" is dynamic and illustrative.":
        "via "+route.nh+"/32, next hop "+(headOut?N(headOut):"—")+", labels imposed {"+[...pushed,route.label].join(" ")+"}."),
        ck(routeCmd(vrf.name),steered?"B I "+route.prefix+" via the SR policy (endpoint "+route.nh+", color "+color+"), label "+route.label+"; show tunnel fib lists the policy's label stack "+(pushed.length?"["+pushed.join(" ")+"]":"[ ]")+" out of the "+srcPe.name+"–"+(headOut?N(headOut):"—")+" interface; binding SID from the SRLB (965536 and up by default; the twin shows "+bsid+", illustrative).":
          "B I "+route.prefix+" via "+route.nh+"/32, IS-IS SR tunnel, next hop "+(headOut?N(headOut):"—")+", labels ["+[...pushed,route.label].join(" ")+"].")),
      {badge:{text:"push "+[...pushed,route.label].join(" | "),tone:"rewrite"},wire:wire(headRes.st)});

    const target=(rp)=>R(rp.target);
    const repairText=(rp)=>rp.segs.length?rp.segs.map((s,i)=>s.kind==="node"?s.label+" ("+N(s.owner)+(i===0&&rp.post[1]===s.owner?", popped here":"")+")":
      "Adj "+N(s.a)+"→"+N(s.b)+" "+s.label+" ≈"+(s.a===rp.plr?" (local: picks the interface)":"")).join(" | "):"None (the original label alone)";
    const whyText=(rp)=>rp.why.map((w)=>w.node?"node SID "+N(w.node)+" ("+sidLabel(cfg,R(w.node))+"), because the pre-failure shortest path from "+N(w.from)+" to "+N(w.node)+" is "+pathText(w.path)+", which avoids the failure":
      "the adjacency SID "+N(w.adj[0])+"→"+N(w.adj[1])+" ("+adjSid(index,w.adj[0],w.adj[1])+" ≈), because "+N(w.adj[0])+"'s pre-failure shortest path to "+N(w.adj[1])+" is "+(w.pre?pathText(w.pre):"none")+(w.pre?.length===2?" (a tie)":", which is not the link"))
      .join("; then ");
    const repairStep=(v,hop)=>{
      const rp=v.res.repair, t=target(rp), out=v.res.out, onWire=labelsOf(v.res.st);
      const first=rp.segs[0], phpFirst=first?.kind==="node"&&rp.post[1]===first.owner, localAdj=first?.kind==="adj"&&first.a===rp.plr;
      add(rp.plr,"repair","TI-LFA","TI-LFA: repair around "+failText,
        N(rp.plr)+" is the point of local repair: its primary next hop for "+t.name+" (label "+rp.e.label+") is "+N(rp.primary)+(cut?", over the failed "+failText:", which is down")+". "+
        "It detects the failure locally (loss of signal or BFD) and, without waiting for IS-IS, switches to the backup TI-LFA pre-computed: its post-convergence path "+pathText(rp.post)+". "+
        "The PLR always picks its own outgoing interface, so only the routers after it matter; they still forward on their pre-failure tables, so the repair list encodes that path with the fewest segments those tables forward correctly: "+
        (rp.segs.length?whyText(rp)+", then the original "+rp.e.label+" toward "+t.name+". ":"none at all: the backup next hop "+N(out)+" is a direct neighbour whose own shortest path to "+t.name+" avoids the failure (a "+(cut?"":"node-protecting ")+"loop-free alternate), so "+N(rp.plr)+" simply sends "+rp.e.label+" out of its interface to "+N(out)+". ")+
        (phpFirst?first.label+" is the node SID of "+N(first.owner)+", "+N(rp.plr)+"'s own neighbour on that path, so "+N(rp.plr)+" pops it at once (PHP): it never goes on the wire. ":"")+
        (localAdj?"The adjacency SID is "+N(rp.plr)+"'s own, so it is not pushed: it only picks the outgoing interface toward "+N(out)+". ":"")+
        (rp.segs.length?"The original label stays under the repair list: with a uniform SRGB the label "+t.name+" expects is the same "+rp.e.label+". ":"")+
        (rp.plr===srcPe.id?"Here the PLR is the headend itself, but it repairs as a PLR: the IGP path is unchanged until convergence.":"The headend does nothing; it learns of the failure only when the IGP converges."),
        [["PLR",N(rp.plr)],["Protects",failText],["Primary next hop",N(rp.primary)],["Post-convergence path",pathText(rp.post)],["Repair list",repairText(rp)],["Label stack",wireText(v.res.st)]],
        sros?ck(R(rp.plr).role==="P"?"show router route-table "+t.loopback+"/32 alternative":"show router fp-tunnel-table 1 "+t.loopback+"/32","Primary next hop "+N(rp.primary)+" with label "+rp.e.label+"; backup (alternative) next hop "+N(out)+" with the repair stack ["+onWire.join(" ")+"] (top first) ≈: the TI-LFA backup path "+pathText(rp.post)+". "+
          "It exists because isis 0 loopfree-alternate ti-lfa"+(cut?"":" node-protect")+" is configured (max-sr-frr-labels caps how many repair labels the PLR may push ≈). The backup is programmed in the datapath with no extra export policy. "+
          "show router isis lfa-coverage gives the share of protected nodes and prefixes ≈."):
        junos?ck(rp.plr===srcPe.id?"show route table inet.3 "+t.loopback+"/32 extensive":"show route table mpls.0 label "+rp.e.label+" extensive",
          "Primary next hop to "+N(rp.primary)+" (weight 0x1); backup next hop to "+N(out)+" (weight 0xf000 ≈), "+(rp.plr===srcPe.id?pushOps(onWire):"Swap "+rp.e.label+(onWire.length>1?", "+pushOps(onWire.slice(0,-1),true):""))+": the TI-LFA post-convergence path "+pathText(rp.post)+". "+
          "It exists because post-convergence-lfa"+(cut?"":" node-protection")+" is set under protocols isis interface on the core interfaces, with backup-spf-options use-post-convergence-lfa; the backup reaches the PFE only with an export policy of load-balance per-packet under routing-options forwarding-table. "+
          "show isis backup spf results lists the post-convergence path and the repair labels, show route "+t.loopback+" extensive the backup label stack, show isis backup coverage the share of protected prefixes."):
        dx(ck("show isis fast-reroute "+t.loopback+"/32 detail","Backup path: TI-LFA ("+(cut?"link":"node")+"), via "+N(out)+", Metric: "+post(rp.plr).dist.get(rp.target)+
          rp.segs.filter((s)=>s.kind==="node"||s.a!==rp.plr).map((s,i)=>s.kind==="node"?"; P node: "+N(s.owner)+", Label: "+(i===0&&phpFirst?"ImpNull":s.label):"; Q node: "+N(s.b)+", Label: "+s.label).join("")+
          "; Prefix label: "+rp.e.label+". show cef "+t.loopback+"/32 detail lists it as the backup path."),
          ck("show isis ti-lfa path","Toward "+t.name+": "+(cut?"link":"node")+" protection, backup via "+N(out)+", path "+pathText(rp.post)+
            "; the repair tunnel pushes ["+[...rp.segs.filter((s,i)=>!(i===0&&phpFirst)&&(s.kind==="node"||s.a!==rp.plr)).map((s)=>s.label),rp.e.label].join(" ")+"]. "+
            "show isis ti-lfa tunnel lists that tunnel as the backup of the primary via "+N(rp.primary)+", and show tunnel fib its labels. The mode is fast-reroute ti-lfa mode "+(cut?"link-protection":"node-protection")+" under router isis, address-family ipv4 unicast.")),
        {hop,badge:{text:("TI-LFA via "+N(out)+(onWire.length>labelsOf(v.arriveSt??[]).length?" +"+onWire[0]:"")).slice(0,32),tone:"rewrite"},wire:wire(v.res.st),readTop:rp.e.id});
    };
    const stopStep=(v,hop)=>{
      const s=v.res.stop, at=v.at, e=s.e;
      const text=s.kind==="no-repair"?[N(at)+" has no path to "+N(e.owner),N(at)+"'s next hop for "+N(e.owner)+" ("+e.label+") is "+N(s.primary)+", and no path to "+N(e.owner)+" avoids "+failText+": TI-LFA has no backup, so the packet is dropped (after convergence too). Only another PE for the site (multihoming) would help.",
        sros?ck("show router isis lfa-coverage","No backup toward "+N(e.owner)+": the prefix is unprotected ≈."):junos?ck("show isis backup coverage","No backup toward "+N(e.owner)+": the prefix is unprotected."):dx(ck("show isis fast-reroute "+R(e.owner).loopback+"/32 detail","No backup path: the prefix is unprotected."),ck("show isis ti-lfa path","No backup toward "+N(e.owner)+": the destination is unprotected.")),"no backup path"]:
        s.kind==="adj-down"?["Adjacency SID over a failed link","The top label "+e.label+" is "+N(e.a)+"'s adjacency SID to "+N(e.b)+", and "+failText+" is down. The twin's adjacency SIDs are unprotected, so the packet is dropped until the headend invalidates the policy ("+
            dx("IOS XR also allocates protected adjacency SIDs, which TI-LFA covers; the twin does not model them","protected adjacency SIDs, which TI-LFA covers, are not modelled","protected adjacency SIDs, which TI-LFA covers, are not modelled",
            "protected adjacency SIDs, which TI-LFA covers, are not modelled")+").",
          sros?ck("show router isis adjacency detail","Adjacency SID "+e.label+" toward "+N(e.b)+": the interface is down ≈."):junos?ck(lfib(e.label),e.label+" *[L-ISIS/14] Pop, to "+N(e.b)+": the interface is down."):dx(ck("show mpls forwarding labels "+e.label,"SR Adj toward "+N(e.b)+": the interface is down."),ck("show mpls lfib route "+e.label,"IS-IS SR adjacency segment toward "+N(e.b)+": the interface is down.")),"adj "+e.label+" down"]:
        s.kind==="no-path"?["No path to "+N(e.owner),N(at)+" has no IGP path to "+N(e.owner)+" for label "+e.label+".",sros?ck("show router tunnel-table "+R(e.owner).loopback+"/32","No entry."):junos?ck("show route table inet.3 "+R(e.owner).loopback+"/32","No route."):dx(ck("show route "+R(e.owner).loopback+"/32","% Network not in table."),ck("show ip route "+R(e.owner).loopback+"/32","No route.")),"no path to "+N(e.owner)]:
        ["Forwarding loop","The label stack does not converge on the egress PE: the twin stops here.",sros?ck("show router fp-tunnel-table 1","A loop in the segment list."):junos?ck("show route table mpls.0","A loop in the segment list."):dx(ck("show mpls forwarding","A loop in the segment list."),ck("show mpls lfib route","A loop in the segment list.")),"loop"];
      add(at,"stop","Drop",text[0],text[1],[["Router",N(at)],["Result",text[3]+" → drop"]],text[2],{hop,badge:{text:text[3].slice(0,32),tone:"deny"}});
      return stopRun(text[0]);
    };

    if (head.res.repair) repairStep({...head,arriveSt:headRes.st},false);
    if (head.res.stop) return stopStep(head,false);
    let swaps=0, pops=0;
    for (const v of visits.slice(1)) {
      const {res:r,at,inTop}=v;
      if (r.repair) { repairStep({...v,arriveSt:[inTop]},true); if (r.stop) return stopStep(v,false); continue; }
      if (r.stop) return stopStep(v,true);
      if (!r.out) {
        // The egress PE: the VPN label (and its own node SID first, if a segment list ends with it).
        if (at!==route.pe.id) { add(at,"stop","Drop","VPN label on the wrong PE",N(at)+" receives the VPN label "+route.label+", which only "+route.pe.name+" understands.",[["Result","Wrong PE → drop"]],ck(lfib(route.label),"Not this router's label."),{hop:true,badge:{text:"wrong PE",tone:"deny"}}); return stopRun("VPN label on the wrong PE"); }
        const own=r.acts.filter((a)=>a.op==="pop-own").map((a)=>a.e.label);
        const vpnTtl=r.st[0].ttl;
        add(at,"vpn-label","VPN label","Read VPN label "+route.label,
          route.pe.name+" receives "+(own.length?"its own node SID "+own.join(", ")+" on top, pops it, then ":"")+"VPN label "+route.label+" and looks it up: it is the label it allocated for "+
          (perVrf?"VRF "+route.vrf.name+" (per-VRF mode), so it pops it and does an IP lookup in that VRF.":route.prefix+" in VRF "+route.vrf.name+" (per-prefix mode), so it pops it and forwards straight to the CE.")+" The IP TTL is set from the label TTL.",
          [["VPN label",route.label+" (illustrative)"],["Allocation",perVrf?"Per VRF":"Per prefix"],["Result",perVrf?"VRF "+route.vrf.name+" → IP lookup":route.prefix+" → CE on "+route.site.interface]],
          sros?ck("show router bgp routes vpn-ipv4 "+route.prefix+" hunt",perVrf?"RIB Out: VPRN label "+route.label+" for VPRN "+route.vrf.name+": label-mode vrf (the SR OS default), one label for the whole VPRN: pop it, then an IP lookup in the VPRN ≈.":
            "RIB Out: label "+route.label+" for "+route.prefix+": label-mode next-hop (one label per CE next hop; SR OS's default is label-mode vrf): pop and send straight to the CE on "+route.site.interface+", no IP lookup ≈."):
          junos?ck(lfib(route.label),perVrf?route.label+" *[VPN/0] to table "+route.vrf.name+".inet.0 via an lsi interface, Pop: vrf-table-label gives the routing instance one label, then an IP lookup.":
            route.label+" *[VPN/170] Pop, to the CE via "+route.site.interface+": the default per-next-hop VPN label (one per CE), no IP lookup."):
          dx(ck("show mpls forwarding labels "+route.label,perVrf?"Outgoing Label Aggregate, Per-VRF Aggr[V]: the label selects the VRF, then an IP lookup.":"Outgoing Label Unlabelled, Prefix or ID "+route.prefix+"[V]: the label points straight at the CE."),
            ck(lfib(route.label),perVrf?"BGP VPN label for VRF "+route.vrf.name+" (one label per VRF): pop, then an IP lookup.":"BGP VPN label for "+route.prefix+" in VRF "+route.vrf.name+": pop and forward straight to the CE (the twin's per-prefix mode; EOS allocates one VPN label per VRF by default: show mpls lfib route lists it as B3 … via I, ipv4, vrf "+route.vrf.name+").")),
          {hop:true,badge:{text:route.label+" → "+route.vrf.name,tone:"permit"},wire:{labels:[],ipTtl:vpnTtl}});
        if (perVrf) add(at,"egress-lookup","VRF lookup","Look up "+dstIp+" in VRF "+route.vrf.name,dstIp+" matches "+route.prefix+", learned from the CE on "+route.site.interface+".",
          [["Route",route.prefix],["Next hop","CE on "+route.site.interface]],ck(routeCmd(route.vrf.name,route.vrf),route.prefix+" learned from the CE on "+route.site.interface+"."));
        return finish(at);
      }
      // A transit router: swap, PHP, or pop its own SIDs.
      const onlySwap=r.acts.every((a)=>a.op==="swap"), php=r.acts.at(-1).op==="php", toEgress=r.st[0].kind==="vpn";
      const id=onlySwap?"swap-"+(++swaps):php&&toEgress?"penultimate":"pop-"+(++pops);
      const say=(a)=>a.op==="swap"?"swaps "+a.e.label+" to "+a.e.label+" toward "+N(a.to)+" (the same SID on every router)":
        a.op==="php"?"pops "+a.e.label+" ("+N(a.e.owner)+"'s node SID): "+N(a.to)+" is the next hop and owns it, so it asked for implicit-null (PHP)":
        a.op==="pop-own"?"pops "+a.e.label+", its own node SID: that segment ends here":
        "pops "+a.e.label+", its own adjacency SID to "+N(a.to)+", and sends the packet on that link whatever the IGP prefers";
      const last=r.acts.at(-1);
      const short=last.op==="swap"?"swap "+inTop.label+" (same SID)":last.op==="php"?"pop "+last.e.label+" (PHP)":"pop adj "+last.e.label+" → "+N(last.to);
      add(at,id,onlySwap?"Swap":php?"PHP":"Pop",onlySwap?"Swap "+inTop.label+" (same SID, uniform SRGB)":last.op==="php"?"Pop "+last.e.label+" (PHP)":"Pop adjacency SID "+last.e.label+" → "+N(last.to),
        N(at)+" switches on the top label only: it "+r.acts.map(say).join(", then ")+". The labels below stay untouched; "+(R(at).role==="PE"?"a labelled packet needs no VRF lookup here.":"it holds no VRFs and no policy state.")+
        (toEgress?" Only the VPN label is left for "+route.pe.name+".":"")+" The label TTL is decremented; the IP TTL is not.",
        [["Incoming label",String(inTop.label)],["Outgoing stack",wireText(r.st)],["Next hop",N(r.out)]],
        sros?(inTop.kind==="adj"?ck("show router isis adjacency detail","Adjacency SID "+inTop.label+" of "+N(at)+"'s link to "+N(inTop.b)+", a dynamic label (illustrative ≈; in practice configure a static adjacency SID (ipv4-adjacency-sid label … from the reserved label block) ≈): pop it and send the packet on that link."):
          ck("show router isis prefix-sids",inTop.owner===at?"Prefix SID "+inTop.label+" is "+N(at)+"'s own ipv4-node-sid (index "+R(at).sidIndex+" on its system interface): popped here, then the next label is switched.":
            "Prefix SID "+inTop.label+" = the SRGB start (mpls-labels sr-labels start "+cfg.srgb.base+") + ipv4-node-sid index "+R(inTop.owner).sidIndex+" of "+N(inTop.owner)+": "+(last.op==="php"&&r.acts.length===1?"pop (PHP: "+N(r.out)+" asked for implicit-null ≈)":"swap to "+inTop.label)+", next hop "+N(r.out)+".",inTop.kind==="adj")):
        junos?ck(lfib(inTop.label),inTop.kind==="adj"?inTop.label+" *[L-ISIS/14] Pop, to "+N(inTop.b)+": "+N(at)+"'s own adjacency SID, a dynamic label from the Junos pool (299776 and up ≈; the twin's value is illustrative): pop and send on that link.":
          inTop.owner===at?inTop.label+": its own node SID, popped; then the next label is switched (its (S=0) entry).":
          inTop.label+" *[L-ISIS/14] to "+N(r.out)+", "+(last.op==="php"&&r.acts.length===1?"Pop":"Swap "+inTop.label)+" (node SID index "+R(inTop.owner).sidIndex+"); the entry used is "+inTop.label+"(S=0), because more labels follow.",inTop.kind==="adj"):
        dx(ck("show mpls forwarding labels "+inTop.label,inTop.kind==="adj"?"Local Label "+inTop.label+", Outgoing Label Pop, Prefix or ID SR Adj (toward "+N(inTop.b)+"): the adjacency SID values are illustrative.":
          inTop.owner===at?"Local Label "+inTop.label+": its own prefix-SID, popped, then the next label is switched.":
          "Local Label "+inTop.label+", Outgoing Label "+(last.op==="php"&&r.acts.length===1?"Pop":inTop.label)+", Prefix or ID SR Pfx (idx "+R(inTop.owner).sidIndex+"), next hop "+N(r.out)+".",inTop.kind==="adj"),
          ck(lfib(inTop.label),inTop.kind==="adj"?"IS-IS SR adjacency segment "+inTop.label+" toward "+N(inTop.b)+": pop and send on that link (EOS allocates adjacency SIDs dynamically, 100000 and up, or from the SRLB ≈; the twin's values are illustrative).":
            inTop.owner===at?"In label "+inTop.label+": its own node segment, popped, then the next label is switched.":
            "IS-IS SR node segment (index "+R(inTop.owner).sidIndex+"): in label "+inTop.label+", "+(last.op==="php"&&r.acts.length===1?"pop":"swap to "+inTop.label)+", next hop "+N(r.out)+".")),
        {hop:true,badge:{text:short.slice(0,32),tone:"rewrite"},wire:wire(r.st),readTop:onlySwap?inTop.id:undefined});
    }
    return stopRun("The walk did not reach "+route.pe.name);
  }

  // ---- Use cases ----
  const a1a2={source:"ha1",destination:"ha2"};
  const packs=[
    {id:"te-steer",group:"SR-TE",title:"SR policy: steering by color",
      summary:"B2-voice's site carries color 100. PE1 has SR policy AVOID-P1 (color 100, endpoint PE2: PE1's adjacency to P2, then PE2's node SID), so automated steering sends the voice route over the PE1–P2 link and never through P1. B2, in the same VRF on the same PE but without a color, follows the IGP shortest path through P1.",
      presets:[{id:"voice",label:"B1 → B2-voice (color 100)",flow:{source:"hb1",destination:"hb2v"},needs:"policy"},
        {id:"plain",label:"B1 → B2 (no color: IGP)",flow:{source:"hb1",destination:"hb2"}}],
      verify:["show segment-routing traffic-eng policy color {policies.avoid-p1.color} endpoint ipv4 {routers.pe2.loopback}  ({routers.pe1.name}: {policies.avoid-p1.name} up, its explicit segment list)",
        "show bgp vpnv4 unicast vrf {vrfs.b-pe1.name} {sites.b2v.prefix} detail  ({routers.pe1.name}: Extended community Color:{sites.b2v.color}, next hop resolved via the SR policy)",
        "show cef vrf {vrfs.b-pe1.name} {hosts.hb2v.ip}  ({routers.pe1.name}: via local-label = the policy's binding SID (≈), labels imposed: the VPN label)",
        "show segment-routing traffic-eng forwarding policy color {policies.avoid-p1.color}  ({routers.pe1.name}: {routers.pe2.name}'s SID out of the interface to {routers.p2.name})",
        "show cef vrf {vrfs.b-pe1.name} {hosts.hb2.ip}  ({routers.pe1.name}: the route without a color still goes via {routers.p1.name})"]},
    {id:"te-adj",group:"SR-TE",title:"An adjacency SID reaches a PE without a prefix-SID",
      summary:"PE3 has no prefix-SID, so plain SR has no label to it. Site A3 carries color 200, and policy TO-PE3 is P3's node SID, then P3's adjacency SID to PE3: PE1 pushes three labels, P2 pops P3's node SID (PHP), P3 pops its adjacency SID and sends on its link to PE3. The stack shrinks hop by hop.",
      presets:[{id:"a1-a3",label:"A1 → A3 (color 200)",flow:{source:"ha1",destination:"ha3"},needs:"policy"}],
      verify:["show segment-routing traffic-eng policy color {policies.pe3-adj.color} endpoint ipv4 {routers.pe3.loopback}  ({routers.pe1.name}: {routers.p3.name}'s node SID, then an adjacency SID)",
        "show isis adjacency detail  ({routers.p3.name}: with TI-LFA enabled the link to {routers.pe3.name} has two adjacency SIDs, protected and unprotected (non-FRR); the policy here uses the unprotected one; values ≈)",
        "show mpls forwarding labels  ({routers.p3.name}: SR Adj, Outgoing Label Pop toward {routers.pe3.name})"]},
    {id:"tilfa-link",group:"TI-LFA",title:"TI-LFA link protection",
      summary:"The P1–P2 link fails. Before IS-IS converges, P1 (the point of local repair) sends A1 → A2 traffic on its pre-computed backup, its post-convergence path P1 → PE1 → P2 → PE2: PE1's node SID (popped at once by P1, PE1 is its neighbour) and PE1's adjacency SID to P2, on top of 16004. The adjacency is needed because PE1 still forwards on its pre-failure table, in which P2 is reached through P1.",
      presets:[{id:"link",label:"A1 → A2, P1–P2 down",flow:{...a1a2,unavailableSpine:"link:p1-p2"}}],
      verify:["show isis fast-reroute {routers.pe2.loopback}/32 detail  ({routers.p1.name}: Backup path TI-LFA (link) via {routers.pe1.name}, with the adjacency SID {routers.pe1.name}→{routers.p2.name})",
        "show running-config router isis  ({routers.p1.name}: fast-reroute per-prefix and fast-reroute per-prefix ti-lfa under the core interfaces)",
        "show isis adjacency detail  ({routers.pe1.name}: toward {routers.p2.name} both a protected and an unprotected (non-FRR) adjacency SID once TI-LFA is enabled; the repair list uses the unprotected one; values ≈)",
        "show cef {routers.pe2.loopback}/32 detail  ({routers.p1.name}: the primary via {routers.p2.name} and the backup (B) via {routers.pe1.name})"]},
    {id:"tilfa-node",group:"TI-LFA",title:"TI-LFA node protection",
      summary:"P1 fails. PE1 is now the point of local repair: its post-convergence path to PE2 is PE1 → P2 → PE2. P2 is a directly connected neighbour whose own shortest path to PE2 avoids P1 (a node-protecting LFA), so the repair list is empty: 16004 leaves on the PE1–P2 link and P2 pops it.",
      presets:[{id:"node",label:"A1 → A2, P1 down",flow:{...a1a2,unavailableSpine:"p1"}}],
      verify:["show isis fast-reroute {routers.pe2.loopback}/32 detail  ({routers.pe1.name}: Backup path TI-LFA (node) via {routers.p2.name}, no P or Q node; ≈, the release may print it as LFA)",
        "show running-config router isis  ({routers.pe1.name}: fast-reroute per-prefix ti-lfa and fast-reroute per-prefix tiebreaker node-protecting index 100)",
        "show cef {routers.pe2.loopback}/32 detail  ({routers.pe1.name}: primary via {routers.p1.name}, backup (B) via {routers.p2.name})"]},
    {id:"tilfa-converged",group:"TI-LFA",title:"After IGP convergence",
      summary:"Some hundreds of milliseconds later IS-IS has converged: every router has run SPF without the failure. PE1's own shortest path to PE2 is now PE1 → P2 → PE2, so the packet carries only 16004 and the VPN label: no repair labels, and P1 is no longer on the path.",
      presets:[{id:"link-conv",label:"A1 → A2, P1–P2 down, converged",flow:{...a1a2,unavailableSpine:"link:p1-p2",converged:true}},
        {id:"node-conv",label:"A1 → A2, P1 down, converged",flow:{...a1a2,unavailableSpine:"p1",converged:true}}],
      verify:["show isis route {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name}, the new metric)",
        "show mpls forwarding prefix {routers.pe2.loopback}/32  ({routers.pe1.name}: the same SR label, toward {routers.p2.name})"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",converged:false,...preset.flow});
  const siteOf=(cfg,hostId)=>{const h=find(cfg,"hosts",hostId);return h&&find(cfg,"sites",h.site);};
  const peOf=(cfg,site)=>site&&find(cfg,"vrfs",site.vrf)?.pe;
  // The policy a steering preset needs: headend = the source's PE, endpoint = the destination's PE, the destination site's color.
  const policyFor=(preset,cfg)=>{
    const s=siteOf(cfg,preset.flow.source), d=siteOf(cfg,preset.flow.destination);
    return d?.color===undefined?null:(cfg.policies??[]).find((p)=>p.headend===peOf(cfg,s)&&p.endpoint===peOf(cfg,d)&&p.color===d.color)??null;
  };
  const available=(preset,cfg)=>{
    const {source,destination,unavailableSpine:u}=preset.flow;
    if (source===destination||!find(cfg,"hosts",source)||!find(cfg,"hosts",destination)) return false;
    if (u&&!(u.startsWith("link:")?linkOf(cfg,u.slice(5)):cfg.routers.some(({id})=>id===u))) return false;
    return preset.needs!=="policy"||Boolean(policyFor(preset,cfg));
  };
  function entitiesFor(pack,cfg) {
    const ids={hosts:new Set(),sites:new Set(),vrfs:new Set(),policies:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg))) {
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const host=find(cfg,"hosts",id), site=siteOf(cfg,id);
        if (host) ids.hosts.add(host.id);
        if (site) { ids.sites.add(site.id); ids.vrfs.add(site.vrf); }
      }
      const p=policyFor(preset,cfg);
      if (p) ids.policies.add(p.id);
    }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.routers.map(({id})=>({type:"routers",id}))];
  }
  const schema={
    sites:[{key:"prefix",label:"Site prefix (from the CE)",type:"text"},{key:"interface",label:"PE interface",type:"text"},{key:"color",label:"Color (BGP extended community)",type:"int",optional:true}],
    policies:[{key:"name",label:"Policy name",type:"text"},{key:"color",label:"Color",type:"int"}]};

  const flavor={id:"te",label:"SR-TE + TI-LFA",title:"MPLS SR-TE and TI-LFA",
    tagline:"Follow a VPN packet that leaves the IGP shortest path: a color steers it into an SR policy, and when a link or router fails the router next to it pushes a TI-LFA repair list in about 50 ms, long before the IGP converges.",
    trace,validate,packs,schema,typeLabels:{policies:"SR policy"},available,resolveFlow,entitiesFor,
    options:[{key:"converged",label:"After IGP convergence",default:false,
      title:"Off: the repair phase (the first tens of milliseconds, every router still on its pre-failure table, the PLR on its TI-LFA backup). On: every router has run SPF without the failure"}],
    failable:{label:"Failed router or link",choices:(cfg)=>[...cfg.routers.map(({id,name,role})=>[id,name+" ("+role+")"]),
      ...cfg.links.map(({a,b})=>["link:"+a+"-"+b,"Link "+(cfg.routers.find((r)=>r.id===a)?.name??a)+"–"+(cfg.routers.find((r)=>r.id===b)?.name??b)])]},
    flowFacts:(run)=>[["VRF",run.vrfName+" on "+run.srcPeName+" · RD "+run.rd],["Steering",run.steering],["Failure",run.failure],["Phase",run.phase],["Destination",run.host]],
    notes:["SR-TE + TI-LFA models an IOS XR provider core with SR-MPLS (uniform SRGB) and MP-BGP VPNv4, as in L3VPN + SR. "+
      "SR policies are identified by headend, color and endpoint and hold one explicit segment list: node SIDs (SRGB base + prefix-SID index, exact) and adjacency SIDs (local to the router that owns the link; dynamic, so the values are illustrative, ≈). "+
      "Automated steering: a VPNv4 route whose site carries a color (the BGP color extended community the egress PE attaches) and whose next hop is the endpoint of a policy with that color on the ingress PE is resolved through the policy; any other route uses the IGP shortest path. "+
      "Each router acts on the top label alone: its own node SID is popped, its own adjacency SID is popped and the packet leaves on that link, another node SID is swapped to the same value toward the IGP next hop or popped when that next hop owns it (PHP). A headend never pushes its own adjacency SID: it picks the interface. No signalling, no per-policy state in the core.",
      "TI-LFA: when a link or router fails, the router whose next hop is the failed element (the point of local repair, PLR) switches to a pre-computed backup within about 50 ms, before the IGP converges. The backup follows the PLR's post-convergence path (SPF without the failure). "+
      "The repair list encodes it with the fewest segments that the other routers' pre-failure tables forward correctly: from each point, the node SID of the farthest node whose pre-failure shortest path (from every router on the way) is that stretch of the path, else the adjacency SID of the next link. The PLR pushes it on top of the original label (with a uniform SRGB the label the repair endpoint expects is the same). "+
      "The option After IGP convergence replaces every router's table with the post-failure SPF: no repair labels, and a policy that needs the failed element is invalid, so its routes fall back to the IGP path.",
      "Simplifications: one failure at a time; IS-IS metrics only, equal-cost ties broken by the first path found (a real router load-shares); TI-LFA is link-protecting for a failed link and node-protecting for a failed router (both enabled everywhere); the destination PE itself cannot be protected (that needs BGP PIC edge and a second PE). "+
      "Adjacency SIDs are unprotected in the twin: a policy whose adjacency crosses the failure drops until the headend reacts. Dynamic policies (on-demand next hop, PCE-computed paths), several candidate paths and their preferences, binding SIDs as labels, and explicit-null are not modelled. TC is shown as 0, the TTL follows the uniform model.",
      "Not modelled: Flex-Algo, SRv6, PCE/PCEP, microloop avoidance, SRLG and other TI-LFA tiebreakers, bandwidth and affinity constraints, BFD timers, BGP PIC, LDP and SR/LDP interworking, multicast. "+
      "Commands follow IOS XR (show segment-routing traffic-eng policy, show isis fast-reroute … detail, show cef, show mpls forwarding labels); output differs between releases."],
    // Arista EOS: the same walks and presets; EOS notes and verify commands.
    eos:{
      notes:["In Arista EOS mode SR-TE + TI-LFA shows the same provider core (SR-MPLS with a uniform SRGB, MP-BGP VPN-IPv4) with EOS words and commands. "+
        "SR policies live under router traffic-engineering, segment-routing: a policy is identified by endpoint and color (on its headend) and holds one explicit candidate path, a segment list given as a label stack: node SIDs (SRGB base + node-segment index, exact) and adjacency SIDs (local to the router that owns the link; EOS allocates them dynamically, 100000 and up, or from the SRLB ≈, so the twin's values are illustrative). Binding SIDs come from the SRLB (965536 and up by default); the twin's are illustrative. "+
        "Automated steering: a VPN-IPv4 route whose site carries a color (the BGP color extended community the egress PE attaches with a route map) and whose next hop is the endpoint of a policy with that color on the ingress PE resolves through the policy; any other route uses the IS-IS SR tunnel along the shortest path. "+
        "Each router acts on the top label alone: its own node SID is popped, its own adjacency SID is popped and the packet leaves on that link, another node SID is swapped to the same value toward the IGP next hop or popped when that next hop owns it (PHP). A headend never pushes its own adjacency SID: it picks the interface. No signalling, no per-policy state in the core.",
        "TI-LFA (fast-reroute ti-lfa mode link-protection or node-protection under router isis, address-family ipv4 unicast): when a link or router fails, the router whose next hop is the failed element (the point of local repair, PLR) switches to a pre-computed backup within about 50 ms, before the IGP converges. The backup follows the PLR's post-convergence path (SPF without the failure). "+
        "The repair list encodes it with the fewest segments that the other routers' pre-failure tables forward correctly: from each point, the node SID of the farthest node whose pre-failure shortest path (from every router on the way) is that stretch of the path, else the adjacency SID of the next link. The PLR pushes it on top of the original label (with a uniform SRGB the label the repair endpoint expects is the same). "+
        "show isis ti-lfa path shows the computed backup paths, show isis ti-lfa tunnel the repair tunnels, and show tunnel fib the labels they push. The option After IGP convergence replaces every router's table with the post-failure SPF: no repair labels, and a policy that needs the failed element is invalid, so its routes fall back to the IGP path.",
        "Simplifications: one failure at a time; IS-IS metrics only, equal-cost ties broken by the first path found (a real router load-shares); TI-LFA is link-protecting for a failed link and node-protecting for a failed router (both enabled everywhere); the destination PE itself cannot be protected (that needs BGP PIC edge and a second PE). "+
          "Adjacency SIDs are unprotected in the twin: a policy whose adjacency crosses the failure drops until the headend reacts. Dynamic policies (on-demand next hop, PCE-computed paths), several candidate paths and their preferences, binding SIDs as labels, and explicit-null are not modelled. TC is shown as 0, the TTL follows the uniform model. Interface names follow EOS (Ethernet1).",
        "Not modelled: Flex-Algo, SRv6, PCE/PCEP, microloop avoidance, SRLG and other TI-LFA constraints, bandwidth and affinity constraints, BFD timers, BGP PIC, LDP and SR/LDP interworking, multicast. "+
          "Commands follow EOS (show traffic-engineering segment-routing policy, show isis ti-lfa path, show isis segment-routing tunnel, show mpls lfib route, show ip route vrf); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        "te-steer":{verify:["show traffic-engineering segment-routing policy endpoint {routers.pe2.loopback} color {policies.avoid-p1.color}  ({routers.pe1.name}: {policies.avoid-p1.name} active, its explicit segment list)",
          "show bgp vpn-ipv4 {sites.b2v.prefix} detail  ({routers.pe1.name}: Extended Community Color:CO(00):{sites.b2v.color})",
          "show ip route vrf {vrfs.b-pe1.name} {hosts.hb2v.ip}  ({routers.pe1.name}: via the SR policy to {routers.pe2.loopback}, color {sites.b2v.color}; VPN label imposed)",
          "show tunnel fib  ({routers.pe1.name}: the policy's label stack: {routers.pe2.name}'s SID out of the interface to {routers.p2.name})",
          "show ip route vrf {vrfs.b-pe1.name} {hosts.hb2.ip}  ({routers.pe1.name}: the route without a color still goes via {routers.p1.name})"]},
        "te-adj":{verify:["show traffic-engineering segment-routing policy endpoint {routers.pe3.loopback} color {policies.pe3-adj.color}  ({routers.pe1.name}: {routers.p3.name}'s node SID, then an adjacency SID)",
          "show isis segment-routing adjacency-segments  ({routers.p3.name}: the adjacency SID of the link to {routers.pe3.name}; EOS allocates it dynamically, 100000 and up, or from the SRLB ≈)",
          "show mpls lfib route  ({routers.p3.name}: the adjacency segment: pop toward {routers.pe3.name})"]},
        "tilfa-link":{verify:["show isis ti-lfa path  ({routers.p1.name}: the backup toward {routers.pe2.name} via {routers.pe1.name}, with the adjacency SID {routers.pe1.name}→{routers.p2.name})",
          "show running-config section router isis  ({routers.p1.name}: fast-reroute ti-lfa mode link-protection under address-family ipv4 unicast)",
          "show isis segment-routing adjacency-segments  ({routers.pe1.name}: the adjacency SID toward {routers.p2.name} used by the repair list; EOS allocates it dynamically, 100000 and up, or from the SRLB ≈)",
          "show isis ti-lfa tunnel  ({routers.p1.name}: the repair tunnel, the backup of the primary via {routers.p2.name})"]},
        "tilfa-node":{verify:["show isis ti-lfa path  ({routers.pe1.name}: the backup toward {routers.pe2.name} via {routers.p2.name}, no extra segment)",
          "show running-config section router isis  ({routers.pe1.name}: fast-reroute ti-lfa mode node-protection under address-family ipv4 unicast)",
          "show tunnel fib  ({routers.pe1.name}: the IS-IS SR tunnel to {routers.pe2.loopback}/32, primary via {routers.p1.name}, backup via {routers.p2.name})"]},
        "tilfa-converged":{verify:["show ip route {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name}, the new metric)",
          "show isis segment-routing tunnel  ({routers.pe1.name}: the same SR label to {routers.pe2.loopback}/32, toward {routers.p2.name})"]}}},
    // Juniper Junos: the same walks and presets; Junos notes and verify commands.
    junos:{
      notes:["In Juniper Junos mode SR-TE + TI-LFA shows the same provider core (SR-MPLS with a uniform SRGB, MP-BGP family inet-vpn) with Junos words and commands. "+
        "An SR policy is a static SR-TE LSP: source-packet-routing source-routing-path NAME to <endpoint> color <color> primary <segment list>, the list under source-packet-routing segment-list as hops of labels: node SIDs (SRGB start-label + index, exact) and adjacency SIDs (local to the router that owns the link and dynamic, from the label pool, so the twin's values are illustrative ≈). "+
        "show spring-traffic-engineering lsp detail lists it. A binding SID, if configured, comes from the static label range (≈); the twin's are illustrative. Junos validates a static segment list by its first hop; the twin invalidates a policy whose later segment needs a failed element after convergence, like a headend that verifies the whole path (BFD on the LSP or a computed path ≈). "+
        "Automated steering: a VPN route whose site carries a color (the color:0:N extended community the egress PE adds with an export policy) and whose protocol next hop is the endpoint of a colored LSP on the ingress PE resolves over that LSP: the LSP installs <endpoint>-<color><c>/64 in inetcolor.0, and colored VPN routes resolve there first (routing-options resolution rib bgp.l3vpn.0 resolution-ribs [inetcolor.0 inet.3]; transport classes on newer releases ≈). Any other route resolves in inet.3 over the IGP shortest path. "+
        "Each router acts on the top label alone: its own node SID is popped, its own adjacency SID is popped and the packet leaves on that link, another node SID is swapped to the same value toward the IGP next hop or popped when that next hop owns it (PHP). A headend never pushes its own adjacency SID: it picks the interface. No signalling, no per-LSP state in the core.",
        "TI-LFA: post-convergence-lfa (with node-protection for node protection) under protocols isis interface on the core interfaces, and backup-spf-options use-post-convergence-lfa for the level. When a link or router fails, the router whose next hop is the failed element (the point of local repair, PLR) switches to a pre-computed backup within about 50 ms, before the IGP converges. The backup follows the PLR's post-convergence path (SPF without the failure). "+
        "The backup next hops (weight 0xf000 ≈) sit beside the primary in inet.3 and mpls.0, and reach the forwarding plane only with an export policy of load-balance per-packet under routing-options forwarding-table: without it the PFE holds the primary alone and there is no fast repair. "+
        "The repair list encodes the post-convergence path with the fewest segments that the other routers' pre-failure tables forward correctly: from each point, the node SID of the farthest node whose pre-failure shortest path (from every router on the way) is that stretch of the path, else the adjacency SID of the next link. The PLR pushes it on top of the original label (with a uniform SRGB the label the repair endpoint expects is the same). "+
        "show isis backup spf results, show isis backup coverage and show route <prefix> extensive (the backup next hop with its label stack, weight 0xf000 ≈) show the backups. The option After IGP convergence replaces every router's table with the post-failure SPF: no repair labels, and a policy that needs the failed element is invalid, so its routes fall back to inet.3.",
        "Simplifications: one failure at a time; IS-IS metrics only, equal-cost ties broken by the first path found (a real router load-shares with the per-packet load-balance export); TI-LFA is link-protecting for a failed link and node-protecting for a failed router (both enabled everywhere); the destination PE itself cannot be protected (that needs BGP PIC edge and a second PE). "+
          "Adjacency SIDs are unprotected in the twin: a policy whose adjacency crosses the failure drops until the headend reacts. Dynamic LSPs (on-demand, PCE-computed paths), several segment lists and their weights, binding SIDs as labels, and explicit-null are not modelled. TC is shown as 0, the TTL follows the uniform model. Interface names follow Junos (ge-0/0/1.0); the lab's core links have none.",
        "Not modelled: Flex-Algo, SRv6, PCE/PCEP, microloop avoidance, SRLG and other TI-LFA constraints, bandwidth and affinity constraints, BFD timers, BGP PIC, LDP and SR/LDP interworking, multicast. "+
          "Commands follow Junos operational mode (show spring-traffic-engineering lsp, show route table inetcolor.0, show isis backup coverage, show isis backup spf results, show route … extensive, show route table mpls.0, show route forwarding-table vpn); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        "te-steer":{verify:["show spring-traffic-engineering lsp name {policies.avoid-p1.name} detail  ({routers.pe1.name}: Up, To {routers.pe2.loopback}-{policies.avoid-p1.color}<c>, its explicit segment list)",
          "show route table bgp.l3vpn.0 {vrfs.b-pe2.rd}:{sites.b2v.prefix} detail  ({routers.pe1.name}: Communities: color:0:{sites.b2v.color} and the target)",
          "show route table inetcolor.0  ({routers.pe1.name}: {routers.pe2.loopback}-{policies.avoid-p1.color}<c>/64, the SR-TE LSP the colored route resolves over ≈)",
          "show route forwarding-table vpn {vrfs.b-pe1.name} destination {hosts.hb2v.ip} extensive  ({routers.pe1.name}: the VPN label, then {routers.pe2.name}'s SID out of the interface to {routers.p2.name})",
          "show route table {vrfs.b-pe1.name}.inet.0 {hosts.hb2.ip} detail  ({routers.pe1.name}: the route without a color resolves in inet.3, via {routers.p1.name})"]},
        "te-adj":{verify:["show spring-traffic-engineering lsp name {policies.pe3-adj.name} detail  ({routers.pe1.name}: {routers.p3.name}'s node SID, then an adjacency SID)",
          "show isis adjacency extensive  ({routers.p3.name}: the adjacency SID of the link to {routers.pe3.name}, a dynamic label; with TI-LFA on, a protected and an unprotected one ≈)",
          "show route table mpls.0  ({routers.p3.name}: the adjacency SID: Pop, to {routers.pe3.name})"]},
        "tilfa-link":{verify:["show isis backup spf results  ({routers.p1.name}: the post-convergence path toward {routers.pe2.name} via {routers.pe1.name}, with the adjacency SID {routers.pe1.name}→{routers.p2.name})",
          "show configuration protocols isis  ({routers.p1.name}: post-convergence-lfa under the core interfaces, backup-spf-options use-post-convergence-lfa)",
          "show configuration routing-options forwarding-table  ({routers.p1.name}: export of a load-balance per-packet policy, so the backup next hops reach the PFE)",
          "show route {routers.pe2.loopback} extensive  ({routers.p1.name}: the primary via {routers.p2.name}, the backup (weight 0xf000) via {routers.pe1.name} with its label stack ≈)"]},
        "tilfa-node":{verify:["show isis backup coverage  ({routers.pe1.name}: the share of nodes and prefixes with a backup)",
          "show configuration protocols isis  ({routers.pe1.name}: post-convergence-lfa node-protection under the core interfaces)",
          "show route table inet.3 {routers.pe2.loopback}/32 extensive  ({routers.pe1.name}: primary via {routers.p1.name}, backup (weight 0xf000) via {routers.p2.name} ≈)"]},
        "tilfa-converged":{verify:["show isis route {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name}, the new metric)",
          "show route table inet.3 {routers.pe2.loopback}/32  ({routers.pe1.name}: the same SR label, to {routers.p2.name})",
          "show isis backup coverage  ({routers.pe1.name}: TI-LFA computes new backups for the new topology)"]}}},
    // Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): the same walks and presets; SR OS notes and verify commands.
    sros:{
      notes:["In Nokia SR OS mode SR-TE + TI-LFA shows the same provider core (SR-MPLS over IS-IS with a uniform SRGB, MP-BGP VPN-IPv4 between VPRNs) with SR OS words and commands. "+
        "An SR policy is a static SR policy: segment-routing sr-policies static-policy \"NAME\" color <color> endpoint <address>, with segment-list 1 and its segments as mpls-label values: node SIDs (the SRGB start + the ipv4-node-sid index of a router's system interface, exact) and adjacency SIDs (local to the router that owns the link and dynamic, so the twin's values are illustrative ≈). "+
        "A static policy enters the tunnel table with owner sr-policy. A binding SID, if configured, comes from a reserved label block inside the dynamic range (5xxxxx ≈); the twin's are illustrative. The other way to build the same path is an SR-TE LSP (mpls lsp \"NAME\" type p2p-sr-te with an explicit path), steered by admin tags in the VPRN's auto-bind-tunnel (≈); the twin walks the static policy. "+
        "Automated steering: a VPN-IPv4 route whose site carries a color (the color extended community the egress PE adds with a vrf-export policy, color:00:N ≈) and whose next hop is the endpoint of a policy with that color on the ingress PE resolves to that policy, because the VPRN's auto-bind-tunnel resolution-filter includes sr-policy true ≈. Any other route resolves to the sr-isis tunnel along the shortest path (resolution-filter sr-isis true): a VPRN never resolves a VPN-IPv4 next hop in the route table. "+
        "Each router acts on the top label alone: its own node SID is popped, its own adjacency SID is popped and the packet leaves on that link, another node SID is swapped to the same value toward the IGP next hop or popped when that next hop owns it (PHP). A headend never pushes its own adjacency SID: it picks the interface. No signalling, no per-policy state in the core.",
        "TI-LFA: isis 0 loopfree-alternate ti-lfa (with node-protect for node protection, and max-sr-frr-labels capping the repair labels ≈). When a link or router fails, the router whose next hop is the failed element (the point of local repair, PLR) switches to a pre-computed backup within about 50 ms, before the IGP converges. The backup follows the PLR's path after convergence (SPF without the failure). "+
        "The backup NHLFE sits beside the primary in the forwarding plane with no extra export policy: show router fp-tunnel-table 1 lists both, with the repair label stack (≈), and show router isis lfa-coverage the share of protected nodes and prefixes (≈). "+
        "The repair list encodes the backup path with the fewest segments that the other routers' pre-failure tables forward correctly: from each point, the node SID of the farthest node whose pre-failure shortest path (from every router on the way) is that stretch of the path, else the adjacency SID of the next link. The PLR pushes it on top of the original label (with a uniform SRGB the label the repair endpoint expects is the same). "+
        "The option After IGP convergence replaces every router's table with the post-failure SPF: no repair labels, and a policy that needs the failed element is invalid, so its routes fall back to the sr-isis tunnel.",
        "Simplifications: one failure at a time; IS-IS metrics only, equal-cost ties broken by the first path found (a real router load-shares); TI-LFA is link-protecting for a failed link and node-protecting for a failed router (both enabled everywhere); the destination PE itself cannot be protected (that needs BGP PIC edge and a second PE). "+
          "Adjacency SIDs are unprotected in the twin: a policy whose adjacency crosses the failure drops until the headend reacts. Dynamic policies (on-demand next hop, PCE-computed paths), several segment lists and their weights, binding SIDs as labels, and explicit-null are not modelled. TC is shown as 0, the TTL follows the uniform model. Ports follow SR OS connector names (1/1/c1/1, SAP 1/1/c4/1:100); the lab's core links have none.",
        "Not modelled: Flex-Algo, SRv6, PCE/PCEP, microloop avoidance, SRLG and other TI-LFA constraints, bandwidth and affinity constraints, BFD timers, BGP PIC, LDP and SR/LDP interworking, multicast. "+
          "Commands follow SR OS (show router segment-routing sr-policies, show router tunnel-table, show router fp-tunnel-table, show router isis prefix-sids, show router isis lfa-coverage, show router bgp routes vpn-ipv4, show service id … base); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        "te-steer":{verify:["show router segment-routing sr-policies static color {policies.avoid-p1.color} end-point {routers.pe2.loopback}  ({routers.pe1.name}: {policies.avoid-p1.name} active, its segment list ≈)",
          "show router bgp routes vpn-ipv4 {sites.b2v.prefix} hunt  ({routers.pe1.name}: Community color:00:{sites.b2v.color} and the target ≈)",
          "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: an sr-policy entry for color {policies.avoid-p1.color} beside the isis (sr-isis) one ≈)",
          "show router fp-tunnel-table 1 {routers.pe2.loopback}/32  ({routers.pe1.name}: {routers.pe2.name}'s SID out of the link to {routers.p2.name} ≈)",
          "show router bgp routes vpn-ipv4 {sites.b2.prefix} hunt  ({routers.pe1.name}: the route without a color still resolves to the sr-isis tunnel via {routers.p1.name} ≈)"]},
        "te-adj":{verify:["show router segment-routing sr-policies static color {policies.pe3-adj.color} end-point {routers.pe3.loopback}  ({routers.pe1.name}: {routers.p3.name}'s node SID, then an adjacency SID ≈)",
          "show router isis adjacency detail  ({routers.p3.name}: the adjacency SID of the link to {routers.pe3.name}, a dynamic label ≈)",
          "show router isis prefix-sids  ({routers.pe3.name} has no ipv4-node-sid on its system interface: no entry for {routers.pe3.loopback})"]},
        "tilfa-link":{verify:["show router fp-tunnel-table 1 {routers.pe2.loopback}/32  ({routers.p1.name}: the primary NHLFE via {routers.p2.name}, the backup via {routers.pe1.name} with the repair stack ≈)",
          "show router isis lfa-coverage  ({routers.p1.name}: the share of protected nodes and prefixes ≈)",
          "show router isis adjacency detail  ({routers.pe1.name}: the adjacency SID toward {routers.p2.name} used by the repair list, a dynamic label ≈)"]},
        "tilfa-node":{verify:["show router fp-tunnel-table 1 {routers.pe2.loopback}/32  ({routers.pe1.name}: primary via {routers.p1.name}, backup via {routers.p2.name}, no extra label ≈)",
          "show router isis lfa-coverage  ({routers.pe1.name}: node protection, from loopfree-alternate ti-lfa node-protect ≈)"]},
        "tilfa-converged":{verify:["show router isis routes {routers.pe2.loopback}/32  ({routers.pe1.name}: via {routers.p2.name}, the new metric ≈)",
          "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: the same SR label, toward {routers.p2.name})",
          "show router isis lfa-coverage  ({routers.pe1.name}: TI-LFA computes new backups for the new topology ≈)"]}}},
    links:[["RFC 9256: Segment Routing Policy Architecture","https://www.rfc-editor.org/rfc/rfc9256"],
      ["RFC 9855: Topology Independent Fast Reroute using Segment Routing","https://www.rfc-editor.org/rfc/rfc9855"],
      ["RFC 8660: Segment Routing with the MPLS data plane","https://www.rfc-editor.org/rfc/rfc8660"],
      ["RFC 4364: BGP/MPLS IP Virtual Private Networks","https://www.rfc-editor.org/rfc/rfc4364"]],
  };
  Flavors.add(flavor);
  return flavor;
})();

if (typeof module!=="undefined") module.exports=MplsTe;
