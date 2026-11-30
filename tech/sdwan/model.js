"use strict";
// Cisco SD-WAN forwarding model (Catalyst SD-WAN, IOS XE WAN Edges). trace() is a pure function returning a
// Packet Walk run.
//
// What it models:
// - Service-side ingress: the LAN interface puts the packet in a service VPN (a VRF on IOS XE).
// - The VPN route lookup by destination IP: connected for a local LAN, otherwise an OMP route whose next hops
//   are the remote edge's TLOCs (system IP, color, encapsulation). Different VPNs are separate tables.
// - One centralized data policy, applied from-service to a site list and a VPN list, first match wins.
// - Tunnel choice: a BFD session forms between two TLOCs of the same color, or of different colors when
//   neither is restrict. The highest remote TLOC preference wins; equal preference load-shares (ECMP).
// - IPsec (ESP) between the TLOC addresses across the transport, decryption on the remote edge, where the
//   VPN label selects the VPN, and a connected-route lookup toward the host.
// vSmart (the controller) is drawn with control links only: it never forwards data.
// Simplifications are listed in the pack's Model scope notes.
const SdwanLab = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const standby = ["Decap","VPN lookup","Deliver"];
  const colorOf=(cfg,transportId)=>cfg.transports.find((t)=>t.id===transportId);

  // Longest-prefix match over the lans of one VPN: the edge's view of that VPN's routing table. Lans on an edge
  // that is down are gone: its OMP routes are withdrawn.
  function routeLookup(cfg,index,edgeId,vpnId,ip,down) {
    const n=ipNumber(ip);
    let best=null;
    for (const lan of index.lansOf.get(vpnId)??[]) {
      if (lan.edge===down&&lan.edge!==edgeId) continue;
      const p=parsePrefix(lan.prefix);
      if (inPrefix(p,n)&&(!best||p.length>best.p.length)) best={lan,p};
    }
    return best&&{lan:best.lan,local:best.lan.edge===edgeId};
  }

  // The centralized data policy, from-service on edgeId for traffic in vpnId. First matching sequence wins.
  function decide(cfg,edgeId,vpnId,srcIp,dstIp,flow) {
    const dp=cfg.dataPolicy;
    if (!dp) return {applies:false,permits:true,text:"No centralized data policy is configured."};
    if (!dp.sites.includes(edgeId)||!dp.vpns.includes(vpnId))
      return {applies:false,permits:true,text:dp.name+" is not applied here: "+(dp.sites.includes(edgeId)?"this VPN is not in its VPN list.":"this site is not in its site list.")};
    const inLan=(id,ip)=>{const lan=cfg.lans.find((l)=>l.id===id);return inPrefix(parsePrefix(lan.prefix),ipNumber(ip));};
    const icmp=flow.protocol==="ICMP";
    const seq=dp.sequences.find(({match:m={}})=>(m.srcLan===undefined||inLan(m.srcLan,srcIp))&&(m.dstLan===undefined||inLan(m.dstLan,dstIp))&&
      (m.protocol===undefined||m.protocol==="any"||m.protocol===flow.protocol)&&(m.dstPort===undefined||!icmp&&flow.dstPort===m.dstPort));
    const action=seq?seq.action:dp.defaultAction;
    return {applies:true,permits:action==="accept",seq,action,
      text:seq?"Sequence "+seq.seq+" ("+(seq.name??"unnamed")+") matches: "+action+".":"No sequence matches, so the default action applies: "+action+"."};
  }

  // The tunnels srcEdge can use toward dstEdge. all: every TLOC pair with a BFD session; best: those toward the
  // remote TLOCs with the highest preference (several = ECMP), in transport order.
  function tunnels(cfg,index,srcEdge,dstEdge,down) {
    if (srcEdge===down||dstEdge===down) return {all:[],best:[]};
    const order=(t)=>cfg.transports.findIndex(({id})=>id===t.transport);
    const up=(edge)=>index.tlocsOf.get(edge).filter((t)=>t.transport!==down).sort((a,b)=>order(a)-order(b));
    const allowed=(a,b)=>a.transport===b.transport||!colorOf(cfg,a.transport).restrict&&!colorOf(cfg,b.transport).restrict;
    const all=up(srcEdge).flatMap((local)=>up(dstEdge).filter((remote)=>allowed(local,remote)).map((remote)=>({local,remote})));
    const top=Math.max(...all.map(({remote})=>remote.preference??0));
    return {all,best:all.filter(({remote})=>(remote.preference??0)===top)};
  }

  // ---- One CLI command per step (IOS XE SD-WAN), filled from the trace ----
  function checkFor(s,c) {
    const on=c.nodes[s.at]?.type==="Edge"?c.nodes[s.at].label:c.srcEdge.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const vrf=c.vpn.vpn;
    switch (s.id) {
      case "ingress": return ck("show running-config interface "+c.srcLan.interface,"vrf forwarding "+vrf+": the interface is in service VPN "+vrf+". show ip vrf interfaces lists every interface per VRF.");
      case "lookup":
        if (c.withdrawn) return ck("show sdwan omp routes vpn "+vrf+" "+c.withdrawn.lan.prefix,"Empty: "+c.dstEdge.name+" is down, so vSmart withdrew its routes.");
        if (!c.route) return ck("show ip route vrf "+vrf+" "+c.dstIp,"% Subnet not in table: VPN "+vrf+" has no route to "+c.dstIp+". Other VPNs are separate tables.");
        if (c.route.local) return ck("show ip route vrf "+vrf+" "+c.dstIp,"Directly connected via "+c.route.lan.interface+".");
        return ck("show sdwan omp routes vpn "+vrf+" "+c.route.lan.prefix,"One path per remote TLOC of "+c.dstEdge.name+" (TLOC IP "+c.dstEdge.systemIp+", color, ipsec), status C,I,R: chosen, installed, resolved.");
      case "policy":
        if (!c.decision.applies) return ck("show sdwan policy from-vsmart","Lists the policy this edge received from vSmart. "+c.decision.text,true);
        if (c.decision.seq?.count) return ck("show sdwan policy data-policy-filter","Counter "+c.decision.seq.count+" of "+c.dataPolicy.name+" goes up with each "+(c.decision.action==="drop"?"dropped":"accepted")+" packet (sequence "+c.decision.seq.seq+" has action count "+c.decision.seq.count+").",true);
        return ck("show sdwan policy from-vsmart",c.decision.seq?"data-policy "+c.dataPolicy.name+", sequence "+c.decision.seq.seq+" with action "+c.decision.action+
          ". It has no count action, so show sdwan policy data-policy-filter shows no counter for it: add count <name> to the sequence to see one.":
          "data-policy "+c.dataPolicy.name+", vpn-list with VPN "+vrf+", its sequences and default-action "+c.decision.action+".");
      case "encap": return ck("show sdwan bfd sessions","A session to system IP "+c.dstEdge.systemIp+" with source color "+c.tunnel.local.color+" and remote color "+c.tunnel.remote.color+", state up.");
      case "transit": return ck("show sdwan omp tlocs","The TLOC "+c.dstEdge.systemIp+" / "+c.tunnel.remote.color+" / ipsec with public IP "+c.tunnel.remote.ip+". The transport itself only routes the outer IP header.",true);
      case "decap": return ck("show sdwan ipsec inbound-connections","An inbound SA from "+c.tunnel.local.ip+" ("+c.srcEdge.systemIp+", "+c.tunnel.local.color+") to "+c.tunnel.remote.ip+".");
      case "egress-lookup": return ck("show ip route vrf "+vrf+" "+c.dstIp,"Directly connected via "+c.route.lan.interface+".");
      case "deliver": return ck("show interfaces "+c.route.lan.interface+" | include output","Output counters go up as packets leave toward "+c.dstLabel+".");
      case "stop":
        if (c.noHost) return ck("show ip arp vrf "+vrf+" "+c.dstIp,"Incomplete or no entry: nothing at "+c.dstIp+" answers ARP on "+c.route.lan.interface+".");
        if (c.withdrawn) return ck("show sdwan omp routes vpn "+vrf+" "+c.withdrawn.lan.prefix,"Empty: the route was withdrawn when "+c.dstEdge.name+" went down. show sdwan bfd sessions lists no session to "+c.dstEdge.systemIp+".");
        if (c.edgeDown) return ck("show sdwan control connections","The edge that is down has no control connections to vSmart; its OMP routes and TLOCs are withdrawn.",true);
        if (!c.route) return ck("show ip route vrf "+vrf+" "+c.dstIp,"% Subnet not in table: VPN "+vrf+" has no route to "+c.dstIp+".");
        return ck("show sdwan bfd sessions","No session to "+c.dstEdge.systemIp+": check the colors on both sides with show sdwan omp tlocs.");
      default: return null;
    }
  }

  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine}=flow;
    const srcPort=flow.srcPort??51000, down=unavailableSpine;
    const src=index.endpoints.get(flow.source), dstEp=index.endpoints.get(flow.destination);
    const srcLan=index.lans.get(src.lan), vpn=index.vpns.get(srcLan.vpn), srcEdge=index.edges.get(srcLan.edge);
    const dstIp=dstEp.ip, intended=index.lans.get(dstEp.lan);
    const route=routeLookup(cfg,index,srcEdge.id,vpn.id,dstIp,down);
    // The route a down edge would have provided: withdrawn, so the lookup misses.
    const withdrawn=!route&&srcEdge.id!==down?routeLookup(cfg,index,srcEdge.id,vpn.id,dstIp):null;
    // The host the route really leads to: the destination, or whatever sits at that IP in the matched lan.
    const host=route&&cfg.endpoints.find((ep)=>ep.lan===route.lan.id&&ep.ip===dstIp);
    const dstLabel=host?host.name:dstIp+" (no host)";
    const dstEdge=index.edges.get((route??withdrawn)?.lan.edge??intended.edge);
    const local=Boolean(route?.local);
    const srcDown=srcEdge.id===down, dstDown=!local&&dstEdge.id===down;
    const decision=route&&!local&&!srcDown?decide(cfg,srcEdge.id,vpn.id,src.ip,dstIp,{protocol,dstPort}):{applies:false,permits:true};
    const {all,best}=route&&!local?tunnels(cfg,index,srcEdge.id,dstEdge.id,down):{all:[],best:[]};
    const pick=best[0], tunnel=pick&&{local:{...pick.local,color:colorOf(cfg,pick.local.transport).color},remote:{...pick.remote,color:colorOf(cfg,pick.remote.transport).color}};
    const noHost=Boolean(route)&&!host;
    const outcome=srcDown||!route?"unreachable":!decision.permits?"deny":(local||tunnel)&&!noHost?"deliver":"unreachable";
    const crosses=Boolean(tunnel)&&decision.permits&&!local&&!srcDown;

    // ---- Nodes and links ----
    const plan=Core.layout.fabric(cfg.edges.map(({id})=>id),cfg.transports.map(({id})=>id),[srcEdge.id,dstEdge.id]), xyz=plan.xyz;
    const nodes={};
    for (const e of cfg.edges) nodes[e.id]={type:"Edge",label:e.name,tep:e.systemIp,xyz:xyz[e.id],
      ...(plan.compact.has(e.id)?{compact:true}:e.id===down&&e.id!==srcEdge.id?{}:{pipeline:true,standby})};
    for (const t of cfg.transports) nodes[t.id]={type:"Transport",label:t.name+" · "+t.color,xyz:xyz[t.id]};
    const spineXyz=cfg.transports.map(({id})=>xyz[id]);
    const ctl=cfg.controllers[0];
    nodes[ctl.id]={type:"Controller",label:ctl.name,xyz:[0,Math.max(...spineXyz.map((p)=>p[1]))+1.6,Math.min(...spineXyz.map((p)=>p[2]))-2.4]};
    const port=(lan)=>lan.interface+" · VPN "+index.vpns.get(lan.vpn).vpn;
    const appLan=(route??withdrawn)?.lan??intended;
    nodes.web={type:"Endpoint",label:src.name,port:port(srcLan),xyz:[xyz[srcEdge.id][0]+(local?-1.5:0),0,3.5]};
    nodes.app={type:"Endpoint",label:route?dstLabel:withdrawn?dstEp.name+" (no route)":dstEp.name,port:port(appLan),xyz:[xyz[dstEdge.id][0]+(local?1.5:0),0,3.5]};
    const links=[["web",srcEdge.id],["app",dstEdge.id],...cfg.tlocs.map((t)=>[t.edge,t.transport]),
      ...cfg.edges.filter((e)=>!plan.compact.has(e.id)&&e.id!==down).map((e)=>[e.id,ctl.id,{kind:"control"}])];

    // ---- Steps ----
    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const inStep=(...a)=>add(srcEdge.id,...a), outStep=(...a)=>add(dstEdge.id,...a);
    const vpnText=vpn.vpn+" ("+vpn.name+")";
    const tlocText=(t)=>index.edges.get(t.edge).systemIp+" · "+colorOf(cfg,t.transport).color+" · ipsec · pref "+(t.preference??0)+(t.transport===down?" (down)":"");
    const label=1002+cfg.vpns.indexOf(vpn);
    const pairText=({local:l,remote:r})=>colorOf(cfg,l.transport).color+" → "+colorOf(cfg,r.transport).color;
    const result=(extra)=>{
      const ctx={nodes,vpn,srcLan,srcEdge,dstEdge,route,withdrawn,noHost,dstIp,dstLabel,decision,dataPolicy:cfg.dataPolicy,tunnel,edgeDown:srcDown||dstDown};
      for (const s of steps) s.check=checkFor(s,ctx);
      return {nodes,links,steps,outcome,spine:crosses&&steps.some((st)=>st.id==="transit")?tunnel.local.transport:undefined,unavailableSpine,local,protocol,dstPort,srcPort,
        source:src,destination:dstEp,host:route?dstLabel:dstEp.name,vpn:vpn.vpn,...extra};
    };

    inStep("ingress","Service side","Put the packet in its service VPN",
      src.name+" ("+src.ip+") sends a packet to "+dstIp+". It arrives on "+srcEdge.name+" "+srcLan.interface+", a service-side (LAN) interface in VPN "+vpn.vpn+
      ". On IOS XE a service VPN is a VRF (vrf definition "+vpn.vpn+"), and the interface's VRF decides which routing table the packet uses. Unlike ACI's EPGs, the VPN is the only identity the packet gets here.",
      [["Interface",port(srcLan)],["VPN",vpnText],["Source",src.ip]]);
    if (srcDown) {
      inStep("stop","Edge down",srcEdge.name+" is unavailable",srcEdge.name+" is down, so nothing at this site is forwarded. Its OMP routes and TLOCs are withdrawn from vSmart, and every other edge removes them.",[["Edge",srcEdge.name+" · down"]]);
      return result({stopText:srcEdge.name+" is down"});
    }
    if (withdrawn) {
      inStep("lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
        dstEdge.name+" is down. It lost its control connections, so vSmart withdrew its OMP routes, including "+withdrawn.lan.prefix+", and its TLOCs. The VPN "+vpn.vpn+" table on "+srcEdge.name+" has no route for "+dstIp+" any more.",
        [["VPN",vpnText],["Destination",dstIp],["Route","None (withdrawn: "+dstEdge.name+" is down)"],["Learned via","—"]]);
      inStep("stop","No route","Dropped: the route was withdrawn",
        srcEdge.name+" drops the packet: there is no route in VPN "+vpn.vpn+" for "+dstIp+". No data policy is evaluated and no tunnel is tried. When "+dstEdge.name+" comes back, it re-advertises "+withdrawn.lan.prefix+" over OMP.",
        [["VPN",vpnText],["Result","No route → drop"]]);
      return result({stopText:dstEdge.name+" is down"});
    }
    if (!route) {
      inStep("lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
        "The routing table of VPN "+vpn.vpn+" has no route that covers "+dstIp+". Each service VPN is a separate table, and OMP advertises routes only into the VPN they were learned in.",
        [["VPN",vpnText],["Destination",dstIp],["Route","None"],["Learned via","—"]]);
      inStep("stop","No route","Dropped: no route in VPN "+vpn.vpn,
        srcEdge.name+" has no route in VPN "+vpn.vpn+" for "+dstIp+", so the packet is dropped. "+dstEp.name+" is in VPN "+index.vpns.get(intended.vpn).vpn+
        " ("+intended.prefix+"): that is the segmentation SD-WAN gives you. To let them talk you would leak routes between VPNs with a control policy, or route through a firewall.",
        [["VPN",vpnText],["Result","No route → drop"]]);
      return result({stopText:"No route in VPN "+vpn.vpn});
    }
    // The last hop: deliver, or nothing answers ARP for an address no host has.
    const finish=(stepFn)=>{
      if (noHost) {
        stepFn("stop","No host","Unreachable: nothing answers at "+dstIp,
          "The route covers "+dstIp+", so the edge ARPs for it on "+route.lan.interface+", but no host has that address in VPN "+index.vpns.get(route.lan.vpn).vpn+". The ARP stays incomplete and the packet is dropped.",
          [["Interface",port(route.lan)],["Result","No ARP reply → drop"]]);
        return result({stopText:"No host at "+dstIp});
      }
      stepFn("deliver","Deliver","Deliver to "+dstLabel,(stepFn===inStep?srcEdge:dstEdge).name+" sends the packet out of "+route.lan.interface+" to "+dstLabel+".",[["Interface",port(route.lan)],["Host",dstLabel]]);
      return result();
    };
    if (local) {
      inStep("lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
        dstIp+" is inside "+route.lan.prefix+", directly connected on "+route.lan.interface+" of this edge. The packet is routed locally and never enters the overlay: no data policy, no tunnel.",
        [["VPN",vpnText],["Destination",dstIp],["Route",route.lan.prefix],["Learned via","Connected"],["Interface",route.lan.interface]]);
      return finish(inStep);
    }
    const nextHops=index.tlocsOf.get(dstEdge.id).map(tlocText);
    inStep("lookup","VPN lookup","OMP route: "+route.lan.prefix,
      dstIp+" matches "+route.lan.prefix+" in VPN "+vpn.vpn+", an OMP route. "+dstEdge.name+" advertised it to vSmart, and vSmart reflected it to this edge. "+
      "Its next hops are not IP addresses but TLOCs: the remote edge's system IP, a color, and the encapsulation. One path per TLOC.",
      [["VPN",vpnText],["Destination",dstIp],["Route",route.lan.prefix],["Learned via","OMP"],["Next hops",nextHops.join(", ")],["Originator",dstEdge.name+" · system IP "+dstEdge.systemIp]]);
    const dp=cfg.dataPolicy;
    inStep("policy","Data policy",decision.applies?"Centralized data policy "+dp.name:"Data policy: not applied",
      (decision.applies?dp.name+" was pushed by vSmart and applies from-service on "+srcEdge.name+" for VPN "+vpn.vpn+". Its sequences are checked in order and the first match wins. ":"")+decision.text+
      (decision.permits?"":" The packet is dropped before it reaches a tunnel."),
      [["Data policy",!dp?"None configured":decision.applies?dp.name+" · from-service":dp.name+" · not applied on "+srcEdge.name],
        ["Matched",!decision.applies?"Not evaluated":decision.seq?"seq "+decision.seq.seq+" · "+(decision.seq.name??"unnamed"):"No sequence → default action"],
        ["Action",decision.applies?decision.action:"forward"],...(decision.seq?.count?[["Counter",decision.seq.count]]:[])]);
    if (!decision.permits) return result();
    if (!tunnel) {
      const colors=(edge)=>index.tlocsOf.get(edge).map((t)=>colorOf(cfg,t.transport).color+(t.transport===down?" (down)":"")).join(", ");
      const restricted=cfg.transports.filter((t)=>t.restrict).map((t)=>t.color);
      const why=dstDown?dstEdge.name+" is down: its TLOCs and OMP routes are withdrawn, so the route above disappears in a real network.":
        "No TLOC pair can form a BFD session. "+srcEdge.name+" has "+colors(srcEdge.id)+"; "+dstEdge.name+" has "+colors(dstEdge.id)+". "+
        (restricted.length?"Color "+restricted.join(", ")+" is restrict: it builds tunnels only to the same color. ":"")+"Without a tunnel the OMP route cannot be resolved.";
      inStep("stop","No tunnel","Unreachable: no tunnel to "+dstEdge.name,why,[["Remote edge",dstEdge.name],["Result","No BFD session → unreachable"]]);
      return result({stopText:dstDown?dstEdge.name+" is down":"No tunnel to "+dstEdge.name});
    }
    const qualifying=best.map(pairText).join(", ")+(best.length>1?" (ECMP: per-flow hash)":"");
    inStep("encap","IPsec","Encrypt into the "+pairText(pick)+" tunnel",
      "The edge resolves the OMP route over the tunnels it has to "+dstEdge.name+". "+
      (all.length>best.length?"The remote TLOC with the highest preference wins ("+(pick.remote.preference??0)+"). ":"")+
      (best.length>1?"Several tunnels qualify with equal preference: a real edge load-shares flows across them; the twin shows the first. ":"")+
      "The packet is encrypted with IPsec (ESP), carries the VPN label "+label+" so the remote edge knows the VPN, and gets an outer IP header from TLOC "+tunnel.local.ip+" to TLOC "+tunnel.remote.ip+".",
      [["Tunnel",pairText(pick)],["Outer source",tunnel.local.ip],["Outer destination",tunnel.remote.ip],["BFD session","Up"],
        ["Qualifying tunnels",qualifying],["Encapsulation","IPsec (ESP)"],["VPN label",String(label)]]);
    add(tunnel.local.transport,"transit","Transport","Cross the "+colorOf(cfg,tunnel.local.transport).name+" transport",
      "The "+colorOf(cfg,tunnel.local.transport).name+" network routes only the outer header, "+tunnel.local.ip+" → "+tunnel.remote.ip+". It never sees VPN "+vpn.vpn+" or the inner addresses.",
      [["Outer",tunnel.local.ip+" → "+tunnel.remote.ip],["Color",tunnel.local.color]]);
    outStep("decap","Decap","Decrypt and read the VPN label",
      dstEdge.name+" decrypts the packet with the IPsec SA for "+tunnel.local.ip+". The VPN label "+label+" maps to VPN "+vpn.vpn+", so the inner packet is looked up in that VPN's table.",
      [["Decrypted","IPsec SA from "+tunnel.local.ip],["VPN label",label+" → VPN "+vpn.vpn]]);
    outStep("egress-lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
      dstIp+" is inside "+route.lan.prefix+", directly connected on "+route.lan.interface+".",
      [["Route",route.lan.prefix+" · connected"],["Interface",route.lan.interface]]);
    return finish(outStep);
  }

  return {trace,routeLookup,decide,tunnels,checkFor};
})();

if (typeof module!=="undefined") module.exports=SdwanLab;
