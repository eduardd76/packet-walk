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
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const standby = ["Decap","VPN lookup","Deliver"];
  const colorOf=(cfg,transportId)=>cfg.transports.find((t)=>t.id===transportId);
  const subIf=(n)=>n.interface+(n.vlan?"."+n.vlan:"");

  // Longest-prefix match over the lans of one VPN and the routes its service-side BGP neighbors advertise (index.routesOf,
  // shaped like lans, with .neighbor): the edge's view of that VPN's routing table. On the neighbor's edge such a route is
  // BGP via the peer, everywhere else an OMP route. Routes on an edge that is down are gone: its OMP routes are withdrawn.
  function routeLookup(cfg,index,edgeId,vpnId,ip,down) {
    const n=ipNumber(ip);
    let best=null;
    for (const lan of [...index.lansOf.get(vpnId)??[],...index.routesOf?.get(vpnId)??[]]) {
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
    const siteListed=dp.sites.includes(edgeId);
    if (!siteListed) return {applies:false,permits:true,siteListed,text:"vSmart sends "+dp.name+" only to the edges in its site-list, and "+(cfg.edges.find((e)=>e.id===edgeId)?.name??edgeId)+" is not one of them: no data policy runs here."};
    if (!dp.vpns.includes(vpnId)) return {applies:false,permits:true,siteListed,text:"This edge has "+dp.name+", but its vpn-list does not include this VPN, so the packet is not matched."};
    const inLan=(id,ip)=>{const lan=cfg.lans.find((l)=>l.id===id);return inPrefix(parsePrefix(lan.prefix),ipNumber(ip));};
    const icmp=flow.protocol==="ICMP";
    const seq=dp.sequences.find(({match:m={}})=>(m.srcLan===undefined||inLan(m.srcLan,srcIp))&&(m.dstLan===undefined||inLan(m.dstLan,dstIp))&&
      (m.protocol===undefined||m.protocol==="any"||m.protocol===flow.protocol)&&(m.dstPort===undefined||!icmp&&flow.dstPort===m.dstPort));
    const action=seq?seq.action:dp.defaultAction??"drop";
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
    const here=c.nodes[s.at]?.type==="Edge"?c.nodes[s.at].label:c.srcEdge.name;
    const ck=(cmd,why,approx=false,on=here)=>({on,cmd,why,approx});
    const vrf=c.vpn.vpn, proto={TCP:6,UDP:17,ICMP:1}[c.protocol];
    // A service-side BGP neighbor: where the packet came from (c.srcNb), or the route's next hop (c.route.lan.neighbor).
    const nb=c.route?.lan.neighbor, bgpRoute=(n)=>"Known via \"bgp <AS>\", distance 20, metric 0 (eBGP), next hop "+n.peer+" via "+c.route.lan.interface+".";
    if (s.id==="ingress"&&c.srcNb) return ck("show ip bgp vpnv4 vrf "+vrf+" summary","The session to "+c.srcNb.peer+" ("+c.srcNb.name+") is Established and State/PfxRcd shows a count: "+
      c.srcEdge.name+" learns "+c.srcNb.routes.join(", ")+" from it and advertises them into OMP (advertise bgp under OMP). Same view: show bgp vpnv4 unicast vrf "+vrf+" summary.",true);
    if (nb&&(s.id==="egress-lookup"||s.id==="lookup"&&c.route.local)) return ck("show ip route vrf "+vrf+" "+c.dstIp,bgpRoute(nb));
    if (nb&&s.id==="deliver") return ck("show ip arp vrf "+vrf+" "+nb.peer,"The peer's MAC is resolved on "+c.route.lan.interface+", so the edge can build the frame"+(nb.vlan?" (802.1Q tag "+nb.vlan+")":"")+".");
    switch (s.id) {
      case "ingress": return ck("show running-config interface "+c.srcLan.interface,"vrf forwarding "+vrf+": the interface is in service VPN "+vrf+". show ip vrf interfaces lists every interface per VRF.");
      case "policy": {
        const d=c.decision, dp=c.dataPolicy;
        if (!dp) return ck("show sdwan policy from-vsmart","No data-policy in the output: none is configured.",true);
        if (!d.applies) return ck("show sdwan policy from-vsmart",d.siteListed?dp.name+" is listed, but its vpn-list holds only VPN "+c.policyVpns+".":
          "No data-policy "+dp.name+" in the output (it may be empty): vSmart pushes a centralized policy only to sites in its site-list.",true);
        // The show sdwan policy commands take the interface name literally: spell it out.
        const longIf=c.srcLan.interface.replace(/^(Gi|Te|Fo|Hu|Twe|Fa)(?=\d)/i,(m)=>({gi:"GigabitEthernet",te:"TenGigabitEthernet",fo:"FortyGigabitEthernet",hu:"HundredGigE",twe:"TwentyFiveGigE",fa:"FastEthernet"})[m.toLowerCase()]);
        const path="show sdwan policy service-path vpn "+vrf+" interface "+longIf+" source-ip "+c.srcIp+" dest-ip "+c.dstIp+" protocol "+proto+
          (c.protocol==="ICMP"?"":" dest-port "+c.dstPort);
        return ck(path,(!d.permits?"Next Hop: Blackhole: the policy drops it.":
          c.local?"Next Hop: Remote, Remote IP "+c.dstIp+", Interface "+c.route.lan.interface+": the policy accepts it and it is routed locally.":
          c.tunnel?"Next Hop: IPsec, with local color "+c.tunnel.local.color+", remote color "+c.tunnel.remote.color+" and remote system IP "+c.dstEdge.systemIp+": the policy accepts it.":
          "Next Hop: Blackhole: the policy accepts the packet, but no route or tunnel can carry it.")+
          (d.seq?.count?" Real matching packets increment counter "+d.seq.count+" (show sdwan policy data-policy-filter); service-path itself is a simulation and moves no counter.":" service-path is a simulation: it sends no packet.")+
          " vManage may prefix the policy name with its list names in the output.",true);
      }
      case "lookup":
        if (c.stale) return ck("show sdwan omp routes vpn "+vrf+" "+c.stale.lan.prefix,"The paths via "+c.dstEdge.systemIp+" are no longer C,I,R: their TLOCs are unreachable (BFD down). With OMP graceful restart they may stay listed as stale for a while.",true);
        if (!c.route) return ck("show ip route vrf "+vrf+" "+c.dstIp,"% Network not in table (or % Subnet not in table): VPN "+vrf+" has no route to "+c.dstIp+". Other VPNs are separate tables.");
        if (c.route.local) return ck("show ip route vrf "+vrf+" "+c.dstIp,"Directly connected, via "+c.route.lan.interface+".");
        if (!c.tunnel) return ck("show sdwan omp routes vpn "+vrf+" "+c.route.lan.prefix,"The route is received from "+c.dstEdge.systemIp+", but no tunnel reaches its TLOC, so it is not installed: show ip route vrf "+vrf+" has no entry. show sdwan bfd sessions shows why.",true);
        // A transport down: BFD does not change the OMP best path; the data plane skips the tunnel whose BFD session is down.
        if (c.downColor&&c.ompColors!==c.bestColors) return ck("show sdwan omp routes vpn "+vrf+" "+c.route.lan.prefix,"The OMP entry is unchanged: BFD does not change OMP best-path selection, so the "+
          c.ompColors+" path still shows C,I,R. The data plane skips tunnels whose BFD session is down: show sdwan bfd sessions shows "+c.downColor+" down, and show sdwan policy service-path vpn "+vrf+
          " … dest-ip "+c.dstIp+" now gives remote color "+c.tunnel.remote.color+".",true);
        return ck("show sdwan omp routes vpn "+vrf+" "+c.route.lan.prefix,"One path per TLOC of "+c.dstEdge.systemIp+", ENCAP ipsec, LABEL "+c.label+": the "+c.bestColors+" path"+(c.bestCount>1?"s show":" shows")+" C,I,R (chosen, installed, resolved)"+
          (c.otherColors?"; "+c.otherColors+" shows R only (resolved, not installed)":"")+". show ip route vrf "+vrf+" "+c.dstIp+" shows Known via \"omp\", distance 251, next hop "+c.dstEdge.systemIp+"."+
          (nb?" The originator learned it over BGP from "+nb.peer+" and advertises it into OMP (advertise bgp under OMP).":""));
      case "encap": return ck("show sdwan bfd sessions | include "+c.dstEdge.systemIp,"The filter drops the header row; the columns are SYSTEM IP, SITE ID, STATE, SOURCE TLOC COLOR, REMOTE TLOC COLOR, SOURCE IP, DST PUBLIC IP, ENCAP. The row for the chosen tunnel: SYSTEM IP "+c.dstEdge.systemIp+", STATE up, SOURCE TLOC COLOR "+c.tunnel.local.color+", REMOTE TLOC COLOR "+c.tunnel.remote.color+", DST PUBLIC IP "+c.tunnel.remote.ip+", ENCAP ipsec.");
      case "transit": return ck("show sdwan omp tlocs","The TLOC "+c.dstEdge.systemIp+" / "+c.tunnel.remote.color+" / ipsec with public-ip "+c.tunnel.remote.ip+". The transport itself only routes the outer IP/UDP header.",true);
      case "decap": return ck("show sdwan ipsec inbound-connections","SOURCE IP "+c.tunnel.local.ip+" (remote TLOC "+c.srcEdge.systemIp+" "+c.tunnel.local.color+") to DEST IP "+c.tunnel.remote.ip+" (local TLOC "+c.tunnel.remote.color+").");
      case "egress-lookup": return ck("show ip route vrf "+vrf+" "+c.dstIp,"Directly connected, via "+c.route.lan.interface+".");
      case "deliver": return ck("show interfaces "+c.route.lan.interface+" | include packets output","The packets output counter goes up as packets leave toward "+c.dstLabel+".");
      case "stop":
        if (c.srcDown) return ck("show sdwan bfd sessions","On a peer: the sessions to "+c.srcEdge.systemIp+" are in state down. On vSmart, show omp peers no longer lists "+c.srcEdge.systemIp+" as up.",true,c.dstEdge.name);
        if (c.noHost) return ck("show ip arp vrf "+vrf+" "+c.dstIp,"Incomplete or no entry: nothing at "+c.dstIp+" answers ARP on "+c.route.lan.interface+".");
        if (c.stale) return ck("show sdwan bfd sessions","The sessions to "+c.dstEdge.systemIp+" are in state down: no usable path to its TLOCs.");
        if (!c.route) return ck("show ip route vrf "+vrf+" "+c.dstIp,"% Network not in table (or % Subnet not in table): VPN "+vrf+" has no route to "+c.dstIp+".");
        return ck("show sdwan bfd sessions","No session to "+c.dstEdge.systemIp+": compare the colors on both sides with show sdwan omp tlocs.");
      default: return null;
    }
  }

  // Packet x-ray: the packet as it arrives (run.packet) and the header stack after each step (step.packet).
  // Only modelled values: service-side MACs are not in the model, so the stack starts at IP.
  function packetsFor(steps,c) {
    const orig="Original packet", wan="IPsec · SD-WAN overlay";
    const l4=c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",c.srcPort+" → "+c.dstPort]]};
    // A BGP neighbor's frame: Ethernet and the sub-interface's 802.1Q tag (router MACs are not in the model).
    const l2=(n,toPeer)=>[{id:"eth",name:"Ethernet",group:orig,fields:toPeer?[["src",subIf(n)+" MAC"],["dst","BGP peer MAC"]]:[["src","BGP peer MAC"],["dst",subIf(n)+" MAC"]],desc:["src","dst"]},
      ...(n.vlan?[{id:"dot1q",name:"802.1Q",group:orig,fields:[["VLAN",String(n.vlan)]]}]:[])];
    const ip=[{id:"ip",name:"IP",group:orig,fields:[["src",c.srcIp],["dst",c.dstIp]]},l4];
    // From a neighbor: the frame as handed over (flow.arrival, e.g. from the data centre's L3Out), else a generic one.
    const arrival=c.srcNb?c.arrival?.map(({read:_,...l})=>({...l,fields:l.fields.map((f)=>[...f])}))??[...l2(c.srcNb,false),...ip]:ip;
    const nb=c.route?.lan.neighbor;
    // The fields the policy read: the matched sequence, or every sequence it checked before the default action.
    const checked=c.decision.seq?[c.decision.seq]:c.decision.applies?c.dataPolicy?.sequences??[]:[];
    const has=(f)=>checked.some(({match={}})=>f(match));
    const policyReads={ip:[...(has((m)=>m.srcLan)?["src"]:[]),...(has((m)=>m.dstLan)?["dst"]:[])],
      l4:has((m)=>m.dstPort!==undefined||m.protocol&&m.protocol!=="any")?["ports","type"]:[]};
    return Xray.walk(steps,arrival,(s,stack)=>({
      encap:()=>({stack:[
        {id:"outer-ip",name:"Outer IP",group:wan,fields:[["src",c.tunnel.local.ip],["dst",c.tunnel.remote.ip]]},
        // Base port 12346 on both ends; a port offset, port hopping or NAT (learned through vBond/STUN) can change it.
        {id:"outer-udp",name:"UDP",group:wan,fields:[["src port","12346"],["dst port","12346"]],approx:["src port","dst port"]},
        // ESP's own header (SPI, sequence) is in clear; it encrypts what follows: the MPLS-style VPN label and the packet.
        {id:"esp",name:"ESP",group:wan,fields:[["SPI · seq","in clear"]],desc:["SPI · seq"],enc:true},
        {id:"label",name:"VPN label",group:wan,fields:[["label",String(c.label)]],approx:["label"]},...stack]}),
      decap:()=>({stack:stack.filter((l)=>l.group!==wan)}),
      policy:()=>({read:policyReads}),lookup:()=>({read:{ip:["dst"]}}),"egress-lookup":()=>({read:{ip:["dst"]}}),transit:()=>({read:{"outer-ip":["dst"]}}),
      // The service side strips the neighbor's L2 header; toward a neighbor the edge adds its own.
      ingress:()=>c.srcNb?{stack:stack.filter((l)=>l.id!=="eth"&&l.id!=="dot1q")}:null,
      deliver:()=>nb?{stack:[...l2(nb,true),...stack]}:null,
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine}=flow;
    const srcPort=flow.srcPort??51000, down=unavailableSpine;
    // "ext": an address behind a service-side BGP neighbor (flow.externalIp). As a source it arrives from flow.neighbor,
    // else the neighbor whose routes cover it, else the first one.
    const outside={id:"ext",name:"External "+flow.externalIp,ip:flow.externalIp};
    const nbs=[...(index.neighbors?.values()??[])];
    const srcNb=flow.source==="ext"?index.neighbors?.get(flow.neighbor)??nbs.find((n)=>n.routes.some((r)=>inPrefix(parsePrefix(r),ipNumber(flow.externalIp))))??nbs[0]:null;
    if (flow.source==="ext"&&!srcNb) throw new Error("An outside source needs a service-side neighbor (neighbors) to arrive from.");
    const src=srcNb?outside:index.endpoints.get(flow.source), dstEp=flow.destination==="ext"?outside:index.endpoints.get(flow.destination);
    const srcLan=srcNb?{id:srcNb.id,edge:srcNb.edge,vpn:srcNb.vpn,interface:subIf(srcNb),neighbor:srcNb}:index.lans.get(src.lan);
    const vpn=index.vpns.get(srcLan.vpn), srcEdge=index.edges.get(srcLan.edge);
    const dstIp=dstEp.ip, intended=index.lans.get(dstEp.lan);
    const route=routeLookup(cfg,index,srcEdge.id,vpn.id,dstIp,down);
    // A route via an edge that is down: BFD to its TLOCs times out, so its OMP paths cannot be used.
    const stale=!route&&srcEdge.id!==down?routeLookup(cfg,index,srcEdge.id,vpn.id,dstIp):null;
    // The host the route really leads to: the destination, or whatever sits at that IP in the matched lan.
    // A neighbor's route leads to the BGP peer, which routes it on.
    const nb=route?.lan.neighbor;
    const host=route&&(nb?{name:dstIp+" via "+nb.peer}:cfg.endpoints.find((ep)=>ep.lan===route.lan.id&&ep.ip===dstIp));
    const dstLabel=host?host.name:dstIp+" (no host)";
    const dstEdge=index.edges.get((route??stale)?.lan.edge??intended?.edge??srcEdge.id);
    const local=Boolean(route?.local);
    const srcDown=srcEdge.id===down;
    // Centralized data policy runs on ingress, before the forwarding decision (its actions can override routing).
    const decision=srcDown?{applies:false,permits:true}:decide(cfg,srcEdge.id,vpn.id,src.ip,dstIp,{protocol,dstPort});
    const {all,best}=route&&!local?tunnels(cfg,index,srcEdge.id,dstEdge.id,down):{all:[],best:[]};
    const pick=best[0], tunnel=pick&&{local:{...pick.local,color:colorOf(cfg,pick.local.transport).color},remote:{...pick.remote,color:colorOf(cfg,pick.remote.transport).color}};
    const noHost=Boolean(route)&&!host;
    const outcome=srcDown?"unreachable":!decision.permits?"deny":!route?"unreachable":(local||tunnel)&&!noHost?"deliver":"unreachable";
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
    const appLan=(route??stale)?.lan??intended;
    const appLabel=nb?nb.name+" → "+dstIp:route?dstLabel:dstEp.name;
    nodes.web={type:"Endpoint",label:srcNb?srcNb.name+" · "+src.ip:src.name,port:port(srcLan),xyz:[xyz[srcEdge.id][0]+(local?-1.5:0),0,3.5]};
    nodes.app={type:"Endpoint",label:appLabel,...(appLan?{port:port(appLan)}:{}),xyz:[xyz[dstEdge.id][0]+(local?1.5:0),0,3.5]};
    const links=[["web",srcEdge.id],["app",dstEdge.id],...cfg.tlocs.map((t)=>[t.edge,t.transport]),
      ...cfg.edges.filter((e)=>!plan.compact.has(e.id)&&e.id!==down).map((e)=>[e.id,ctl.id,{kind:"control"}])];

    // ---- Steps ----
    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const inStep=(...a)=>add(srcEdge.id,...a), outStep=(...a)=>add(dstEdge.id,...a);
    const vpnText=vpn.vpn+" ("+vpn.name+")";
    const colorName=(t)=>colorOf(cfg,t.transport).color;
    const tlocText=(t)=>index.edges.get(t.edge).systemIp+" · "+colorName(t)+" · ipsec · pref "+(t.preference??0)+(t.transport===down?" (down)":"");
    const label=1002+cfg.vpns.indexOf(vpn);
    const pairText=({local:l,remote:r})=>colorName(l)+" → "+colorName(r);
    const bestRemote=[...new Set(best.map(({remote})=>remote))];
    const others=index.tlocsOf.get(dstEdge.id).filter((t)=>!bestRemote.includes(t));
    const result=(extra)=>{
      const ctx={nodes,vpn,srcLan,srcEdge,dstEdge,route,stale,noHost,srcDown,local,dstIp,srcIp:src.ip,protocol,dstPort,dstLabel,decision,dataPolicy:cfg.dataPolicy,tunnel,label,srcNb,arrival:flow.arrival,
        policyVpns:(cfg.dataPolicy?.vpns??[]).map((id)=>index.vpns.get(id).vpn).join(", "),
        bestColors:bestRemote.map(colorName).join(" and "),downColor:cfg.transports.find((t)=>t.id===down)?.color,
        ompColors:[...new Set(tunnels(cfg,index,srcEdge.id,dstEdge.id).best.map(({remote})=>remote))].map(colorName).join(" and "),bestCount:bestRemote.length,otherColors:others.map(colorName).join(" and ")};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,{...ctx,srcPort,decision});
      return {nodes,links,steps,outcome,spine:crosses&&steps.some((st)=>st.id==="transit")?tunnel.local.transport:undefined,unavailableSpine,local,protocol,dstPort,srcPort,
        source:src,destination:dstEp,host:route?dstLabel:dstEp.name,vpn:vpn.vpn,packet,
        ...(srcNb||nb?{external:{ip:flow.externalIp,from:srcNb?.id,to:nb?.id}}:{}),...extra};
    };

    if (srcNb) inStep("ingress","Service side","Receive from BGP neighbor "+srcNb.peer,
      srcNb.name+" ("+srcNb.peer+") routes a packet from "+src.ip+" to "+dstIp+" to "+srcEdge.name+". It arrives on "+srcLan.interface+(srcNb.vlan?", a service-side sub-interface (encapsulation dot1Q "+srcNb.vlan+")":", a service-side interface")+
      " in VPN "+vpn.vpn+", with the edge's address "+srcNb.ip+". The edge removes the Ethernet header"+(srcNb.vlan?" and the 802.1Q tag":"")+"; the interface's VRF decides the routing table. "+
      "Over this interface "+srcEdge.name+" also runs BGP with "+srcNb.peer+": the routes it learns ("+srcNb.routes.join(", ")+") are advertised into OMP, which is how the other edges reach "+srcNb.name+".",
      [["Interface",port(srcLan)],["VPN",vpnText],["Source",src.ip],["Neighbor",srcNb.peer+" · BGP"]]);
    else inStep("ingress","Service side","Put the packet in its service VPN",
      src.name+" ("+src.ip+") sends a packet to "+dstIp+". It arrives on "+srcEdge.name+" "+srcLan.interface+", a service-side (LAN) interface in VPN "+vpn.vpn+
      ". On IOS XE a service VPN is a VRF (vrf definition "+vpn.vpn+"), and the interface's VRF decides which routing table the packet uses. In this model the VPN is the packet's only identity (no SGT tags, unlike ACI's EPGs).",
      [["Interface",port(srcLan)],["VPN",vpnText],["Source",src.ip]]);
    if (srcDown) {
      inStep("stop","Edge down",srcEdge.name+" is unavailable",srcEdge.name+" is down, so nothing at this site is forwarded. The other edges notice in the data plane first: their BFD sessions to its TLOCs time out (about 7 seconds with the default hello 1 s × multiplier 7), and they stop using its OMP paths.",[["Edge",srcEdge.name+" · down"]]);
      return result({stopText:srcEdge.name+" is down"});
    }
    const dp=cfg.dataPolicy;
    const defaultNote=dp&&dp.defaultAction===undefined?" No default-action is set, and an unset default-action is drop.":
      decision.applies&&!decision.seq?" (The sample sets default-action accept explicitly; left unset it is drop, a classic outage.)":"";
    inStep("policy","Data policy",decision.applies?"Centralized data policy "+dp.name:decision.siteListed?"Data policy: VPN "+vpn.vpn+" not in "+dp.name+"'s vpn-list":"Data policy: none on this edge",
      (decision.applies?dp.name+" was pushed by vSmart and applies from-service on "+srcEdge.name+" for VPN "+vpn.vpn+": it sees every packet that enters from the LAN, before the forwarding decision, "+
        "because its actions (set tloc, set vpn, next-hop) can override routing. Sequences are checked in order and the first match wins. ":"")+decision.text+defaultNote+
      (decision.permits?(decision.applies?" The policy is stateless and per direction: the reply is not matched by this rule.":""):" The packet is dropped before any route lookup or tunnel."),
      [["Data policy",!dp?"None configured":decision.applies?dp.name+" · from-service":decision.siteListed?dp.name+" · VPN "+vpn.vpn+" not in its vpn-list":"None on "+srcEdge.name+" (not in the site-list)"],
        ["Matched",!decision.applies?"—":decision.seq?"seq "+decision.seq.seq+" · "+(decision.seq.name??"unnamed"):"No sequence → default action"],
        ["Action",decision.applies?decision.action:"— (normal routing)"],...(decision.seq?.count?[["Counter",decision.seq.count]]:[])]);
    if (!decision.permits) return result();
    if (stale) {
      inStep("lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
        dstEdge.name+" is down. "+srcEdge.name+"'s BFD sessions to its TLOCs time out (about 7 seconds with the defaults), so every OMP path to "+stale.lan.prefix+
        " becomes unusable and is removed from VRF "+vpn.vpn+". The control-plane withdrawal comes later: with OMP graceful restart (on by default, 12 hours) vSmart may keep the routes as stale until the graceful-restart timer expires.",
        [["VPN",vpnText],["Destination",dstIp],["Route","None usable (paths via "+dstEdge.name+": BFD down)"],["Learned via","—"]]);
      inStep("stop","No route","Dropped: no usable path to "+dstEdge.name,
        srcEdge.name+" drops the packet: VPN "+vpn.vpn+" has no usable route for "+dstIp+". When "+dstEdge.name+" comes back, BFD comes up again and its paths are used again.",
        [["VPN",vpnText],["Result","No usable path → drop"]]);
      return result({stopText:dstEdge.name+" is down"});
    }
    if (!route) {
      inStep("lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
        "The routing table of VPN "+vpn.vpn+" has no route that covers "+dstIp+". Each service VPN is a separate table, and OMP advertises routes only into the VPN they were learned in.",
        [["VPN",vpnText],["Destination",dstIp],["Route","None"],["Learned via","—"]]);
      inStep("stop","No route","Dropped: no route in VPN "+vpn.vpn,
        srcEdge.name+" has no route in VPN "+vpn.vpn+" for "+dstIp+", so the packet is dropped. "+(intended?dstEp.name+" is in VPN "+index.vpns.get(intended.vpn).vpn+
        " ("+intended.prefix+"): that is the segmentation SD-WAN gives you. To let them talk you would leak routes between VPNs (for example with a control policy) or route through a firewall.":
        "No LAN and no service-side neighbor advertises a prefix that covers it into VPN "+vpn.vpn+"."),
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
      if (nb) {
        stepFn("deliver","To neighbor","Send it to BGP neighbor "+nb.peer,(stepFn===inStep?srcEdge:dstEdge).name+" resolves "+nb.peer+" with ARP on "+route.lan.interface+", builds the frame"+
          (nb.vlan?" with the 802.1Q tag "+nb.vlan:"")+" and sends it to "+nb.name+", which routes it on toward "+dstIp+".",
          [["Interface",port(route.lan)],["Next hop",nb.peer+" · "+nb.name]]);
        return result({deliverText:"Sent to "+nb.peer+" ("+nb.name+")"});
      }
      stepFn("deliver","Deliver","Deliver to "+dstLabel,(stepFn===inStep?srcEdge:dstEdge).name+" sends the packet out of "+route.lan.interface+" to "+dstLabel+".",[["Interface",port(route.lan)],["Host",dstLabel]]);
      return result();
    };
    if (local&&nb) {
      inStep("lookup","VPN lookup","BGP route: "+route.lan.prefix,
        dstIp+" matches "+route.lan.prefix+" in VPN "+vpn.vpn+", a BGP route this edge learned from its neighbor "+nb.peer+" on "+route.lan.interface+". The packet is routed locally and never enters the overlay: no tunnel.",
        [["VPN",vpnText],["Destination",dstIp],["Route",route.lan.prefix],["Learned via","BGP via "+nb.peer],["Interface",route.lan.interface]]);
      return finish(inStep);
    }
    if (local) {
      inStep("lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
        dstIp+" is inside "+route.lan.prefix+", directly connected on "+route.lan.interface+" of this edge. The packet is routed locally and never enters the overlay: no tunnel.",
        [["VPN",vpnText],["Destination",dstIp],["Route",route.lan.prefix],["Learned via","Connected"],["Interface",route.lan.interface]]);
      return finish(inStep);
    }
    inStep("lookup","VPN lookup","OMP route: "+route.lan.prefix,
      dstIp+" matches "+route.lan.prefix+" in VPN "+vpn.vpn+", an OMP route. "+(nb?dstEdge.name+" learned it over BGP from "+nb.peer+" ("+nb.name+") and advertised it into OMP":dstEdge.name+" advertised it to vSmart")+" with its VPN label "+label+", and vSmart reflected it to this edge. "+
      "Its next hops are not IP addresses but TLOCs: the remote edge's system IP, a color, and the encapsulation. There is one path per TLOC; the routing table installs only the best ones (OMP, distance 251).",
      [["VPN",vpnText],["Destination",dstIp],["Route",route.lan.prefix],["Learned via","OMP"],["Next hops",index.tlocsOf.get(dstEdge.id).map(tlocText).join(", ")],
        ["Label",label+" (advertised by "+dstEdge.name+")"],["Originator",dstEdge.name+" · system IP "+dstEdge.systemIp]]);
    if (!tunnel) {
      const colors=(edge)=>index.tlocsOf.get(edge).map((t)=>colorName(t)+(t.transport===down?" (down)":"")).join(", ");
      const restricted=cfg.transports.filter((t)=>t.restrict).map((t)=>t.color);
      inStep("stop","No tunnel","Unreachable: no tunnel to "+dstEdge.name,
        "No TLOC pair can form a BFD session. "+srcEdge.name+" has "+colors(srcEdge.id)+"; "+dstEdge.name+" has "+colors(dstEdge.id)+". "+
        (restricted.length?"Color "+restricted.join(", ")+" is restrict: it builds tunnels only to the same color. ":"")+"Without a tunnel the OMP route cannot be resolved and is not installed.",
        [["Remote edge",dstEdge.name],["Result","No BFD session → unreachable"]]);
      return result({stopText:"No tunnel to "+dstEdge.name});
    }
    const qualifying=best.map(pairText).join(", ")+(best.length>1?" (ECMP: per-flow hash)":"");
    inStep("encap","IPsec","Encrypt into the "+pairText(pick)+" tunnel",
      "The edge resolves the OMP route over the tunnels it has to "+dstEdge.name+". "+
      (all.length>best.length?"The remote TLOC with the highest preference wins ("+(pick.remote.preference??0)+"). ":"")+
      (best.length>1?"Several tunnels qualify with equal preference: a real edge load-shares flows across them; the twin shows the first. ":"")+
      "The packet gets the label "+label+" that "+dstEdge.name+" advertised with the route, is encrypted with IPsec (ESP), and gets an outer IP and UDP header (port 12346 by default) from TLOC "+tunnel.local.ip+" to TLOC "+tunnel.remote.ip+". "+
      "There is no IKE between edges by default: vSmart distributes each TLOC's keys in OMP.",
      [["Tunnel",pairText(pick)],["Outer source",tunnel.local.ip],["Outer destination",tunnel.remote.ip],["BFD session","Up"],
        ["Qualifying tunnels",qualifying],["Encapsulation","IPsec (ESP) over UDP 12346 (base port; each extra color offsets it: 12366, 12386…)"],["VPN label",label+" (illustrative)"]]);
    add(tunnel.local.transport,"transit","Transport","Cross the "+colorOf(cfg,tunnel.local.transport).name+" transport",
      "The "+colorOf(cfg,tunnel.local.transport).name+" network routes only the outer IP/UDP header, "+tunnel.local.ip+" → "+tunnel.remote.ip+". It never sees VPN "+vpn.vpn+" or the inner addresses.",
      [["Outer",tunnel.local.ip+" → "+tunnel.remote.ip+" · UDP"],["Color",tunnel.local.color]]);
    outStep("decap","Decap","Decrypt and read the VPN label",
      dstEdge.name+" decrypts the packet with the inbound SA of its local TLOC ("+tunnel.remote.color+") and identifies the sender as "+srcEdge.systemIp+" / "+tunnel.local.color+". The VPN label "+label+" is the one it advertised for VPN "+vpn.vpn+", so the inner packet is looked up in that VPN's table.",
      [["Decrypted","Inbound SA, from "+tunnel.local.ip],["VPN label",label+" → VPN "+vpn.vpn+" (illustrative)"]]);
    if (nb) outStep("egress-lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
      dstIp+" matches "+route.lan.prefix+", a BGP route learned from "+nb.peer+" ("+nb.name+") on "+route.lan.interface+": the next hop is that peer, not an OMP path. eBGP's distance (20) is also lower than OMP's (251).",
      [["Route",route.lan.prefix+" · BGP"],["Next hop",nb.peer],["Interface",route.lan.interface]]);
    else outStep("egress-lookup","VPN lookup","Look up "+dstIp+" in VPN "+vpn.vpn,
      dstIp+" is inside "+route.lan.prefix+", directly connected on "+route.lan.interface+".",
      [["Route",route.lan.prefix+" · connected"],["Interface",route.lan.interface]]);
    return finish(outStep);
  }
  return {trace,routeLookup,decide,tunnels,checkFor};
})();

if (typeof module!=="undefined") module.exports=SdwanLab;
