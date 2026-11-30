"use strict";
// Cisco SD-Access forwarding model (Catalyst 9000, IOS XE 17.x). trace() is a pure function returning a Packet Walk run.
//
// What it models:
// - Ingress classification on the fabric edge: the access VLAN puts the host in an IP pool, the pool in a VN (VN = VRF =
//   LISP L3 instance-id), and ISE (802.1X/MAB) or a static binding gives the host its SGT. The default gateway is the
//   anycast gateway: the same IP and MAC on every edge.
// - LISP resolution in the VN's instance-id: a map-cache hit; a miss → Map-Request to the control plane (collocated
//   with the border) → proxy Map-Reply; a negative Map-Reply (forward-native) → use-petr → the border's RLOC.
// - VXLAN-GPO encapsulation between Loopback0 RLOCs (UDP 4789, flags G=1 I=1, VNI = instance-id, Group Policy ID =
//   source SGT) over an IS-IS underlay; intermediate nodes route only the outer header.
// - Group-based policy (SGACL) at the egress edge after decap: the destination SGT comes from the egress edge's local
//   binding, never from the header. One matrix (cell → SGACL ACEs → the cell's catch-all → matrix default).
// - The border as proxy ETR: decap into the VRF, a route lookup over what the fusion device advertises, and a VRF-lite
//   hand-off (802.1Q per VN). VNs are isolated: a VN with no route is a dead end.
// ISE is drawn as a controller with control links only: it never forwards data. Catalyst Center appears only in text.
// Simplifications are listed in the pack's Model scope notes.
const SdaLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const ORIG="Original packet", FAB="VXLAN-GPO · SD-Access fabric";
  const edgeStandby=["Lookup","GPO","SGACL"], borderStandby=["MS/MR","Decap","VRF"];
  const overlaps=(p,q)=>inPrefix(p,q.network)||inPrefix(q,p.network);
  const hex4=(n)=>"0x"+n.toString(16).padStart(4,"0");

  // What the control plane knows in one VN: a registered host (/32 from its edge), a prefix the internal border
  // registered, an address inside a fabric pool that no edge registered, or nothing: then the negative Map-Reply covers
  // the shortest prefix around the address that overlaps no registered space (forward-native, so use-petr → border).
  function resolveEid(cfg,index,vnId,ip) {
    const n=ipNumber(ip), b=index.border;
    const ep=cfg.endpoints.find((e)=>index.pools.get(e.pool).vn===vnId&&e.ip===ip);
    if (ep) return {kind:"eid",ep,prefix:ip+"/32",node:ep.edge,rloc:index.edges.get(ep.edge).rloc};
    const internal=(b.internalPrefixes??[]).filter((x)=>x.vn===vnId);
    const hit=internal.map((x)=>({x,p:parsePrefix(x.prefix)})).filter(({p})=>inPrefix(p,n)).sort((a,c)=>c.p.length-a.p.length)[0];
    if (hit) return {kind:"internal",prefix:hit.x.prefix,node:b.id,rloc:b.rloc};
    // The largest prefix around the address, from length `from`, that overlaps none of `space`.
    const hole=(from,space)=>{
      for (let len=from;len<=32;len++) {
        const size=2**(32-len), network=Math.floor(n/size)*size, p={ip:network,length:len,size,network};
        if (!space.some((q)=>overlaps(p,q))) return ipString(network)+"/"+len;
      }
      return ip+"/32";
    };
    // Inside a pool (a configured EID-prefix) but not registered: the Map-Server answers with a negative Map-Reply
    // for the unregistered hole around it (TTL 1 minute). Registered space there is the hosts' /32s.
    const pool=index.poolsOf.get(vnId).find((p)=>inPrefix(parsePrefix(p.prefix),n));
    if (pool) {
      const hosts=cfg.endpoints.filter((e)=>index.pools.get(e.pool).vn===vnId).map((e)=>parsePrefix(e.ip+"/32"));
      return {kind:"unregistered",pool,prefix:hole(parsePrefix(pool.prefix).length,hosts),node:b.id,rloc:b.rloc};
    }
    const space=[...index.poolsOf.get(vnId).map((p)=>p.prefix),...internal.map((x)=>x.prefix)].map(parsePrefix);
    return {kind:"negative",prefix:hole(0,space),node:b.id,rloc:b.rloc};
  }

  // The border's VRF table for one VN: what the fusion device advertises (and the internal prefixes it learned the
  // same way). Longest match.
  function borderRoute(cfg,index,vnId,ip) {
    const n=ipNumber(ip);
    const routes=[...cfg.fusion.routes.filter((r)=>r.vn===vnId),...(index.border.internalPrefixes??[]).filter((r)=>r.vn===vnId)];
    return routes.map((r)=>({r,p:parsePrefix(r.prefix)})).filter(({p})=>inPrefix(p,n)).sort((a,c)=>c.p.length-a.p.length)[0]?.r??null;
  }

  // The SGACL decision for one source and destination SGT, as the egress edge applies it.
  // Order: the matrix cell → its SGACL's ACEs, first match → the cell's catch-all (final) → the matrix default.
  const aceText=(a)=>a.action+" "+a.protocol.toLowerCase()+(a.dstPort!==undefined?" dst eq "+a.dstPort:"");
  function decide(cfg,srcSgt,dstSgt,flow) {
    const group=(sgt)=>cfg.groups.find((g)=>g.sgt===sgt);
    const sg=group(srcSgt), dg=group(dstSgt), def=cfg.matrix.defaultAction;
    const name=(g,sgt)=>sgt+" "+(g?g.name:"unknown");
    const cell=sg&&dg&&cfg.matrix.cells.find((c)=>c.src===sg.id&&c.dst===dg.id);
    if (!cell) return {permits:def==="permit",cell:null,checked:[],
      text:"The matrix has no cell for "+name(sg,srcSgt)+" → "+name(dg,dstSgt)+", so the default applies: "+def+" ip."};
    const acl=cell.sgacl?cfg.sgacls.find((a)=>a.id===cell.sgacl):null;
    const matches=(a)=>a.protocol==="ip"||a.protocol===flow.protocol&&(a.dstPort===undefined||flow.protocol!=="ICMP"&&a.dstPort===flow.dstPort);
    const aces=acl?.aces??[], i=aces.findIndex(matches), ace=i<0?null:aces[i];
    const checked=ace?aces.slice(0,i+1):aces;
    const cellText="Cell "+sg.name+" → "+dg.name+": "+(acl?acl.name:"no SGACL")+(cell.final?", then "+cell.final+" ip":"");
    if (ace) return {permits:ace.action==="permit",cell,sgacl:acl,ace,checked,cellText,text:cellText+". "+acl.name+" matches \""+aceText(ace)+"\": "+ace.action+"."};
    if (cell.final) return {permits:cell.final==="permit",cell,sgacl:acl,final:cell.final,checked,cellText,
      text:cellText+". "+(acl?"No ACE of "+acl.name+" matches, so the cell's catch-all applies":"The cell's catch-all applies")+": "+cell.final+" ip."};
    return {permits:def==="permit",cell,sgacl:acl,checked,cellText,text:cellText+". No ACE matches and the cell has no catch-all, so the matrix default applies: "+def+" ip."};
  }
  function policyBadge(d) {
    const mark=d.permits?"✓ ":"✕ ";
    const text=d.ace?d.sgacl.name+" "+d.ace.action+" "+d.ace.protocol.toLowerCase()+(d.ace.dstPort!==undefined?" "+d.ace.dstPort:""):
      d.final?d.final+" ip":"default "+(d.permits?"permit":"deny")+" ip";
    return {text:mark+text,tone:d.permits?"permit":"deny"};
  }

  // ---- One CLI command per step (IOS XE 17.x on Catalyst 9000), filled from the trace ----
  function checkFor(s,c) {
    const here=c.nodes[s.at]?.label??c.srcEdge.name;
    const ck=(cmd,why,approx=false,on=here)=>({on,cmd,why,approx});
    const iid=c.vn.instanceId, vrf=c.vn.name;
    const tgt=c.target, rlocName=tgt?tgt.name+" ("+tgt.rloc+")":"";
    switch (s.id) {
      case "ingress":
        return c.src.assignedBy==="static"?ck("show cts role-based sgt-map vrf "+vrf+" all","The row for "+c.src.ip+" shows SGT "+c.srcGroup.sgt+" with source CLI: a static IP-to-SGT binding.",true):
          ck("show access-session interface "+c.src.port+" details","Status Authorized (dot1x or mab), and under Server Policies: SGT Value: "+c.srcGroup.sgt+". ISE returned the SGT in the authorization result; the edge binds "+c.src.ip+" to it.");
      case "lookup":
        if (c.local) return ck("show lisp instance-id "+iid+" ipv4 database","Lists "+c.dstIp+"/32 with locator "+c.srcEdge.rloc+" (this edge's Loopback0): a local EID, so there is no map-cache lookup and no encapsulation.",true);
        if (!c.learned) return ck("show lisp instance-id "+iid+" ipv4 map-cache","No entry for "+c.dstIp+" yet: 0.0.0.0/0 with action static-send-map-request, Encapsulating to proxy ETR "+c.border.rloc+", plus a send-map-request entry per fabric pool prefix ("+c.vnPools.join(", ")+"). Run it again after the reply: the new entry is there.",true);
        // a learned run, then a down PETR/CP or an unregistered address: the same command shows why
        return mapCacheCheck(c,ck);
      case "map-request":
        if (c.res.kind==="unregistered") return ck("show lisp instance-id "+iid+" ipv4 server "+c.dstIp+"/32","No registration for "+c.dstIp+": the answer is a negative Map-Reply for "+c.res.prefix+", the unregistered space inside "+c.res.pool.prefix+".",true);
        if (c.res.kind==="negative") return ck("show lisp instance-id "+iid+" ipv4 server","The registered EID-prefixes in instance-id "+iid+" (the pools, the hosts' /32s, the internal border's prefixes): none covers "+c.dstIp+", so the answer is a negative Map-Reply.",true);
        return ck("show lisp instance-id "+iid+" ipv4 server "+c.res.prefix,c.res.prefix+" is registered (yes), last registered by "+tgt.rloc+" ("+tgt.name+")"+(c.res.kind==="eid"?", with proxy-reply: the control plane answers for it.":"."),true);
      case "map-reply": return mapCacheCheck(c,ck);
      case "encap": return ck("show ip route "+tgt.rloc,"Known via \"isis\": "+tgt.rloc+"/32, the Loopback0 of "+tgt.name+", through "+c.ecmp.map((i)=>i.name).join(" and ")+(c.ecmp.length>1?" (equal cost)":"")+". An RLOC must be reachable as a /32 in the underlay before the edge encapsulates to it.",true);
      case "transit": return ck("show ip cef "+tgt.rloc,tgt.rloc+"/32 (IS-IS) with the next hop on the link toward "+tgt.name+". "+c.inter.name+" routes only on the outer destination; it runs no LISP and knows no VN or SGT.",true);
      case "decap":
        if (c.toBorder) return ck("show lisp instance-id "+iid+" ipv4","Lists the proxy ETR (PETR) role for instance-id "+iid+", tied to VRF "+vrf+": the border decapsulates what edges send it with use-petr.",true);
        return ck("show lisp instance-id "+iid+" ipv4 database","Lists "+c.dstIp+"/32 with locator "+tgt.rloc+": the inner destination is a local EID of this edge.",true);
      case "egress-lookup": return ck("show device-tracking database address "+c.dstIp,c.dstIp+" with MAC "+c.dstEp.mac+" on "+c.dstEp.port+", VLAN "+c.dstPool.vlan+", state REACHABLE.");
      case "policy": {
        const d=c.decision, from=c.srcGroup.sgt, to=c.dstGroup.sgt;
        const ise=" The matrix is authored in Catalyst Center (Policy > Group-Based Access Control), synced to ISE (Work Centers > TrustSec > TrustSec Policy > Egress Policy > Matrix), and ISE pushes it to the switches.";
        if (c.local&&d.permits) return ck("show running-config | include cts role-based enforcement",(c.bridged?"cts role-based enforcement vlan-list "+c.srcPool.vlan+" must be listed: SGACLs on traffic bridged inside a VLAN need it (Catalyst Center provisions it on fabric VLANs).":
          "Global cts role-based enforcement must be listed: SGACLs on routed traffic need it.")+ise);
        if (!d.permits) return ck("show cts role-based counters from "+from+" to "+to,"The SW-Denied or HW-Denied column for "+from+" → "+to+" goes up with every dropped packet."+ise,true);
        if (!d.cell) return ck("show cts role-based permissions default","IPv4 Role-based permissions default: Permit IP. No cell exists for "+from+" → "+to+"."+ise,true);
        return ck("show cts role-based permissions from "+from+" to "+to,"IPv4 Role-based permissions from group "+from+":"+c.srcGroup.name+" to group "+to+":"+c.dstGroup.name+": "+(d.sgacl?d.sgacl.name+" (ISE adds a version suffix)":"")+(d.final?", then the catch-all "+d.final+" ip":"")+
          (d.sgacl?". show cts rbacl "+d.sgacl.name+" lists its ACEs.":".")+ise,true);
      }
      case "border-route":
        return ck("show ip bgp vpnv4 vrf "+vrf+" "+c.dstIp,c.route?"Best path "+c.route.prefix+", learned over eBGP from "+c.fusion.name+" on the VLAN "+c.handoff.vlan+" hand-off.":"% Network not in table: "+c.fusion.name+" advertises nothing into VRF "+vrf+" that covers "+c.dstIp+".");
      case "deliver":
        if (c.toBorder) return ck("show ip bgp vpnv4 vrf "+vrf+" summary","The eBGP neighbor on the VLAN "+c.handoff.vlan+" hand-off ("+c.fusion.name+") is up: State/PfxRcd shows a prefix count.");
        if (c.bridged) return ck("show mac address-table address "+c.dstEp.mac,c.dstEp.mac+" in VLAN "+c.dstPool.vlan+" on "+c.dstEp.port+".");
        return ck("show ip arp vrf "+vrf+" "+c.dstIp,c.dstIp+" at "+c.dstEp.mac+", interface Vlan"+c.dstPool.vlan+".");
      case "stop":
        if (c.self) return ck("show device-tracking database address "+c.dstIp,"One host, one binding: there is no second host to send to.");
        if (c.inbound) return ck("show ip bgp vpnv4 vrf "+vrf+" summary","Traffic from outside enters on the border's hand-off; the twin does not model that direction.",true,c.border.name);
        if (c.l2) return ck("show lisp instance-id "+c.srcPool.l2InstanceId+" ethernet database","Same-subnet traffic between edges uses the pool's L2 instance-id "+c.srcPool.l2InstanceId+" (L2 VNI), which the twin does not model.",true);
        if (c.cpDown) return ck("show lisp session","The session to the Map-Server "+c.border.rloc+" is down: no Map-Request can be answered.",true);
        if (c.petrDown) return ck("show ip route "+c.border.rloc,"% Subnet not in table: "+c.border.name+"'s Loopback0 has left IS-IS, so nothing can be encapsulated to it.");
        if (c.noUnderlay) return ck("show ip route "+tgt.rloc,"% Subnet not in table: no IS-IS path reaches "+rlocName+".");
        if (c.res?.kind==="unregistered") return ck("show lisp instance-id "+iid+" ipv4 server "+c.dstIp+"/32","No registration: no edge has a host at "+c.dstIp+" in pool "+c.res.pool.name+".",true);
        return ck("show ip bgp vpnv4 vrf "+vrf+" "+c.dstIp,c.route?"Best path "+c.route.prefix+" toward "+c.fusion.name+": the packet leaves VRF "+vrf+"; reaching another VN takes route leaking on the fusion device (not modelled).":
          "% Network not in table: VRF "+vrf+" has no route for "+c.dstIp+".");
      default: return null;
    }
  }
  function mapCacheCheck(c,ck) {
    const iid=c.vn.instanceId, r=c.res;
    if (r.kind==="negative") return ck("show lisp instance-id "+iid+" ipv4 map-cache "+c.dstIp,"The longest match is the negative entry "+r.prefix+", action forward-native, and the edge encapsulates to the proxy ETR "+c.border.rloc+" (use-petr).",true);
    if (r.kind==="unregistered") return ck("show lisp instance-id "+iid+" ipv4 map-cache "+c.dstIp,"The longest match is the negative entry "+r.prefix+" (inside pool "+r.pool.prefix+", TTL 1 minute), action forward-native, Encapsulating to proxy ETR "+c.border.rloc+".",true);
    return ck("show lisp instance-id "+iid+" ipv4 map-cache "+r.prefix,r.prefix+", via map-reply, complete; Locator "+r.rloc+" ("+c.target.name+"), state up.",true);
  }

  // ---- Packet x-ray: the packet as it arrives (run.packet) and the header stack after each step ----
  const eth=(src,dst,desc)=>({id:"eth",name:"Ethernet",group:ORIG,fields:[["src",src],["dst",dst]],...(desc?{desc}:{})});
  const ipL=(src,dst)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src],["dst",dst]]});
  const l4=(protocol,srcPort,dstPort)=>protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:
    {id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
  const swap=(stack,id,layer)=>stack.map((l)=>l.id===id?layer:l);
  // The outer UDP source port is a hash of the inner flow (entropy for ECMP in the underlay): illustrative.
  const entropy=(c)=>String(49152+(ipNumber(c.src.ip)+ipNumber(c.dstIp)*7+c.srcPort*31+c.dstPort)%16384);
  function packetsFor(steps,c) {
    const arrival=c.inbound?[ipL(c.externalIp,c.dstIp),l4(c.protocol,c.srcPort,c.dstPort)]:[eth(c.src.mac,c.bridged?c.dstEp.mac:c.srcPool.gatewayMac),ipL(c.src.ip,c.dstIp),l4(c.protocol,c.srcPort,c.dstPort)];
    const hop=(a,b)=>({id:"outer-eth",name:"Outer Ethernet",group:FAB,fields:[["src",a+" MAC"],["dst",b+" MAC"]],desc:["src","dst"]});
    const routed=()=>eth(c.dstPool.gatewayMac,c.dstEp.mac);
    // The SGT is not a header field of the original packet: a description in the slot, shown where the edge holds it.
    const sgt=(stack,how)=>stack.map((l)=>l.id==="ip"?{...l,fields:[...l.fields,["SGT",c.srcGroup.sgt+" ("+how+")"]],desc:["SGT"]}:l);
    const policyReads={l4:c.decision?.checked?.some((a)=>a.protocol!=="ip")?["ports","type"]:[]};
    return Xray.walk(steps,arrival,(s,stack)=>({
      lookup:()=>c.bridged?{read:{eth:["dst"]}}:c.local?{stack:swap(stack,"eth",routed()),read:{ip:["dst"]}}:{read:{ip:["dst"]}},
      // The ingress edge routed the packet: the inner Ethernet header now carries the edge's SVI (anycast gateway) MAC and a
      // fixed placeholder destination that the egress edge ignores.
      encap:()=>({stack:[hop(c.srcEdge.name,c.inter.name),
        {id:"outer-ip",name:"Outer IP",group:FAB,fields:[["src",c.srcEdge.rloc],["dst",c.target.rloc]]},
        {id:"outer-udp",name:"UDP",group:FAB,fields:[["src port",entropy(c)],["dst port","4789"]],approx:["src port"]},
        {id:"vxlan",name:"VXLAN-GPO",group:FAB,fields:[["flags","G=1 I=1"],["Group Policy ID",c.srcGroup.sgt+" ("+hex4(c.srcGroup.sgt)+")"],["VNI",String(c.vn.instanceId)]]},
        ...swap(stack,"eth",{...eth(c.srcPool.gatewayMac,"placeholder",["dst"]),approx:["dst"]})]}),
      transit:()=>({stack:swap(stack,"outer-eth",hop(c.inter.name,c.target.name)),read:{"outer-ip":["dst"]}}),
      decap:()=>({stack:c.toBorder?stack.filter((l)=>l.group!==FAB):sgt(stack.filter((l)=>l.group!==FAB),"from the GPO header, at decap")}),
      "egress-lookup":()=>({stack:swap(stack,"eth",routed()),read:{ip:["dst"]}}),
      // The decision used the source SGT: from the decapsulated GPO header, or the edge's own binding for local traffic.
      policy:()=>({stack:c.local?sgt(stack,"local binding"):stack,read:{...policyReads,ip:["SGT"]}}),
      deliver:()=>({stack:swap(stack,"ip",ipL(c.src.ip,c.dstIp))}),
      "border-route":()=>c.route?{stack:[eth(c.border.name+" Vlan"+c.handoff.vlan+" MAC",c.fusion.name+" MAC",["src","dst"]),
        {id:"dot1q",name:"802.1Q",group:ORIG,fields:[["VLAN",String(c.handoff.vlan)]]},...stack.filter((l)=>l.id!=="eth")],read:{ip:["dst"]}}:{read:{ip:["dst"]}},
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine}=flow;
    const srcPort=flow.srcPort??51000, down=unavailableSpine, learned=flow.learned??true;
    const border=index.border, fusion=cfg.fusion, ise={id:"ise",name:cfg.ise.name};
    const inbound=flow.source==="ext";
    const src=inbound?null:index.endpoints.get(flow.source);
    const outside=flow.destination==="ext";
    let dstEp=outside?null:index.endpoints.get(flow.destination);
    const anchor=src??dstEp;
    const srcPool=index.pools.get(anchor.pool), vn=index.vns.get(srcPool.vn), srcEdge=index.edges.get(anchor.edge);
    const srcGroup=index.groups.get(anchor.group);
    const dstIp=inbound?dstEp.ip:outside?flow.externalIp:dstEp.ip;
    const res=inbound?null:resolveEid(cfg,index,vn.id,dstIp);
    if (outside&&res?.kind==="eid") dstEp=res.ep;     // an "outside" address that is really a fabric host in this VN
    const dstPool=dstEp&&index.pools.get(dstEp.pool), dstGroup=dstEp&&index.groups.get(dstEp.group);
    const crossVn=Boolean(dstEp)&&dstPool.vn!==vn.id;
    const bridged=!inbound&&Boolean(dstEp)&&dstEp.pool===src.pool;
    const local=!inbound&&res?.kind==="eid"&&res.ep.edge===srcEdge.id;
    // Same subnet on another edge, or an unregistered address in the source's own subnet: L2 (not modelled).
    const unregistered=res?.kind==="unregistered";
    const l2=bridged&&!local||unregistered&&res.pool.id===src.pool;
    const toBorder=res&&(res.kind==="negative"||res.kind==="internal"||unregistered);
    const target=res?.node?index.edges.get(res.node)??border:null;
    const borderDown=down===border.id;
    const handoff=border.handoff.vlans.find((v)=>v.vn===vn.id);
    const route=toBorder&&!unregistered?borderRoute(cfg,index,vn.id,dstIp):null;
    // The underlay: the first intermediate node that is up and linked to both RLOC nodes; all such nodes are ECMP.
    const linked=(a,i)=>cfg.links.some(([x,y])=>x===a&&y===i);
    const ecmp=target&&!local?cfg.intermediates.filter((i)=>i.id!==down&&linked(srcEdge.id,i.id)&&linked(target.id,i.id)):[];
    const inter=ecmp[0];

    // ---- Nodes and links ----
    const appAt=inbound?dstEp.edge:outside&&!dstEp||toBorder?border.id:dstEp.edge;
    const leafIds=[...cfg.edges.map(({id})=>id),border.id];
    const plan=Core.layout.fabric(leafIds,cfg.intermediates.map(({id})=>id),[...new Set([srcEdge.id,appAt,border.id])]), xyz=plan.xyz;
    const nodes={};
    const open=(id,standby)=>plan.compact.has(id)?{compact:true}:id===down?{}:{pipeline:true,standby};
    for (const e of cfg.edges) nodes[e.id]={type:"Edge",label:e.name,tep:e.rloc,xyz:xyz[e.id],...open(e.id,edgeStandby)};
    nodes[border.id]={type:"Border",label:border.name,tep:border.rloc,xyz:xyz[border.id],...open(border.id,borderStandby)};
    for (const i of cfg.intermediates) nodes[i.id]={type:"Intermediate",label:i.name,xyz:xyz[i.id]};
    const upper=cfg.intermediates.map(({id})=>xyz[id]);
    nodes[ise.id]={type:"Controller",label:ise.name,xyz:[0,Math.max(...upper.map((p)=>p[1]))+1.6,Math.min(...upper.map((p)=>p[2]))-2.4]};
    const port=(ep)=>ep.port+" · VLAN "+index.pools.get(ep.pool).vlan;
    const fusionPort=border.handoff.interface+" · VLAN "+(handoff?.vlan??"—");
    const fusionNode=(x)=>({type:"Router",label:fusion.name,port:fusionPort,xyz:[x,0,3.5]});
    nodes.web=inbound?fusionNode(xyz[border.id][0]):{type:"Endpoint",label:src.name,port:port(src),xyz:[xyz[srcEdge.id][0]+(local?-1.5:0),0,3.5]};
    nodes.app=appAt===border.id&&!inbound?fusionNode(xyz[border.id][0]):{type:"Endpoint",label:dstEp.name,port:port(dstEp),xyz:[xyz[appAt][0]+(local?1.5:0),0,3.5]};
    const links=[["web",inbound?border.id:srcEdge.id],["app",appAt],...cfg.links.map(([a,b])=>[a,b]),
      ...leafIds.filter((id)=>!plan.compact.has(id)&&id!==down).map((id)=>[id,ise.id,{kind:"control"}])];

    // ---- Steps ----
    const steps=[];
    const add=(at,id,label,title,detail,facts,extra)=>steps.push({id,label,title,at,detail,facts,...extra});
    const inStep=(...a)=>add(srcEdge.id,...a);
    const vnText=vn.name+" · instance-id "+vn.instanceId;
    const sgtText=(g)=>g.sgt+" "+g.name;
    // The app node's label: the destination host, or the fusion device when the packet leaves through the border.
    const host=unregistered?dstIp+" (no host)":appAt===border.id&&!inbound?fusion.name:dstEp.name;
    const fact=(k,v)=>[k,String(v)];
    let decision=null, stopCtx={};
    const result=(extra={})=>{
      const ctx={nodes,vn,src,srcPool,srcEdge,srcGroup,dstIp,dstEp,dstPool,dstGroup,res,target,inter,ecmp,border,fusion,handoff,route,decision,
        learned,local,bridged,toBorder,protocol,srcPort,dstPort,inbound,l2,externalIp:flow.externalIp,vnPools:index.poolsOf.get(vn.id).map((p)=>p.prefix),...stopCtx};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      if (!learned&&steps.some((s)=>s.id==="map-request")) {
        let leg=1;
        for (const s of steps) { if (s.id==="map-request") leg=2; if (s.id==="encap") leg=3; s.leg=leg; }
        extra.legs=[{label:"Data · "+srcEdge.name+" · first packet",color:"#5cc8e6"},{label:"LISP control · UDP 4342 · the first packet goes to the PETR or is dropped",color:"#b28cff"},
          {label:"Data · VXLAN-GPO",color:"#5cc8e6"}];
      }
      return {nodes,links,steps,outcome:"deliver",spine:steps.some((s)=>s.id==="transit")?inter.id:undefined,unavailableSpine,local,protocol,dstPort,srcPort,learned,
        source:src??{name:"Outside "+flow.externalIp},destination:dstEp??{name:dstIp},host,vn:vn.name,instanceId:vn.instanceId,
        srcSgt:inbound?undefined:srcGroup.sgt,dstSgt:dstGroup?.sgt,packet,...extra};
    };

    // Traffic from outside the fabric (in through the border) is not modelled in v1.
    if (inbound) {
      add(border.id,"stop","Scope","Inbound from outside is not modelled",
        "Traffic from outside the fabric enters "+border.name+" on the "+fusion.name+" hand-off and would be looked up in LISP there (the border acts as an ITR). The twin models traffic that starts on a fabric edge: pick a fabric host as the source.",
        [fact("Hand-off",fusionPort)]);
      return result({outcome:"unsupported",stopText:"Inbound from outside is not modelled"});
    }

    if (flow.source===flow.destination) {
      inStep("stop","Same","Source and destination are the same host",src.name+" cannot send a packet across the fabric to itself: pick two different hosts.",[fact("Host",src.name)]);
      stopCtx={self:true};
      return result({outcome:"unsupported",stopText:"Source and destination are the same host"});
    }
    inStep("ingress","Ingress","Classify: pool "+srcPool.name+", VN "+vn.name+", SGT "+srcGroup.sgt,
      src.name+" ("+src.ip+", "+src.mac+") sends a packet to "+dstIp+". It arrives untagged on "+srcEdge.name+" "+src.port+", an access port in VLAN "+srcPool.vlan+": pool "+srcPool.name+" ("+srcPool.prefix+") in VN "+vn.name+
      ". A VN is a VRF on the edge and a LISP L3 instance-id ("+vn.instanceId+") in the overlay. "+
      (src.assignedBy==="static"?"Its SGT "+sgtText(srcGroup)+" comes from a static binding on the edge.":"ISE authorized the session (802.1X or MAB) and returned SGT "+sgtText(srcGroup)+", so the edge binds "+src.ip+" to it.")+
      " The SGT is not in the frame: it is a binding on this edge until the packet is encapsulated. "+
      (bridged?"The destination is in the same subnet, so the host sent the frame straight to "+dstEp.name+"'s MAC.":"The host's default gateway is the anycast gateway "+srcPool.gateway+" ("+srcPool.gatewayMac+"): the same IP and MAC on every edge, with no HSRP, so the first hop is always the local edge."),
      [fact("Interface",port(src)),fact("Pool",srcPool.name+" · "+srcPool.prefix),fact("VN",vnText),fact("Source SGT",sgtText(srcGroup)),
        fact("Assigned by",src.assignedBy==="static"?"Static binding":"ISE (802.1X/MAB)"),fact("Gateway",srcPool.gateway+" · "+srcPool.gatewayMac+" (anycast)")]);

    if (l2) {
      inStep("stop","Scope","Same subnet across edges is not modelled",
        (dstEp?dstEp.name+" is in the same pool ("+srcPool.prefix+") on "+index.edges.get(dstEp.edge).name+".":dstIp+" is in the source's own subnet ("+srcPool.prefix+") and no edge registered it: the host ARPs for it directly.")+" Bridging between edges uses the pool's L2 instance-id "+srcPool.l2InstanceId+
        " (L2 VNI, ARP resolved through the control plane), which the twin does not model. Traffic between different pools, or within one edge, is modelled.",
        [fact("L2 instance-id",srcPool.l2InstanceId)]);
      stopCtx={l2:true};
      return result({outcome:"unsupported",stopText:"Same-subnet traffic between edges is not modelled"});
    }

    // Policy at the egress edge: the destination SGT is the egress edge's local binding.
    const enforce=(at,edgeName)=>{
      decision=decide(cfg,srcGroup.sgt,dstGroup.sgt,{protocol,dstPort});
      add(at,"policy","SGACL",(decision.permits?"Permit: ":"Drop: ")+sgtText(srcGroup)+" → "+sgtText(dstGroup),
        (local?"Source and destination are on this edge, so it enforces the policy itself: the source SGT comes from its own binding for "+src.ip+". "+
          (bridged?"The traffic is bridged inside VLAN "+srcPool.vlan+", so enforcement needs cts role-based enforcement vlan-list "+srcPool.vlan+" (Catalyst Center provisions it on fabric VLANs). ":
            "The traffic is routed, so enforcement needs the global cts role-based enforcement (Catalyst Center provisions it). "):
          edgeName+" reads the source SGT "+srcGroup.sgt+" from the VXLAN-GPO Group Policy ID. ")+
        "The destination SGT "+dstGroup.sgt+" comes from "+edgeName+"'s local binding for "+dstEp.name+" ("+(dstEp.assignedBy==="static"?"static":"from ISE")+"): only the edge that owns the destination knows it, so SD-Access enforces group policy at the egress edge, and the header never carries a destination group. "+
        decision.text+(decision.permits?" SGACLs are stateless: the reply is checked again in its own direction.":" The packet is dropped here, after it crossed the fabric: the ingress edge cannot know the destination's group."),
        [fact("Source SGT",sgtText(srcGroup)+(local?" (local binding)":" (Group Policy ID)")),fact("Destination SGT",sgtText(dstGroup)+" (binding on "+edgeName+")"),
          fact("Matrix cell",decision.cell?decision.cellText.replace(/^Cell /,""):"None → default "+cfg.matrix.defaultAction+" ip"),
          fact("Matched",decision.ace?decision.sgacl.name+": "+aceText(decision.ace):decision.final?"Catch-all: "+decision.final+" ip":"Matrix default: "+cfg.matrix.defaultAction+" ip"),
          fact("Result",decision.permits?"Permit":"Drop"),fact("Enforced on",edgeName+(local?" (local)":" (egress)"))],
        {badge:policyBadge(decision)});
      return decision.permits;
    };
    const deliverHost=(at,edgeName)=>{
      add(at,"deliver","Deliver","Deliver to "+dstEp.name,edgeName+" sends the frame out of "+dstEp.port+", untagged in access VLAN "+dstPool.vlan+", to "+dstEp.name+" ("+dstEp.mac+").",
        [fact("Interface",port(dstEp)),fact("Host",dstEp.name+" · "+dstEp.mac)]);
      return result();
    };

    if (local) {
      inStep("lookup",bridged?"Bridge":"EID",bridged?"Same VLAN: bridge to "+dstEp.name:"Local EID: route to "+dstEp.name,
        dstIp+" is a local EID: "+srcEdge.name+" registered it itself (it is in this edge's LISP database), on "+dstEp.port+". "+
        (bridged?"Same pool and VLAN, so the edge bridges the frame in VLAN "+srcPool.vlan+".":"The edge routes it in VRF "+vn.name+" from pool "+srcPool.name+" to pool "+dstPool.name+": the inner Ethernet header is rewritten to the "+dstPool.name+" anycast gateway MAC → "+dstEp.name+"'s MAC.")+
        " The packet never enters the overlay: no map-cache, no VXLAN.",
        [fact("Instance-id",vn.instanceId),fact("Destination",dstIp+" · local EID"),fact("Interface",port(dstEp)),fact("Forwarding",bridged?"Bridged in VLAN "+srcPool.vlan:"Routed in VRF "+vn.name)]);
      if (!enforce(srcEdge.id,srcEdge.name)) return result({outcome:"deny"});
      return deliverHost(srcEdge.id,srcEdge.name);
    }

    // ---- LISP resolution ----
    const kindText={eid:dstIp+"/32 → RLOC "+(target?.rloc)+" ("+target?.name+")",internal:res.prefix+" → RLOC "+border.rloc+" ("+border.name+", internal border)",
      negative:"Negative "+res.prefix+" · forward-native → PETR "+border.rloc,
      unregistered:"Negative "+res.prefix+" (inside pool "+res.pool?.name+") · TTL 1 min → PETR "+border.rloc}[res.kind];
    const resultLabel={eid:"→ "+(target?.rloc),internal:"→ "+border.rloc+" (border)",negative:"negative · use PETR",unregistered:"negative · 1 min · PETR"}[res.kind];
    const neg=res.kind==="negative"||unregistered;
    if (learned) {
      const what={eid:"The map-cache already holds "+dstIp+"/32 → RLOC "+target?.rloc+" ("+target?.name+"), from an earlier Map-Reply.",
        internal:"The map-cache already holds "+res.prefix+" → RLOC "+border.rloc+": the internal border registered that prefix in LISP, so it resolves like a host.",
        negative:"No fabric EID covers "+dstIp+". The map-cache holds the negative entry "+res.prefix+" from an earlier negative Map-Reply, action forward-native: with use-petr the edge encapsulates such traffic to the proxy ETR, "+border.name+" ("+border.rloc+").",
        unregistered:dstIp+" is inside pool "+res.pool?.name+" ("+res.pool?.prefix+"), but no edge registered a host there. The map-cache holds the negative entry "+res.prefix+
          " (the unregistered hole inside the pool, TTL 1 minute) from an earlier negative Map-Reply: forward-native, so with use-petr the edge encapsulates it to "+border.name+" ("+border.rloc+")."}[res.kind];
      inStep("lookup","Lookup","Map-cache: "+(neg?"negative, use PETR":res.prefix),
        srcEdge.name+" looks up "+dstIp+" in instance-id "+vn.instanceId+" (VRF "+vn.name+"). "+what+" The overlay has no routing protocol carrying host routes: LISP resolves destinations on demand.",
        [fact("Instance-id",vn.instanceId),fact("Destination",dstIp),fact("Map-cache",kindText),fact("Action",neg?"forward-native → use-petr":"encapsulate")]);
    } else {
      inStep("lookup","Lookup","Map-cache miss for "+dstIp,
        srcEdge.name+" looks up "+dstIp+" in instance-id "+vn.instanceId+" (VRF "+vn.name+"): no positive entry covers it, only 0.0.0.0/0 (static-send-map-request) and a send-map-request entry per fabric pool prefix. "+
        "It sends a Map-Request to the Map-Resolver, "+border.name+" ("+border.rloc+"). The control plane is collocated with the border in this fabric.",
        [fact("Instance-id",vn.instanceId),fact("Destination",dstIp),fact("Map-cache","Miss → send-map-request"),fact("Map-Resolver",border.name+" · "+border.rloc)]);
      if (borderDown) {
        inStep("stop","No MR","No answer: "+border.name+" is unavailable",
          "The Map-Request gets no answer: "+border.name+", the only control-plane node, is down. Nothing can resolve "+dstIp+", and the use-petr path points at the same node, so the packet is dropped. A real fabric runs two control-plane nodes for this reason.",
          [fact("Map-Resolver",border.name+" · down"),fact("Result","No Map-Reply → drop")]);
        stopCtx={cpDown:true};
        return result({outcome:"unreachable",stopText:border.name+" is unavailable"});
      }
      const answer={eid:"Edge "+target?.name+" registered "+dstIp+"/32 with proxy-reply, so the Map-Server answers for it: the destination edge never sees the request.",
        internal:"The internal border registered "+res.prefix+" in instance-id "+vn.instanceId+": the answer is that prefix with the border's RLOC.",
        negative:"No registered EID-prefix in instance-id "+vn.instanceId+" covers "+dstIp+", so the answer is a negative Map-Reply for "+res.prefix+": the largest prefix around "+dstIp+" that overlaps no fabric pool or registered prefix. Its action is forward-native, which does not mean drop: an edge with use-petr sends that traffic to the border.",
        unregistered:dstIp+" is inside pool "+res.pool?.name+" ("+res.pool?.prefix+"), a configured EID-prefix, but no edge registered it. The answer is a negative Map-Reply for the unregistered hole "+res.prefix+
          " with a TTL of 1 minute, so a host that appears later is found quickly. Its action is forward-native: an edge with use-petr sends that traffic to the border."}[res.kind];
      add(border.id,"map-request","Request","Map-Server: "+(neg?"no registration":res.prefix),
        "The Map-Request (LISP control, UDP 4342) reaches the Map-Server/Map-Resolver on "+border.name+". "+answer+" The Map-Server function never forwards data; this node forwards data only in its border/PETR role.",
        [fact("Request","EID "+dstIp+" · instance-id "+vn.instanceId),fact("From",srcEdge.name+" · ITR "+srcEdge.rloc),
          fact("Registration",res.kind==="eid"?dstIp+"/32 → "+target.rloc+" ("+target.name+") · proxy-reply":res.kind==="internal"?res.prefix+" → "+border.rloc+" (internal border)":"None covers "+dstIp),
          fact("Answer",neg?"Negative Map-Reply "+res.prefix+" · forward-native"+(unregistered?" · TTL 1 min":""):"Map-Reply "+res.prefix+" → "+res.rloc)],{hop:true});
      inStep("map-reply","Reply","Map-Reply: "+resultLabel,
        srcEdge.name+" installs "+(neg?"the negative entry "+res.prefix+" (forward-native, so use-petr: encapsulate to "+border.rloc+")":res.prefix+" → RLOC "+res.rloc)+" in its map-cache. "+
        "While the request was out, the packet that caused the miss was not held: on a real edge it is sent to the proxy ETR (with use-petr) or dropped. The twin walks it after the reply, as the next packets of the flow go.",
        [fact("Map-cache",kindText),fact("TTL",res.kind==="negative"?"15 min (negative reply, typical)":unregistered?"1 min (unregistered space inside a pool)":"24 h (default)"),
          fact("First packet","Real edge: to the PETR (use-petr) or dropped while resolving")],{hop:true,badge:{text:resultLabel,tone:neg?"rewrite":"permit"}});
    }
    if (toBorder&&borderDown) {
      inStep("stop","No PETR","Dropped: "+border.name+" is unavailable",
        "The map-cache sends this traffic to "+border.name+" ("+border.rloc+"), but its Loopback0 has left the IS-IS underlay: there is no route to that RLOC, so the edge cannot encapsulate and drops the packet. A real fabric runs two borders for this reason.",
        [fact("RLOC",border.rloc+" · not in IS-IS"),fact("Result","No underlay route → drop")]);
      stopCtx={petrDown:true};
      return result({outcome:"unreachable",stopText:border.name+" is unavailable"});
    }
    if (!inter) {
      inStep("stop","No path","Unreachable: no IS-IS path to "+target.name,
        "No intermediate node that is up links "+srcEdge.name+" and "+target.name+", so the underlay has no route to RLOC "+target.rloc+".",
        [fact("RLOC",target.rloc),fact("Result","No underlay path → drop")]);
      stopCtx={noUnderlay:true};
      return result({outcome:"unreachable",stopText:"No underlay path to "+target.name});
    }

    // ---- VXLAN-GPO across the IS-IS underlay ----
    inStep("encap","GPO","Encapsulate to RLOC "+target.rloc,
      srcEdge.name+" encapsulates the packet in VXLAN-GPO: outer IP "+srcEdge.rloc+" → "+target.rloc+" (Loopback0 RLOCs), UDP destination port 4789, VXLAN flags G=1 and I=1, VNI "+vn.instanceId+
      " (the instance-id of VN "+vn.name+") and Group Policy ID "+srcGroup.sgt+": the source SGT travels in the header, the destination's does not. "+
      "The edge has routed the packet (TTL decremented): the inner Ethernet header now carries its SVI MAC ("+srcPool.gatewayMac+") as source and a fixed placeholder destination that the egress edge ignores. "+
      "The underlay route to "+target.rloc+"/32 is IS-IS, "+(ecmp.length>1?"equal cost through "+ecmp.map((i)=>i.name).join(" and ")+"; the twin shows "+inter.name+".":"through "+inter.name+"."),
      [fact("Outer IP",srcEdge.rloc+" → "+target.rloc),fact("UDP","dst 4789 · src from a hash of the inner flow"),fact("VNI",vn.instanceId+" (L3 instance-id)"),
        fact("Group Policy ID",srcGroup.sgt+" ("+srcGroup.name+")"),fact("Underlay",ecmp.map((i)=>i.name).join(", ")+(ecmp.length>1?" (ECMP)":""))]);
    add(inter.id,"transit","IS-IS","Route on the outer header via "+inter.name,
      inter.name+" is an intermediate node: a plain IP router in the IS-IS underlay. It forwards on the outer destination "+target.rloc+" and never looks inside: no LISP, no VNs, no SGTs.",
      [fact("Outer",srcEdge.rloc+" → "+target.rloc+" · UDP 4789"),fact("Routing","IS-IS")]);

    if (toBorder) {
      add(border.id,"decap","Decap","Decapsulate VNI "+vn.instanceId+" into VRF "+vn.name,
        border.name+" owns RLOC "+border.rloc+". As "+(res.kind==="internal"?"the internal border for "+res.prefix:"the proxy ETR (PETR)")+" it strips VXLAN-GPO, and VNI "+vn.instanceId+" selects VRF "+vn.name+". "+
        "The Group Policy ID "+srcGroup.sgt+" is dropped with the header: a plain VRF-lite hand-off carries no SGT.",
        [fact("Decap",srcEdge.rloc+" → "+border.rloc),fact("VNI → VRF",vn.instanceId+" → "+vn.name),fact("SGT after hand-off","Not carried (VRF-lite)")]);
      if (unregistered) {
        add(border.id,"stop","No host","Dropped: no registration for "+dstIp,
          border.name+" does its own LISP lookup for "+dstIp+" in instance-id "+vn.instanceId+" and finds no registration: it is inside pool "+res.pool.name+" ("+res.pool.prefix+
          "), which lives only in the fabric, so the border does not hand it to "+fusion.name+" and drops it. Hosts are registered when an edge learns them (device tracking); a silent host is not.",
          [fact("Pool",res.pool.name+" · "+res.pool.prefix),fact("Result","No registration → drop on the border")]);
        return result({outcome:"unreachable",stopText:"No host at "+dstIp});
      }
      add(border.id,"border-route","VRF",route?"Route: "+route.prefix+" via "+fusion.name:"No route in VRF "+vn.name,
        "Lookup of "+dstIp+" in VRF "+vn.name+" on "+border.name+". "+(route?"The best match is "+route.prefix+", learned over eBGP from "+fusion.name+" on the VLAN "+handoff.vlan+" hand-off ("+border.handoff.interface+"): the packet leaves tagged 802.1Q "+handoff.vlan+".":
          "No route covers it: "+fusion.name+" advertises only "+(cfg.fusion.routes.filter((r)=>r.vn===vn.id).map((r)=>r.prefix).join(", ")||"nothing")+" into VRF "+vn.name+". Each VN is its own routing table end to end; without a route (or route leaking on the fusion device) traffic cannot leave or cross VNs."),
        [fact("VRF",vn.name),fact("Destination",dstIp),fact("Route",route?route.prefix+" · eBGP from "+fusion.name:"None"),fact("Hand-off",route?border.handoff.interface+" · VLAN "+handoff.vlan:"—")]);
      if (!route) {
        add(border.id,"stop","Drop","Dropped: no route in VN "+vn.name,
          border.name+" drops the packet: VRF "+vn.name+" has no route for "+dstIp+". That is VN isolation: "+vn.name+" reaches only what "+fusion.name+" advertises into it.",
          [fact("VN",vnText),fact("Result","No route → drop")]);
        return result({outcome:"unreachable",stopText:"No route in VN "+vn.name});
      }
      if (crossVn) {
        add(border.id,"stop","Scope","Leaves VN "+vn.name+" toward "+fusion.name,
          dstEp.name+" is in VN "+index.vns.get(dstPool.vn).name+", not "+vn.name+". "+border.name+" sends the packet to "+fusion.name+" in VRF "+vn.name+"; reaching another VN takes route leaking (or a firewall) on the fusion device, which the twin does not model.",
          [fact("Destination VN",index.vns.get(dstPool.vn).name),fact("Result","Hand-off in VRF "+vn.name+" · fusion leaking not modelled")]);
        return result({outcome:"unsupported",stopText:"Crossing VNs needs the fusion device (not modelled)",host:fusion.name});
      }
      add(border.id,"deliver","Handoff","Hand off to "+fusion.name,
        border.name+" sends the packet out of "+border.handoff.interface+" in VLAN "+handoff.vlan+" (VRF "+vn.name+") to "+fusion.name+(outside&&!dstEp?", toward "+dstIp+".":"."),
        [fact("Interface",fusionPort),fact("Next hop",fusion.name+" (eBGP, VRF "+vn.name+")")]);
      return result({host:fusion.name,deliverText:"Handed off to "+fusion.name+" toward "+dstIp});
    }

    const dstEdge=target;
    add(dstEdge.id,"decap","Decap","Decapsulate: VNI "+vn.instanceId+", SGT "+srcGroup.sgt,
      dstEdge.name+" owns RLOC "+dstEdge.rloc+" and strips VXLAN-GPO. VNI "+vn.instanceId+" selects VRF "+vn.name+", and the Group Policy ID "+srcGroup.sgt+" is kept as the packet's source SGT for the policy check.",
      [fact("Decap",srcEdge.rloc+" → "+dstEdge.rloc),fact("VNI → VRF",vn.instanceId+" → "+vn.name),fact("Source SGT",sgtText(srcGroup)+" (from the header)")]);
    add(dstEdge.id,"egress-lookup","EID","Local EID: "+dstEp.name+" on "+dstEp.port,
      dstIp+" is a local host of "+dstEdge.name+" (device tracking: "+dstEp.mac+" on "+dstEp.port+", VLAN "+dstPool.vlan+"). The edge routes it into pool "+dstPool.name+": the inner Ethernet header becomes the "+dstPool.name+" anycast gateway MAC → "+dstEp.name+"'s MAC.",
      [fact("Destination",dstIp+" · local EID"),fact("Interface",port(dstEp)),fact("Pool",dstPool.name+" · "+dstPool.prefix)]);
    if (!enforce(dstEdge.id,dstEdge.name)) return result({outcome:"deny"});
    return deliverHost(dstEdge.id,dstEdge.name);
  }
  return {trace,decide,resolveEid,borderRoute,checkFor};
})();

if (typeof module!=="undefined") module.exports=SdaLab;
