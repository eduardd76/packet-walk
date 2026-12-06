"use strict";
// VXLAN BGP EVPN forwarding model (vendor words and commands come from dialects.js). trace() is a pure function returning a Packet Walk run.
//
// What it models:
// - Bridging in an L2VNI: remote MACs come from BGP EVPN Type-2 routes (control-plane learning only).
// - Symmetric IRB: the ingress leaf routes into the VRF's L3VNI with the egress leaf's router MAC as inner
//   destination; the egress leaf routes again into the destination VLAN.
// - BUM traffic (ARP, unknown unicast): ingress replication to the VNI's flood list (from Type-3 routes),
//   or a multicast group the spines replicate.
// - ARP suppression from the cache built from Type-2 MAC/IP routes, and the distributed anycast gateway.
// - Glean: routing to a silent host that no leaf has learned yet.
// - North-south: Type-5 IP prefix routes from a border leaf with a VRF-lite handoff (traceExternal).
// Simplifications are listed in the pack's Model scope notes.
const EvpnLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const standby = ["Decap","VRF lookup","MAC lookup","Deliver"];
  // Device positions (core Clos layout). focus = the leaves this trace uses: in a large fabric they stay
  // open chassis in front, and every other leaf is drawn compact behind them.
  const placement = (cfg,focus) => Core.layout.fabric(cfg.leaves.map(({id})=>id), cfg.spines.map(({id})=>id), focus);
  const leafNode = (l,plan) => ({...l,type:"Leaf",label:l.name,tep:l.vtep,xyz:plan.xyz[l.id],
    ...(plan.compact.has(l.id)?{compact:true}:{pipeline:true,standby})});
  const Dialects = typeof EvpnDialects!=="undefined" ? EvpnDialects : require("./dialects.js");
  const subnet=Dialects.util.subnet;
  const dialectOf=(flow)=>Dialects[flow.dialect]??Dialects.nxos;
  // A dialect with macText (Junos, AOS-CX) prints MACs in colon form: step prose, facts, commands and the x-ray.
  // Exactly three dotted groups: a longer dotted value (the AOS-CX ESI 0000.0000.0000.0000.0101) is not a MAC.
  const macForm=(T,run)=>T.macText?Core.net.colonRun(run):run;

  const BCAST="ffff.ffff.ffff";
  const copies=(n)=>n===1?"1 copy":n+" copies";

  // ---- Packet x-ray: the packet as it arrives and the header stack after each step (outermost first) ----
  const ORIG="Original packet", FAB="VXLAN · EVPN fabric";
  const eth=(src,dst,desc)=>({id:"eth",name:"Ethernet",group:ORIG,fields:[["src",src],["dst",dst]],...(desc?{desc}:{})});
  const tag=(vlan)=>({id:"dot1q",name:"802.1Q",group:ORIG,fields:[["VLAN",String(vlan)]]});
  const ip=(src,dst)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src],["dst",dst]]});
  const l4=(protocol,srcPort,dstPort)=>protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:
    {id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
  const arpLayer=(fields)=>({id:"arp",name:"ARP",group:ORIG,fields});
  const vxlan=(src,dst,vni)=>[{id:"outer-ip",name:"Outer IP",group:FAB,fields:[["src",src],["dst",dst]]},
    {id:"outer-udp",name:"UDP",group:FAB,fields:[["dst port","4789"]]},{id:"vxlan",name:"VXLAN",group:FAB,fields:[["VNI",String(vni)]]}];
  const swap=(stack,id,layer)=>stack.map((l)=>l.id===id?layer:l);
  const addTag=(stack,vlan)=>stack.some((l)=>l.id==="dot1q")?stack:[stack[0],tag(vlan),...stack.slice(1)];
  const inner=(stack)=>stack.filter((l)=>l.group!==FAB);
  const noTag=(stack)=>stack.filter((l)=>l.id!=="dot1q");
  function packetsFor(steps,c) {
    const gwMac=c.gwMac, gwIp=c.srcVni.gateway.split("/")[0];
    const routedEth=c.sameLeaf?eth(gwMac,c.dst.mac):eth(c.srcLeaf.rmac,c.dstLeaf.rmac);
    const arrival=c.arp?[eth(c.src.mac,BCAST),tag(c.srcVni.vlan),arpLayer([["op","request"],["target",c.gatewayArp?gwIp:c.dst.ip]])]:
      [eth(c.src.mac,c.bridged?c.dst.mac:gwMac),tag(c.srcVni.vlan),ip(c.src.ip,c.dst.ip),l4(c.protocol,c.srcPort,c.dstPort)];
    const reply=(mac,ipAddr)=>[eth(mac,c.src.mac),tag(c.srcVni.vlan),arpLayer([["op","reply"],["sender",ipAddr+" is at "+mac]])];
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({stack:noTag(stack)}),
      gateway:()=>({read:{eth:["dst"]}}),
      lookup:()=>c.gatewayArp||c.suppressed?{read:{arp:["target"]}}:c.arp||c.bridged?{read:{eth:["dst"]}}:c.glean?{read:{ip:["dst"]}}:
        {stack:swap(stack,"eth",routedEth),read:{ip:["dst"]}},
      // Ingress replication sends one unicast copy per remote VTEP; the drawn copy is the first.
      encap:()=>({stack:[...vxlan(c.srcLeaf.vtep,c.flood&&!c.ir?c.srcVni.replication:
        c.dstLeaf.vtep+(c.flood&&c.floodCount>1?" (1 of "+c.floodCount+" head-end copies)":""),c.bridged?c.srcVni.vni:c.vrf.l3vni),...stack]}),
      transit:()=>({read:{"outer-ip":["dst"]}}),
      // Local bias (after decap, on the outer source it saw) and DF act on a BUM frame in the VLAN.
      "local-bias":()=>({read:{eth:["dst"]}}),
      decap:()=>({stack:inner(stack)}),
      df:()=>({read:{eth:["dst"]}}),
      "egress-lookup":()=>c.bridged?{read:{eth:["dst"]}}:{stack:swap(stack,"eth",eth(gwMac,c.dst.mac)),read:{ip:["dst"]}},
      // The peer-link is a trunk: the frame crosses it tagged.
      "peer-link":()=>({stack:addTag(stack,c.dstVni.vlan)}),
      deliver:()=>({stack:c.gatewayArp?reply(gwMac,gwIp):c.suppressed?reply(c.dst.mac,c.dst.ip):addTag(stack,c.dstVni.vlan)}),
    })[s.id]?.());
  }
  // North-south: the router side has no modelled MACs, so those slots name what they are.
  function externalPackets(steps,c) {
    const gwMac=c.gwMac, edge=["src","dst"];
    const toRouter=eth("border leaf MAC","router MAC",edge), fromRouter=eth("router MAC","border leaf MAC",edge);
    const pkt=[ip(c.inbound?c.externalIp:c.host.ip,c.inbound?c.host.ip:c.externalIp),l4(c.protocol,c.srcPort,c.dstPort)];
    const arrival=c.inbound?[fromRouter,...(c.ext?.vlan?[tag(c.ext.vlan)]:[]),...pkt]:[eth(c.host.mac,gwMac),tag(c.host.vni.vlan),...pkt];
    const [from,to]=c.inbound?[c.border,c.compute]:[c.compute,c.border];
    const routed=c.local?(c.inbound?eth(gwMac,c.host.mac):toRouter):eth(from?.rmac,to?.rmac);
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({stack:noTag(stack)}),
      gateway:()=>({read:{eth:["dst"]}}),
      // A host on the border leaf: the route lookup that sends it out is the egress-lookup step, so rewrite once there.
      lookup:()=>c.local&&!c.inbound?{read:{ip:["dst"]}}:{stack:swap(stack,"eth",routed),read:{ip:["dst"]}},
      encap:()=>({stack:[...vxlan(from.vtep,to.vtep,c.vrf.l3vni),...stack]}),
      transit:()=>({read:{"outer-ip":["dst"]}}),
      decap:()=>({stack:inner(stack)}),
      "egress-lookup":()=>({stack:swap(stack,"eth",c.inbound?eth(gwMac,c.host.mac):toRouter),read:{ip:["dst"]}}),
      deliver:()=>({stack:c.inbound?addTag(stack,c.host.vni.vlan):c.ext?.vlan?addTag(stack,c.ext.vlan):stack}),
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    if (flow.source==="ext"||flow.destination==="ext") return traceExternal(cfg,index,flow);
    const {protocol="TCP",dstPort=443,unavailableSpine}=flow;
    const D=dialectOf(flow), T=D.terms, lagW=T.lagWord??"port-channel", islW=T.islWord??"peer-link", islL=T.islLabel??"Peer-link";
    const srcPort=flow.srcPort??51000;
    const endpoint=(id)=>{
      const ep=index.endpoints.get(id), vni=index.vnis.get(ep.vni);
      // A dialect without shared-VTEP pairs (Junos) treats a dual-attached lab host as single-homed on its leaf.
      return {...ep,port:T.port(ep.port),vni,vrf:index.vrfs.get(vni.vrf),leafObj:index.leaves.get(ep.leaf),...(T.noPairs&&ep.vpc?{vpc:false}:{})};
    };
    const src=endpoint(flow.source), dst=endpoint(flow.destination);
    const arp=flow.traffic==="arp", traffic=arp?"arp":"unicast";
    const sameVrf=src.vrf.id===dst.vrf.id;
    const bridged=src.vni.id===dst.vni.id;
    const gatewayArp=arp&&!bridged;
    // vPC with an anycast VTEP. flow.unavailableSpine may also name a vPC member leaf (a member down).
    // Every leaf of a pair is reached at the pair's VIP (no advertise-pip). A dual-attached (vpc) host hashes
    // onto the first member that is up; traffic to the VIP lands on the first member a spine reaches.
    const down=unavailableSpine, pairOf=(id)=>T.noPairs?undefined:index.vpcOf?.get(id);
    const vtepOf=(id)=>pairOf(id)?.vip??index.leaves.get(id).vtep;
    const linked=(leaf,spine)=>cfg.links.some(([a,b])=>a===leaf&&b===spine);
    const members=(pair)=>pair.leaves.filter((id)=>id!==down);
    const srcPair=pairOf(src.leaf), dstPair=pairOf(dst.leaf);
    const samePair=Boolean(srcPair)&&srcPair===dstPair;
    // Ethernet segments (all-active ESI multihoming): every member keeps its own VTEP; no shared address, no
    // peer-link. flow.unavailableSpine "es-link:<leaf>" is that leaf's link to its segment; a member leaf may be down too.
    // A multihomed source hashes onto the first member that is up (like a vPC host).
    const segOf=(ep)=>ep.es?index.ethernetSegments?.get(ep.es):undefined;
    const srcEs=segOf(src), dstEs=segOf(dst);
    const esLink=typeof down==="string"&&down.startsWith("es-link:")?down.slice(8):undefined;
    const esUp=(es)=>es.leaves.filter((id)=>id!==down&&id!==esLink);
    const srcAt=src.vpc?members(srcPair)[0]??src.leaf:srcEs?esUp(srcEs)[0]??src.leaf:src.leaf;
    const srcDown=srcAt===down, dstDown=dst.vpc?!members(dstPair).length:dstEs?!esUp(dstEs).length:dst.leaf===down;
    const sameLeaf=dstEs?esUp(dstEs).includes(srcAt):samePair||srcAt===dst.leaf;
    // "Learned" means the destination's leaf has advertised it (Type-2), so every leaf knows it.
    const learned=gatewayArp||flow.learned!==false;
    // A dialect with no underlay multicast for VXLAN BUM (irOnly: SR Linux) floods every VNI by ingress replication.
    const irOf=(vni)=>Boolean(T.irOnly)||vni.replication==="ingress";
    const ir=irOf(src.vni);
    // ARP suppression: a remote hit is answered by the ingress leaf; a local hit goes to the local port only.
    const suppressed=arp&&bridged&&!sameLeaf&&src.vni.suppressArp===true&&learned;
    const localHit=arp&&bridged&&sameLeaf&&src.vni.suppressArp===true&&learned;
    const arpFlood=arp&&bridged&&!suppressed&&!localHit;
    const unknown=!arp&&bridged&&!learned;
    const flood=arpFlood||unknown;
    const glean=!arp&&!bridged&&!learned;
    const vrf=src.vrf, srcVni=src.vni, dstVni=dst.vni;
    // Symmetric IRB as Type-5 host routes (rt5Hosts: the interface-less design the SR Linux dialect uses) changes the words, not the packet.
    const rt5=T.rt5Hosts, labels=rt5?rt5.labels(dstVni,vrf):"L2VNI "+dstVni.vni+" · L3VNI "+vrf.l3vni;
    // Packets that never leave the ingress leaf (a flood's remote copies are mentioned, not drawn).
    const local=gatewayArp||suppressed||sameLeaf||glean;

    // DF election (modulo, RFC 7432): the segment's members that are up (they advertise a Type-4 route), sorted by
    // VTEP IP; the DF for VLAN v is index v mod n. Only the DF sends BUM from the fabric to the segment.
    const dfOf=(es,vlan)=>{
      const list=esUp(es).map((id)=>index.leaves.get(id)).sort((a,b)=>Core.net.ipNumber(a.vtep)-Core.net.ipNumber(b.vtep));
      return list.length?{list,at:vlan%list.length,leaf:list[vlan%list.length]}:null;
    };
    const esDf=dstEs&&flood&&!sameLeaf?dfOf(dstEs,dst.vni.vlan):null;
    // Aliasing: a known unicast MAC/IP on a segment resolves to every member that is up (ECMP of the ingress leaf).
    const aliasing=Boolean(dstEs)&&!sameLeaf&&!flood&&!arp&&learned;
    // The leaves that receive traffic for the destination's VTEP: both members of a pair (the VIP), or its leaf;
    // for a multihomed host, the segment's DF (BUM) or its members that are up, each at its own VTEP.
    const receivers=esDf?[esDf.leaf.id]:dstEs&&!sameLeaf?esUp(dstEs):dstPair&&!samePair?members(dstPair):[dst.leaf].filter((id)=>id!==down);
    const candidates=cfg.spines.filter(({id})=>id!==down&&linked(srcAt,id)&&receivers.some((r)=>linked(r,id)));
    const crossesFabric=!local&&sameVrf&&!srcDown&&!dstDown;
    const spine=crossesFabric?candidates[0]?.id:undefined;
    const noPath=crossesFabric&&!spine;
    const rxAt=sameLeaf?srcAt:spine?receivers.find((r)=>linked(r,spine)):receivers[0]??dst.leaf;
    const dstAt=dst.vpc||dstEs?rxAt:dst.leaf, peerHop=dstAt!==rxAt;
    // Local bias (RFC 8365): BUM from a multihomed host reaches the other member from a VTEP on the same segment.
    const localBias=Boolean(srcEs)&&flood&&!local&&rxAt!==srcAt&&esUp(srcEs).includes(rxAt);
    const leafDown=sameVrf&&!gatewayArp&&(srcDown||dstDown);
    // A leaf whose BGP EVPN sessions are down (flow.unavailableSpine "evpn:<leaf>"): it stays up and still switches between its
    // own hosts, but it advertises no EVPN route (no Type-2, no Type-3) and receives none. A walk between a single-homed host on
    // it and a host on another leaf stops at the ingress lookup. Hosts in a pair or on a segment are not modelled with this fault,
    // nor a VNI that floods through a multicast group (a flooded copy could still reach the leaf): that walk stops as "unsupported".
    // The app offers the fault in Enterprise SONiC mode, where every VNI uses ingress replication.
    const evpnDown=typeof down==="string"&&down.startsWith("evpn:")?down.slice(5):undefined;
    const evpnSrc=Boolean(evpnDown)&&srcAt===evpnDown&&!src.vpc&&!srcEs, evpnDst=Boolean(evpnDown)&&dst.leaf===evpnDown&&!dst.vpc&&!dstEs;
    const evpnCut=sameVrf&&!gatewayArp&&!leafDown&&!sameLeaf&&(evpnSrc||evpnDst);
    const evpnMcast=evpnCut&&!(irOf(srcVni)&&irOf(dstVni));
    const outcome=!sameVrf&&!gatewayArp||evpnMcast?"unsupported":glean||noPath||leafDown||evpnCut?"unreachable":"deliver";
    // Leaf views: vtep is the address the overlay uses (the VIP on a vPC member). rmac on the destination side
    // is the router MAC the remote leaf uses: the advertising member's (for a vPC host, the member it lands on).
    const srcLeaf={...index.leaves.get(srcAt),vtep:vtepOf(srcAt)};
    const dstLeaf={...index.leaves.get(rxAt),vtep:vtepOf(rxAt),rmac:index.leaves.get(dst.vpc||dstEs?rxAt:dst.leaf).rmac};
    const outLeaf=index.leaves.get(dstAt);

    const answeredHere=gatewayArp||suppressed;
    const pairLeaves=[...(src.vpc?srcPair.leaves:[]),...(dstPair&&!answeredHere?dstPair.leaves:[]),
      ...(srcEs?srcEs.leaves:[]),...(dstEs&&!answeredHere?dstEs.leaves:[])];
    const plan=placement(cfg,answeredHere?[srcAt]:[srcAt,rxAt,dstAt,...pairLeaves]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((l)=>[l.id,leafNode(l,plan)]));
    // A member that is down: a plain device box (the scene marks unavailableSpine "down"), unless a step is on it.
    if (nodes[down]&&down!==srcAt) nodes[down]={type:"Leaf",label:nodes[down].label,tep:nodes[down].tep,xyz:nodes[down].xyz};
    for (const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    const besideSrc=sameLeaf||answeredHere||glean;
    // A dual-attached host sits between its two members, with a link to each (the first one carries the port label).
    // A multihomed (ES) host is drawn the same way, between the segment's two leaves.
    const dual=(ep,at)=>{
      const group=ep.vpc?pairOf(ep.leaf).leaves:segOf(ep)?.leaves;
      return group&&group.every((id)=>!plan.compact.has(id))?group:null;
    };
    const hostX=(ep,at,shift)=>dual(ep)&&!besideSrc?dual(ep).reduce((x,id)=>x+layout[id][0]/2,0):layout[at][0]+shift;
    const vpcPort=(ep,vni)=>ep.port+(ep.vpc?" ("+T.pair+")":"")+(segOf(ep)?" · "+segOf(ep).name:"")+" · VLAN "+vni.vlan;
    nodes.web={type:"Endpoint",label:src.name,port:vpcPort(src,srcVni),xyz:[hostX(src,srcAt,besideSrc?-1.5:0),0,3.5]};
    nodes.app=answeredHere?{type:"Endpoint",label:src.name+" · ARP reply",port:vpcPort(src,srcVni),xyz:[layout[srcAt][0]+1.5,0,3.5]}:
      {type:"Endpoint",label:dst.name,port:vpcPort(dst,dstVni),xyz:[hostX(dst,dstAt,sameLeaf?1.5:0),0,3.5]};
    const other=(ep,at)=>dual(ep)&&!besideSrc?dual(ep).filter((id)=>id!==at):[];
    // A segment link that is down (es-link:<leaf>) is drawn as a failed link.
    const esDownLink=(ep,id)=>segOf(ep)&&id===esLink?[{kind:"down",label:segOf(ep).name+" link down"}]:[];
    // The fault's leaf: its uplinks stay up, but the BGP EVPN sessions over them are down.
    const fabricLinks=evpnDown&&index.leaves.has(evpnDown)?cfg.links.map(([a,b])=>a===evpnDown||b===evpnDown?[a,b,{kind:"down",label:"BGP EVPN down"}]:[a,b]):cfg.links;
    const links=[...fabricLinks,["web",srcAt],...other(src,srcAt).map((id)=>["web",id,...esDownLink(src,id)]),
      ["app",answeredHere?srcAt:dstAt],...(answeredHere?[]:other(dst,dstAt).map((id)=>["app",id,...esDownLink(dst,id)]))];
    // The vPC peer-link, drawn as a styled, labelled leaf-to-leaf link (a generic scene capability).
    for (const pair of T.noPairs?[]:cfg.vpcPairs??[]) links.push([pair.leaves[0],pair.leaves[1],
      {kind:"peer",label:T.peerLinkLabel(pair)}]);
    const ingress=srcLeaf.name, egress=dstLeaf.name;
    const gw=(vni)=>vni.gateway.split("/")[0];
    // The flood list holds one entry per remote VTEP address: a vPC pair's Type-3 route carries its VIP once.
    const floodList=[...new Set(cfg.leaves.filter((l)=>l.id!==srcAt&&!srcPair?.leaves.includes(l.id)).map((l)=>vtepOf(l.id)))];
    const replicate=(vni)=>irOf(vni)?
      "With ingress replication, "+ingress+" sends one unicast copy to every other VTEP in the VNI’s flood list ("+floodList.join(", ")+"), built from their BGP EVPN Type-3 (inclusive multicast) routes."+
        (T.irOnly&&vni.replication!=="ingress"?T.groupNote(vni):""):
      "VNI "+vni.vni+" uses multicast group "+vni.replication+(typeof T.groupNote==="function"?T.groupNote(vni):T.groupNote??"")+": "+ingress+" sends one copy to the group, and the underlay replicates it to every VTEP that joined.";
    const dmacIn=arp?BCAST+" (broadcast)":dst.mac;
    const remotePair=dstPair&&!samePair?dstPair:null;
    const pipsOf=(pair)=>pair.leaves.map((id)=>index.leaves.get(id).vtep).join(", ");
    const vpcNote=!remotePair?"":dst.vpc?T.dualNote(dst.name,remotePair,pipsOf(remotePair),ingress):T.orphanNote(dst.name,outLeaf.name,remotePair);
    const vpcFacts=remotePair?[["Next hop",T.nextHopFact(remotePair)]]:[];
    // Ethernet segment text (empty for every host that is not multihomed).
    const leafName=(id)=>index.leaves.get(id).name;
    const esPort=(es)=>T.port(es.port);
    const esVteps=aliasing?esUp(dstEs).map((id)=>index.leaves.get(id).vtep):[];
    const esGone=dstEs?.leaves.find((id)=>id===down||id===esLink);
    const esSurvivor=dstEs?esUp(dstEs).map(leafName)[0]:undefined;
    // The member whose Type-2 route the remote leaf has: the leaf that learned the host, or the survivor if it is down.
    const learner=dstEs?(dst.leaf===down?esSurvivor:leafName(dst.leaf)):undefined;
    const nhFact=!aliasing?"":esVteps.length>1?esVteps.join(", ")+" (ECMP)":
      esVteps[0]+" only · "+(esGone===esLink?"mass withdrawal (per-ES Type-1 withdrawn)":leafName(esGone)+" down: mass withdrawal (its per-ES Type-1 is gone)");
    // Only the learning leaf originates the host's Type-2 route; the second path comes from aliasing on the A-D routes.
    const goneVtep=esGone&&index.leaves.get(esGone).vtep;
    const massNote=!aliasing||!esGone?"":esGone===esLink?(bridged?
      " "+leafName(esGone)+"’s link to "+dstEs.name+" is down, so it withdrew its per-ES Type-1 route (and its per-EVI A-D and Type-4 routes; the DF election reruns). Every remote leaf removes "+goneVtep+" as a next hop for all MACs on the segment at once (mass withdrawal), without waiting for one Type-2 withdrawal per host; "+dst.name+" stays reachable through "+esSurvivor+". "+
        leafName(esGone)+"’s Type-2 stays until its withdrawal arrives, then "+esSurvivor+"’s own Type-2 takes over ("+dst.name+" now uses only that link).":
      " "+leafName(esGone)+"’s link to "+dstEs.name+" is down. Its per-ES A-D withdrawal removes "+goneVtep+" for every MAC on the segment at once (mass withdrawal); a /32 that rides IP aliasing follows the same withdrawal, while one learned only from "+leafName(esGone)+"’s MAC/IP route goes when "+leafName(esGone)+" withdraws that route (one per host). The twin shows the converged state: one path, via "+esSurvivor+"."):
      " "+leafName(esGone)+" is down: its routes are withdrawn and its VTEP leaves the underlay, so remote leaves drop "+index.leaves.get(esGone).vtep+" for every MAC on the segment at once, as with a mass withdrawal; "+dst.name+" stays reachable through "+esSurvivor+".";
    // The DF re-election after a member leaves the segment (it withdraws its Type-4 route).
    const dfNow=aliasing&&esGone?dfOf(dstEs,dstVni.vlan):null;
    const dfRerun=dfNow?[["DF for VLAN "+dstVni.vlan,dfNow.leaf.name+" (re-elected: "+leafName(esGone)+" withdrew its Type-4 route)"]]:[];
    const esOthers=(es,at)=>esUp(es).filter((id)=>id!==at).map(leafName);
    const esFlood=esDf?" "+dst.name+" is on Ethernet segment "+dstEs.name+(esDf.list.length>1?": "+dstEs.leaves.map(leafName).join(" and ")+" are in the flood list as separate VTEPs, so each receives a copy; only the designated forwarder (DF) for VLAN "+dstVni.vlan+" sends it to "+esPort(dstEs)+".":
        ", and only "+esDf.leaf.name+" still has the segment up, so it is the designated forwarder (DF) and the one leaf that sends it to "+esPort(dstEs)+"."):
      srcEs&&flood?" It arrived on "+src.port+", so "+leafName(srcAt)+" never sends it back out of that port"+
        (esOthers(srcEs,srcAt).length?"; "+esOthers(srcEs,srcAt).join(", ")+" also gets a copy, and local bias keeps that copy off "+esPort(srcEs)+" too.":"."):"";
    const esSync=dstEs&&!sameLeaf&&!flood&&rxAt!==dst.leaf&&dst.leaf!==down?" "+leafName(rxAt)+" did not learn "+dst.name+" on the wire: "+leafName(dst.leaf)+"’s Type-2 route carries "+T.esi(dstEs)+", a segment "+leafName(rxAt)+" is attached to, so it installs the host on its own "+dst.port+".":"";

    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const inStep=(...a)=>add(srcAt,...a), outStep=(...a)=>add(rxAt,...a);
    const view=(ep)=>({name:ep.name,ip:ep.ip,mac:ep.mac,port:ep.port,vpc:Boolean(ep.vpc)});
    const result=(extra)=>{
      const ctx={nodes,vrf,srcVni,dstVni,src:view(src),dst:view(dst),srcLeaf,dstLeaf,outLeaf,bridged,arp,local,flood,arpFlood,unknown,ir,
        suppressed,localHit,glean,gatewayArp,outcome,srcPair,dstPair:samePair?undefined:dstPair,peerHop,down:index.leaves.get(down),leafDown,
        srcEs,dstEs,aliasing,esDf,localBias,esVteps,esGone:esGone&&index.leaves.get(esGone),esLink:esGone!==undefined&&esGone===esLink,
        // A segment's members by VTEP IP (the DF candidate order).
        esMembers:(es)=>es.leaves.map((id)=>index.leaves.get(id)).sort((a,b)=>Core.net.ipNumber(a.vtep)-Core.net.ipNumber(b.vtep)),
        srcDf:localBias?dfOf(srcEs,srcVni.vlan):undefined,dstLearner:dst.leaf,
        ...(evpnCut?{evpnCut,evpnSrc,evpnMcast,evpnLeaf:index.leaves.get(evpnDown)}:{})};
      for (const s of steps) s.check=D.check(s,ctx);
      const packet=packetsFor(steps,{...ctx,gwMac:cfg.anycastGatewayMac,sameLeaf,protocol,srcPort,dstPort,floodCount:floodList.length,
        arpTarget:gatewayArp?gw(srcVni):dst.ip});
      return macForm(T,{nodes,links,steps,outcome,spine,unavailableSpine,local,learned,traffic,protocol,dstPort,srcPort,vpc:Boolean(srcPair||dstPair),packet,dialect:D.id,
        source:src,destination:dst,host:dst.name,flooded:flood,arpTarget:gatewayArp?gw(srcVni):dst.ip,...extra});
    };

    inStep("ingress","Access","Map the port's VLAN to its VNI",
      src.name+" sends "+(arp?"an ARP request (a broadcast)":"a frame")+" on "+src.port+", an access "+(srcEs?lagW:"port")+" in VLAN "+srcVni.vlan+". "+
      ingress+" maps VLAN "+srcVni.vlan+" to L2VNI "+srcVni.vni+T.vniMap(srcVni.vlan,srcVni.vni)+". "+
      "There is no endpoint group as in ACI: the VLAN, and so the VNI, is the identity the packet gets."+
      (src.vpc?" "+src.name+" is dual-attached: "+src.port+" is a "+T.portChannel+" with one link to each "+T.memberWord+" of "+T.pairOf(srcPair.name)+
        ". The host’s "+lagW+" hash picks the link, so a flow can enter on either member; the twin shows "+ingress+
        (down&&srcPair.leaves.includes(down)?" (the other member, "+index.leaves.get(down).name+", is down, so every flow uses this one).":", the first member that is up."):"")+
      (srcEs?" "+src.name+" is multihomed: "+src.port+" is a "+lagW+" on Ethernet segment "+srcEs.name+" ("+T.esi(srcEs)+"), with one link to each of "+srcEs.leaves.map(leafName).join(" and ")+
        ". Both leaves are active (all-active) and each keeps its own VTEP: there is no shared address and no "+islW+". The host’s hash picks the link, so a flow can enter on either leaf; the twin shows "+ingress+
        (srcAt!==srcEs.leaves[0]?" ("+leafName(srcEs.leaves[0])+(esLink===srcEs.leaves[0]?"’s link to the segment is down":" is down")+", so every flow uses this one).":", the first leaf that is up.")+T.esConfig(srcEs):""),
      [["Attachment",vpcPort(src,srcVni)],["L2VNI",srcVni.vni+" ("+srcVni.name+")"],["VRF",vrf.name]]
        .concat(src.vpc?[["Hashed to",ingress+" ("+T.hashedTo(srcPair,srcPair.leaves.map((id)=>index.leaves.get(id).name).join(" + "))+")"]]:[])
        .concat(srcEs?[["Hashed to",ingress+" ("+srcEs.name+": "+srcEs.leaves.map(leafName).join(" + ")+")"],["ESI",T.esiFact(srcEs)]]:[]));

    if (leafDown) {
      const gone=index.leaves.get(srcDown?srcAt:dst.leaf);
      inStep("stop","Leaf down",(srcDown?src.name:dst.name)+"’s leaf is down",
        gone.name+" is unavailable and "+(srcDown?src.name:dst.name)+" is "+((srcDown?src:dst).vpc?"attached only to members that are down":"single-attached to it ("+T.orphanOn(gone.name)+")")+
        ", so there is no path. A dual-attached host would still be reached through the "+T.survivingMember+".",
        [["Unavailable",gone.name],["Host port",(srcDown?src:dst).port+" (down with its leaf)"]]);
      return result({stopText:gone.name+" is down"});
    }

    if (evpnCut) {
      const cut=index.leaves.get(evpnDown), vtep=cut.vtep;
      const noRoute=bridged?" The frame would be flooded as unknown unicast":" There is no host route to "+dst.ip+" beyond the local subnet, so a glean ARP would be flooded";
      if (evpnMcast) {
        const vni=irOf(srcVni)?dstVni:srcVni;
        inStep("stop","Not modelled","EVPN down with a multicast VNI",
          cut.name+"’s BGP EVPN sessions are down, so it advertises no EVPN routes and receives none. VNI "+vni.vni+" floods BUM through multicast group "+vni.replication+", not a Type-3 flood list, so a flooded copy could still reach "+(evpnSrc?"other leaves":cut.name)+": the twin models this fault with ingress replication only (Enterprise SONiC mode).",
          [["EVPN sessions",cut.name+": down"],["BUM for VNI "+vni.vni,"multicast group "+vni.replication],["Verdict","not modelled"]]);
        return result({stopText:"Not modelled: EVPN down with a multicast VNI"});
      }
      inStep("stop","No EVPN",evpnSrc?cut.name+" has no EVPN routes":"No EVPN route to "+dst.name,
        cut.name+"’s BGP EVPN sessions are down. The leaf is up and still switches between its own hosts, but it advertises no EVPN routes and receives none. "+
        (evpnSrc?"So "+ingress+" has no Type-2 route for "+dst.name+" ("+dst.mac+", "+dst.ip+") and no Type-3 route from any VTEP: its flood list is empty."+noRoute+" to that empty list: it goes nowhere.":
          "So "+ingress+" has no Type-2 route for "+dst.name+" ("+dst.mac+", "+dst.ip+") and no Type-3 route from "+cut.name+"’s VTEP "+vtep+": "+cut.name+" is not in the flood list."+noRoute+" to the VTEPs "+ingress+" knows, and none of them is "+cut.name+".")+
        " The walk stops here: the packet never reaches "+dst.name+".",
        [["EVPN sessions",cut.name+": down"],["Type-2 for "+dst.name,"none"],["Flood list",evpnSrc?"empty (no Type-3 routes)":cut.name+" ("+vtep+") missing"],["Verdict","unreachable"]]);
      return result({stopText:"No EVPN route: "+cut.name+"’s BGP EVPN sessions are down"});
    }

    if (!sameVrf&&!gatewayArp) {
      inStep("stop","VRF","The hosts are in different VRFs",
        src.name+" is in "+src.vrf.name+" and "+dst.name+" is in "+dst.vrf.name+". Each VRF has its own L3VNI and routing table. "+
        "Leaking routes between VRFs (route-target import or a firewall) is not modelled.",
        [["Source VRF",src.vrf.name],["Destination VRF",dst.vrf.name],["Verdict","Unsupported"]]);
      return result();
    }

    if (gatewayArp) {
      inStep("lookup","ARP target","ARP for the default gateway",
        dst.name+" ("+dst.ip+") is on another subnet, so "+src.name+" ARPs for its gateway, "+gw(srcVni)+". This is the first packet of every routed conversation.",
        [["ARP target",gw(srcVni)],["Real destination",dst.ip]]);
      inStep("deliver","Anycast GW","The leaf answers for the anycast gateway",
        "Every leaf with VNI "+srcVni.vni+" owns the same gateway IP and the same MAC ("+cfg.anycastGatewayMac+", "+T.gatewayMacSrc+"). "+
        ingress+" answers the request itself, and a host that moves to another leaf keeps the same gateway. "+
        // A dialect whose gateway answers ARP whatever the suppression setting says so instead (SR Linux).
        (T.gatewayArpAnswer?T.gatewayArpAnswer(srcVni.vlan)+(srcVni.suppressArp?"":" Like any broadcast the request is also flooded in VNI "+srcVni.vni+" to the other VTEPs; only the local leaf answers it."):
        srcVni.suppressArp?T.supOn+", so the request is not flooded into the fabric.":
          T.supOff+", so like any broadcast the request is also flooded in VNI "+srcVni.vni+" to the other VTEPs; only the local leaf answers it."),
        [["Answered by",ingress+" · "+T.sviIf(srcVni.vlan)],["Reply MAC",cfg.anycastGatewayMac],["Sent to",src.port+" · VLAN "+srcVni.vlan],
         ["Also flooded",srcVni.suppressArp?"No":"Yes, in VNI "+srcVni.vni]]);
      return result({host:src.name+" · ARP reply",deliverText:"Anycast gateway answered "+src.name});
    }

    if (!bridged) inStep("gateway","Anycast GW","Send the packet to the anycast gateway",
      "The hosts are on different subnets. "+src.name+" sends the packet to its gateway MAC, "+cfg.anycastGatewayMac+", which every leaf owns. "+
      ingress+" receives it on the "+T.sviIf(srcVni.vlan)+" and routes in "+vrf.name+".",
      [["Gateway",srcVni.gateway],["Gateway MAC",cfg.anycastGatewayMac+" (anycast)"],["VRF",vrf.name]]);

    if (suppressed) {
      inStep("lookup",T.supLabel,"Answer from the "+T.cacheTitle,
        T.supOn+" for VNI "+srcVni.vni+". "+ingress+" holds "+egress+"’s Type-2 MAC/IP route for "+dst.name+
        ", so its "+T.cache+" knows that "+dst.ip+" is "+dst.mac+". The leaf answers on "+dst.name+"’s behalf instead of flooding the request.",
        [["Cache entry",dst.ip+" → "+dst.mac+" (remote)"],["Learned from","Type-2 MAC/IP route from "+dstLeaf.vtep],["Flooded","No"]]);
      inStep("deliver","Reply","Reply to "+src.name,
        ingress+" sends an ARP reply to "+src.name+" with "+dst.name+"’s MAC. The request never crosses the fabric, which removes most ARP broadcast traffic in large VNIs.",
        [["Reply","ARP reply · "+dst.ip+" is at "+dst.mac],["Sent to",src.port+" · VLAN "+srcVni.vlan]]);
      return result({host:src.name+" · ARP reply",deliverText:ingress+" answered from its "+T.cache});
    }

    if (localHit) {
      inStep("lookup",T.supLabel,"Local hit: forward to the port",
        T.supOn+" and "+dst.ip+" is a local entry in "+ingress+"’s cache. The leaf does not reply on the host’s behalf: it forwards the request to "+dst.name+"’s port only, and nothing goes into the fabric.",
        [["Cache entry",dst.ip+" → "+dst.mac+" (local)"],["Sent to",dst.port],["Flooded","No"]]);
    } else if (arpFlood) {
      inStep("lookup","BUM flood","Flood the ARP request",
        (srcVni.suppressArp?T.supOn+", but the cache has no entry for "+dst.ip+", so the request is flooded. ":T.supOff+" for VNI "+srcVni.vni+", so the leaf does not look inside the request: it floods it. ")+
        "The broadcast goes to "+ingress+"’s other ports in VLAN "+srcVni.vlan+" and into the fabric. "+replicate(srcVni)+
        (sameLeaf?" "+dst.name+" is on this leaf, so it receives the local copy.":"")+esFlood,
        [[T.supFact,srcVni.suppressArp?"On, cache miss":"Off"],["Destination MAC",BCAST],["Replication",ir?"Ingress (head-end)":"Multicast "+srcVni.replication],
         ["Fabric copies",ir?floodList.join(", "):srcVni.replication]]);
    } else if (unknown) {
      inStep("lookup","MAC lookup","Miss: unknown unicast",
        dst.mac+" is not in the MAC table: no leaf has learned it, typically because the host is silent or its entry aged out. "+
        T.unknownFlood+
        "The frame goes to "+ingress+"’s other ports in VLAN "+srcVni.vlan+" and into the fabric. "+replicate(srcVni)+
        (sameLeaf?" "+dst.name+" is on this leaf, so it receives the local copy.":"")+esFlood,
        [["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Result","Miss → flood"],["Replication",ir?"Ingress (head-end)":"Multicast "+srcVni.replication]]);
    } else if (aliasing&&bridged) {
      inStep("lookup","MAC lookup","Find "+dst.name+"’s MAC: aliasing",
        dst.mac+" is behind Ethernet segment "+dstEs.name+" ("+T.esi(dstEs)+"). "+ingress+" learned it from a BGP EVPN Type-2 MAC route that "+learner+" advertised with that ESI; "+learner+" is the only leaf that originates it. "+
        "Every leaf on the segment also advertises Ethernet A-D (Type-1) routes for it: one per segment and one per EVI (here, VNI "+dstVni.vni+"). So the MAC resolves to the segment, and the segment to each member’s own VTEP, even a member that never learned the host: this is aliasing."+
        (esVteps.length>1?" "+ingress+" load-balances flows across "+esVteps.join(" and ")+" (ECMP); the flow hash picks one, and the twin shows "+dstLeaf.vtep+" ("+egress+").":"")+massNote,
        [["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Points to",T.esiPort?T.esiPort(dstEs,esVteps.join(", ")):T.vtepPort(esVteps.join(", "))],
         ["Learned via",esGone&&esGone===esLink?"Type-1 A-D from "+esSurvivor+"; "+leafName(esGone)+"’s Type-2 until its withdrawal arrives, then "+esSurvivor+"’s own Type-2 ("+dst.name+" now uses only that link)":
           "BGP EVPN Type-2 (MAC) from "+learner+" + Type-1 A-D from "+esUp(dstEs).map(leafName).join(" and ")],["ESI",T.esiFact(dstEs)+" ("+dstEs.name+")"],["Next hops",nhFact]].concat(dfRerun));
    } else if (bridged) {
      inStep("lookup","MAC lookup","Find "+dst.name+"’s MAC",
        sameLeaf&&peerHop?dst.mac+" is "+T.orphan+" on "+outLeaf.name+", the "+T.pair+" peer. "+T.macSync+", so here the entry points to the "+T.peerLink+".":
        sameLeaf?dst.mac+" is on "+dst.port+" of this leaf.":
          dst.mac+" "+T.pointsTo(dstLeaf.vtep)+". "+ingress+" learned it from a BGP EVPN Type-2 MAC route that "+(remotePair?T.pairOf(dstPair.name):egress)+" advertised, not by flooding: EVPN is control-plane learning."+vpcNote,
        [["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Points to",sameLeaf&&peerHop?T.peerLinkPort(srcPair.peerLink??""):sameLeaf?dst.port:T.vtepPort(dstLeaf.vtep)],
         ["Learned via",sameLeaf&&peerHop?T.pair+" MAC sync from "+outLeaf.name:sameLeaf?"Local":"BGP EVPN Type-2 (MAC)"]].concat(vpcFacts));
    } else if (aliasing) {
      const peer=dstEs.leaves.filter((id)=>id!==dst.leaf).map(leafName)[0];
      inStep("lookup","VRF lookup","Route to "+dst.name+": one path per segment leaf",
        ingress+" looks up "+dst.ip+" in "+vrf.name+" and finds a /32 host route. "+dst.name+" is on Ethernet segment "+dstEs.name+" ("+T.esi(dstEs)+"). "+
        (rt5?rt5.aliasRouted(learner,peer,ingress,vrf,dstVni,esVteps,{vtep:dstLeaf.vtep,name:egress,rmac:dstLeaf.rmac}):
        learner+(esGone?" now advertises the host’s":" learned it and is the only leaf that advertises its")+" Type-2 MAC/IP route, with that ESI, L2VNI "+dstVni.vni+" and L3VNI "+vrf.l3vni+" (its two labels) and "+learner+"’s router MAC; "+ingress+" imports it into "+vrf.name+" by route-target. "+
        (esVteps.length>1?"Where the release supports IP aliasing, "+ingress+" resolves the /32 through the segment’s Ethernet A-D routes, which "+peer+" advertises as well, so it has a path to each VTEP ("+esVteps.join(" and ")+", ECMP); the flow hash picks one, and the twin shows "+dstLeaf.vtep+" with "+egress+"’s router MAC "+dstLeaf.rmac+". "+
          "Without IP aliasing the /32 has one path, via "+learner+" (≈: release-dependent). ":""))+
        "This is symmetric IRB: the ingress leaf routes into the L3VNI, and the egress leaf routes again."+massNote,
        [["Key",vrf.name+" · "+dst.ip],["Route",dst.ip+"/32 via "+nhFact],["Labels",labels],["Router MAC",dstLeaf.rmac],["ESI",T.esiFact(dstEs)+" ("+dstEs.name+")"]]
          .concat(esVteps.length>1?[["Second path",rt5?rt5.secondPath(learner):"IP aliasing on the A-D routes (≈ release-dependent; else one path via "+learner+")"]]:[]).concat(dfRerun));
    } else if (glean) {
      inStep("lookup","VRF lookup","No host route: glean",
        ingress+" looks up "+dst.ip+" in "+vrf.name+". It has no /32, because no leaf has learned "+dst.name+" and advertised "+(rt5?.advertised??"a Type-2 MAC/IP route")+". "+
        "Every leaf has the "+T.sviNamed(dstVni)+", so the subnet is directly connected here: "+ingress+" sends an ARP request for "+dst.ip+" from the anycast gateway (glean). "+
        "It goes to its own ports in VLAN "+dstVni.vlan+" and into VNI "+dstVni.vni+" by that VNI’s replication ("+(irOf(dstVni)?"ingress replication":"group "+dstVni.replication)+"). "+
        "The packet that triggered it is typically dropped (some platforms hold it briefly), and glean ARPs are rate-limited.",
        [["Key",vrf.name+" · "+dst.ip],["Best route",subnet(dstVni.gateway)+" · direct, "+T.svi(dstVni.vlan)],["Host route","None"],["Action","Glean ARP, drop"]]);
      inStep("stop","Glean","The first packet is dropped",
        dst.name+" answers the ARP to the gateway MAC, which its own leaf owns, so "+egress+" learns it locally and advertises "+(rt5?.advertised??"a Type-2 MAC/IP route")+". "+
        (sameLeaf?"Here that is "+ingress+" itself, which then routes the next packets locally.":ingress+" installs the /32 and the next packets are routed.")+
        " This is why a silent host can lose its first packets.",
        [["Dropped at",ingress],["Next packets",sameLeaf?"Routed locally":"Routed via "+dstLeaf.vtep+" once the "+(rt5?.short??"Type-2 route")+" arrives"]]);
      return result({stopText:"First packet dropped while gleaning"});
    } else {
      inStep("lookup","VRF lookup","Route to "+dst.name,
        sameLeaf?ingress+" looks up "+dst.ip+" in "+vrf.name+" and finds a local ARP entry on "+T.svi(dstVni.vlan)+": it routes between the two VLANs inside the leaf."+
          (peerHop?" "+dst.name+" is "+T.orphan+" on "+outLeaf.name+", so the synchronized MAC entry points to the "+T.peerLink+".":""):
          ingress+" looks up "+dst.ip+" in "+vrf.name+" and "+(rt5?rt5.routed(remotePair?T.pairOf(dstPair.name):egress,ingress,vrf,dstVni):
          "finds a /32 host route from "+(remotePair?T.pairOf(dstPair.name):egress)+"’s Type-2 MAC/IP route. That route carries two VNIs, "+
          "L2VNI "+dstVni.vni+" and L3VNI "+vrf.l3vni+" (its two labels), plus "+(remotePair?"the advertising member’s":egress+"’s")+" router MAC in the Router MAC extended community; "+ingress+" imports it into "+vrf.name+" by its route-target. ")+
          "This is symmetric IRB: the ingress leaf routes into the L3VNI, and the egress leaf routes again."+vpcNote+
          (remotePair?T.rmacNote(index.leaves.get(dst.vpc?rxAt:dst.leaf).name,dstLeaf.rmac):""),
        sameLeaf?[["Key",vrf.name+" · "+dst.ip],["Next hop","Local, "+T.svi(dstVni.vlan)],["MAC",peerHop?dst.mac+" via "+T.peerLinkPort("").trim():dst.mac]]:
          [["Key",vrf.name+" · "+dst.ip],["Route",dst.ip+"/32 via "+dstLeaf.vtep],["Labels",labels],["Router MAC",dstLeaf.rmac]].concat(vpcFacts));
    }

    if (noPath) {
      inStep("stop","No path","No spine reaches both leaves",
        "With the configured links and spine availability, the underlay has no route to "+egress+"’s VTEP "+dstLeaf.vtep+". "+
        "The EVPN route’s next hop is unreachable, so the leaf cannot use it.",
        [["Source VTEP",srcLeaf.vtep],["Destination VTEP",dstLeaf.vtep+" (unreachable)"]]);
      return result();
    }

    if (!local) {
      const vni=bridged?srcVni.vni:vrf.l3vni;
      const outerDst=flood?(ir?dstLeaf.vtep+(floodList.length>1?" (one of "+copies(floodList.length)+")":""):srcVni.replication):dstLeaf.vtep;
      const pip=index.leaves.get(srcAt).vtep;
      inStep("encap","Encap","Wrap the frame in VXLAN",
        (bridged?"The original Ethernet frame is kept and VNI "+srcVni.vni+" (the L2VNI) is added. ":
          "The inner Ethernet header is rewritten: destination MAC "+dstLeaf.rmac+" ("+(remotePair?"the router MAC of "+index.leaves.get(dst.vpc?rxAt:dst.leaf).name+", from the route":egress+"’s router MAC")+"), source MAC "+srcLeaf.rmac+". The VNI is the L3VNI "+vrf.l3vni+", which names the VRF. ")+
        "The outer IP header goes from "+srcLeaf.vtep+" to "+(flood&&!ir?"group "+srcVni.replication:dstLeaf.vtep)+", in UDP port 4789; the outer UDP source port is a hash of the inner headers, which spreads flows across ECMP paths. "+
        (srcPair?T.srcPairEncap(ingress,srcPair,pip):"")+
        (aliasing?"The outer destination is "+egress+"’s own VTEP: an Ethernet segment has no shared address"+(esVteps.length>1?", and another flow may hash to "+esVteps.filter((v)=>v!==dstLeaf.vtep).join(", ")+" instead. ":". "):"")+
        (srcEs&&!srcPair?ingress+" uses its own VTEP "+srcLeaf.vtep+" as outer source: the leaves of "+srcEs.name+" share the segment, not an address. ":"")+
        (esDf?"The copy drawn goes to "+egress+", the segment’s DF for VLAN "+dstVni.vlan+
          (esDf.list.length>1?"; the copy for the other leaf of "+dstEs.name+" is dropped there for "+esPort(dstEs)+". ":", the only leaf with "+dstEs.name+" up. "):"")+
        "Plain VXLAN (RFC 7348) carries only the 24-bit VNI. Unlike ACI’s iVXLAN it has no source group tag, so policy here means ACLs (the VXLAN Group Policy Option adds a tag, but is not modelled).",
        [["Outer source",srcLeaf.vtep+(srcPair?T.srcPairFact(pip):"")],["Outer destination",outerDst],["VNI",vni+(bridged?" (L2VNI)":" (L3VNI)")],
         ["Inner destination MAC",bridged?dmacIn:dstLeaf.rmac+" (router MAC)"],["UDP port","4789"]]
          .concat(aliasing?[["Aliasing",esVteps.length>1?"ECMP over "+esVteps.join(" and ")+"; the flow hash picks, the twin shows "+dstLeaf.vtep:"Only "+dstLeaf.vtep+" (the other leaf of "+dstEs.name+" is withdrawn)"]]:[]));
      const pairNames=remotePair?remotePair.leaves.map((id)=>index.leaves.get(id).name):[];
      const survivor=remotePair&&down&&remotePair.leaves.includes(down);
      if (flood&&!ir) add(spine,"transit","Replicate","Replicate to the group",
        nodes[spine].label+" is on the underlay multicast tree for "+srcVni.replication+" (spines are often the PIM rendezvous point). It sends a copy toward every leaf that joined the group for VNI "+srcVni.vni+".",
        [["Group",srcVni.replication],["Copies to",cfg.leaves.filter((l)=>l.id!==srcAt&&l.id!==down).map((l)=>l.name).join(", ")],["Role","On the group’s tree (often the RP)"]]);
      else add(spine,"transit","Spine","Route across "+nodes[spine].label,
        nodes[spine].label+" routes on the outer IP header only, using the "+T.underlay+". In an iBGP design like this one the spines are also the EVPN route reflectors, but that is control plane: they never look inside VXLAN packets."+
        (!remotePair?"":survivor?T.survivorTransit(index.leaves.get(down).name,egress,remotePair):T.ecmpTransit(remotePair,pairNames.join(" and "),egress)),
        [["Outer destination",dstLeaf.vtep],["Lookup","Underlay route to the VTEP"],["Eligible spines",candidates.map((s)=>s.name).join(", ")],
         ["Path choice","ECMP hash of the outer header; the twin shows the first spine"]]
          .concat(remotePair?[[T.vipReached,survivor?egress+" only ("+index.leaves.get(down).name+" down)":pairNames.join(" or ")+" (ECMP; twin shows "+egress+")"]]:[]));
      const peerRmac=!bridged&&dstLeaf.rmac!==index.leaves.get(rxAt).rmac;
      outStep("decap","Decap","Unwrap at "+egress,
        egress+" receives the packet "+(flood&&!ir?"as a member of group "+srcVni.replication:remotePair?T.decapOn(remotePair):"on its VTEP address")+" and reads VNI "+vni+". "+
        (bridged?"It maps the L2VNI back to VLAN "+dstVni.vlan+". ":peerRmac?"The L3VNI selects "+vrf.name+". The inner destination MAC is "+dstLeaf.rmac+T.peerRmac(dstLeaf.rmac):
          "The L3VNI selects "+vrf.name+", and the inner destination MAC is its own router MAC, so the leaf routes the inner packet again. ")+
        "It does not learn "+src.name+" from this packet: with BGP EVPN, remote hosts are learned only from routes.",
        bridged?[["VNI",vni],["Maps to","VLAN "+dstVni.vlan],["Learns from data plane","No"]]:
          [["VNI",vni],["Maps to","VRF "+vrf.name],["Inner destination MAC",dstLeaf.rmac+(peerRmac?T.peerRmacFact:" = own router MAC → route")],["Learns from data plane","No"]]);
      if (localBias) {
        const df=dfOf(srcEs,srcVni.vlan), isDf=df.leaf.id===rxAt, p=esPort(srcEs);
        outStep("local-bias","Local bias","Local bias: no copy back to "+srcEs.name,
          egress+" has decapsulated this flooded frame, which came from VTEP "+srcLeaf.vtep+" ("+ingress+"), and now applies split horizon to VLAN "+srcVni.vlan+". "+ingress+" advertises a per-ES Ethernet A-D route for "+srcEs.name+", a segment "+egress+" is attached to as well, so "+egress+" knows that a packet from that VTEP entered the fabric on "+srcEs.name+". "+
          "This is local bias (RFC 8365): BUM from a VTEP that shares the segment is never sent to the segment’s port. VXLAN has no ESI label for split horizon, so the outer source IP decides. "+
          egress+" floods the frame to its other ports in VLAN "+srcVni.vlan+" but not to "+p+
          (isDf?", even though it is the DF for VLAN "+srcVni.vlan+": the DF rule is for BUM from VTEPs outside the segment.":"; it is not the DF for VLAN "+srcVni.vlan+" either ("+df.leaf.name+" is), but local bias alone keeps the copy off the segment.")+
          " "+ingress+", where the frame entered, already flooded it to its own local ports (DF or not), so "+src.name+" never gets its own broadcast back.",
          [["Outer source",srcLeaf.vtep+" = "+ingress+", on "+srcEs.name],["Rule","Local bias (RFC 8365), before the DF rule"],
           ["DF for VLAN "+srcVni.vlan,df.leaf.name+(isDf?" (this leaf): local bias still applies":"")],["Copy to "+p,"None (local bias)"]]);
      }
      if (esDf) {
        const p=esPort(dstEs), non=dstEs.leaves.filter((id)=>id!==rxAt), gone=dstEs.leaves.filter((id)=>!esUp(dstEs).includes(id));
        const n=esDf.list.length, v=dstVni.vlan;
        outStep("df","DF","DF election: "+egress+" forwards to "+dstEs.name,
          "Both leaves of "+dstEs.name+" are in the flood list. Each member that has the segment up advertises an Ethernet Segment (Type-4) route for "+T.esi(dstEs)+", so the members know each other. "+
          (n>1?"With the default modulo election (RFC 7432 service carving) they sort the members by VTEP IP ("+esDf.list.map((l)=>l.vtep).join(", ")+"), and VLAN "+v+" mod "+n+" = "+esDf.at+" picks index "+esDf.at+": "+egress+" is the designated forwarder (DF) for VLAN "+v+
            ". Only the DF sends BUM from the fabric to "+p+". "+non.map(leafName).join(", ")+", the non-DF, drops its copy for "+p+" (it still floods it to its other ports in VLAN "+v+"), so "+dst.name+" gets exactly one copy."+(T.dfShare?T.dfShare(dstEs,v):" The DF is chosen per VLAN, so the members share the BUM load across VLANs."):
            gone.map(leafName).join(", ")+(gone[0]===esLink?"’s link to the segment is down":" is down")+", so its Type-4 route is withdrawn: "+egress+" is the only candidate and the DF for every VLAN on "+dstEs.name+". The election runs again (modulo over one member), and BUM keeps reaching "+dst.name+"."),
          [["ES",dstEs.name+" · "+T.esiFact(dstEs)],["Candidates (Type-4)",esDf.list.map((l)=>l.vtep+" "+l.name).join(", ")],
           ["Election","Modulo: VLAN "+v+" mod "+n+" = "+esDf.at+" → "+egress],["DF timer",T.dfTimer],["DF",egress+" ("+dstLeaf.vtep+"): sends to "+p],
           ["Non-DF",n>1?non.map((id)=>leafName(id)+" ("+index.leaves.get(id).vtep+")").join(", ")+": drops its copy for "+p:"None ("+gone.map(leafName).join(", ")+" withdrew its Type-4 route)"]]);
      }
      const toPeer=peerHop?" "+dst.name+" is "+T.orphan+" on "+outLeaf.name+": "+T.macSync+", so "+egress+"’s entry for "+dst.mac+" points to the "+T.peerLink+".":"";
      const esEgress=(esDf?" As the DF for VLAN "+dstVni.vlan+", those ports include "+esPort(dstEs)+", "+dst.name+"’s link.":"")+(localBias?" Not "+esPort(srcEs)+": local bias (see the previous step).":"");
      outStep("egress-lookup",bridged?"MAC lookup":"VRF lookup",bridged?(flood?"Flood in the VLAN":peerHop?"Find the port: the "+islW:"Find the local port"):"Route to the host",
        (arpFlood?egress+" floods the request to its ports in VLAN "+dstVni.vlan+", which include "+dst.name+"’s.":
          unknown?egress+" has no entry for "+dst.mac+" either, so it floods the frame to its ports in VLAN "+dstVni.vlan+", and "+dst.name+" receives it. "+
            "When "+dst.name+" sends anything, "+egress+" learns its MAC locally and advertises a Type-2 route, and the flooding stops.":
          bridged?(peerHop?toPeer.trim():dst.mac+" is a local entry on "+dst.port+(dst.vpc?", the "+T.portChannel+"; "+egress+" uses its own member link and never sends this frame across the "+islW+".":".")):
          egress+" looks up "+dst.ip+" in "+vrf.name+" and finds its local ARP entry on "+T.svi(dstVni.vlan)+". It rewrites the frame: destination MAC "+dst.mac+", source MAC "+cfg.anycastGatewayMac+" (the anycast gateway)."+
          (remotePair?T.arpSync:"")+toPeer)+esEgress+esSync,
        (bridged?[["Key","VLAN "+dstVni.vlan+" · "+(arp?BCAST:dst.mac)],["Port",flood?"All ports in VLAN "+dstVni.vlan:peerHop?T.peerLinkPort(remotePair.peerLink??""):vpcPort(dst,dstVni).split(" · ")[0]]]:
          [["Key",vrf.name+" · "+dst.ip],["Next hop","Local, "+T.svi(dstVni.vlan)],["New source MAC",cfg.anycastGatewayMac]].concat(peerHop?[["Port",T.peerLinkPort(remotePair.peerLink??"")]]:[]))
          .concat(esDf?[["Includes",esPort(dstEs)+" (DF)"]]:[]).concat(localBias?[["Not to",esPort(srcEs)+" (local bias)"]]:[]));
    }

    if (peerHop) {
      const pair=pairOf(dstAt), from=index.leaves.get(rxAt).name;
      add(dstAt,"peer-link",islL,T.peerLinkTitle(outLeaf.name),
        from+" sends the "+(bridged?"frame":"routed frame")+" across the "+T.peerLink+" "+T.port(pair.peerLink??"")+" to "+outLeaf.name+", plain Ethernet in VLAN "+dstVni.vlan+" with no VXLAN header, because "+dst.name+" is single-attached"+T.orphanParen+" to "+outLeaf.name+". "+
        (local?"":T.peerLinkWhy(from,pair))+T.peerLinkEnd,
        [[islL,pair.peerLink?T.port(pair.peerLink):T.peerLink],["From → to",from+" → "+outLeaf.name],["VLAN",dstVni.vlan],["Reason",dst.name+" is "+T.orphan+" on "+outLeaf.name]]);
      steps[steps.length-1].hop=true;
    }

    add(dstAt,"deliver","Deliver",arp?"Deliver the request to "+dst.name:"Deliver to "+dst.name,
      arp?dst.name+" owns "+dst.ip+" and answers with a unicast ARP reply.":
        outLeaf.name+" sends the frame out of "+dst.port+(dst.vpc?T.memberLink:"")+(dstEs?" (its link of Ethernet segment "+dstEs.name+")":"")+" in VLAN "+dstVni.vlan+(bridged?", unchanged.":", with "+dst.mac+" as destination and the gateway MAC as source.")+
        (dst.vpc&&down&&dstPair.leaves.includes(down)?T.upOnOne:"")+
        (dstEs&&esGone?" The segment is up on this leaf only: "+dst.name+"’s "+lagW+" keeps forwarding on its surviving link.":"")+(dstEs?T.esConfig(dstEs):""),
      [["Egress port",vpcPort(dst,dstVni).split(" · ")[0]+(dst.vpc?" via "+outLeaf.name:"")],["VLAN",dstVni.vlan],["Destination MAC",dmacIn],["Source MAC",bridged?src.mac:cfg.anycastGatewayMac]].concat(arp?[["Target IP",dst.ip]]:[]));
    return result(arp?{deliverText:"ARP request reached "+dst.name}:{});
  }

  // ---- North-south: a host and an outside address through a border leaf (VRF-lite handoff) ----
  // The border leaf learns prefixes from the external router (eBGP in the VRF) and re-advertises them into
  // BGP EVPN as Type-5 IP prefix routes. Compute leaves route to those prefixes with the border's VTEP as
  // next hop. Inbound, the border leaf reaches hosts through their Type-2 MAC/IP routes (/32).
  function routeOut(cfg,vrfId,address) {
    const ip=Core.net.ipNumber(address);
    return (cfg.externals??[]).filter((x)=>x.vrf===vrfId)
      .flatMap((ext)=>ext.routes.map((r)=>({ext,prefix:Core.net.parsePrefix(r),text:r})))
      .filter(({prefix})=>prefix&&ip!==null&&(prefix.length===0||Core.net.inPrefix(prefix,ip)))
      .sort((a,b)=>b.prefix.length-a.prefix.length);
  }

  function traceExternal(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine,externalIp}=flow;
    const D=dialectOf(flow), T=D.terms;
    const srcPort=flow.srcPort??51000;
    const inbound=flow.source==="ext";
    const ep0=index.endpoints.get(inbound?flow.destination:flow.source), ep={...ep0,port:T.port(ep0.port)};
    const vni=index.vnis.get(ep.vni), vrf=index.vrfs.get(vni.vrf);
    const host={...ep,vni,vrf,leafObj:index.leaves.get(ep.leaf)};
    const outs=(cfg.externals??[]).filter((x)=>x.vrf===vrf.id);
    const matches=inbound?[]:routeOut(cfg,vrf.id,externalIp);
    const route=matches[0];
    const ext0=inbound?outs[0]:route?.ext, ext=ext0&&{...ext0,port:T.port(ext0.port)};
    // A host on a vPC member is reached at (and sends from) the pair's VIP. Border leaves on a vPC pair are not modelled.
    // A multihomed (ES) host: inbound, a border leaf on its segment delivers locally; otherwise the first member that is up.
    const seg=ep.es?index.ethernetSegments?.get(ep.es):null, border0=ext?index.leaves.get(ext.leaf):null;
    const segUp=seg?seg.leaves.filter((id)=>id!==unavailableSpine&&"es-link:"+id!==unavailableSpine):[];
    const hostLeaf=seg?index.leaves.get(inbound&&border0&&segUp.includes(border0.id)?border0.id:segUp[0]??ep.leaf):host.leafObj;
    const border=border0, compute={...hostLeaf,vtep:(T.noPairs?undefined:index.vpcOf?.get(ep.leaf)?.vip)??hostLeaf.vtep};
    const local=Boolean(border)&&border.id===compute.id;
    const candidates=cfg.spines.filter(({id})=>id!==unavailableSpine&&
      [border?.id,compute.id].every((leaf)=>cfg.links.some(([a,b])=>a===leaf&&b===id)));
    const spine=local||!border?undefined:candidates[0]?.id;
    const noPath=Boolean(border)&&!local&&!spine;
    const outcome=!outs.length?"unsupported":!inbound&&!route?"unreachable":noPath?"unreachable":"deliver";

    const plan=placement(cfg,[compute.id,border?.id]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((l)=>[l.id,leafNode(l,plan)]));
    for (const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    const routerLeaf=(border??compute).id;
    const routerLabel=ext?"Router "+ext.peer:"External network";
    const routerPort=ext?ext.port+(ext.vlan?"."+ext.vlan+" · VLAN "+ext.vlan:""):undefined;
    const hostXyz=[layout[compute.id][0]-(local?1.5:0)*(inbound?-1:1),0,3.5];
    const routerXyz=[layout[routerLeaf][0]+(local?1.5:0)*(inbound?-1:1),0,3.5];
    const hostNode={type:"Endpoint",label:ep.name,port:ep.port+" · VLAN "+vni.vlan,xyz:hostXyz};
    const routerNode={type:"Endpoint",label:inbound?routerLabel+" · "+externalIp:routerLabel,port:routerPort,xyz:routerXyz};
    nodes.web=inbound?routerNode:hostNode;
    nodes.app=inbound?hostNode:routerNode;
    const links=[...cfg.links,["web",inbound?routerLeaf:compute.id],["app",inbound?compute.id:routerLeaf]];
    const name=(leaf)=>leaf.name;
    const outside={id:"ext",name:"External "+externalIp,ip:externalIp,vni:{vni:"—"}};
    const source=inbound?outside:host, destination=inbound?host:outside;
    const subIf=ext?ext.port+(ext.vlan?"."+ext.vlan:""):"";

    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const result=(extra)=>{
      const ctx={nodes,vrf,host,border,compute,ext,externalIp,route,inbound,local,outcome};
      for (const s of steps) s.check=D.externalCheck(s,ctx);
      const packet=externalPackets(steps,{...ctx,gwMac:cfg.anycastGatewayMac,protocol,srcPort,dstPort});
      return macForm(T,{nodes,links,steps,outcome,spine,unavailableSpine,local,learned:true,traffic:"unicast",protocol,dstPort,srcPort,
        source,destination,host:inbound?ep.name:routerLabel+" → "+externalIp,flooded:false,
        external:{inbound,ip:externalIp,border:border?.id??null,route:route?.text??null},packet,dialect:D.id,...extra});
    };
    const stop=(at,title,detail,facts,stopText)=>{add(at,"stop","Stop",title,detail,facts);return result({stopText});};

    if (!outs.length) return stop(compute.id,"No border leaf for this VRF",
      vrf.name+" has no external connection, so no leaf advertises any outside prefix into EVPN.",[["VRF",vrf.name],["External links","None"]],"No border leaf in VRF");

    const overlay=(from,to)=>{
      add(from.id,"encap","Encap","Wrap the packet in VXLAN with the L3VNI",
        "This is routed traffic, so it uses the L3VNI "+vrf.l3vni+". The inner destination MAC is "+to.rmac+" ("+name(to)+"’s router MAC, from the route’s Router MAC extended community) and the inner source MAC is "+from.rmac+". "+
        "The outer IP header goes from "+from.vtep+" to "+to.vtep+" in UDP port 4789.",
        [["Outer source",from.vtep],["Outer destination",to.vtep],["VNI",vrf.l3vni+" (L3VNI)"],["Inner destination MAC",to.rmac+" (router MAC)"],["UDP port","4789"]]);
      add(spine,"transit","Spine","Route across "+nodes[spine].label,
        nodes[spine].label+" routes on the outer IP header only. It reflects the Type-5 and Type-2 routes in BGP, but never looks inside VXLAN packets.",
        [["Outer destination",to.vtep],["Lookup","Underlay route to the VTEP"],["Eligible spines",candidates.map((s)=>s.name).join(", ")]]);
      add(to.id,"decap","Decap","Unwrap at "+name(to),
        name(to)+" reads VNI "+vrf.l3vni+", the L3VNI, which selects "+vrf.name+". It routes the inner packet again.",
        [["VNI",vrf.l3vni],["Maps to","VRF "+vrf.name]]);
    };

    if (!inbound) {
      add(compute.id,"ingress","Access","Map the port's VLAN to its VNI",
        ep.name+" sends a packet to "+externalIp+" on "+ep.port+", in VLAN "+vni.vlan+" (L2VNI "+vni.vni+").",
        [["Attachment",ep.port+" · VLAN "+vni.vlan],["L2VNI",vni.vni+" ("+vni.name+")"],["VRF",vrf.name]]);
      add(compute.id,"gateway","Anycast GW","Send the packet to the anycast gateway",
        externalIp+" is outside every subnet in the fabric, so "+ep.name+" sends the packet to its gateway, "+vni.gateway.split("/")[0]+", using the anycast gateway MAC "+cfg.anycastGatewayMac+".",
        [["Gateway",vni.gateway],["Gateway MAC",cfg.anycastGatewayMac+" (anycast)"],["VRF",vrf.name]]);
      if (!route) return stop(compute.id,"No route to "+externalIp,
        "No Type-5 route in "+vrf.name+" covers "+externalIp+", so "+name(compute)+" drops the packet.",
        [["Key",vrf.name+" · "+externalIp],["Best route","None"]],"No route to "+externalIp);
      const others=matches.slice(1).map((m)=>m.text);
      add(compute.id,"lookup","VRF lookup","Route by the Type-5 prefix",
        local?name(compute)+" is the border leaf. "+route.text+" was learned directly from "+ext.peer+" over "+ext.protocol+", so the route points out of "+subIf+".":
          name(compute)+" looks up "+externalIp+" in "+vrf.name+". The longest match is "+route.text+(others.length?" (it beats "+others.join(", ")+")":"")+
          ", a Type-5 IP prefix route that "+name(border)+" advertised after learning it from "+ext.peer+" over "+ext.protocol+". "+
          "A Type-5 route carries the prefix, the L3VNI "+vrf.l3vni+", and "+name(border)+"’s router MAC, but no host MAC: it describes a network, not an endpoint.",
        local?[["Key",vrf.name+" · "+externalIp],["Route",route.text+" via "+ext.peer],["Learned from",ext.protocol+" · "+subIf]]:
          [["Key",vrf.name+" · "+externalIp],["Route",route.text+" via "+border.vtep],["EVPN route","Type-5 IP prefix"],["L3VNI",vrf.l3vni],["Router MAC",border.rmac]]);
      if (noPath) return stop(compute.id,"No path to the border leaf","No spine reaches both "+name(compute)+" and "+name(border)+".",
        [["Compute VTEP",compute.vtep],["Border VTEP",border.vtep]],"No fabric path");
      if (!local) overlay(compute,border);
      add(border.id,"egress-lookup","External","Route out of the VRF-lite handoff",
        name(border)+" looks up "+externalIp+" in "+vrf.name+" and uses its own "+ext.protocol+" route "+route.text+" toward "+ext.peer+" on "+subIf+
        ". The handoff is VRF-lite: a routed sub-interface per VRF, with plain IP to the router (no VXLAN).",
        [["Route",route.text],["Next hop",ext.peer],["Interface",subIf],["Protocol",ext.protocol]]);
      add(border.id,"deliver","Deliver","Send to the external router",
        name(border)+" has already rewritten the destination MAC to the router’s MAC and the source MAC to its sub-interface MAC at the route lookup; it tags the frame with VLAN "+(ext.vlan??"none")+", and sends it to "+ext.peer+".",
        [["Egress interface",subIf],["802.1Q tag",ext.vlan??"None (routed port)"],["Next hop",ext.peer],["Source MAC","Sub-interface MAC"]]);
      return result({deliverText:"Sent to "+ext.peer+" via "+ext.name});
    }

    add(border.id,"ingress","Ext link","Receive from the external router",
      ext.peer+" routes a packet from "+externalIp+" to "+ep.ip+" over "+ext.name+". It arrives on "+subIf+", a routed sub-interface in "+vrf.name+
      ". The router can reach "+ep.ip+" because "+name(border)+" advertises the fabric subnets to it over "+ext.protocol+".",
      [["Interface",subIf+(ext.vlan?" · VLAN "+ext.vlan:"")],["Peer",ext.peer+" · "+ext.protocol],["VRF",vrf.name]]);
    add(border.id,"lookup","VRF lookup","Find the host route",
      local?ep.name+" is attached to "+name(border)+" itself, so the lookup finds its local ARP entry."+
        (seg&&border.id!==ep.leaf?" "+name(border)+" did not learn "+ep.name+" on the wire: "+index.leaves.get(ep.leaf).name+"’s Type-2 route carries "+T.esi(seg)+", a segment "+name(border)+" is attached to (Ethernet segment "+seg.name+"), so it installs the host on its own "+T.port(seg.port)+".":""):
        (T.rt5Hosts?T.rt5Hosts.inbound(name(border),name(compute),vni,vrf,ep.ip):
          name(border)+" looks up "+ep.ip+" in "+vrf.name+" and finds a /32 from "+name(compute)+"’s Type-2 MAC/IP route, with the L3VNI "+vrf.l3vni+" and "+name(compute)+"’s router MAC. ")+
        "A host route beats the subnet: the border leaf sends the packet straight to the leaf where the host is.",
      local?[["Key",vrf.name+" · "+ep.ip],["Next hop","Local, "+T.svi(vni.vlan)]]:
        [["Key",vrf.name+" · "+ep.ip],["Route",ep.ip+"/32 via "+compute.vtep],["EVPN route",T.rt5Hosts?.inboundFact??"Type-2 MAC/IP"],["Router MAC",compute.rmac]]);
    if (noPath) return stop(border.id,"No path to the host’s leaf","No spine reaches both "+name(border)+" and "+name(compute)+".",
      [["Border VTEP",border.vtep],["Compute VTEP",compute.vtep]],"No fabric path");
    if (!local) overlay(border,compute);
    if (!local) add(compute.id,"egress-lookup","VRF lookup","Route to the host",
      name(compute)+" looks up "+ep.ip+" in "+vrf.name+" and finds its local ARP entry on "+T.svi(vni.vlan)+". It rewrites the frame: destination MAC "+ep.mac+", source MAC "+cfg.anycastGatewayMac+".",
      [["Key",vrf.name+" · "+ep.ip],["Next hop","Local, "+T.svi(vni.vlan)],["New source MAC",cfg.anycastGatewayMac]]);
    add(compute.id,"deliver","Deliver","Deliver to "+ep.name,
      name(compute)+" sends the frame out of "+ep.port+" in VLAN "+vni.vlan+", with "+ep.mac+" as destination and the gateway MAC as source.",
      [["Egress port",ep.port],["VLAN",vni.vlan],["Destination MAC",ep.mac],["Source MAC",cfg.anycastGatewayMac]]);
    return result();
  }

  return {trace,routeOut};
})();

if (typeof module!=="undefined") module.exports=EvpnLab;
