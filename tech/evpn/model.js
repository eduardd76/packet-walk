"use strict";
// VXLAN BGP EVPN forwarding model (NX-OS style). trace() is a pure function returning a Packet Walk run.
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
  // "192.168.10.1/24" → "192.168.10.0/24"
  const subnet=(gateway)=>{
    const p=Core.net.parsePrefix(gateway);
    return [24,16,8,0].map((shift)=>Math.floor(p.network/2**shift)%256).join(".")+"/"+p.length;
  };

  const BCAST="ffff.ffff.ffff";
  const copies=(n)=>n===1?"1 copy":n+" copies";

  // ---- One CLI command per step (NX-OS), filled from the trace ----
  function checkFor(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep)=>"show mac address-table address "+ep.mac;
    const irList=ck("show nve vni ingress-replication","VNI "+c.srcVni.vni+" lists the remote VTEPs, with source BGP-IMET: each came from that VTEP’s Type-3 route.",true);
    const vip=c.dstPair?.vip;
    switch (s.id) {
      case "ingress":
        if (c.src?.vpc) return ck("show port-channel summary",c.src.port+" is up (SU) with its member port on "+on+". show vpc brief lists it as a vPC that is up, with VLAN "+c.srcVni.vlan+" active.");
        return ck("show nve vni "+c.srcVni.vni,"VNI "+c.srcVni.vni+" is Up, mode CP (control plane), type L2 ["+c.srcVni.vlan+"]. VLAN "+c.srcVni.vlan+" is mapped to it.");
      case "gateway": return ck("show running-config interface vlan"+c.srcVni.vlan,"The SVI has the gateway "+c.srcVni.gateway+" and fabric forwarding mode anycast-gateway. The shared MAC is global: show running-config | include anycast-gateway-mac.");
      case "lookup":
        if (c.gatewayArp) return ck("show running-config interface vlan"+c.srcVni.vlan,"The ARP target "+c.srcVni.gateway.split("/")[0]+" is this SVI’s address, configured identically on every leaf.");
        if (c.suppressed) return ck("show ip arp suppression-cache detail",c.dst.ip+" → "+c.dst.mac+", flagged remote, with remote VTEP "+c.dstLeaf.vtep+". It was built from a Type-2 MAC/IP route.");
        if (c.localHit) return ck("show ip arp suppression-cache detail",c.dst.ip+" is listed as a local entry, so the leaf forwards the request to the port instead of replying.");
        if (c.unknown) return ck(macCmd(c.dst),"No entry. That is why the frame is flooded.");
        if (c.arpFlood) return c.ir?irList:ck("show nve vni "+c.srcVni.vni,"VNI "+c.srcVni.vni+" uses multicast group "+c.srcVni.replication+". BUM traffic is sent there.");
        if (c.glean) return ck("show ip route vrf "+vrf+" "+c.dst.ip,"Only the "+subnet(c.dstVni.gateway)+" subnet route (direct, via Vlan"+c.dstVni.vlan+"). There is no /32 for "+c.dst.ip+" yet.");
        if (c.peerHop&&c.local) return ck(macCmd(c.dst),"The port is vPC Peer-Link: the MAC was learned on the peer’s orphan port and synchronized.");
        if (vip&&c.bridged) return ck("show bgp l2vpn evpn "+c.dst.ip,"Type-2 MAC/IP routes for "+c.dst.mac+" with next hop "+vip+", the VIP, from "+(c.dst.vpc?"both vPC members":"the member with the orphan port")+". show mac address-table shows nve1("+vip+").");
        if (c.bridged) return ck(macCmd(c.dst),c.local?"A local entry on "+c.dst.port+".":"The port is nve1("+c.dstLeaf.vtep+"): the MAC came from a BGP EVPN Type-2 route.");
        return ck(c.local?"show ip arp vrf "+vrf+" "+c.dst.ip:"show ip route vrf "+vrf+" "+c.dst.ip,
          c.local?"A local ARP entry on Vlan"+c.dstVni.vlan+".":"A /32 via "+c.dstLeaf.vtep+", learned from BGP, with segid "+c.vrf.l3vni+" and encap VXLAN.");
      case "stop":
        if (c.outcome==="unsupported") return ck("show vrf","The two hosts are in different VRFs.");
        if (c.leafDown) return ck("show nve peers","The pair’s VIP stays Up while one member is up; a host on a single-attached port of the failed member is unreachable.");
        if (c.glean) return ck("show bgp l2vpn evpn "+c.dst.ip,"No Type-2 route for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf advertises one (show fabric forwarding ip local-host-db vrf "+vrf+" on that leaf shows it first).");
        return ck("show nve peers","Check which VTEP peers are Up, and the uplinks to the spines.");
      case "encap":
        if (c.flood&&c.ir) return irList;
        if (c.flood) return ck("show ip mroute "+c.srcVni.replication,"An ("+c.srcLeaf.vtep+"/32, "+c.srcVni.replication+") entry with the NVE source loopback as incoming interface. The (*,G) entry lists nve1, so this leaf also receives the group.");
        if (c.srcPair) return ck("show interface nve1","The source interface (the NVE loopback) shows primary "+c.nodes[s.at].tep+" (the PIP) and secondary "+c.srcPair.vip+" (the VIP, used as outer source). show nve vpc shows the pair’s NVE state.");
        return ck("show nve peers",c.bridged?c.dstLeaf.vtep+" is Up, learn type CP: NX-OS creates the peer from that VTEP’s EVPN routes.":
          c.dstLeaf.vtep+" is Up with Router-Mac "+c.dstLeaf.rmac+": the inner destination MAC for routed packets.");
      case "transit":
        if (c.flood&&!c.ir) return ck("show ip mroute "+c.srcVni.replication,"The outgoing interfaces toward every leaf that joined the group.");
        if (vip) return ck("show ip route "+vip,"The VIP is advertised by every vPC member that is up: two equal-cost next hops toward both members, or one while a member is down.");
        return ck("show ip route "+c.dstLeaf.vtep,"The VTEP loopback, learned through the underlay IGP, often with ECMP paths. The spine uses only this table.");
      case "decap":
        if (vip&&!c.flood) return ck("show interface nve1","The NVE source loopback shows primary "+c.nodes[s.at].tep+" (this member’s PIP) and secondary "+vip+" (the VIP): packets sent to the VIP are decapsulated here.");
        return c.bridged||c.arp?ck("show nve vni "+c.dstVni.vni,"VNI "+c.dstVni.vni+" maps to VLAN "+c.dstVni.vlan+" on this leaf."):
          ck("show nve vni "+c.vrf.l3vni,"VNI "+c.vrf.l3vni+" is type L3 ["+vrf+"]: the L3VNI selects the VRF.");
      case "egress-lookup":
        if (c.arpFlood) return ck("show vlan id "+c.dstVni.vlan,"The ports in VLAN "+c.dstVni.vlan+": all of them receive the flooded request.");
        if (c.unknown) return ck(macCmd(c.dst),"No entry here either, so the frame is flooded to every port in VLAN "+c.dstVni.vlan+".");
        if (c.peerHop) return ck(macCmd(c.dst),"The port is vPC Peer-Link: "+c.dst.name+" is on an orphan port of "+c.outLeaf.name+", and vPC synchronized the MAC entry.");
        return c.bridged?ck(macCmd(c.dst),"A local entry on "+c.dst.port+", VLAN "+c.dstVni.vlan+"."):
          ck("show ip arp vrf "+vrf+" "+c.dst.ip,"A local ARP entry for "+c.dst.ip+" on Vlan"+c.dstVni.vlan+".");
      case "deliver":
        if (c.gatewayArp) return ck("show ip arp vrf "+vrf+" "+c.src.ip,"The leaf learned "+c.src.name+" from its ARP request.");
        if (c.suppressed) return ck("show l2route evpn mac-ip all","The MAC/IP binding for "+c.dst.ip+" with Prod BGP: the source of the reply.");
        if (c.dst.vpc) return ck("show vpc brief","Peer status and the vPC on "+c.dst.port+": up on both members, or up on this member only while its peer is down.");
        return ck("show interface "+c.dst.port+" counters","Output counters go up as packets leave toward "+c.dst.name+".");
      case "peer-link": return ck("show vpc orphan-ports","Lists "+c.dst.port+" on "+on+": a single-attached port, reached from the peer across the peer-link. show vpc brief shows the peer-link up with VLAN "+c.dstVni.vlan+" active.",true);
      default: return null;
    }
  }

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
      decap:()=>({stack:inner(stack)}),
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
    const srcPort=flow.srcPort??51000;
    const endpoint=(id)=>{
      const ep=index.endpoints.get(id), vni=index.vnis.get(ep.vni);
      return {...ep,vni,vrf:index.vrfs.get(vni.vrf),leafObj:index.leaves.get(ep.leaf)};
    };
    const src=endpoint(flow.source), dst=endpoint(flow.destination);
    const arp=flow.traffic==="arp", traffic=arp?"arp":"unicast";
    const sameVrf=src.vrf.id===dst.vrf.id;
    const bridged=src.vni.id===dst.vni.id;
    const gatewayArp=arp&&!bridged;
    // vPC with an anycast VTEP. flow.unavailableSpine may also name a vPC member leaf (a member down).
    // Every leaf of a pair is reached at the pair's VIP (no advertise-pip). A dual-attached (vpc) host hashes
    // onto the first member that is up; traffic to the VIP lands on the first member a spine reaches.
    const down=unavailableSpine, pairOf=(id)=>index.vpcOf?.get(id);
    const vtepOf=(id)=>pairOf(id)?.vip??index.leaves.get(id).vtep;
    const linked=(leaf,spine)=>cfg.links.some(([a,b])=>a===leaf&&b===spine);
    const members=(pair)=>pair.leaves.filter((id)=>id!==down);
    const srcPair=pairOf(src.leaf), dstPair=pairOf(dst.leaf);
    const samePair=Boolean(srcPair)&&srcPair===dstPair;
    const srcAt=src.vpc?members(srcPair)[0]??src.leaf:src.leaf;
    const srcDown=srcAt===down, dstDown=dst.vpc?!members(dstPair).length:dst.leaf===down;
    const sameLeaf=samePair||srcAt===dst.leaf;
    // "Learned" means the destination's leaf has advertised it (Type-2), so every leaf knows it.
    const learned=gatewayArp||flow.learned!==false;
    const ir=src.vni.replication==="ingress";
    // ARP suppression: a remote hit is answered by the ingress leaf; a local hit goes to the local port only.
    const suppressed=arp&&bridged&&!sameLeaf&&src.vni.suppressArp===true&&learned;
    const localHit=arp&&bridged&&sameLeaf&&src.vni.suppressArp===true&&learned;
    const arpFlood=arp&&bridged&&!suppressed&&!localHit;
    const unknown=!arp&&bridged&&!learned;
    const flood=arpFlood||unknown;
    const glean=!arp&&!bridged&&!learned;
    const vrf=src.vrf, srcVni=src.vni, dstVni=dst.vni;
    // Packets that never leave the ingress leaf (a flood's remote copies are mentioned, not drawn).
    const local=gatewayArp||suppressed||sameLeaf||glean;

    // The leaves that receive traffic for the destination's VTEP: both members of a pair (the VIP), or its leaf.
    const receivers=dstPair&&!samePair?members(dstPair):[dst.leaf].filter((id)=>id!==down);
    const candidates=cfg.spines.filter(({id})=>id!==down&&linked(srcAt,id)&&receivers.some((r)=>linked(r,id)));
    const crossesFabric=!local&&sameVrf&&!srcDown&&!dstDown;
    const spine=crossesFabric?candidates[0]?.id:undefined;
    const noPath=crossesFabric&&!spine;
    const rxAt=sameLeaf?srcAt:spine?receivers.find((r)=>linked(r,spine)):receivers[0]??dst.leaf;
    const dstAt=dst.vpc?rxAt:dst.leaf, peerHop=dstAt!==rxAt;
    const leafDown=sameVrf&&!gatewayArp&&(srcDown||dstDown);
    const outcome=!sameVrf&&!gatewayArp?"unsupported":glean||noPath||leafDown?"unreachable":"deliver";
    // Leaf views: vtep is the address the overlay uses (the VIP on a vPC member). rmac on the destination side
    // is the router MAC the remote leaf uses: the advertising member's (for a vPC host, the member it lands on).
    const srcLeaf={...index.leaves.get(srcAt),vtep:vtepOf(srcAt)};
    const dstLeaf={...index.leaves.get(rxAt),vtep:vtepOf(rxAt),rmac:index.leaves.get(dst.vpc?rxAt:dst.leaf).rmac};
    const outLeaf=index.leaves.get(dstAt);

    const answeredHere=gatewayArp||suppressed;
    const pairLeaves=[...(src.vpc?srcPair.leaves:[]),...(dstPair&&!answeredHere?dstPair.leaves:[])];
    const plan=placement(cfg,answeredHere?[srcAt]:[srcAt,rxAt,dstAt,...pairLeaves]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((l)=>[l.id,leafNode(l,plan)]));
    // A member that is down: a plain device box (the scene marks unavailableSpine "down"), unless a step is on it.
    if (nodes[down]&&down!==srcAt) nodes[down]={type:"Leaf",label:nodes[down].label,tep:nodes[down].tep,xyz:nodes[down].xyz};
    for (const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    const besideSrc=sameLeaf||answeredHere||glean;
    // A dual-attached host sits between its two members, with a link to each (the first one carries the port label).
    const dual=(ep,at)=>ep.vpc&&pairOf(ep.leaf).leaves.every((id)=>!plan.compact.has(id))?pairOf(ep.leaf).leaves:null;
    const hostX=(ep,at,shift)=>dual(ep)&&!besideSrc?dual(ep).reduce((x,id)=>x+layout[id][0]/2,0):layout[at][0]+shift;
    const vpcPort=(ep,vni)=>ep.port+(ep.vpc?" (vPC)":"")+" · VLAN "+vni.vlan;
    nodes.web={type:"Endpoint",label:src.name,port:vpcPort(src,srcVni),xyz:[hostX(src,srcAt,besideSrc?-1.5:0),0,3.5]};
    nodes.app=answeredHere?{type:"Endpoint",label:src.name+" · ARP reply",port:vpcPort(src,srcVni),xyz:[layout[srcAt][0]+1.5,0,3.5]}:
      {type:"Endpoint",label:dst.name,port:vpcPort(dst,dstVni),xyz:[hostX(dst,dstAt,sameLeaf?1.5:0),0,3.5]};
    const other=(ep,at)=>dual(ep)&&!besideSrc?dual(ep).filter((id)=>id!==at):[];
    const links=[...cfg.links,["web",srcAt],...other(src,srcAt).map((id)=>["web",id]),
      ["app",answeredHere?srcAt:dstAt],...(answeredHere?[]:other(dst,dstAt).map((id)=>["app",id]))];
    // The vPC peer-link, drawn as a styled, labelled leaf-to-leaf link (a generic scene capability).
    for (const pair of cfg.vpcPairs??[]) links.push([pair.leaves[0],pair.leaves[1],
      {kind:"peer",label:"peer-link "+(pair.peerLink??"")+" · VIP "+pair.vip}]);
    const ingress=srcLeaf.name, egress=dstLeaf.name;
    const gw=(vni)=>vni.gateway.split("/")[0];
    // The flood list holds one entry per remote VTEP address: a vPC pair's Type-3 route carries its VIP once.
    const floodList=[...new Set(cfg.leaves.filter((l)=>l.id!==srcAt&&!srcPair?.leaves.includes(l.id)).map((l)=>vtepOf(l.id)))];
    const replicate=(vni)=>vni.replication==="ingress"?
      "With ingress replication, "+ingress+" sends one unicast copy to every other VTEP in the VNI’s flood list ("+floodList.join(", ")+"), built from their BGP EVPN Type-3 (inclusive multicast) routes.":
      "VNI "+vni.vni+" uses multicast group "+vni.replication+": "+ingress+" sends one copy to the group, and the underlay replicates it to every VTEP that joined.";
    const dmacIn=arp?BCAST+" (broadcast)":dst.mac;
    const remotePair=dstPair&&!samePair?dstPair:null;
    const pipsOf=(pair)=>pair.leaves.map((id)=>index.leaves.get(id).vtep).join(", ");
    const vpcNote=!remotePair?"":dst.vpc?
      " "+dst.name+" is dual-attached to both members of vPC pair "+remotePair.name+". Both advertise it with the VIP "+remotePair.vip+" (the anycast VTEP) as next hop, not their own PIPs ("+pipsOf(remotePair)+"), so "+ingress+" sees one next hop and the underlay may deliver to either member.":
      " "+dst.name+" is single-attached (an orphan port) to "+outLeaf.name+". Without advertise-pip, the default, the route still carries the pair’s VIP "+remotePair.vip+" as next hop, so the packet may land on either member.";
    const vpcFacts=remotePair?[["Next hop",remotePair.vip+" = VIP of vPC pair "+remotePair.name+" (not a PIP)"]]:[];

    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const inStep=(...a)=>add(srcAt,...a), outStep=(...a)=>add(rxAt,...a);
    const view=(ep)=>({name:ep.name,ip:ep.ip,mac:ep.mac,port:ep.port,vpc:Boolean(ep.vpc)});
    const result=(extra)=>{
      const ctx={nodes,vrf,srcVni,dstVni,src:view(src),dst:view(dst),srcLeaf,dstLeaf,outLeaf,bridged,arp,local,flood,arpFlood,unknown,ir,
        suppressed,localHit,glean,gatewayArp,outcome,srcPair,dstPair:samePair?undefined:dstPair,peerHop,down:index.leaves.get(down),leafDown};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,{...ctx,gwMac:cfg.anycastGatewayMac,sameLeaf,protocol,srcPort,dstPort,floodCount:floodList.length,
        arpTarget:gatewayArp?gw(srcVni):dst.ip});
      return {nodes,links,steps,outcome,spine,unavailableSpine,local,learned,traffic,protocol,dstPort,srcPort,vpc:Boolean(srcPair||dstPair),packet,
        source:src,destination:dst,host:dst.name,flooded:flood,arpTarget:gatewayArp?gw(srcVni):dst.ip,...extra};
    };

    inStep("ingress","Access","Map the port's VLAN to its VNI",
      src.name+" sends "+(arp?"an ARP request (a broadcast)":"a frame")+" on "+src.port+", an access port in VLAN "+srcVni.vlan+". "+
      ingress+" maps VLAN "+srcVni.vlan+" to L2VNI "+srcVni.vni+" (vn-segment "+srcVni.vni+"). "+
      "There is no endpoint group as in ACI: the VLAN, and so the VNI, is the identity the packet gets."+
      (src.vpc?" "+src.name+" is dual-attached: "+src.port+" is a vPC port-channel with one link to each member of vPC pair "+srcPair.name+
        ". The host’s port-channel hash picks the link, so a flow can enter on either member; the twin shows "+ingress+
        (down&&srcPair.leaves.includes(down)?" (the other member, "+index.leaves.get(down).name+", is down, so every flow uses this one).":", the first member that is up."):""),
      [["Attachment",vpcPort(src,srcVni)],["L2VNI",srcVni.vni+" ("+srcVni.name+")"],["VRF",vrf.name]]
        .concat(src.vpc?[["Hashed to",ingress+" (vPC "+srcPair.domain+", "+srcPair.leaves.map((id)=>index.leaves.get(id).name).join(" + ")+")"]]:[]));

    if (leafDown) {
      const gone=index.leaves.get(srcDown?srcAt:dst.leaf);
      inStep("stop","Leaf down",(srcDown?src.name:dst.name)+"’s leaf is down",
        gone.name+" is unavailable and "+(srcDown?src.name:dst.name)+" is "+((srcDown?src:dst).vpc?"attached only to members that are down":"single-attached to it (an orphan port on "+gone.name+")")+
        ", so there is no path. A dual-attached host would still be reached through the surviving vPC member.",
        [["Unavailable",gone.name],["Host port",(srcDown?src:dst).port+" (down with its leaf)"]]);
      return result({stopText:gone.name+" is down"});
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
        "Every leaf with VNI "+srcVni.vni+" owns the same gateway IP and the same MAC ("+cfg.anycastGatewayMac+", the global fabric forwarding anycast-gateway-mac). "+
        ingress+" answers the request itself, and a host that moves to another leaf keeps the same gateway. "+
        (srcVni.suppressArp?"ARP suppression is on, so the request is not flooded into the fabric.":
          "ARP suppression is off, so like any broadcast the request is also flooded in VNI "+srcVni.vni+" to the other VTEPs; only the local leaf answers it."),
        [["Answered by",ingress+" · Vlan"+srcVni.vlan+" SVI"],["Reply MAC",cfg.anycastGatewayMac],["Sent to",src.port+" · VLAN "+srcVni.vlan],
         ["Also flooded",srcVni.suppressArp?"No":"Yes, in VNI "+srcVni.vni]]);
      return result({host:src.name+" · ARP reply",deliverText:"Anycast gateway answered "+src.name});
    }

    if (!bridged) inStep("gateway","Anycast GW","Send the packet to the anycast gateway",
      "The hosts are on different subnets. "+src.name+" sends the packet to its gateway MAC, "+cfg.anycastGatewayMac+", which every leaf owns. "+
      ingress+" receives it on the Vlan"+srcVni.vlan+" SVI and routes in "+vrf.name+".",
      [["Gateway",srcVni.gateway],["Gateway MAC",cfg.anycastGatewayMac+" (anycast)"],["VRF",vrf.name]]);

    if (suppressed) {
      inStep("lookup","ARP suppress","Answer from the ARP suppression cache",
        "ARP suppression is on for VNI "+srcVni.vni+". "+ingress+" holds "+egress+"’s Type-2 MAC/IP route for "+dst.name+
        ", so its suppression cache knows that "+dst.ip+" is "+dst.mac+". The leaf answers on "+dst.name+"’s behalf instead of flooding the request.",
        [["Cache entry",dst.ip+" → "+dst.mac+" (remote)"],["Learned from","Type-2 MAC/IP route from "+dstLeaf.vtep],["Flooded","No"]]);
      inStep("deliver","Reply","Reply to "+src.name,
        ingress+" sends an ARP reply to "+src.name+" with "+dst.name+"’s MAC. The request never crosses the fabric, which removes most ARP broadcast traffic in large VNIs.",
        [["Reply","ARP reply · "+dst.ip+" is at "+dst.mac],["Sent to",src.port+" · VLAN "+srcVni.vlan]]);
      return result({host:src.name+" · ARP reply",deliverText:ingress+" answered from its suppression cache"});
    }

    if (localHit) {
      inStep("lookup","ARP suppress","Local hit: forward to the port",
        "ARP suppression is on and "+dst.ip+" is a local entry in "+ingress+"’s cache. The leaf does not reply on the host’s behalf: it forwards the request to "+dst.name+"’s port only, and nothing goes into the fabric.",
        [["Cache entry",dst.ip+" → "+dst.mac+" (local)"],["Sent to",dst.port],["Flooded","No"]]);
    } else if (arpFlood) {
      inStep("lookup","BUM flood","Flood the ARP request",
        (srcVni.suppressArp?"ARP suppression is on, but the cache has no entry for "+dst.ip+", so the request is flooded. ":"ARP suppression is off for VNI "+srcVni.vni+", so the leaf does not look inside the request: it floods it. ")+
        "The broadcast goes to "+ingress+"’s other ports in VLAN "+srcVni.vlan+" and into the fabric. "+replicate(srcVni)+
        (sameLeaf?" "+dst.name+" is on this leaf, so it receives the local copy.":""),
        [["Suppression",srcVni.suppressArp?"On, cache miss":"Off"],["Destination MAC",BCAST],["Replication",ir?"Ingress (head-end)":"Multicast "+srcVni.replication],
         ["Fabric copies",ir?floodList.join(", "):srcVni.replication]]);
    } else if (unknown) {
      inStep("lookup","MAC lookup","Miss: unknown unicast",
        dst.mac+" is not in the MAC table: no leaf has learned it, typically because the host is silent or its entry aged out. "+
        "Unknown unicast is flooded like BUM traffic, the NX-OS default (unless suppress-unknown-unicast is configured under the NVE member VNI on releases that support it). "+
        "The frame goes to "+ingress+"’s other ports in VLAN "+srcVni.vlan+" and into the fabric. "+replicate(srcVni)+
        (sameLeaf?" "+dst.name+" is on this leaf, so it receives the local copy.":""),
        [["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Result","Miss → flood"],["Replication",ir?"Ingress (head-end)":"Multicast "+srcVni.replication]]);
    } else if (bridged) {
      inStep("lookup","MAC lookup","Find "+dst.name+"’s MAC",
        sameLeaf&&peerHop?dst.mac+" is an orphan on "+outLeaf.name+", the vPC peer. vPC synchronizes MAC tables between the members (CFSoE), so here the entry points to the vPC peer-link.":
        sameLeaf?dst.mac+" is on "+dst.port+" of this leaf.":
          dst.mac+" points to nve1, peer "+dstLeaf.vtep+". "+ingress+" learned it from a BGP EVPN Type-2 MAC route that "+(remotePair?"vPC pair "+dstPair.name:egress)+" advertised, not by flooding: EVPN is control-plane learning."+vpcNote,
        [["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Points to",sameLeaf&&peerHop?"vPC Peer-Link "+(srcPair.peerLink??""):sameLeaf?dst.port:"nve1("+dstLeaf.vtep+")"],
         ["Learned via",sameLeaf&&peerHop?"vPC MAC sync from "+outLeaf.name:sameLeaf?"Local":"BGP EVPN Type-2 (MAC)"]].concat(vpcFacts));
    } else if (glean) {
      inStep("lookup","VRF lookup","No host route: glean",
        ingress+" looks up "+dst.ip+" in "+vrf.name+". It has no /32, because no leaf has learned "+dst.name+" and advertised a Type-2 MAC/IP route. "+
        "Every leaf has the "+dstVni.name+" SVI, so the subnet is directly connected here: "+ingress+" sends an ARP request for "+dst.ip+" from the anycast gateway (glean). "+
        "It goes to its own ports in VLAN "+dstVni.vlan+" and into VNI "+dstVni.vni+" by that VNI’s replication ("+(dstVni.replication==="ingress"?"ingress replication":"group "+dstVni.replication)+"). "+
        "The packet that triggered it is typically dropped (some platforms hold it briefly), and glean ARPs are rate-limited.",
        [["Key",vrf.name+" · "+dst.ip],["Best route",subnet(dstVni.gateway)+" · direct, Vlan"+dstVni.vlan],["Host route","None"],["Action","Glean ARP, drop"]]);
      inStep("stop","Glean","The first packet is dropped",
        dst.name+" answers the ARP to the gateway MAC, which its own leaf owns, so "+egress+" learns it locally and advertises a Type-2 MAC/IP route. "+
        (sameLeaf?"Here that is "+ingress+" itself, which then routes the next packets locally.":ingress+" installs the /32 and the next packets are routed.")+
        " This is why a silent host can lose its first packets.",
        [["Dropped at",ingress],["Next packets",sameLeaf?"Routed locally":"Routed via "+dstLeaf.vtep+" once the Type-2 route arrives"]]);
      return result({stopText:"First packet dropped while gleaning"});
    } else {
      inStep("lookup","VRF lookup","Route to "+dst.name,
        sameLeaf?ingress+" looks up "+dst.ip+" in "+vrf.name+" and finds a local ARP entry on Vlan"+dstVni.vlan+": it routes between the two VLANs inside the leaf."+
          (peerHop?" "+dst.name+" is an orphan on "+outLeaf.name+", so the synchronized MAC entry points to the vPC peer-link.":""):
          ingress+" looks up "+dst.ip+" in "+vrf.name+" and finds a /32 host route from "+(remotePair?"vPC pair "+dstPair.name:egress)+"’s Type-2 MAC/IP route. That route carries two VNIs, "+
          "L2VNI "+dstVni.vni+" and L3VNI "+vrf.l3vni+" (its two labels), plus "+(remotePair?"the advertising member’s":egress+"’s")+" router MAC in the Router MAC extended community; "+ingress+" imports it into "+vrf.name+" by its route-target. "+
          "This is symmetric IRB: the ingress leaf routes into the L3VNI, and the egress leaf routes again."+vpcNote+
          (remotePair?" Each member advertises its route with the VIP and its own system router MAC; the twin assumes "+index.leaves.get(dst.vpc?rxAt:dst.leaf).name+"’s route is the best path, so its router MAC "+dstLeaf.rmac+" is used. "+
            "This is the default (no advertise-pip). With advertise-pip and advertise virtual-rmac, vPC host routes would carry the VIP with a virtual router MAC derived from it, and prefix (Type-5) routes each member’s PIP with its own router MAC; that is not modelled.":""),
        sameLeaf?[["Key",vrf.name+" · "+dst.ip],["Next hop","Local, Vlan"+dstVni.vlan],["MAC",peerHop?dst.mac+" via vPC Peer-Link":dst.mac]]:
          [["Key",vrf.name+" · "+dst.ip],["Route",dst.ip+"/32 via "+dstLeaf.vtep],["Labels","L2VNI "+dstVni.vni+" · L3VNI "+vrf.l3vni],["Router MAC",dstLeaf.rmac]].concat(vpcFacts));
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
        (srcPair?ingress+" is a vPC member, so the outer source is the pair’s VIP "+srcPair.vip+" (the secondary IP on the NVE source loopback), not its own PIP "+pip+". Remote leaves see one VTEP for the pair, and return traffic to the VIP can land on either member. ":"")+
        "Plain VXLAN (RFC 7348) carries only the 24-bit VNI. Unlike ACI’s iVXLAN it has no source group tag, so policy here means ACLs (the VXLAN Group Policy Option adds a tag, but is not modelled).",
        [["Outer source",srcLeaf.vtep+(srcPair?" (VIP, not PIP "+pip+")":"")],["Outer destination",outerDst],["VNI",vni+(bridged?" (L2VNI)":" (L3VNI)")],
         ["Inner destination MAC",bridged?dmacIn:dstLeaf.rmac+" (router MAC)"],["UDP port","4789"]]);
      const pairNames=remotePair?remotePair.leaves.map((id)=>index.leaves.get(id).name):[];
      const survivor=remotePair&&down&&remotePair.leaves.includes(down);
      if (flood&&!ir) add(spine,"transit","Replicate","Replicate to the group",
        nodes[spine].label+" is on the underlay multicast tree for "+srcVni.replication+" (spines are often the PIM rendezvous point). It sends a copy toward every leaf that joined the group for VNI "+srcVni.vni+".",
        [["Group",srcVni.replication],["Copies to",cfg.leaves.filter((l)=>l.id!==srcAt&&l.id!==down).map((l)=>l.name).join(", ")],["Role","On the group’s tree (often the RP)"]]);
      else add(spine,"transit","Spine","Route across "+nodes[spine].label,
        nodes[spine].label+" routes on the outer IP header only, using the underlay IGP. In an iBGP design like this one the spines are also the EVPN route reflectors, but that is control plane: they never look inside VXLAN packets."+
        (!remotePair?"":survivor?" "+index.leaves.get(down).name+" is down, so only "+egress+" still advertises the VIP "+remotePair.vip+" into the underlay, and every packet to it lands there. Remote leaves keep the same next hop: their EVPN routes still point to the VIP, now advertised by one member.":
          " Both members of vPC pair "+remotePair.name+" advertise the VIP "+remotePair.vip+" into the underlay IGP, so the spine has equal-cost paths to "+pairNames.join(" and ")+". The ECMP hash of the outer header picks one; the twin shows "+egress+"."),
        [["Outer destination",dstLeaf.vtep],["Lookup","Underlay route to the VTEP"],["Eligible spines",candidates.map((s)=>s.name).join(", ")],
         ["Path choice","ECMP hash of the outer header; the twin shows the first spine"]]
          .concat(remotePair?[["VIP reached via",survivor?egress+" only ("+index.leaves.get(down).name+" down)":pairNames.join(" or ")+" (ECMP; twin shows "+egress+")"]]:[]));
      const peerRmac=!bridged&&dstLeaf.rmac!==index.leaves.get(rxAt).rmac;
      outStep("decap","Decap","Unwrap at "+egress,
        egress+" receives the packet "+(flood&&!ir?"as a member of group "+srcVni.replication:remotePair?"on the VIP "+remotePair.vip+", the secondary address on its NVE loopback":"on its VTEP address")+" and reads VNI "+vni+". "+
        (bridged?"It maps the L2VNI back to VLAN "+dstVni.vlan+". ":peerRmac?"The L3VNI selects "+vrf.name+". The inner destination MAC is "+dstLeaf.rmac+", its vPC peer’s router MAC; with peer-gateway (part of the usual vPC VXLAN configuration) a member also routes packets sent to its peer’s router MAC. ":
          "The L3VNI selects "+vrf.name+", and the inner destination MAC is its own router MAC, so the leaf routes the inner packet again. ")+
        "It does not learn "+src.name+" from this packet: with BGP EVPN, remote hosts are learned only from routes.",
        bridged?[["VNI",vni],["Maps to","VLAN "+dstVni.vlan],["Learns from data plane","No"]]:
          [["VNI",vni],["Maps to","VRF "+vrf.name],["Inner destination MAC",dstLeaf.rmac+(peerRmac?" = vPC peer’s router MAC → route (peer-gateway)":" = own router MAC → route")],["Learns from data plane","No"]]);
      const toPeer=peerHop?" "+dst.name+" is an orphan on "+outLeaf.name+": vPC synchronizes MAC tables between the members (CFSoE), so "+egress+"’s entry for "+dst.mac+" points to the vPC peer-link.":"";
      outStep("egress-lookup",bridged?"MAC lookup":"VRF lookup",bridged?(flood?"Flood in the VLAN":peerHop?"Find the port: the peer-link":"Find the local port"):"Route to the host",
        arpFlood?egress+" floods the request to its ports in VLAN "+dstVni.vlan+", which include "+dst.name+"’s.":
          unknown?egress+" has no entry for "+dst.mac+" either, so it floods the frame to its ports in VLAN "+dstVni.vlan+", and "+dst.name+" receives it. "+
            "When "+dst.name+" sends anything, "+egress+" learns its MAC locally and advertises a Type-2 route, and the flooding stops.":
          bridged?(peerHop?toPeer.trim():dst.mac+" is a local entry on "+dst.port+(dst.vpc?", the vPC port-channel; "+egress+" uses its own member link and never sends this frame across the peer-link.":".")):
          egress+" looks up "+dst.ip+" in "+vrf.name+" and finds its local ARP entry on Vlan"+dstVni.vlan+". It rewrites the frame: destination MAC "+dst.mac+", source MAC "+cfg.anycastGatewayMac+" (the anycast gateway)."+
          (remotePair?" vPC members keep the same ARP entries when ip arp synchronize is configured (the twin assumes it).":"")+toPeer,
        bridged?[["Key","VLAN "+dstVni.vlan+" · "+(arp?BCAST:dst.mac)],["Port",flood?"All ports in VLAN "+dstVni.vlan:peerHop?"vPC Peer-Link "+(remotePair.peerLink??""):vpcPort(dst,dstVni).split(" · ")[0]]]:
          [["Key",vrf.name+" · "+dst.ip],["Next hop","Local, Vlan"+dstVni.vlan],["New source MAC",cfg.anycastGatewayMac]].concat(peerHop?[["Port","vPC Peer-Link "+(remotePair.peerLink??"")]]:[]));
    }

    if (peerHop) {
      const pair=pairOf(dstAt), from=index.leaves.get(rxAt).name;
      add(dstAt,"peer-link","Peer-link","Cross the vPC peer-link to "+outLeaf.name,
        from+" sends the "+(bridged?"frame":"routed frame")+" across the vPC peer-link "+(pair.peerLink??"")+" to "+outLeaf.name+", plain Ethernet in VLAN "+dstVni.vlan+" with no VXLAN header, because "+dst.name+" is single-attached (an orphan) to "+outLeaf.name+". "+
        (local?"":"The packet landed on "+from+" because the route’s next hop is the pair’s VIP "+pair.vip+", and the underlay may deliver it to either member. ")+
        "This is normal for orphan hosts, which is why the peer-link must carry every VNI’s VLAN. advertise-pip (prefix routes with each member’s own PIP) is not modelled.",
        [["Peer-link",pair.peerLink??"vPC peer-link"],["From → to",from+" → "+outLeaf.name],["VLAN",dstVni.vlan],["Reason",dst.name+" is an orphan on "+outLeaf.name]]);
      steps[steps.length-1].hop=true;
    }

    add(dstAt,"deliver","Deliver",arp?"Deliver the request to "+dst.name:"Deliver to "+dst.name,
      arp?dst.name+" owns "+dst.ip+" and answers with a unicast ARP reply.":
        outLeaf.name+" sends the frame out of "+dst.port+(dst.vpc?" (its member link of the vPC port-channel)":"")+" in VLAN "+dstVni.vlan+(bridged?", unchanged.":", with "+dst.mac+" as destination and the gateway MAC as source.")+
        (dst.vpc&&down&&dstPair.leaves.includes(down)?" The vPC is up on this member only: the port-channel keeps forwarding on the surviving links.":""),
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
    const srcPort=flow.srcPort??51000;
    const inbound=flow.source==="ext";
    const ep=index.endpoints.get(inbound?flow.destination:flow.source);
    const vni=index.vnis.get(ep.vni), vrf=index.vrfs.get(vni.vrf);
    const host={...ep,vni,vrf,leafObj:index.leaves.get(ep.leaf)};
    const outs=(cfg.externals??[]).filter((x)=>x.vrf===vrf.id);
    const matches=inbound?[]:routeOut(cfg,vrf.id,externalIp);
    const route=matches[0];
    const ext=inbound?outs[0]:route?.ext;
    // A host on a vPC member is reached at (and sends from) the pair's VIP. Border leaves on a vPC pair are not modelled.
    const border=ext?index.leaves.get(ext.leaf):null, compute={...host.leafObj,vtep:index.vpcOf?.get(ep.leaf)?.vip??host.leafObj.vtep};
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
      for (const s of steps) s.check=externalCheck(s,ctx);
      const packet=externalPackets(steps,{...ctx,gwMac:cfg.anycastGatewayMac,protocol,srcPort,dstPort});
      return {nodes,links,steps,outcome,spine,unavailableSpine,local,learned:true,traffic:"unicast",protocol,dstPort,srcPort,
        source,destination,host:inbound?ep.name:routerLabel+" → "+externalIp,flooded:false,
        external:{inbound,ip:externalIp,border:border?.id??null,route:route?.text??null},packet,...extra};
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
      local?ep.name+" is attached to "+name(border)+" itself, so the lookup finds its local ARP entry.":
        name(border)+" looks up "+ep.ip+" in "+vrf.name+" and finds a /32 from "+name(compute)+"’s Type-2 MAC/IP route, with the L3VNI "+vrf.l3vni+" and "+name(compute)+"’s router MAC. "+
        "A host route beats the subnet: the border leaf sends the packet straight to the leaf where the host is.",
      local?[["Key",vrf.name+" · "+ep.ip],["Next hop","Local, Vlan"+vni.vlan]]:
        [["Key",vrf.name+" · "+ep.ip],["Route",ep.ip+"/32 via "+compute.vtep],["EVPN route","Type-2 MAC/IP"],["Router MAC",compute.rmac]]);
    if (noPath) return stop(border.id,"No path to the host’s leaf","No spine reaches both "+name(border)+" and "+name(compute)+".",
      [["Border VTEP",border.vtep],["Compute VTEP",compute.vtep]],"No fabric path");
    if (!local) overlay(border,compute);
    if (!local) add(compute.id,"egress-lookup","VRF lookup","Route to the host",
      name(compute)+" looks up "+ep.ip+" in "+vrf.name+" and finds its local ARP entry on Vlan"+vni.vlan+". It rewrites the frame: destination MAC "+ep.mac+", source MAC "+cfg.anycastGatewayMac+".",
      [["Key",vrf.name+" · "+ep.ip],["Next hop","Local, Vlan"+vni.vlan],["New source MAC",cfg.anycastGatewayMac]]);
    add(compute.id,"deliver","Deliver","Deliver to "+ep.name,
      name(compute)+" sends the frame out of "+ep.port+" in VLAN "+vni.vlan+", with "+ep.mac+" as destination and the gateway MAC as source.",
      [["Egress port",ep.port],["VLAN",vni.vlan],["Destination MAC",ep.mac],["Source MAC",cfg.anycastGatewayMac]]);
    return result();
  }

  function externalCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    switch (s.id) {
      case "ingress": return c.inbound?ck("show bgp vrf "+vrf+" ipv4 unicast summary","The session to "+c.ext.peer+" is Established in "+vrf+", and the router receives the fabric subnets."):
        ck("show nve vni "+c.host.vni.vni,"VNI "+c.host.vni.vni+" is Up, type L2 ["+c.host.vni.vlan+"].");
      case "gateway": return ck("show running-config interface vlan"+c.host.vni.vlan,"The SVI has the gateway and fabric forwarding mode anycast-gateway.");
      case "lookup":
        if (c.inbound) return ck(c.local?"show ip arp vrf "+vrf+" "+c.host.ip:"show ip route vrf "+vrf+" "+c.host.ip,
          c.local?"A local ARP entry for "+c.host.ip+".":"A /32 via "+c.compute.vtep+", learned from BGP, with segid "+c.vrf.l3vni+" and encap VXLAN.");
        if (!c.route) return ck("show ip route vrf "+vrf+" "+c.externalIp,"No route covers "+c.externalIp+".");
        return ck("show ip route vrf "+vrf+" "+c.externalIp,c.local?"The route "+c.route.text+" via "+c.ext.peer+", learned over "+c.ext.protocol+".":
          "The route "+c.route.text+" via "+c.border.vtep+", with segid "+c.vrf.l3vni+" and encap VXLAN. show bgp l2vpn evpn route-type 5 shows the Type-5 route behind it.");
      case "encap": return ck("show nve peers",(c.inbound?c.compute:c.border).vtep+" is listed as Up.");
      case "transit": return ck("show ip route "+(c.inbound?c.compute:c.border).vtep,"The VTEP loopback, learned through the underlay IGP.");
      case "decap": return ck("show nve vni "+c.vrf.l3vni,"VNI "+c.vrf.l3vni+" is type L3 ["+vrf+"].");
      case "egress-lookup": return c.inbound?ck("show ip arp vrf "+vrf+" "+c.host.ip,"A local ARP entry on Vlan"+c.host.vni.vlan+"."):
        ck("show ip route vrf "+vrf+" "+c.externalIp,"The border leaf’s own route "+c.route.text+" via "+c.ext.peer+" on "+c.ext.port+(c.ext.vlan?"."+c.ext.vlan:"")+".");
      case "deliver": return c.inbound?ck("show interface "+c.host.port+" counters","Output counters go up toward "+c.host.name+"."):
        ck("show ip arp vrf "+vrf+" "+c.ext.peer,"The router’s MAC is resolved on the sub-interface.");
      case "stop": return ck("show ip route vrf "+vrf+" "+c.externalIp,"Check which prefixes the VRF has.");
      default: return null;
    }
  }

  return {trace,routeOut};
})();

if (typeof module!=="undefined") module.exports=EvpnLab;
