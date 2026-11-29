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
// Simplifications are listed in the pack's Model scope notes.
const EvpnLab = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const standby = ["Decap","VRF lookup","MAC lookup","Deliver"];
  // "192.168.10.1/24" → "192.168.10.0/24"
  const subnet=(gateway)=>{
    const p=Core.net.parsePrefix(gateway);
    return [24,16,8,0].map((shift)=>Math.floor(p.network/2**shift)%256).join(".")+"/"+p.length;
  };

  // ---- One CLI command per step (NX-OS), filled from the trace ----
  function checkFor(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep)=>"show mac address-table address "+ep.mac;
    switch (s.id) {
      case "ingress": return ck("show nve vni "+c.srcVni.vni,"VNI "+c.srcVni.vni+" is Up, mode CP (control plane), type L2 ["+c.srcVni.vlan+"]. VLAN "+c.srcVni.vlan+" is mapped to it.");
      case "gateway": return ck("show running-config interface vlan"+c.srcVni.vlan,"The SVI has the gateway "+c.srcVni.gateway+" and fabric forwarding mode anycast-gateway. Every leaf has the same lines.");
      case "lookup":
        if (c.gatewayArp) return ck("show running-config interface vlan"+c.srcVni.vlan,"The ARP target "+c.srcVni.gateway.split("/")[0]+" is this SVI’s address, configured identically on every leaf.");
        if (c.suppressed) return ck("show ip arp suppression-cache detail","An entry for "+c.dst.ip+" with "+c.dst.mac+", flagged remote. It came from a Type-2 MAC/IP route.",true);
        if (c.flood) return c.ir?ck("show nve vni "+c.srcVni.vni+" ingress-replication","The flood list: one remote VTEP per Type-3 route received for this VNI.",true):
          ck("show nve vni "+c.srcVni.vni,"The multicast group "+c.srcVni.replication+" for this VNI. BUM traffic is sent there.");
        if (c.glean) return ck("show ip route vrf "+vrf+" "+c.dst.ip,"Only the "+subnet(c.dstVni.gateway)+" subnet route (direct, via Vlan"+c.dstVni.vlan+"). There is no /32 for "+c.dst.ip+" yet.");
        if (c.bridged) return ck(macCmd(c.dst),c.local?"A local entry on "+c.dst.port+".":"The port is nve1("+c.dstLeaf.vtep+"): the MAC came from a BGP EVPN Type-2 route.");
        return ck(c.local?"show ip arp vrf "+vrf+" "+c.dst.ip:"show ip route vrf "+vrf+" "+c.dst.ip,
          c.local?"A local ARP entry on Vlan"+c.dstVni.vlan+".":"A /32 via "+c.dstLeaf.vtep+", learned from BGP, with segid "+c.vrf.l3vni+" and encap VXLAN.");
      case "stop":
        if (c.outcome==="unsupported") return ck("show vrf","The two hosts are in different VRFs.");
        if (c.glean) return ck("show bgp l2vpn evpn "+c.dst.ip,"No Type-2 route for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf advertises one.");
        return ck("show nve peers","Check which VTEP peers are Up, and the uplinks to the spines.");
      case "encap":
        if (c.flood&&c.ir) return ck("show nve vni "+c.srcVni.vni+" ingress-replication","One unicast copy is sent to each VTEP listed.",true);
        if (c.flood) return ck("show ip mroute "+c.srcVni.replication,"This leaf is a source for the group; the copy goes up the shared tree.");
        return ck("show nve peers",c.dstLeaf.vtep+" is listed as Up. NX-OS creates the peer when it receives that VTEP's EVPN routes.");
      case "transit":
        if (c.flood&&!c.ir) return ck("show ip mroute "+c.srcVni.replication,"The spine (rendezvous point) sends the group to every leaf that joined it.");
        return ck("show ip route "+c.dstLeaf.vtep,"The VTEP loopback, learned through the underlay IGP, often with ECMP paths. The spine uses only this table.");
      case "decap":
        return c.bridged||c.arp?ck("show nve vni "+c.dstVni.vni,"VNI "+c.dstVni.vni+" maps to VLAN "+c.dstVni.vlan+" on this leaf."):
          ck("show nve vni "+c.vrf.l3vni,"VNI "+c.vrf.l3vni+" is type L3 ["+vrf+"]: the L3VNI selects the VRF.");
      case "egress-lookup":
        return c.bridged||c.arp?ck(macCmd(c.dst),"A local entry on "+c.dst.port+", VLAN "+c.dstVni.vlan+"."):
          ck("show ip arp vrf "+vrf+" "+c.dst.ip,"A local ARP entry for "+c.dst.ip+" on Vlan"+c.dstVni.vlan+".");
      case "deliver":
        if (c.gatewayArp) return ck("show ip arp vrf "+vrf+" "+c.src.ip,"The leaf learned "+c.src.name+" from its ARP request.");
        if (c.suppressed) return ck(macCmd(c.dst),"The MAC the leaf put in its reply: remote, behind nve1("+c.dstLeaf.vtep+").");
        return ck("show interface "+c.dst.port+" counters","Output counters go up as packets leave toward "+c.dst.name+".");
      default: return null;
    }
  }

  function trace(cfg,index,flow) {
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
    const sameLeaf=src.leaf===dst.leaf;
    const local=gatewayArp||sameLeaf;
    const learned=local||flow.learned!==false;
    // ARP suppression answers only for a remote host the leaf has a Type-2 MAC/IP route for.
    const suppressed=arp&&bridged&&!sameLeaf&&src.vni.suppressArp===true&&learned;
    const flood=!local&&bridged&&!suppressed&&(arp||!learned);
    const glean=!arp&&!bridged&&!local&&!learned;
    const ir=src.vni.replication==="ingress";
    const vrf=src.vrf, srcVni=src.vni, dstVni=dst.vni;
    const srcLeaf=src.leafObj, dstLeaf=dst.leafObj;

    const candidates=cfg.spines.filter(({id})=>id!==unavailableSpine&&
      [src.leaf,dst.leaf].every((leaf)=>cfg.links.some(([a,b])=>a===leaf&&b===id)));
    const crossesFabric=!local&&!suppressed&&!glean&&sameVrf;
    const spine=crossesFabric?candidates[0]?.id:undefined;
    const noPath=crossesFabric&&!spine;
    const outcome=!sameVrf&&!gatewayArp?"unsupported":glean||noPath?"unreachable":"deliver";

    const layout=Core.layout.clos(cfg.leaves.map(({id})=>id),cfg.spines.map(({id})=>id));
    const nodes=Object.fromEntries(cfg.leaves.map((l)=>[l.id,{...l,type:"Leaf",pipeline:true,standby,label:l.name,tep:l.vtep,xyz:layout[l.id]}]));
    for (const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    const answeredHere=gatewayArp||suppressed;
    nodes.web={type:"Endpoint",label:src.name,port:src.port+" · VLAN "+srcVni.vlan,
      xyz:[layout[src.leaf][0]-(local||answeredHere?1.5:0),0,3.5]};
    nodes.app=answeredHere?{type:"Endpoint",label:src.name+" · ARP reply",port:src.port+" · VLAN "+srcVni.vlan,xyz:[layout[src.leaf][0]+1.5,0,3.5]}:
      {type:"Endpoint",label:dst.name,port:dst.port+" · VLAN "+dstVni.vlan,xyz:[layout[dst.leaf][0]+(local?1.5:0),0,3.5]};
    const links=[...cfg.links,["web",src.leaf],["app",answeredHere?src.leaf:dst.leaf]];
    const ingress=srcLeaf.name, egress=dstLeaf.name;
    const gw=(vni)=>vni.gateway.split("/")[0];
    const floodList=cfg.leaves.filter((l)=>l.id!==src.leaf).map((l)=>l.vtep);

    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const inStep=(...a)=>add(src.leaf,...a), outStep=(...a)=>add(dst.leaf,...a);
    const view=(ep)=>({name:ep.name,ip:ep.ip,mac:ep.mac,port:ep.port});
    const result=(extra)=>{
      const ctx={nodes,vrf,srcVni,dstVni,src:view(src),dst:view(dst),dstLeaf,bridged,arp,local,flood,ir,suppressed,glean,gatewayArp,outcome};
      for (const s of steps) s.check=checkFor(s,ctx);
      return {nodes,links,steps,outcome,spine,unavailableSpine,local,learned,traffic,protocol,dstPort,srcPort,
        source:src,destination:dst,host:dst.name,flooded:flood,arpTarget:gatewayArp?gw(srcVni):dst.ip,...extra};
    };

    inStep("ingress","Access","Map the port's VLAN to its VNI",
      src.name+" sends "+(arp?"an ARP request":"a frame")+" on "+src.port+", an access port in VLAN "+srcVni.vlan+". "+
      ingress+" maps VLAN "+srcVni.vlan+" to L2VNI "+srcVni.vni+" (vn-segment "+srcVni.vni+"), the bridging domain that exists on every leaf with this VNI. "+
      "Unlike ACI, there is no endpoint group here: the VLAN is the only identity the packet gets.",
      [["Attachment",src.port+" · VLAN "+srcVni.vlan],["L2VNI",srcVni.vni+" ("+srcVni.name+")"],["VRF",vrf.name]]);

    if (!sameVrf&&!gatewayArp) {
      inStep("stop","VRF","The hosts are in different VRFs",
        src.name+" is in "+src.vrf.name+" and "+dst.name+" is in "+dst.vrf.name+". Each VRF has its own L3VNI and routing table. "+
        "Leaking routes between VRFs (route-target import or a firewall) is not modelled.",
        [["Source VRF",src.vrf.name],["Destination VRF",dst.vrf.name],["Verdict","Unsupported"]]);
      return result();
    }

    if (gatewayArp) {
      inStep("lookup","ARP target","ARP for the default gateway",
        dst.name+" ("+dst.ip+") is on another subnet, so "+src.name+" ARPs for its gateway, "+gw(srcVni)+".",
        [["ARP target",gw(srcVni)],["Real destination",dst.ip]]);
      inStep("deliver","Anycast GW","The leaf answers for the anycast gateway",
        "Every leaf with VNI "+srcVni.vni+" owns the same gateway IP and the same MAC ("+cfg.anycastGatewayMac+", fabric forwarding anycast-gateway-mac). "+
        ingress+" answers the request itself, so it never enters the fabric, and a host that moves to another leaf keeps the same gateway.",
        [["Answered by",ingress+" · Vlan"+srcVni.vlan+" SVI"],["Reply MAC",cfg.anycastGatewayMac],["Sent to",src.port+" · VLAN "+srcVni.vlan]]);
      return result({host:src.name+" · ARP reply",deliverText:"Anycast gateway answered "+src.name});
    }

    if (!bridged) inStep("gateway","Anycast GW","Send the packet to the anycast gateway",
      "The hosts are on different subnets. "+src.name+" sends the packet to its gateway MAC, "+cfg.anycastGatewayMac+", which every leaf owns. "+
      ingress+" receives it on the Vlan"+srcVni.vlan+" SVI and routes in "+vrf.name+".",
      [["Gateway",srcVni.gateway],["Gateway MAC",cfg.anycastGatewayMac+" (anycast)"],["VRF",vrf.name]]);

    if (suppressed) {
      inStep("lookup","ARP suppress","Answer from the ARP suppression cache",
        "ARP suppression is on for VNI "+srcVni.vni+". "+ingress+" received a BGP EVPN Type-2 MAC/IP route from "+egress+" for "+dst.name+
        ", so its suppression cache knows that "+dst.ip+" is "+dst.mac+". The leaf answers on "+dst.name+"’s behalf instead of flooding the request.",
        [["Cache entry",dst.ip+" → "+dst.mac],["Learned from","Type-2 MAC/IP route from "+dstLeaf.vtep],["Flooded","No"]]);
      inStep("deliver","Reply","Reply to "+src.name,
        ingress+" sends an ARP reply to "+src.name+" with "+dst.name+"’s MAC. The request never crosses the fabric, which removes most ARP broadcast traffic in large VNIs.",
        [["Reply","ARP reply · "+dst.ip+" is at "+dst.mac],["Sent to",src.port+" · VLAN "+srcVni.vlan]]);
      return result({local:true,host:src.name+" · ARP reply",deliverText:ingress+" answered from its suppression cache"});
    }

    const floodText=ir?"With ingress replication, "+ingress+" sends one unicast copy to every other VTEP in the VNI’s flood list ("+floodList.join(", ")+
      "), which it built from their BGP EVPN Type-3 (inclusive multicast) routes.":
      "The VNI uses multicast group "+srcVni.replication+": "+ingress+" sends one copy to the group, and the underlay replicates it to every VTEP that joined.";
    if (arp) {
      inStep("lookup","BUM flood",local?"Flood the request in the VLAN":"Flood the ARP request",
        (srcVni.suppressArp?"ARP suppression is on, but the cache has no entry for "+dst.ip+" yet, so the request is flooded. ":"ARP suppression is off for VNI "+srcVni.vni+", so the request is flooded. ")+
        (local?dst.name+" is on this leaf, so the request reaches it on its local port.":"The leaf copies it to its own ports in VLAN "+srcVni.vlan+" and into the fabric. "+floodText),
        [["Suppression",srcVni.suppressArp?"On, cache miss":"Off"],["Replication",ir?"Ingress (head-end)":"Multicast "+srcVni.replication],
         ["Copies to",local?"Local ports":ir?floodList.join(", "):srcVni.replication]]);
    } else if (bridged) {
      inStep("lookup","MAC lookup",learned?"Find "+dst.name+"’s MAC":"Miss: unknown unicast",
        learned?(local?dst.mac+" is on "+dst.port+" of this leaf.":
          dst.mac+" points to nve1, peer "+dstLeaf.vtep+". "+ingress+" learned it from a BGP EVPN Type-2 MAC route that "+egress+" advertised, not by flooding: EVPN is control-plane learning."):
          dst.mac+" is not in the MAC table: no leaf has advertised it. Unknown unicast is flooded like BUM traffic (NX-OS does this unless suppress-unknown-unicast is set). "+floodText,
        learned?[["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Points to",local?dst.port:"nve1("+dstLeaf.vtep+")"],["Learned via",local?"Local, data plane":"BGP EVPN Type-2 (MAC)"]]:
          [["Key","VLAN "+srcVni.vlan+" · "+dst.mac],["Result","Miss → flood"],["Replication",ir?"Ingress (head-end)":"Multicast "+srcVni.replication]]);
    } else if (glean) {
      inStep("lookup","VRF lookup","No host route: glean",
        ingress+" looks up "+dst.ip+" in "+vrf.name+". It has no /32 for it, because no leaf has learned "+dst.name+" and advertised a Type-2 MAC/IP route. "+
        "Every leaf has the "+dstVni.name+" SVI, so the subnet is directly connected here: "+ingress+" sends an ARP request for "+dst.ip+" from the anycast gateway (glean), "+
        "flooded in VNI "+dstVni.vni+" to all VTEPs. The packet that triggered it is dropped.",
        [["Key",vrf.name+" · "+dst.ip],["Best route",subnet(dstVni.gateway)+" · direct, Vlan"+dstVni.vlan],["Host route","None"],["Action","Glean ARP, drop"]]);
      inStep("stop","Glean","The first packet is dropped",
        dst.name+" answers the ARP to the gateway MAC, which its own leaf owns, so "+egress+" learns it and advertises a Type-2 MAC/IP route. "+
        ingress+" installs the /32 and the next packets are routed. This is why a silent host can lose its first packets.",
        [["Dropped at",ingress],["Next packets","Routed via "+dstLeaf.vtep+" once the Type-2 route arrives"]]);
      return result({stopText:"First packet dropped while gleaning"});
    } else {
      inStep("lookup","VRF lookup","Route to "+dst.name,
        local?ingress+" looks up "+dst.ip+" in "+vrf.name+" and finds a local ARP entry on Vlan"+dstVni.vlan+": it routes between the two VLANs inside the leaf.":
          ingress+" looks up "+dst.ip+" in "+vrf.name+" and finds a /32 host route from "+egress+"’s Type-2 MAC/IP route. The route carries the L3VNI "+vrf.l3vni+
          " and "+egress+"’s router MAC as extended communities. This is symmetric IRB: the ingress leaf routes into the L3VNI, and the egress leaf routes again.",
        local?[["Key",vrf.name+" · "+dst.ip],["Next hop","Local, Vlan"+dstVni.vlan],["MAC",dst.mac]]:
          [["Key",vrf.name+" · "+dst.ip],["Route",dst.ip+"/32 via "+dstLeaf.vtep],["L3VNI",vrf.l3vni],["Router MAC",dstLeaf.rmac]]);
    }

    if (noPath) {
      inStep("stop","No path","No spine reaches both leaves",
        "With the configured links and spine availability, the underlay has no path from "+ingress+" to "+egress+".",
        [["Source VTEP",srcLeaf.vtep],["Destination VTEP",dstLeaf.vtep]]);
      return result();
    }

    if (!local) {
      const vni=bridged?srcVni.vni:vrf.l3vni;
      const outerDst=flood?(ir?dstLeaf.vtep+" (one of "+floodList.length+" copies)":srcVni.replication):dstLeaf.vtep;
      inStep("encap","Encap","Wrap the frame in VXLAN",
        (bridged?"The original Ethernet frame is kept and VNI "+srcVni.vni+" (the L2VNI) is added. ":
          "The inner Ethernet header is rewritten: destination MAC "+dstLeaf.rmac+" ("+egress+"’s router MAC), source MAC "+srcLeaf.rmac+". The VNI is the L3VNI "+vrf.l3vni+", which names the VRF. ")+
        "The outer IP header goes from "+srcLeaf.vtep+" to "+(flood&&!ir?"group "+srcVni.replication:dstLeaf.vtep)+", in UDP port 4789. "+
        "Standard VXLAN carries only the 24-bit VNI: unlike ACI’s iVXLAN, there is no source group tag, so the egress leaf cannot apply group policy.",
        [["Outer source",srcLeaf.vtep],["Outer destination",outerDst],["VNI",vni+(bridged?" (L2VNI)":" (L3VNI)")],
         ["Inner destination MAC",bridged?dst.mac:dstLeaf.rmac+" (router MAC)"],["UDP port","4789"]]);
      const eligible=["Eligible spines",candidates.map((s)=>s.name).join(", ")];
      if (flood&&!ir) add(spine,"transit","Replicate","Replicate to the group",
        nodes[spine].label+" is on the multicast tree for "+srcVni.replication+" (often as the PIM rendezvous point). It sends a copy to every leaf that joined the group for VNI "+srcVni.vni+".",
        [["Group",srcVni.replication],["Copies to",cfg.leaves.filter((l)=>l.id!==src.leaf).map((l)=>l.name).join(", ")],eligible]);
      else add(spine,"transit","Spine","Route across "+nodes[spine].label,
        nodes[spine].label+" routes on the outer IP header only, using the underlay IGP. It is also a BGP route reflector for the EVPN routes, but that is control plane: it never looks inside VXLAN packets.",
        [["Outer destination",dstLeaf.vtep],["Lookup","Underlay route to the VTEP"],eligible]);
      outStep("decap","Decap","Unwrap at "+egress,
        egress+" receives the packet on its VTEP address and reads VNI "+vni+". "+
        (bridged?"It maps the L2VNI back to VLAN "+dstVni.vlan+". ":"The L3VNI selects "+vrf.name+", so the leaf routes the inner packet again. ")+
        "It does not learn "+src.name+" from this packet: with BGP EVPN, remote hosts are learned only from routes.",
        [["VNI",vni],["Maps to",bridged?"VLAN "+dstVni.vlan:"VRF "+vrf.name],["Learns from data plane","No"]]);
      outStep("egress-lookup",bridged?"MAC lookup":"VRF lookup",bridged?"Find the local port":"Route to the host",
        bridged?(flood&&arp?egress+" floods the request to its ports in VLAN "+dstVni.vlan+", which include "+dst.name+"’s.":
          dst.mac+" is a local entry on "+dst.port+(flood?", so "+egress+" sends the flooded frame only there.":".")):
          egress+" looks up "+dst.ip+" in "+vrf.name+" and finds its local ARP entry on Vlan"+dstVni.vlan+". It rewrites the frame: destination MAC "+dst.mac+", source MAC "+cfg.anycastGatewayMac+" (the anycast gateway).",
        bridged?[["Key","VLAN "+dstVni.vlan+" · "+dst.mac],["Port",flood&&arp?"All ports in VLAN "+dstVni.vlan:dst.port]]:
          [["Key",vrf.name+" · "+dst.ip],["Next hop","Local, Vlan"+dstVni.vlan],["New source MAC",cfg.anycastGatewayMac]]);
    }

    outStep("deliver","Deliver",arp?"Deliver the request to "+dst.name:"Deliver to "+dst.name,
      arp?dst.name+" owns "+dst.ip+" and answers with a unicast ARP reply.":
        egress+" sends the frame out of "+dst.port+" in VLAN "+dstVni.vlan+(bridged?", unchanged.":", with "+dst.mac+" as destination and the gateway MAC as source."),
      [["Egress port",dst.port],["VLAN",dstVni.vlan],["Destination MAC",dst.mac],["Source MAC",bridged?src.mac:cfg.anycastGatewayMac]]);
    return result(arp?{deliverText:"ARP request reached "+dst.name}:{});
  }

  return {trace};
})();

if (typeof module!=="undefined") module.exports=EvpnLab;
