"use strict";
// VXLAN EVPN vendor dialects: the words and the per-step commands of each vendor. The forwarding model
// (model.js) is the same for every dialect; only what the learner reads and types changes.
const EvpnDialects = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  // "192.168.10.1/24" → "192.168.10.0/24"
  const subnet=(gateway)=>{
    const p=Core.net.parsePrefix(gateway);
    return [24,16,8,0].map((shift)=>Math.floor(p.network/2**shift)%256).join(".")+"/"+p.length;
  };
  // EOS names: Eth1/5 → Ethernet5, Po10 → Port-Channel10 (sub-interfaces keep their suffix). Router MACs in colon form.
  const eosPort=(p)=>typeof p!=="string"?p:p.replace(/^Eth(?:ernet)?1\/(\d+)/i,"Ethernet$1").replace(/^Po(?:rt-?channel)?(\d+)/i,"Port-Channel$1");
  const colon=Core.net.colonMac;
  // Ethernet segments: the NX-OS ethernet-segment number (digits of the name, else 1), the EOS identifier
  // (00:00:…:01:01 → 0000:0000:0000:0000:0101) and the ES-Import route target (the ESI's last six bytes).
  const esNumber=(es)=>Number(String(es.name).match(/\d+/)?.[0]??1);
  const eosEsi=(esi)=>esi.split(":").join("").replace(/(....)(?!$)/g,"$1:");
  const esRt=(esi)=>esi.split(":").slice(4).join(":");
  // An LACP system-id both leaves share on the segment's port-channel (EOS): the ESI's last six bytes, dotted.
  const lacpId=(esi)=>esRt(esi).split(":").join("").replace(/(....)(?!$)/g,"$1.");
  // NX-OS derives a type-3 ESI (system-mac + ethernet-segment ID): the lab's type-0 value is never shown as NX-OS output.
  const nxEsi=(es)=>"the segment’s ESI (type 3, derived from system-mac + ethernet-segment "+esNumber(es)+")";
  // Junos names: Eth1/5 → xe-0/0/5, Po20 → ae20 (sub-interfaces keep their unit). Junos prints the ESI as configured (type 0, colon form).
  const junosPort=(p)=>typeof p!=="string"?p:p.replace(/^Eth(?:ernet)?1\/(\d+)/i,"xe-0/0/$1").replace(/^Po(?:rt-?channel)?(\d+)/i,"ae$1");
  // AOS-CX names: Eth1/5 → 1/1/5, Po10 → lag10 (sub-interfaces keep their suffix). The ESI as AOS-CX writes it:
  // 00:00:…:01:01 → 0000.0000.0000.0000.0101 (type 0, 00XX.XXXX.XXXX.XXXX.XXXX).
  const cxPort=(p)=>typeof p!=="string"?p:p.replace(/^Eth(?:ernet)?1\/(\d+)/i,"1/1/$1").replace(/^Po(?:rt-?channel)?(\d+)/i,"lag$1");
  const cxEsi=(esi)=>esi.split(":").join("").replace(/(....)(?!$)/g,"$1.");
  // Nokia SR Linux names: Eth1/5 → ethernet-1/5, Eth1/49.3001 → ethernet-1/49.3001, Po20 → lag20. Derived, never stored:
  // mac-vrf-<vlan> (EVI = VLAN), vxlan1.<vni>, irb0.<vlan>, and the bridged subinterface <port>.0.
  const srlPort=(p)=>typeof p!=="string"?p:p.replace(/^Eth(?:ernet)?1\/(\d+)/i,"ethernet-1/$1").replace(/^Po(?:rt-?channel)?(\d+)/i,"lag$1");
  const srlNames={macvrf:(vni)=>"mac-vrf-"+vni.vlan,vxif:(vni)=>"vxlan1."+vni,irb:(vlan)=>"irb0."+vlan,sub:(port)=>srlPort(port)+".0"};
  // Enterprise SONiC (Management Framework CLI) names: standard interface naming (Eth1/5), PortChannel<n>, and VRF names that
  // must start with "Vrf" (the lab's TENANT1 is VrfTENANT1 in a command; a lab name that already starts with Vrf is kept).
  const sonicPort=(p)=>typeof p!=="string"?p:p.replace(/^Ethernet1\/(\d+)/i,"Eth1/$1").replace(/^Po(?:rt-?channel)?\s?(\d+)/i,"PortChannel$1");
  const sonicVrf=(name)=>typeof name!=="string"||/^Vrf/.test(name)?name:"Vrf"+name;
  const Util={subnet,eosPort,eosEsi,esRt,junosPort,colon,cxPort,cxEsi,srlPort,srlNames,sonicPort,sonicVrf};

  // ---- Words: every vendor-specific phrase the model's step text uses. NX-OS values are today's text. ----
  const NX={
    pair:"vPC", member:"vPC member", memberWord:"member", orphanParen:" (an orphan)", members:"vPC members", pairOf:(n)=>"vPC pair "+n, peerLink:"vPC peer-link",
    peerLinkPort:(p)=>"vPC Peer-Link "+p, portChannel:"vPC port-channel", vtepWord:"VIP",
    vniMap:(vlan,vni)=>" (vn-segment "+vni+")", hashedTo:(pair,names)=>"vPC "+pair.domain+", "+names,
    gatewayMacSrc:"the global fabric forwarding anycast-gateway-mac",
    unknownFlood:"Unknown unicast is flooded like BUM traffic, the NX-OS default (unless suppress-unknown-unicast is configured under the NVE member VNI on releases that support it). ",
    macSync:"vPC synchronizes MAC tables between the members (CFSoE)",
    vtepPort:(ip)=>"nve1("+ip+")", pointsTo:(ip)=>"points to nve1, peer "+ip,
    survivingMember:"surviving vPC member",
    dualNote:(dst,pair,pips,ingress)=>" "+dst+" is dual-attached to both members of vPC pair "+pair.name+". Both advertise it with the VIP "+pair.vip+" (the anycast VTEP) as next hop, not their own PIPs ("+pips+"), so "+ingress+" sees one next hop and the underlay may deliver to either member.",
    orphanNote:(dst,leaf,pair)=>" "+dst+" is single-attached (an orphan port) to "+leaf+". Without advertise-pip, the default, the route still carries the pair’s VIP "+pair.vip+" as next hop, so the packet may land on either member.",
    nextHopFact:(pair)=>pair.vip+" = VIP of vPC pair "+pair.name+" (not a PIP)",
    rmacNote:(leaf,rmac)=>" Each member advertises its route with the VIP and its own system router MAC; the twin assumes "+leaf+"’s route is the best path, so its router MAC "+rmac+" is used. "+
      "This is the default (no advertise-pip). With advertise-pip and advertise virtual-rmac, vPC host routes would carry the VIP with a virtual router MAC derived from it, and prefix (Type-5) routes each member’s PIP with its own router MAC; that is not modelled.",
    srcPairEncap:(ingress,pair,own)=>ingress+" is a vPC member, so the outer source is the pair’s VIP "+pair.vip+" (the secondary IP on the NVE source loopback), not its own PIP "+own+". Remote leaves see one VTEP for the pair, and return traffic to the VIP can land on either member. ",
    srcPairFact:(own)=>" (VIP, not PIP "+own+")",
    survivorTransit:(down,egress,pair)=>" "+down+" is down, so only "+egress+" still advertises the VIP "+pair.vip+" into the underlay, and every packet to it lands there. Remote leaves keep the same next hop: their EVPN routes still point to the VIP, now advertised by one member.",
    ecmpTransit:(pair,names,egress)=>" Both members of vPC pair "+pair.name+" advertise the VIP "+pair.vip+" into the underlay IGP, so the spine has equal-cost paths to "+names+". The ECMP hash of the outer header picks one; the twin shows "+egress+".",
    vipReached:"VIP reached via",
    decapOn:(pair)=>"on the VIP "+pair.vip+", the secondary address on its NVE loopback",
    peerRmac:(rmac)=>", its vPC peer’s router MAC; with peer-gateway (part of the usual vPC VXLAN configuration) a member also routes packets sent to its peer’s router MAC. ",
    peerRmacFact:" = vPC peer’s router MAC → route (peer-gateway)",
    arpSync:" vPC members keep the same ARP entries when ip arp synchronize is configured (the twin assumes it).",
    peerLinkTitle:(leaf)=>"Cross the vPC peer-link to "+leaf,
    peerLinkWhy:(from,pair)=>"The packet landed on "+from+" because the route’s next hop is the pair’s VIP "+pair.vip+", and the underlay may deliver it to either member. ",
    peerLinkEnd:"This is normal for orphan hosts, which is why the peer-link must carry every VNI’s VLAN. advertise-pip (prefix routes with each member’s own PIP) is not modelled.",
    memberLink:" (its member link of the vPC port-channel)", upOnOne:" The vPC is up on this member only: the port-channel keeps forwarding on the surviving links.",
    peerLinkLabel:(pair)=>"peer-link "+(pair.peerLink??"")+" · VIP "+pair.vip,
    orphan:"an orphan", orphanOn:(leaf)=>"an orphan port on "+leaf,
    port:(p)=>p, supOn:"ARP suppression is on", supOff:"ARP suppression is off", cache:"suppression cache", cacheTitle:"ARP suppression cache", supLabel:"ARP suppress",
    supFact:"Suppression", underlay:"underlay IGP",
    svi:(v)=>"Vlan"+v, sviIf:(v)=>"Vlan"+v+" SVI", sviNamed:(vni)=>vni.name+" SVI",
    esi:(es)=>"ESI type 3, derived from system-mac + ethernet-segment "+esNumber(es), esiFact:(es)=>"Type 3, from system-mac + ethernet-segment "+esNumber(es)+" · lab "+es.esi,
    dfTimer:"≈ after the DF election timer (show nve ethernet-segment: DF timer start time)",
    esConfig:(es)=>" The segment is configured with evpn esi multihoming (global) and ethernet-segment "+esNumber(es)+" with a system-mac under "+es.port+" on both leaves; NX-OS derives a type-3 ESI from those two values, and the twin shows the lab’s ESI as is.",
  };
  const EOS={
    pair:"MLAG", member:"MLAG peer", memberWord:"peer", orphanParen:"", members:"MLAG peers", pairOf:(n)=>"MLAG pair "+n, peerLink:"MLAG peer-link",
    peerLinkPort:(p)=>"MLAG peer-link "+eosPort(p), portChannel:"MLAG port-channel", vtepWord:"shared VTEP",
    vniMap:(vlan,vni)=>" (vxlan vlan "+vlan+" vni "+vni+" on Vxlan1)", hashedTo:(pair,names)=>"MLAG domain "+pair.domain+", "+names,
    gatewayMacSrc:"the ip virtual-router mac-address",
    unknownFlood:"Unknown unicast is flooded like BUM traffic to the VLAN’s flood list, the EOS default. ",
    macSync:"MLAG synchronizes MAC tables between the peers over the peer-link",
    vtepPort:(ip)=>"Vxlan1 ("+ip+")", pointsTo:(ip)=>"points to Vxlan1, remote VTEP "+ip,
    survivingMember:"surviving MLAG peer",
    dualNote:(dst,pair,pips,ingress)=>" "+dst+" is dual-attached to both peers of MLAG pair "+pair.name+". Both advertise it with the shared VTEP "+pair.vip+" as next hop: Loopback1, the Vxlan1 source interface, has the same address on both peers (each peer’s own Loopback0, "+pips+", is unique and sources its BGP sessions; Vxlan1 uses only the shared Loopback1). So "+ingress+" sees one next hop and the underlay may deliver to either peer.",
    orphanNote:(dst,leaf,pair)=>" "+dst+" is single-attached to "+leaf+" (a port that is not an MLAG interface). Its route still carries the pair’s shared VTEP "+pair.vip+" as next hop, so the packet may land on either peer.",
    nextHopFact:(pair)=>pair.vip+" = shared VTEP of MLAG pair "+pair.name,
    rmacNote:(leaf,rmac)=>" On an MLAG VTEP, Arista designs configure vxlan virtual-router encapsulation mac-address mlag-system-id: both peers advertise the MLAG system ID as the Router MAC, so a routed packet that lands on either peer is routed. "+
      "The twin shows each peer’s own router MAC instead, here "+leaf+"’s "+rmac+".",
    srcPairEncap:(ingress,pair,own)=>ingress+" is an MLAG peer, so the outer source is the pair’s shared VTEP "+pair.vip+" (Loopback1, the same address on both peers; its own Loopback0 "+own+" only sources BGP). Remote leaves see one VTEP for the pair, and return traffic to it can land on either peer. ",
    srcPairFact:(own)=>" (shared VTEP, Loopback1)",
    survivorTransit:(down,egress,pair)=>" "+down+" is down, so only "+egress+" still advertises the shared VTEP "+pair.vip+" into the underlay, and every packet to it lands there. Remote leaves keep the same next hop: their EVPN routes still point to the shared VTEP, now advertised by one peer.",
    ecmpTransit:(pair,names,egress)=>" Both peers of MLAG pair "+pair.name+" advertise the shared VTEP "+pair.vip+" into the underlay, so the spine has equal-cost paths to "+names+". The ECMP hash of the outer header picks one; the twin shows "+egress+".",
    vipReached:"Shared VTEP reached via",
    decapOn:(pair)=>"on the shared VTEP "+pair.vip+" (Loopback1)",
    peerRmac:(rmac)=>", its MLAG peer’s router MAC. With mlag-system-id (the usual Arista MLAG design) both peers own one shared router MAC, so a packet that lands on either peer is routed; the twin shows per-peer router MACs. ",
    peerRmacFact:" = MLAG peer’s router MAC → route (one shared MAC with mlag-system-id)",
    arpSync:" MLAG peers keep the same ARP entries (the twin assumes ARP is synchronized between the peers).",
    peerLinkTitle:(leaf)=>"Cross the MLAG peer-link to "+leaf,
    peerLinkWhy:(from,pair)=>"The packet landed on "+from+" because the route’s next hop is the pair’s shared VTEP "+pair.vip+", and the underlay may deliver it to either peer. ",
    peerLinkEnd:"This is normal for single-attached hosts on an MLAG pair, which is why the peer-link must carry every VNI’s VLAN.",
    memberLink:" (its link of the MLAG port-channel)", upOnOne:" The MLAG interface is up on this peer only (active-partial): the port-channel keeps forwarding on the surviving links.",
    peerLinkLabel:(pair)=>"peer-link "+eosPort(pair.peerLink??"")+" · VTEP "+pair.vip,
    orphan:"single-attached", orphanOn:(leaf)=>"a single-attached port on "+leaf,
    port:eosPort, supOn:"ARP proxy from EVPN-learned ARP entries is on",
    supOff:"ARP proxy is off (the twin’s per-VNI ARP suppression switch; EOS has no per-VNI knob and normally proxies from EVPN-learned entries)",
    cache:"ARP table (EVPN-learned entry)", cacheTitle:"ARP table (EVPN-learned entry)", supLabel:"ARP proxy", supFact:"ARP proxy", underlay:"underlay routing (eBGP in most Arista designs)",
    svi:(v)=>"Vlan"+v, sviIf:(v)=>"Vlan"+v+" SVI", sviNamed:(vni)=>vni.name+" SVI",
    esi:(es)=>"ESI "+eosEsi(es.esi), esiFact:(es)=>eosEsi(es.esi),
    dfTimer:"After the 3 s hold timer (designated-forwarder election hold-time)",
    esConfig:(es)=>" The segment is configured under "+eosPort(es.port)+" on both leaves: evpn ethernet-segment, with identifier "+eosEsi(es.esi)+" and route-target import "+esRt(es.esi)+" (the ES-Import route target, which brings in the segment’s Type-4 routes), plus the same lacp system-id under "+eosPort(es.port)+" on both leaves (e.g. "+lacpId(es.esi)+"), so the host’s LACP sees one partner and bundles both links.",
  };

  // ---- One CLI command per step (NX-OS), filled from the trace ----
  function nxCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep)=>"show mac address-table address "+ep.mac;
    const irList=ck("show nve vni ingress-replication","VNI "+c.srcVni.vni+" lists the remote VTEPs, with source BGP-IMET: each came from that VTEP’s Type-3 route.",true);
    const vip=c.dstPair?.vip;
    // Ethernet segments (ESI multihoming)
    const dfList=(es)=>c.esMembers(es).map((l)=>l.vtep).join(" ");
    const vteps=(list)=>list.map((l)=>l.vtep).join(", ");
    switch (s.id) {
      case "ingress":
        if (c.srcEs) return ck("show nve ethernet-segment","The segment on parent interface "+c.srcEs.port+": ES state Up, DF List "+dfList(c.srcEs)+", and under DF Vlans the VLANs this leaf forwards BUM for. NX-OS shows its own type-3 ESI here, derived from the ethernet-segment ID and system-mac.",true);
        if (c.src?.vpc) return ck("show port-channel summary",c.src.port+" is up (SU) with its member port on "+on+". show vpc brief lists it as a vPC that is up, with VLAN "+c.srcVni.vlan+" active.");
        return ck("show nve vni "+c.srcVni.vni,"VNI "+c.srcVni.vni+" is Up, mode CP (control plane), type L2 ["+c.srcVni.vlan+"]. VLAN "+c.srcVni.vlan+" is mapped to it.");
      case "gateway": return ck("show running-config interface vlan"+c.srcVni.vlan,"The SVI has the gateway "+c.srcVni.gateway+" and fabric forwarding mode anycast-gateway. The shared MAC is global: show running-config | include anycast-gateway-mac.");
      case "lookup":
        if (c.gatewayArp) return ck("show running-config interface vlan"+c.srcVni.vlan,"The ARP target "+c.srcVni.gateway.split("/")[0]+" is this SVI’s address, configured identically on every leaf.");
        if (c.suppressed) return ck("show ip arp suppression-cache detail",c.dst.ip+" → "+c.dst.mac+", flagged remote, with remote VTEP "+c.dstLeaf.vtep+". It was built from a Type-2 MAC/IP route.");
        if (c.localHit) return ck("show ip arp suppression-cache detail",c.dst.ip+" is listed as a local entry, so the leaf forwards the request to the port instead of replying.");
        if (c.unknown) return ck(macCmd(c.dst),"No entry. That is why the frame is flooded.");
        if (c.arpFlood) return c.ir?irList:ck("show nve vni "+c.srcVni.vni,"VNI "+c.srcVni.vni+" uses multicast group "+c.srcVni.replication+". BUM traffic is sent there.");
        if (c.glean) return ck("show ip route vrf "+vrf+" "+c.dst.ip,"Only the "+Util.subnet(c.dstVni.gateway)+" subnet route (direct, via Vlan"+c.dstVni.vlan+"). There is no /32 for "+c.dst.ip+" yet.");
        if (c.aliasing&&c.bridged) return ck("show l2route evpn mac all",c.dst.mac+" in topology "+c.srcVni.vlan+" resolves through "+nxEsi(c.dstEs)+" to "+c.esVteps.join(" and ")+
          (c.esVteps.length>1?": aliasing, one next hop per segment leaf with an A-D route.":": "+c.esGone.name+(c.esLink?" withdrew its per-ES A-D route (mass withdrawal).":" is down, so its A-D routes are gone."))+" show bgp l2vpn evpn route-type 1 lists the A-D routes behind it.",true);
        if (c.aliasing) return ck("show ip route vrf "+vrf+" "+c.dst.ip,(c.esVteps.length>1?"Two paths: /32 via "+c.esVteps.join(" and via ")+", the second one by IP aliasing on the segment’s A-D routes where the release supports it (else one path)":"One path: /32 via "+c.esVteps[0]+", the other leaf of the segment is withdrawn")+", with segid "+c.vrf.l3vni+" and encap VXLAN"+(c.esVteps.length>1?" (needs maximum-paths ibgp 2 under the VRF’s address-family ipv4 unicast).":"."),c.esVteps.length>1);
        if (c.peerHop&&c.local) return ck(macCmd(c.dst),"The port is vPC Peer-Link: the MAC was learned on the peer’s orphan port and synchronized.");
        if (vip&&c.bridged) return ck("show bgp l2vpn evpn "+c.dst.ip,"Type-2 MAC/IP routes for "+c.dst.mac+" with next hop "+vip+", the VIP, from "+(c.dst.vpc?"both vPC members":"the member with the orphan port")+". show mac address-table shows nve1("+vip+").");
        if (c.bridged) return ck(macCmd(c.dst),c.local?"A local entry on "+c.dst.port+".":"The port is nve1("+c.dstLeaf.vtep+"): the MAC came from a BGP EVPN Type-2 route.");
        return ck(c.local?"show ip arp vrf "+vrf+" "+c.dst.ip:"show ip route vrf "+vrf+" "+c.dst.ip,
          c.local?"A local ARP entry on Vlan"+c.dstVni.vlan+".":"A /32 via "+c.dstLeaf.vtep+", learned from BGP, with segid "+c.vrf.l3vni+" and encap VXLAN.");
      case "stop":
        if (c.evpnCut) return ck("show bgp l2vpn evpn "+c.dst.ip,(c.evpnMcast?"No EVPN route to or from "+c.evpnLeaf.name+": its BGP EVPN sessions are down. This VNI floods through a multicast group, which the twin does not model with this fault.":c.evpnSrc?"No Type-2 route for "+c.dst.ip+" on this leaf: its BGP EVPN sessions are down, so it has received none.":"No Type-2 route for "+c.dst.ip+": "+c.evpnLeaf.name+"’s BGP EVPN sessions are down, so it advertises none (and no Type-3 route: it is missing from the flood list)."));
        if (c.outcome==="unsupported") return ck("show vrf","The two hosts are in different VRFs.");
        if (c.leafDown) return ck("show nve peers","The pair’s VIP stays Up while one member is up; a host on a single-attached port of the failed member is unreachable.");
        if (c.glean) return ck("show bgp l2vpn evpn "+c.dst.ip,"No Type-2 route for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf advertises one (show fabric forwarding ip local-host-db vrf "+vrf+" on that leaf shows it first).");
        return ck("show nve peers","Check which VTEP peers are Up, and the uplinks to the spines.");
      case "encap":
        if (c.flood&&c.ir) return irList;
        if (c.flood) return ck("show ip mroute "+c.srcVni.replication,"An ("+c.srcLeaf.vtep+"/32, "+c.srcVni.replication+") entry with the NVE source loopback as incoming interface. The (*,G) entry lists nve1, so this leaf also receives the group.");
        if (c.aliasing) return ck("show bgp l2vpn evpn route-type 1","Ethernet A-D routes for "+nxEsi(c.dstEs)+": per ES (Ethernet tag 0xffffffff) and per EVI (tag 0) from "+c.esVteps.join(" and ")+
          (c.esLink?". "+c.esGone.vtep+"’s per-ES route is gone (mass withdrawal).":c.esGone?". "+c.esGone.name+" is down, so its routes are gone.":": the VTEPs the MAC is aliased to. show nve peers lists both."),true);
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
        if (c.dstEs) return ck("show port-channel summary",c.dst.port+" is up (SU) with its member port on "+on+". show nve ethernet-segment shows the segment Up on this leaf.");
        return ck("show interface "+c.dst.port+" counters","Output counters go up as packets leave toward "+c.dst.name+".");
      case "df": return ck("show bgp l2vpn evpn route-type 4","One Ethernet Segment route for "+nxEsi(c.dstEs)+" per member that has the segment up ("+c.esDf.list.map((l)=>l.vtep).join(", ")+"): the DF candidates. "+
        "show nve ethernet-segment shows the result: DF List "+c.esDf.list.map((l)=>l.vtep).join(" ")+", with VLAN "+c.dstVni.vlan+" under DF Vlans on "+c.esDf.leaf.name+" only.",true);
      case "local-bias": return ck("show bgp l2vpn evpn route-type 1","Per-ES Ethernet A-D routes for "+nxEsi(c.srcEs)+" from "+vteps(c.esMembers(c.srcEs))+": "+c.srcLeaf.vtep+" originates one, so BUM from that VTEP is never sent to "+c.srcEs.port+" (local bias). show nve ethernet-segment shows this leaf on the same segment.",true);
      case "peer-link": return ck("show vpc orphan-ports","Lists "+c.dst.port+" on "+on+": a single-attached port, reached from the peer across the peer-link. show vpc brief shows the peer-link up with VLAN "+c.dstVni.vlan+" active.",true);
      default: return null;
    }
  }


  function nxExternal(s,c) {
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


  // ---- Arista EOS: the same steps, EOS commands. approx: output wording from memory, may differ by release ----
  function eosCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep)=>"show mac address-table address "+ep.mac;
    const floodList=ck("show vxlan flood vtep vlan "+c.srcVni.vlan,"VLAN "+c.srcVni.vlan+" (VNI "+c.srcVni.vni+") lists the remote VTEPs it floods to: each came from that VTEP’s Type-3 (IMET) route.",true);
    const vip=c.dstPair?.vip;
    const vteps=(list)=>list.map((l)=>l.vtep).join(", ");
    switch (s.id) {
      case "ingress":
        if (c.srcEs) return ck("show running-config interfaces "+eosPort(c.srcEs.port),"evpn ethernet-segment with identifier "+eosEsi(c.srcEs.esi)+" and route-target import "+esRt(c.srcEs.esi)+", and lacp system-id "+lacpId(c.srcEs.esi)+
          ": the same lines on both leaves put "+eosPort(c.srcEs.port)+" on one segment (show interfaces "+eosPort(c.srcEs.port)+" shows it up).");
        if (c.src?.vpc) return ck("show mlag interfaces",c.src.port+" is an MLAG interface, active-full: it has an up link on both MLAG peers (allowed VLANs: show interfaces "+c.src.port+" trunk).",true);
        return ck("show vxlan vni","VNI "+c.srcVni.vni+" is mapped to VLAN "+c.srcVni.vlan+" on interface Vxlan1.");
      case "gateway": return ck("show ip interface vlan "+c.srcVni.vlan,"Virtual address "+c.srcVni.gateway+" (ip address virtual), answered with the ip virtual-router mac-address, the same on every leaf.",true);
      case "lookup":
        if (c.gatewayArp) return ck("show running-config interfaces vlan "+c.srcVni.vlan,"ip address virtual "+c.srcVni.gateway+": the ARP target is this virtual address, configured identically on every leaf.");
        if (c.suppressed) return ck("show arp vrf "+vrf+" "+c.dst.ip,c.dst.ip+" → "+c.dst.mac+" on Vlan"+c.srcVni.vlan+", Vxlan1, learned from EVPN: the leaf answers the ARP from this entry. show bgp evpn route-type mac-ip "+c.dst.ip+" shows the Type-2 route (from "+c.dstLeaf.vtep+") behind it.",true);
        if (c.localHit) return ck("show arp vrf "+vrf+" "+c.dst.ip,c.dst.ip+" is a local entry, so the leaf forwards the request to the port instead of replying.",true);
        if (c.unknown) return ck(macCmd(c.dst),"No entry. That is why the frame is flooded.");
        if (c.arpFlood) return c.ir?floodList:ck("show interfaces vxlan 1","VNI "+c.srcVni.vni+" is mapped to multicast group "+c.srcVni.replication+". BUM traffic is sent there.",true);
        if (c.glean) return ck("show ip route vrf "+vrf+" "+c.dst.ip,"Only the "+Util.subnet(c.dstVni.gateway)+" subnet route (connected, Vlan"+c.dstVni.vlan+"). There is no /32 for "+c.dst.ip+" yet.");
        if (c.aliasing&&c.bridged) return ck("show vxlan address-table vlan "+c.srcVni.vlan,c.dst.mac+", type EVPN, behind remote VTEP"+(c.esVteps.length>1?"s "+c.esVteps.join(" and ")+": aliasing through the A-D routes of ESI "+eosEsi(c.dstEs.esi):" "+c.esVteps[0]+" only: "+c.esGone.name+(c.esLink?" withdrew its per-ES A-D route (mass withdrawal)":" is down, so its routes are gone"))+
          ". show bgp evpn route-type mac-ip "+c.dst.mac+" shows the Type-2 route with that ESI.",true);
        if (c.aliasing) return ck("show ip route vrf "+vrf+" "+c.dst.ip,"B I "+c.dst.ip+"/32 via VTEP "+c.esVteps.join(" and via VTEP ")+", VNI "+c.vrf.l3vni+(c.esVteps.length>1?", the second path by IP aliasing on the segment’s A-D routes where the release supports it, else one path (maximum-paths 2 under router bgp / the VRF for ECMP)":", the other leaf of the segment is withdrawn")+".",true);
        if (c.peerHop&&c.local) return ck(macCmd(c.dst),"The port is the MLAG peer-link: the MAC was learned on the peer’s port and synchronized by MLAG.");
        if (vip&&c.bridged) return ck("show bgp evpn route-type mac-ip "+c.dst.ip,"Type-2 MAC/IP routes for "+c.dst.mac+" with next hop "+vip+", the MLAG pair’s shared VTEP, from "+(c.dst.vpc?"both MLAG peers":"the MLAG pair")+". show vxlan address-table lists the MAC behind "+vip+".");
        if (c.bridged) return c.local?ck(macCmd(c.dst),"A local entry on "+c.dst.port+"."):
          ck("show vxlan address-table vlan "+c.srcVni.vlan,c.dst.mac+" in VLAN "+c.srcVni.vlan+" behind remote VTEP "+c.dstLeaf.vtep+", type EVPN: it came from a BGP EVPN Type-2 route.",true);
        return ck(c.local?"show arp vrf "+vrf+" "+c.dst.ip:"show ip route vrf "+vrf+" "+c.dst.ip,
          c.local?"A local ARP entry on Vlan"+c.dstVni.vlan+".":"B I "+c.dst.ip+"/32 [200/0] via VTEP "+c.dstLeaf.vtep+", VNI "+c.vrf.l3vni+", router-mac "+colon(c.dstLeaf.rmac)+", local-interface Vxlan1 (B I: learned over iBGP; B E in the usual eBGP Arista design).",!c.local);
      case "stop":
        if (c.evpnCut) return ck("show bgp evpn route-type mac-ip "+c.dst.ip,(c.evpnMcast?"No EVPN route to or from "+c.evpnLeaf.name+": its BGP EVPN sessions are down. This VNI floods through a multicast group, which the twin does not model with this fault.":c.evpnSrc?"No Type-2 route for "+c.dst.ip+" on this leaf: its BGP EVPN sessions are down, so it has received none.":"No Type-2 route for "+c.dst.ip+": "+c.evpnLeaf.name+"’s BGP EVPN sessions are down, so it advertises none (and no Type-3 route: it is missing from the flood list)."));
        if (c.outcome==="unsupported") return ck("show vrf","The two hosts are in different VRFs.");
        if (c.leafDown) return ck("show mlag","The MLAG state is inactive or the peer is down; the shared VTEP stays reachable through the surviving peer, but a host on a single-attached port of the failed peer is unreachable.",true);
        if (c.glean) return ck("show bgp evpn route-type mac-ip "+c.dst.ip,"No Type-2 route for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf advertises one (show arp vrf "+vrf+" on that leaf shows it first).");
        return ck("show vxlan vtep","Check which remote VTEPs are listed, and the uplinks to the spines.");
      case "encap":
        if (c.flood&&c.ir) return floodList;
        if (c.flood) return ck("show ip mroute "+c.srcVni.replication,"An ("+c.srcLeaf.vtep+", "+c.srcVni.replication+") entry sourced by this VTEP; the (*,G) entry shows this leaf also receives the group.",true);
        if (c.aliasing) return ck("show bgp evpn route-type auto-discovery","Ethernet A-D routes for ESI "+eosEsi(c.dstEs.esi)+", per ES and per EVI, from "+c.esVteps.join(" and ")+
          (c.esLink?". "+c.esGone.vtep+"’s per-ES route is gone (mass withdrawal).":c.esGone?". "+c.esGone.name+" is down, so its routes are gone.":": the VTEPs the MAC is aliased to. show vxlan vtep lists both."),true);
        if (c.srcPair) return ck("show interfaces vxlan 1","Source interface Loopback1 with address "+c.srcPair.vip+": the shared VTEP, configured identically on both MLAG peers, so remote leaves see one VTEP for the pair.",true);
        return ck("show vxlan vtep",c.bridged?c.dstLeaf.vtep+" is listed: EOS adds a remote VTEP when it receives that VTEP’s EVPN routes.":
          c.dstLeaf.vtep+" is listed. The router MAC "+c.dstLeaf.rmac+" (the inner destination MAC) comes from the route: show ip route vrf "+vrf+" "+c.dst.ip+" shows router-mac "+colon(c.dstLeaf.rmac)+".");
      case "transit":
        if (c.flood&&!c.ir) return ck("show ip mroute "+c.srcVni.replication,"The outgoing interfaces toward every leaf that joined the group.");
        if (vip) return ck("show ip route "+vip,"The shared VTEP is advertised by every MLAG peer that is up: two equal-cost next hops toward both peers, or one while a peer is down.");
        return ck("show ip route "+c.dstLeaf.vtep,"The VTEP loopback, learned through the underlay routing protocol, often with ECMP paths. The spine uses only this table.");
      case "decap":
        if (vip&&!c.flood) return ck("show interfaces vxlan 1","Source interface Loopback1, "+vip+", the shared VTEP: packets sent to it are decapsulated on either MLAG peer.",true);
        return c.bridged||c.arp?ck("show vxlan vni","VNI "+c.dstVni.vni+" maps to VLAN "+c.dstVni.vlan+" on this leaf."):
          ck("show vxlan vni","VNI "+c.vrf.l3vni+" is listed in the VNI to dynamic VLAN mapping with VRF "+vrf+" and a dynamic VLAN (vxlan vrf "+vrf+" vni "+c.vrf.l3vni+"): the L3VNI selects the VRF.",true);
      case "egress-lookup":
        if (c.arpFlood) return ck("show vlan id "+c.dstVni.vlan,"The ports in VLAN "+c.dstVni.vlan+": all of them receive the flooded request.");
        if (c.unknown) return ck(macCmd(c.dst),"No entry here either, so the frame is flooded to every port in VLAN "+c.dstVni.vlan+".");
        if (c.peerHop) return ck(macCmd(c.dst),"The port is the MLAG peer-link: "+c.dst.name+" is on a single-attached port of "+c.outLeaf.name+", and MLAG synchronized the MAC entry.");
        return c.bridged?ck(macCmd(c.dst),"A local entry on "+c.dst.port+", VLAN "+c.dstVni.vlan+"."):
          ck("show arp vrf "+vrf+" "+c.dst.ip,"A local ARP entry for "+c.dst.ip+" on Vlan"+c.dstVni.vlan+".");
      case "deliver":
        if (c.gatewayArp) return ck("show arp vrf "+vrf+" "+c.src.ip,"The leaf learned "+c.src.name+" from its ARP request.");
        if (c.suppressed) return ck("show bgp evpn route-type mac-ip "+c.dst.ip,"The MAC/IP binding for "+c.dst.ip+": the source of the reply.");
        if (c.dst.vpc) return ck("show mlag interfaces","The MLAG interface "+c.dst.port+": active-full on both peers, or active-partial while its peer is down.",true);
        if (c.dstEs) return ck("show interfaces "+c.dst.port,c.dst.port+" is up, with its member link on "+on+". show running-config interfaces "+c.dst.port+" shows evpn ethernet-segment, identifier "+eosEsi(c.dstEs.esi)+".",true);
        return ck("show interfaces "+c.dst.port+" counters","Output counters go up as packets leave toward "+c.dst.name+".");
      case "df": return ck("show bgp evpn instance vlan "+c.dstVni.vlan,"Ethernet segment "+eosEsi(c.dstEs.esi)+": DF election algorithm modulus, designated forwarder "+c.esDf.leaf.vtep+
        (c.esDf.list.length>1?", non-designated forwarder "+vteps(c.esDf.list.filter((l)=>l!==c.esDf.leaf)):"")+". show bgp evpn route-type ethernet-segment lists the Type-4 routes the election uses.",true);
      case "local-bias": return ck("show bgp evpn route-type auto-discovery","Per-ES Ethernet A-D routes for ESI "+eosEsi(c.srcEs.esi)+" from "+vteps(c.esMembers(c.srcEs))+": "+c.srcLeaf.vtep+" originates one, so BUM from it is never sent to "+eosPort(c.srcEs.port)+" (local bias).",true);
      case "peer-link": {
        const pl=eosPort((c.dstPair??c.srcPair)?.peerLink??"the peer-link");
        return ck("show mlag interfaces",c.dst.port+" on "+on+" is not listed: a single-attached port, reached from the peer across the peer-link. show interfaces "+pl+" trunk shows VLAN "+c.dstVni.vlan+" allowed on it.",true);
      }
      default: return null;
    }
  }

  function eosExternal(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    switch (s.id) {
      case "ingress": return c.inbound?ck("show ip bgp summary vrf "+vrf,"The session to "+c.ext.peer+" is Established in "+vrf+", and the router receives the fabric subnets."):
        ck("show vxlan vni","VNI "+c.host.vni.vni+" is mapped to VLAN "+c.host.vni.vlan+".");
      case "gateway": return ck("show ip interface vlan "+c.host.vni.vlan,"Virtual address "+c.host.vni.gateway+" (ip address virtual).",true);
      case "lookup":
        if (c.inbound) return ck(c.local?"show arp vrf "+vrf+" "+c.host.ip:"show ip route vrf "+vrf+" "+c.host.ip,
          c.local?"A local ARP entry for "+c.host.ip+".":"B I "+c.host.ip+"/32 [200/0] via VTEP "+c.compute.vtep+", VNI "+c.vrf.l3vni+", router-mac "+colon(c.compute.rmac)+", local-interface Vxlan1 (B E in the usual eBGP Arista design).",!c.local);
        if (!c.route) return ck("show ip route vrf "+vrf+" "+c.externalIp,"No route covers "+c.externalIp+".");
        return ck(c.local?"show ip route vrf "+vrf+" "+c.externalIp:"show bgp evpn route-type ip-prefix "+c.route.text,c.local?"The route "+c.route.text+" via "+c.ext.peer+", learned over "+c.ext.protocol+".":
          "The Type-5 route for "+c.route.text+" with next hop "+c.border.vtep+" and VNI "+c.vrf.l3vni+". show ip route vrf "+vrf+" "+c.externalIp+" shows it via VTEP "+c.border.vtep+".");
      case "encap": return ck("show vxlan vtep",(c.inbound?c.compute:c.border).vtep+" is listed.");
      case "transit": return ck("show ip route "+(c.inbound?c.compute:c.border).vtep,"The VTEP loopback, learned through the underlay routing protocol.");
      case "decap": return ck("show vxlan vni","VNI "+c.vrf.l3vni+" is listed with VRF "+vrf+" and a dynamic VLAN.",true);
      case "egress-lookup": return c.inbound?ck("show arp vrf "+vrf+" "+c.host.ip,"A local ARP entry on Vlan"+c.host.vni.vlan+"."):
        ck("show ip route vrf "+vrf+" "+c.externalIp,"The border leaf’s own route "+c.route.text+" via "+c.ext.peer+" on "+c.ext.port+(c.ext.vlan?"."+c.ext.vlan:"")+".");
      case "deliver": return c.inbound?ck("show interfaces "+c.host.port+" counters","Output counters go up toward "+c.host.name+"."):
        ck("show arp vrf "+vrf+" "+c.ext.peer,"The router’s MAC is resolved on the sub-interface.");
      case "stop": return ck("show ip route vrf "+vrf+" "+c.externalIp,"Check which prefixes the VRF has.");
      default: return null;
    }
  }

  // ---- Juniper Junos (QFX, ERB): the same steps, Junos words and commands. approx: output wording from memory ----
  const irb=(v)=>"irb."+v;
  const JUNOS={
    // Junos EVPN-VXLAN fabrics do not share a VTEP between leaves (they dual-home with ESI-LAG), so the model ignores the
    // lab's pairs (noPairs): members are ordinary leaves on their own lo0.0, and a dual-attached host is single-homed on
    // its leaf. The pair words below remain only as a fallback.
    noPairs:true, macText:(m)=>colon(m),
    groupNote:" (the lab’s group, kept for comparison; QFX EVPN-VXLAN fabrics use ingress replication)",
    esiPort:(es,ips)=>"esi.17xx (ESI "+es.esi+" → VTEPs "+ips+")",
    dfShare:(es)=>" In default-switch (VLAN-aware bundle) Junos elects one DF per ESI, using the lowest VLAN on the segment, so the same leaf is DF for every VLAN of "+es.name+".",
    pair:"shared-VTEP pair", member:"pair member", memberWord:"member", orphanParen:" (single-homed)", members:"pair members", pairOf:(n)=>"the lab’s shared-VTEP pair "+n, peerLink:"pair link",
    peerLinkPort:(p)=>"pair link "+junosPort(p), portChannel:"pair ae interface", vtepWord:"shared VTEP",
    vniMap:(vlan,vni)=>" (vlan-id "+vlan+" and vxlan vni "+vni+" under the VLAN in vlans)", hashedTo:(pair,names)=>"lab pair "+pair.name+", "+names,
    gatewayMacSrc:"the mac configured on that IRB unit, the same on every leaf",
    unknownFlood:"Unknown unicast is flooded like BUM traffic to the VLAN’s flood list, the Junos default. ",
    macSync:"the lab’s pair shares MAC entries between its members (not a Junos EVPN-VXLAN design)",
    vtepPort:(ip)=>"vtep.327xx (remote VTEP "+ip+")", pointsTo:(ip)=>"points to a VTEP logical interface (vtep.327xx) for remote VTEP "+ip,
    survivingMember:"surviving pair member",
    dualNote:(dst,pair,pips,ingress)=>" "+dst+" is dual-attached to the lab’s pair "+pair.name+", which shares VTEP "+pair.vip+" (members "+pips+"). Junos EVPN-VXLAN fabrics do not share a VTEP between leaves: they dual-home hosts with ESI-LAG, where each leaf keeps its own lo0.0 address (see the ESI card). The twin keeps the lab’s shared next hop, so "+ingress+" sees one.",
    orphanNote:(dst,leaf,pair)=>" "+dst+" is single-homed to "+leaf+", a member of the lab’s pair "+pair.name+"; the twin keeps the pair’s shared VTEP "+pair.vip+" as next hop (a Junos leaf would advertise its own lo0.0 address).",
    nextHopFact:(pair)=>pair.vip+" = shared VTEP of the lab’s pair "+pair.name,
    rmacNote:(leaf,rmac)=>" The twin uses "+leaf+"’s router MAC "+rmac+".",
    survivorTransit:(down,egress,pair)=>" "+down+" is down, so only "+egress+" still advertises the lab pair’s shared VTEP "+pair.vip+" into the underlay.",
    ecmpTransit:(pair,names,egress)=>" Both members of the lab’s pair "+pair.name+" advertise its shared VTEP "+pair.vip+" into the underlay, so the spine has equal-cost paths to "+names+"; the twin shows "+egress+".",
    vipReached:"Shared VTEP reached via",
    decapOn:(pair)=>"on the lab pair’s shared VTEP "+pair.vip,
    peerRmac:(rmac)=>", the other pair member’s router MAC; the twin assumes the member routes it. ",
    peerRmacFact:" = pair member’s router MAC → route",
    arpSync:" The twin assumes the pair members share ARP entries.",
    peerLinkTitle:(leaf)=>"Cross the pair link to "+leaf,
    peerLinkWhy:(from,pair)=>"The packet landed on "+from+" because the route’s next hop is the pair’s shared VTEP "+pair.vip+". ",
    peerLinkEnd:"Junos EVPN-VXLAN fabrics avoid this: with ESI-LAG each leaf keeps its own VTEP and there is no link between them.",
    memberLink:" (its link of the pair’s ae interface)", upOnOne:" The ae interface keeps forwarding on the surviving member.",
    peerLinkLabel:(pair)=>"pair link "+junosPort(pair.peerLink??"")+" · lab design, not Junos",
    orphan:"single-homed", orphanOn:(leaf)=>"a single-homed port on "+leaf,
    port:junosPort, supOn:"ARP suppression (proxy ARP from EVPN MAC/IP entries, the Junos default) is on",
    supOff:"ARP suppression is off (no-arp-suppression under the VLAN)",
    cache:"EVPN ARP table", cacheTitle:"EVPN ARP table", supLabel:"ARP suppress", supFact:"ARP suppression", underlay:"underlay routing (eBGP in most Junos designs)",
    svi:irb, sviIf:(v)=>irb(v)+" (IRB) interface", sviNamed:(vni)=>irb(vni.vlan)+" (IRB) interface for "+vni.name,
    esi:(es)=>"ESI "+es.esi, esiFact:(es)=>es.esi+" (type 0)",
    dfTimer:"≈ after the DF election hold time (designated-forwarder-election-hold-time, 3 s by default)",
    esConfig:(es)=>" The segment is configured under "+junosPort(es.port)+" on both leaves: esi "+es.esi+" with all-active, and the same lacp system-id "+esRt(es.esi)+" (with lacp active), so the host’s LACP sees one partner and bundles both links.",
  };

  function junosCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name, table=vrf+".inet.0";
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep,vlan)=>"show ethernet-switching table vlan-id "+vlan+" | match "+colon(ep.mac);
    const remote="show ethernet-switching vxlan-tunnel-end-point remote";
    const floodList=ck(remote,"Every remote VTEP with VNID "+c.srcVni.vni+" in its list: the flood list for ingress replication, built from each VTEP’s Type-3 (IMET) route.",true);
    const vip=c.dstPair?.vip;
    const vteps=(list)=>list.map((l)=>l.vtep).join(", ");
    const arpOn=(v,ipAddr)=>"show arp no-resolve interface "+irb(v)+" | match "+ipAddr;
    switch (s.id) {
      case "ingress":
        if (c.srcEs) return ck("show lacp interfaces "+junosPort(c.srcEs.port),junosPort(c.srcEs.port)+" is Collecting distributing on its member link. Both leaves send lacp system-id "+esRt(c.srcEs.esi)+", so the host bundles the two links; show configuration interfaces "+junosPort(c.srcEs.port)+" shows esi "+c.srcEs.esi+" and all-active.",true);
        if (c.src?.vpc) return ck("show interfaces "+c.src.port+" terse",c.src.port+" is up on "+on+" (the lab pair’s interface).");
        return ck("show ethernet-switching vxlan-tunnel-end-point source","Source VTEP lo0.0 ("+c.srcLeaf.vtep+") with VNID "+c.srcVni.vni+" among its VNIs: vlans maps VLAN "+c.srcVni.vlan+" to it (vxlan vni "+c.srcVni.vni+").",true);
      case "gateway": return ck("show interfaces "+irb(c.srcVni.vlan)+" terse",irb(c.srcVni.vlan)+" is up with inet "+c.srcVni.gateway+": the same address and the same IRB MAC on every leaf, so it is the anycast gateway.");
      case "lookup":
        if (c.gatewayArp) return ck("show interfaces "+irb(c.srcVni.vlan)+" terse","The ARP target "+c.srcVni.gateway.split("/")[0]+" is "+irb(c.srcVni.vlan)+"’s address, configured identically on every leaf.");
        if (c.suppressed) return ck("show evpn database mac-address "+colon(c.dst.mac)+" extensive",colon(c.dst.mac)+" in VNI "+c.srcVni.vni+" with IP address "+c.dst.ip+", source "+c.dstLeaf.vtep+" (its Type-2 MAC/IP route): the leaf answers the ARP from this binding. On QFX, show ethernet-switching evpn arp-table lists the proxy entries (≈).",true);
        if (c.localHit) return ck("show evpn arp-table | match "+c.dst.ip,c.dst.ip+" is learned locally on "+c.dst.port+", so the leaf forwards the request to the port instead of replying.",true);
        if (c.unknown) return ck(macCmd(c.dst,c.srcVni.vlan),"No entry. That is why the frame is flooded.");
        if (c.arpFlood) return c.ir?floodList:ck(remote,"VNID "+c.srcVni.vni+" is listed with MC-Group-IP "+c.srcVni.replication+": BUM traffic is sent there.",true);
        if (c.glean) return ck("show route table "+table+" "+c.dst.ip,"Only the Direct route "+Util.subnet(c.dstVni.gateway)+" via "+irb(c.dstVni.vlan)+". There is no /32 for "+c.dst.ip+" yet.");
        if (c.aliasing&&c.bridged) return ck("show evpn database mac-address "+colon(c.dst.mac)+" extensive",colon(c.dst.mac)+" in VNI "+c.srcVni.vni+" with source ESI "+c.dstEs.esi+(c.esVteps.length>1?": it resolves to remote VTEPs "+c.esVteps.join(" and ")+" through the segment’s A-D routes (aliasing).":": only "+c.esVteps[0]+" remains, "+c.esGone.name+(c.esLink?" withdrew its per-ES A-D route (mass withdrawal).":" is down.")),true);
        if (c.aliasing) return ck("show route table "+table+" "+c.dst.ip,c.dst.ip+"/32 "+(c.esVteps.length>1?"with a path via "+c.esVteps.join(" and one via ")+" (the second by IP aliasing on the segment’s A-D routes where the release supports it, else one path; multipath under the VRF’s BGP for ECMP)":"via "+c.esVteps[0]+" only, the other leaf of the segment is withdrawn")+", next hop a vtep.327xx interface.",true);
        if (c.peerHop&&c.local) return ck(macCmd(c.dst,c.srcVni.vlan),"The entry points to the lab pair’s link: the MAC is on the other member’s port.",true);
        if (vip&&c.bridged) return ck("show route table bgp.evpn.0 evpn-mac-address "+colon(c.dst.mac),"Type-2 routes for "+colon(c.dst.mac)+" with next hop "+vip+", the lab pair’s shared VTEP.",true);
        if (c.bridged) return c.local?ck(macCmd(c.dst,c.srcVni.vlan),"A local entry on "+c.dst.port+".0."):
          ck(macCmd(c.dst,c.srcVni.vlan),colon(c.dst.mac)+" on a vtep.327xx logical interface (remote VTEP "+c.dstLeaf.vtep+"), flags DR: it came from a BGP EVPN Type-2 route. show evpn database mac-address "+colon(c.dst.mac)+" shows its source "+c.dstLeaf.vtep+".",true);
        return c.local?ck(arpOn(c.dstVni.vlan,c.dst.ip),"A local ARP entry on "+irb(c.dstVni.vlan)+"."):
          ck("show route table "+table+" "+c.dst.ip,c.dst.ip+"/32, protocol EVPN, via "+c.dstLeaf.vtep+" on a vtep.327xx interface (VXLAN, VNI "+c.vrf.l3vni+"; the router MAC "+colon(c.dstLeaf.rmac)+" is in the extensive output).",true);
      case "stop":
        if (c.evpnCut) return ck("show route table bgp.evpn.0 | match "+c.dst.ip,(c.evpnMcast?"No EVPN route to or from "+c.evpnLeaf.name+": its BGP EVPN sessions are down. This VNI floods through a multicast group, which the twin does not model with this fault.":c.evpnSrc?"No Type-2 route for "+c.dst.ip+" on this leaf: its BGP EVPN sessions are down, so it has received none.":"No Type-2 route for "+c.dst.ip+": "+c.evpnLeaf.name+"’s BGP EVPN sessions are down, so it advertises none (and no Type-3 route: it is missing from the flood list)."),true);
        if (c.outcome==="unsupported") return ck("show route instance","The two hosts are in different routing instances (VRFs).");
        if (c.leafDown) return ck(remote,"The remote VTEPs still listed; a host on a single-homed port of the failed leaf is unreachable.",true);
        if (c.glean) return ck("show route table bgp.evpn.0 | match "+c.dst.ip,"No Type-2 MAC/IP route for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf advertises one (show evpn arp-table on that leaf shows it first).",true);
        return ck(remote,"Check which remote VTEPs are listed, and the uplinks to the spines.");
      case "encap":
        if (c.flood&&c.ir) return floodList;
        if (c.flood) return ck(remote,"VNID "+c.srcVni.vni+" with MC-Group-IP "+c.srcVni.replication+": the copy goes to the group, sourced from lo0.0 "+c.srcLeaf.vtep+".",true);
        if (c.aliasing) return ck("show route table bgp.evpn.0 match-prefix 1:*","Ethernet A-D routes for ESI "+c.dstEs.esi+", per ES and per EVI, from "+c.esVteps.join(" and ")+
          (c.esLink?". "+c.esGone.vtep+"’s per-ES route is gone (mass withdrawal).":c.esGone?". "+c.esGone.name+" is down, so its routes are gone.":": the VTEPs the MAC is aliased to. "+remote+" lists both."),true);
        return ck(remote,c.bridged?c.dstLeaf.vtep+" is listed (RVTEP-IP) with its vtep.327xx interface: Junos creates it when it receives that VTEP’s Type-3 (IMET) route.":
          c.dstLeaf.vtep+" is listed with its vtep.327xx interface. The router MAC "+colon(c.dstLeaf.rmac)+" (the inner destination MAC) comes from the route’s Router MAC community: show route table bgp.evpn.0 evpn-mac-address "+colon(c.dst.mac)+" extensive.",true);
      case "transit":
        if (c.flood&&!c.ir) return ck("show pim join extensive "+c.srcVni.replication,"The downstream interfaces toward every leaf that joined the group.",true);
        if (vip) return ck("show route table inet.0 "+vip,"The lab pair’s shared VTEP, advertised by every member that is up: two equal-cost next hops, or one while a member is down.");
        return ck("show route table inet.0 "+c.dstLeaf.vtep,"The leaf’s lo0.0 address, learned through the underlay (eBGP or OSPF), often with ECMP paths. The spine uses only this table.");
      case "decap":
        if (vip&&!c.flood) return ck("show interfaces lo0.0 terse","lo0.0 here has "+c.nodes[s.at].tep+"; the twin decapsulates the lab pair’s shared VTEP "+vip+" on this member.",true);
        return c.bridged||c.arp?ck("show evpn instance extensive","VLAN "+c.dstVni.vlan+" with domain ID "+c.dstVni.vni+" (the VNI) and IRB "+irb(c.dstVni.vlan)+" on this leaf: the VNI maps back to the VLAN.",true):
          ck("show evpn l3-context "+vrf+" extensive",vrf+" with encapsulation VXLAN and VNI "+c.vrf.l3vni+": the L3 VNI selects the VRF.",true);
      case "egress-lookup":
        if (c.arpFlood) return ck("show vlans "+c.dstVni.name+" extensive","The interfaces in VLAN "+c.dstVni.vlan+": all of them receive the flooded request.",true);
        if (c.unknown) return ck(macCmd(c.dst,c.dstVni.vlan),"No entry here either, so the frame is flooded to every interface in VLAN "+c.dstVni.vlan+".");
        if (c.peerHop) return ck(macCmd(c.dst,c.dstVni.vlan),"The entry points to the lab pair’s link: "+c.dst.name+" is single-homed to "+c.outLeaf.name+".",true);
        return c.bridged?ck(macCmd(c.dst,c.dstVni.vlan),"A local entry on "+c.dst.port+".0, VLAN "+c.dstVni.vlan+"."):
          ck(arpOn(c.dstVni.vlan,c.dst.ip),"A local ARP entry for "+c.dst.ip+" on "+irb(c.dstVni.vlan)+".");
      case "deliver":
        if (c.gatewayArp) return ck(arpOn(c.srcVni.vlan,c.src.ip),"The leaf learned "+c.src.name+" from its ARP request.");
        if (c.suppressed) return ck("show route table bgp.evpn.0 evpn-mac-address "+colon(c.dst.mac),"The Type-2 MAC/IP route for "+c.dst.ip+": the source of the reply.",true);
        if (c.dst.vpc) return ck("show interfaces "+c.dst.port+" terse","The lab pair’s ae interface "+c.dst.port+": up on this member.");
        if (c.dstEs) return ck("show lacp interfaces "+c.dst.port,c.dst.port+" is Collecting distributing on its member link on "+on+". show evpn instance extensive lists ESI "+c.dstEs.esi+" with this leaf, all-active.",true);
        return ck("show interfaces "+c.dst.port+" extensive | match packets","Output packets go up as packets leave toward "+c.dst.name+".");
      case "df": return ck("show evpn instance extensive","ESI "+c.dstEs.esi+": Designated forwarder "+c.esDf.leaf.vtep+(c.esDf.list.length>1?", Backup forwarder "+vteps(c.esDf.list.filter((l)=>l!==c.esDf.leaf)):"")+
        ", DF election algorithm MOD based. In default-switch (VLAN-aware bundle) Junos elects one DF per ESI, using the lowest VLAN on the segment, so the same leaf is DF for every VLAN of "+c.dstEs.name+"; the twin computes it from VLAN "+c.dstVni.vlan+". show route table bgp.evpn.0 match-prefix 4:* lists the Type-4 routes the election uses.",true);
      case "local-bias": return ck("show route table bgp.evpn.0 match-prefix 1:*","Per-ES Ethernet A-D routes for ESI "+c.srcEs.esi+" from "+vteps(c.esMembers(c.srcEs))+": "+c.srcLeaf.vtep+" originates one, so BUM from that VTEP is never sent to "+junosPort(c.srcEs.port)+" (local bias).",true);
      case "peer-link": return ck("show interfaces "+junosPort((c.dstPair??c.srcPair)?.peerLink??"")+" terse","The lab pair’s link, carrying VLAN "+c.dstVni.vlan+" to "+on+". Junos EVPN-VXLAN fabrics use ESI-LAG instead and have no such link.",true);
      default: return null;
    }
  }

  function junosExternal(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name, table=vrf+".inet.0";
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const subIf=c.ext?c.ext.port+(c.ext.vlan?"."+c.ext.vlan:""):"";
    switch (s.id) {
      case "ingress": return c.inbound?ck("show bgp summary instance "+vrf,"The session to "+c.ext.peer+" is Establ in "+table+", and the router receives the fabric subnets.",true):
        ck("show ethernet-switching vxlan-tunnel-end-point source","Source VTEP lo0.0 ("+c.compute.vtep+") with VNID "+c.host.vni.vni+": vlans maps VLAN "+c.host.vni.vlan+" to it.",true);
      case "gateway": return ck("show interfaces "+irb(c.host.vni.vlan)+" terse",irb(c.host.vni.vlan)+" is up with inet "+c.host.vni.gateway+", the same address and MAC on every leaf.");
      case "lookup":
        if (c.inbound) return c.local?ck("show arp no-resolve interface "+irb(c.host.vni.vlan)+" | match "+c.host.ip,"A local ARP entry for "+c.host.ip+"."):
          ck("show route table "+table+" "+c.host.ip,c.host.ip+"/32, protocol EVPN, via "+c.compute.vtep+" on a vtep.327xx interface (VNI "+c.vrf.l3vni+").",true);
        if (!c.route) return ck("show route table "+table+" "+c.externalIp,"No route covers "+c.externalIp+".");
        return ck("show route table "+table+" "+c.externalIp,c.local?"The route "+c.route.text+" via "+c.ext.peer+" on "+subIf+", learned over "+c.ext.protocol+".":
          "The route "+c.route.text+", protocol EVPN, via "+c.border.vtep+" (VNI "+c.vrf.l3vni+"). show route table bgp.evpn.0 match-prefix 5:* shows the Type-5 route behind it.",!c.local);
      case "encap": return ck("show ethernet-switching vxlan-tunnel-end-point remote",(c.inbound?c.compute:c.border).vtep+" is listed as a remote VTEP.",true);
      case "transit": return ck("show route table inet.0 "+(c.inbound?c.compute:c.border).vtep,"The leaf’s lo0.0 address, learned through the underlay.");
      case "decap": return ck("show evpn l3-context "+vrf+" extensive",vrf+" with encapsulation VXLAN and VNI "+c.vrf.l3vni+".",true);
      case "egress-lookup": return c.inbound?ck("show arp no-resolve interface "+irb(c.host.vni.vlan)+" | match "+c.host.ip,"A local ARP entry on "+irb(c.host.vni.vlan)+"."):
        ck("show route table "+table+" "+c.externalIp,"The border leaf’s own route "+c.route.text+" via "+c.ext.peer+" on "+subIf+".");
      case "deliver": return c.inbound?ck("show interfaces "+c.host.port+" extensive | match packets","Output packets go up toward "+c.host.name+"."):
        ck("show arp no-resolve interface "+subIf+" | match "+c.ext.peer,"The router’s MAC is resolved on "+subIf+".");
      case "stop": return ck("show route table "+table,"Check which prefixes the VRF has.");
      default: return null;
    }
  }

  // ---- HPE Aruba AOS-CX (CX 8325/8360/10000 leaves): the same steps, AOS-CX words and commands. approx: output wording from
  // documentation, not verified on a box. The lab's pairs are VSX pairs with a logical VTEP (one source ip on interface vxlan 1,
  // the same on both members); Ethernet segments are EVPN multihoming (evpn-ethernet-segment, 8325 and 10000 series, never on a VSX member).
  const cxSvi=(v)=>"vlan"+v;
  const AOSCX={
    macText:(m)=>colon(m), lagWord:"LAG", islWord:"ISL", islLabel:"ISL",
    groupNote:(vni)=>" (replication-mode underlay-multicast pim-bidir under interface vxlan 1, and mcast-group flood "+vni.replication+" under vni "+vni.vni+" to pin this VNI’s group)",
    pair:"VSX", member:"VSX member", memberWord:"member", orphanParen:"", members:"VSX members", pairOf:(n)=>"VSX pair "+n, peerLink:"VSX ISL",
    peerLinkPort:(p)=>"VSX ISL "+cxPort(p), portChannel:"multi-chassis LAG", vtepWord:"logical VTEP",
    vniMap:(vlan,vni)=>" (vni "+vni+" with vlan "+vlan+" under interface vxlan 1)", hashedTo:(pair,names)=>"VSX: "+names,
    gatewayMacSrc:"active-gateway ip mac, the same on every leaf’s interface vlan",
    unknownFlood:"Unknown unicast is flooded like BUM traffic in the VNI, the AOS-CX default. ",
    macSync:"VSX synchronizes MAC tables between the members over the ISL",
    vtepPort:(ip)=>"vxlan1 (remote VTEP "+ip+")", pointsTo:(ip)=>"points to interface vxlan 1, remote VTEP "+ip,
    survivingMember:"surviving VSX member",
    dualNote:(dst,pair,pips,ingress)=>" "+dst+" is dual-attached to both members of VSX pair "+pair.name+" on a multi-chassis LAG. Both advertise it with the logical VTEP "+pair.vip+" as next hop: interface vxlan 1 has source ip "+pair.vip+" on both members (a loopback with the same address, configured identically on both members), while each member’s own loopback0 ("+pips+") sources its BGP sessions. So "+ingress+" sees one next hop and the underlay may deliver to either member.",
    orphanNote:(dst,leaf,pair)=>" "+dst+" is single-attached to "+leaf+" (a port that is not a multi-chassis LAG). Its route still carries the pair’s logical VTEP "+pair.vip+" as next hop, so the packet may land on either member.",
    nextHopFact:(pair)=>pair.vip+" = logical VTEP of VSX pair "+pair.name,
    rmacNote:(leaf,rmac)=>" VSX members share one system-mac (system-mac under vsx), so both advertise one router MAC and a routed packet that lands on either member is routed. The twin shows each member’s own router MAC instead, here "+leaf+"’s "+rmac+".",
    srcPairEncap:(ingress,pair,own)=>ingress+" is a VSX member, so the outer source is the pair’s logical VTEP "+pair.vip+" (the source ip of interface vxlan 1, the same on both members; its own loopback0 "+own+" only sources BGP). Remote leaves see one VTEP for the pair, and return traffic to it can land on either member. ",
    srcPairFact:(own)=>" (logical VTEP, not loopback0 "+own+")",
    survivorTransit:(down,egress,pair)=>" "+down+" is down, so only "+egress+" still advertises the logical VTEP "+pair.vip+" into the underlay, and every packet to it lands there. Remote leaves keep the same next hop: their EVPN routes still point to the logical VTEP, now advertised by one member.",
    ecmpTransit:(pair,names,egress)=>" Both members of VSX pair "+pair.name+" advertise the logical VTEP "+pair.vip+" into the underlay, so the spine has equal-cost paths to "+names+". The ECMP hash of the outer header picks one; the twin shows "+egress+".",
    vipReached:"Logical VTEP reached via",
    decapOn:(pair)=>"on the logical VTEP "+pair.vip+" (the source ip of interface vxlan 1)",
    peerRmac:(rmac)=>", its VSX peer’s router MAC. VSX members share one system-mac, so a packet that lands on either member is routed; the twin shows per-member router MACs. ",
    peerRmacFact:" = VSX peer’s router MAC → route (one shared system-mac with VSX)",
    arpSync:" VSX synchronizes ARP entries between the members.",
    peerLinkTitle:(leaf)=>"Cross the VSX ISL to "+leaf,
    peerLinkWhy:(from,pair)=>"The packet landed on "+from+" because the route’s next hop is the pair’s logical VTEP "+pair.vip+", and the underlay may deliver it to either member. ",
    peerLinkEnd:"This is normal for single-attached hosts on a VSX pair, which is why the ISL must carry every VNI’s VLAN.",
    memberLink:" (its link of the multi-chassis LAG)", upOnOne:" The multi-chassis LAG is up on this member only: it keeps forwarding on the surviving links.",
    peerLinkLabel:(pair)=>"ISL "+cxPort(pair.peerLink??"")+" · logical VTEP "+pair.vip,
    orphan:"single-attached", orphanOn:(leaf)=>"a single-attached port on "+leaf,
    port:cxPort, supOn:"ARP suppression is on", supOff:"ARP suppression (arp-suppression under evpn, switch-wide on AOS-CX; the twin keeps the lab’s per-VNI setting for comparison) is off",
    cache:"EVPN MAC-IP table", cacheTitle:"EVPN MAC-IP table", supLabel:"ARP suppress", supFact:"Suppression", underlay:"underlay routing (OSPF in the usual Aruba design)",
    svi:cxSvi, sviIf:(v)=>"interface vlan "+v, sviNamed:(vni)=>"interface vlan "+vni.vlan+" ("+vni.name+")",
    esi:(es)=>"ESI "+cxEsi(es.esi), esiFact:(es)=>cxEsi(es.esi)+" (type 0)",
    dfTimer:"≈ after the DF election hold time",
    esConfig:(es)=>" The segment is configured under interface "+cxPort(es.port)+" on both leaves (no routing, then evpn-ethernet-segment esi type-0 "+cxEsi(es.esi)+"; a type-1 ESI is derived from LACP with evpn-ethernet-segment esi type-1 auto), and both present the same LACP partner, so the host bundles both links. EVPN multihoming runs on the 8325 and 10000 series and excludes VSX on the same switch.",
  };

  function aoscxCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep)=>"show mac-address-table address "+colon(ep.mac);
    const vteps=ck("show interface vxlan vteps","VNI "+c.srcVni.vni+" lists every remote VTEP that sent a Type-3 (IMET) route for it: the head-end replication list for BUM (Origin evpn).",true);
    const vip=c.dstPair?.vip;
    const vtepList=(list)=>list.map((l)=>l.vtep).join(", ");
    const esCmd=(es,why)=>ck("show evpn ethernet-segment",why+" (ESI "+cxEsi(es.esi)+" on "+cxPort(es.port)+").",true);
    switch (s.id) {
      case "ingress":
        if (c.srcEs) return esCmd(c.srcEs,"The segment is up on this leaf, with the other member’s VTEP in its peer list");
        if (c.src?.vpc) return ck("show lacp interfaces multi-chassis",c.src.port+" is a multi-chassis LAG, up on both VSX members (show vsx status shows the ISL and the pair in sync).",true);
        return ck("show interface vxlan vni","VNI "+c.srcVni.vni+" is mapped to VLAN "+c.srcVni.vlan+" on interface vxlan 1.",true);
      case "gateway": return ck("show running-config interface vlan"+c.srcVni.vlan,"active-gateway ip mac (the shared gateway MAC) and active-gateway ip "+c.srcVni.gateway.split("/")[0]+": the same two lines on every leaf.");
      case "lookup":
        if (c.gatewayArp) return ck("show running-config interface vlan"+c.srcVni.vlan,"The ARP target "+c.srcVni.gateway.split("/")[0]+" is this interface’s active-gateway ip, configured identically on every leaf.");
        if (c.suppressed) return ck("show evpn mac-ip",c.dst.ip+" → "+colon(c.dst.mac)+" in EVI "+c.srcVni.vlan+", learned from "+c.dstLeaf.vtep+" (its Type-2 MAC/IP route): the leaf answers the ARP from this binding.",true);
        if (c.localHit) return ck("show arp vrf "+vrf,c.dst.ip+" is a local entry, so the leaf forwards the request to the port instead of replying.",true);
        if (c.unknown) return ck(macCmd(c.dst),"No entry. That is why the frame is flooded.");
        if (c.arpFlood) return c.ir?vteps:ck("show interface vxlan 1","Replication mode underlay-multicast: BUM traffic for VNI "+c.srcVni.vni+" goes to group "+c.srcVni.replication+" (mcast-group flood under the VNI, else one from the flood-group-range).",true);
        if (c.glean) return ck("show ip route "+c.dst.ip+" vrf "+vrf,"Only the "+Util.subnet(c.dstVni.gateway)+" subnet route (connected, vlan"+c.dstVni.vlan+"). There is no /32 for "+c.dst.ip+" yet.",true);
        if (c.aliasing&&c.bridged) return ck(macCmd(c.dst),colon(c.dst.mac)+" in VLAN "+c.srcVni.vlan+" behind vxlan1, ESI "+cxEsi(c.dstEs.esi)+(c.esVteps.length>1?": it resolves to VTEPs "+c.esVteps.join(" and ")+" through the segment’s A-D routes (aliasing).":": only "+c.esVteps[0]+" remains, "+c.esGone.name+(c.esLink?" withdrew its per-ES A-D route (mass withdrawal).":" is down."))+" show bgp l2vpn evpn lists the Type-1 routes behind it.",true);
        if (c.aliasing) return ck("show ip route "+c.dst.ip+" vrf "+vrf,c.dst.ip+"/32 "+(c.esVteps.length>1?"via "+c.esVteps.join(" and via ")+" (the second path by IP aliasing on the segment’s A-D routes where the release supports it, else one path; maximum-paths under the VRF for ECMP)":"via "+c.esVteps[0]+" only, the other leaf of the segment is withdrawn")+", VNI "+c.vrf.l3vni+".",true);
        if (c.peerHop&&c.local) return ck(macCmd(c.dst),"The port is the ISL: the MAC was learned on the VSX peer’s port and synchronized.",true);
        if (vip&&c.bridged) return ck("show bgp l2vpn evpn","Type-2 routes for "+colon(c.dst.mac)+" from "+(c.dst.vpc?"both VSX members":"the VSX pair")+", next hop "+vip+", the logical VTEP. show mac-address-table lists the MAC on vxlan1 toward "+vip+".",true);
        if (c.bridged) return c.local?ck(macCmd(c.dst),"A local entry on "+c.dst.port+"."):
          ck(macCmd(c.dst),colon(c.dst.mac)+" on vxlan1 toward VTEP "+c.dstLeaf.vtep+", learned from EVPN: it came from a BGP EVPN Type-2 route.",true);
        return ck(c.local?"show arp vrf "+vrf:"show ip route "+c.dst.ip+" vrf "+vrf,
          c.local?"A local ARP entry for "+c.dst.ip+" on vlan"+c.dstVni.vlan+".":c.dst.ip+"/32 via "+c.dstLeaf.vtep+", learned from BGP EVPN, over VNI "+c.vrf.l3vni+" (router MAC "+colon(c.dstLeaf.rmac)+").",true);
      case "stop":
        if (c.evpnCut) return ck("show evpn mac-ip",(c.evpnMcast?"No EVPN route to or from "+c.evpnLeaf.name+": its BGP EVPN sessions are down. This VNI floods through a multicast group, which the twin does not model with this fault.":c.evpnSrc?"No Type-2 route for "+c.dst.ip+" on this leaf: its BGP EVPN sessions are down, so it has received none.":"No Type-2 route for "+c.dst.ip+": "+c.evpnLeaf.name+"’s BGP EVPN sessions are down, so it advertises none (and no Type-3 route: it is missing from the flood list)."),true);
        if (c.outcome==="unsupported") return ck("show vrf","The two hosts are in different VRFs.");
        if (c.leafDown) return ck("show vsx status","The VSX peer is down; the logical VTEP stays reachable through the surviving member, but a host on a single-attached port of the failed member is unreachable.",true);
        if (c.glean) return ck("show evpn mac-ip","No entry for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf advertises a Type-2 route (show arp vrf "+vrf+" on that leaf shows it first).",true);
        return ck("show interface vxlan vteps","Check which remote VTEPs are listed, and the uplinks to the spines.");
      case "encap":
        if (c.flood&&c.ir) return vteps;
        if (c.flood) return ck("show ip mroute","An entry for group "+c.srcVni.replication+" (PIM-BIDIR) that this VTEP sends to and receives from.",true);
        if (c.aliasing) return ck("show bgp l2vpn evpn","Ethernet A-D routes (Type-1) for ESI "+cxEsi(c.dstEs.esi)+", per ES and per EVI, from "+c.esVteps.join(" and ")+
          (c.esLink?". "+c.esGone.vtep+"’s per-ES route is gone (mass withdrawal).":c.esGone?". "+c.esGone.name+" is down, so its routes are gone.":": the VTEPs the MAC is aliased to. show interface vxlan vteps lists both."),true);
        if (c.srcPair) return ck("show interface vxlan 1","Source IP "+c.srcPair.vip+": the logical VTEP, the same on both VSX members, so remote leaves see one VTEP for the pair.",true);
        return ck("show interface vxlan vteps",c.bridged?c.dstLeaf.vtep+" is listed for VNI "+c.srcVni.vni+", origin evpn: AOS-CX builds the tunnel from that VTEP’s EVPN routes.":
          c.dstLeaf.vtep+" is listed for VNI "+c.vrf.l3vni+" ("+vrf+"). The router MAC "+colon(c.dstLeaf.rmac)+" (the inner destination MAC) comes from the route’s Router MAC community: show bgp l2vpn evpn.",true);
      case "transit":
        if (c.flood&&!c.ir) return ck("show ip mroute","Group "+c.srcVni.replication+" (PIM-BIDIR): the outgoing interfaces toward every leaf in the group.",true);
        if (vip) return ck("show ip route "+vip,"The logical VTEP is advertised by every VSX member that is up: two equal-cost next hops toward both members, or one while a member is down.");
        return ck("show ip route "+c.dstLeaf.vtep,"The VTEP loopback, learned through the underlay (OSPF), often with ECMP paths. The spine uses only this table.");
      case "decap":
        if (vip&&!c.flood) return ck("show interface vxlan 1","Source IP "+vip+", the logical VTEP: packets sent to it are decapsulated on either VSX member.",true);
        return c.bridged||c.arp?ck("show interface vxlan vni","VNI "+c.dstVni.vni+" maps to VLAN "+c.dstVni.vlan+" on this leaf.",true):
          ck("show interface vxlan vni","VNI "+c.vrf.l3vni+" is mapped to VRF "+vrf+" (routing): the L3VNI selects the VRF.",true);
      case "egress-lookup":
        if (c.arpFlood) return ck("show vlan "+c.dstVni.vlan,"The ports in VLAN "+c.dstVni.vlan+": all of them receive the flooded request.");
        if (c.unknown) return ck(macCmd(c.dst),"No entry here either, so the frame is flooded to every port in VLAN "+c.dstVni.vlan+".");
        if (c.peerHop) return ck(macCmd(c.dst),"The port is the ISL: "+c.dst.name+" is on a single-attached port of "+c.outLeaf.name+", and VSX synchronized the MAC entry.",true);
        return c.bridged?ck(macCmd(c.dst),"A local entry on "+c.dst.port+", VLAN "+c.dstVni.vlan+"."):
          ck("show arp vrf "+vrf,"A local ARP entry for "+c.dst.ip+" on vlan"+c.dstVni.vlan+".");
      case "deliver":
        if (c.gatewayArp) return ck("show arp vrf "+vrf,"The leaf learned "+c.src.name+" ("+c.src.ip+") from its ARP request.");
        if (c.suppressed) return ck("show evpn mac-ip","The MAC/IP binding for "+c.dst.ip+": the source of the reply.",true);
        if (c.dst.vpc) return ck("show lacp interfaces multi-chassis","The multi-chassis LAG "+c.dst.port+": up on both VSX members, or on this member only while its peer is down.",true);
        if (c.dstEs) return esCmd(c.dstEs,c.dst.port+" is up on "+on+", a member of the segment");
        return ck("show interface "+c.dst.port,"The output counters go up as packets leave toward "+c.dst.name+".");
      case "df": return ck("show evpn ethernet-segment","ESI "+cxEsi(c.dstEs.esi)+": designated forwarder "+c.esDf.leaf.vtep+(c.esDf.list.length>1?", non-DF "+vtepList(c.esDf.list.filter((l)=>l!==c.esDf.leaf)):"")+
        ". show bgp l2vpn evpn lists the Type-4 routes the election uses.",true);
      case "local-bias": return ck("show bgp l2vpn evpn","Per-ES Ethernet A-D routes for ESI "+cxEsi(c.srcEs.esi)+" from "+vtepList(c.esMembers(c.srcEs))+": "+c.srcLeaf.vtep+" originates one, so BUM from it is never sent to "+cxPort(c.srcEs.port)+" (local bias).",true);
      case "peer-link": {
        const isl=cxPort((c.dstPair??c.srcPair)?.peerLink??"the ISL");
        return ck("show vsx status","The ISL ("+isl+") is in sync and carries VLAN "+c.dstVni.vlan+"; "+c.dst.port+" on "+on+" is single-attached, reached from the peer across it.",true);
      }
      default: return null;
    }
  }

  function aoscxExternal(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const subIf=c.ext?c.ext.port+(c.ext.vlan?"."+c.ext.vlan:""):"";
    switch (s.id) {
      case "ingress": return c.inbound?ck("show bgp vrf "+vrf+" ipv4 unicast summary","The session to "+c.ext.peer+" is Established in "+vrf+", and the router receives the fabric subnets.",true):
        ck("show interface vxlan vni","VNI "+c.host.vni.vni+" is mapped to VLAN "+c.host.vni.vlan+".",true);
      case "gateway": return ck("show running-config interface vlan"+c.host.vni.vlan,"active-gateway ip "+c.host.vni.gateway.split("/")[0]+" with the shared active-gateway ip mac, the same on every leaf.");
      case "lookup":
        if (c.inbound) return ck(c.local?"show arp vrf "+vrf:"show ip route "+c.host.ip+" vrf "+vrf,
          c.local?"A local ARP entry for "+c.host.ip+".":c.host.ip+"/32 via "+c.compute.vtep+", learned from BGP EVPN, over VNI "+c.vrf.l3vni+".",true);
        if (!c.route) return ck("show ip route "+c.externalIp+" vrf "+vrf,"No route covers "+c.externalIp+".",true);
        return ck("show ip route "+c.externalIp+" vrf "+vrf,c.local?"The route "+c.route.text+" via "+c.ext.peer+" on "+subIf+", learned over "+c.ext.protocol+".":
          "The route "+c.route.text+" via "+c.border.vtep+", over VNI "+c.vrf.l3vni+". show bgp l2vpn evpn shows the Type-5 route behind it.",true);
      case "encap": return ck("show interface vxlan vteps",(c.inbound?c.compute:c.border).vtep+" is listed for VNI "+c.vrf.l3vni+".",true);
      case "transit": return ck("show ip route "+(c.inbound?c.compute:c.border).vtep,"The VTEP loopback, learned through the underlay (OSPF).");
      case "decap": return ck("show interface vxlan vni","VNI "+c.vrf.l3vni+" is mapped to VRF "+vrf+" (routing).",true);
      case "egress-lookup": return c.inbound?ck("show arp vrf "+vrf,"A local ARP entry for "+c.host.ip+" on vlan"+c.host.vni.vlan+"."):
        ck("show ip route "+c.externalIp+" vrf "+vrf,"The border leaf’s own route "+c.route.text+" via "+c.ext.peer+" on "+subIf+".",true);
      case "deliver": return c.inbound?ck("show interface "+c.host.port,"The output counters go up toward "+c.host.name+"."):
        ck("show arp vrf "+vrf,"The router "+c.ext.peer+" is resolved on "+subIf+".");
      case "stop": return ck("show ip route vrf "+vrf,"Check which prefixes the VRF has.",true);
      default: return null;
    }
  }

  // ---- Nokia SR Linux (7220 IXR-D/H, 7250 IXR leaves): the same steps, SR Linux words and commands. Every forwarding
  // context is a network-instance: a mac-vrf per L2VNI (mac-vrf-<vlan>, EVI = VLAN), an ip-vrf per VRF, the default one for
  // the underlay. VXLAN is tunnel-interface vxlan1 with one vxlan-interface per VNI (vxlan1.<vni>), sourced from system0.0.
  // SR Linux never shares a VTEP between two leaves (noPairs: it dual-homes with an ethernet-segment), has no underlay
  // multicast for VXLAN BUM (irOnly) and routes symmetric IRB as EVPN IFL: hosts are Type-5 /32 routes (rt5Hosts). ----
  const srlIrb=(v)=>"irb0."+v, srlMacvrf=(vlan)=>"mac-vrf-"+vlan;
  const SRL={
    noPairs:true, irOnly:true, macText:(m)=>colon(m), lagWord:"LAG", islWord:"pair link", islLabel:"Pair link",
    groupNote:(vni)=>" The lab’s group "+vni.replication+" is not used: SR Linux has no underlay multicast for VXLAN BUM and replicates at the ingress VTEP.",
    rt5Hosts:{
      routed:(owner,ingress,vrf,dstVni)=>"finds a /32 host route. "+owner+" learned the host (ipv4 arp learn-unsolicited true, required with anycast-gw), has its ARP entry on "+srlIrb(dstVni.vlan)+", turns it into a host route (ipv4 arp host-route populate dynamic) and advertises it from ip-vrf "+vrf.name+
        " as a Type-5 IP prefix route with the L3VNI "+vrf.l3vni+" and its router MAC in the EVPN Router’s MAC extended community; "+ingress+" imports it into "+vrf.name+" by its route-target and resolves it to a VXLAN tunnel to "+owner+" with VNI "+vrf.l3vni+
        ". The Type-2 MAC/IP route "+srlMacvrf(dstVni.vlan)+" advertises for the host (ipv4 arp evpn advertise dynamic) carries only the L2VNI "+dstVni.vni+": this twin uses SR Linux’s interface-less (IFL) design: Type-5 host routes. ",
      aliasRouted:(learner,peer,ingress,vrf,dstVni,vteps,shown)=>vteps.length>1?
        learner+" learned the host; "+peer+" installs the same ARP entry (type evpn) on "+srlIrb(dstVni.vlan)+" from "+learner+"’s MAC/IP route, which carries the segment’s ESI; with ipv4 arp host-route populate evpn it turns it into a host route too. Both leaves advertise the /32 from ip-vrf "+vrf.name+
          " as a Type-5 route with the L3VNI "+vrf.l3vni+" and their own router MAC, so "+ingress+" imports both by route-target and has a path to each VTEP ("+vteps.join(" and ")+", ECMP, ≈); the flow hash picks one, and the twin shows "+shown.vtep+" with "+shown.name+"’s router MAC "+shown.rmac+". ":
        learner+" advertises the /32 from ip-vrf "+vrf.name+" as a Type-5 route with the L3VNI "+vrf.l3vni+" and its router MAC; the other leaf of the segment has withdrawn its own, so "+ingress+" has one path, via "+vteps[0]+". ",
      labels:(dstVni,vrf)=>"L3VNI "+vrf.l3vni+" (Type-5 IP prefix route)",
      secondPath:(learner)=>"Type-5 /32 from the other ES leaf too (≈: its ARP entry comes from "+learner+"’s MAC/IP route)",
      advertised:"a Type-5 host route (from its ARP entry on the irb0 subinterface)", short:"Type-5 host route",
      inbound:(border,compute,vni,vrf,ip)=>border+" looks up "+ip+" in "+vrf.name+" and finds a /32 Type-5 host route that "+compute+" advertised from its ARP entry on "+srlIrb(vni.vlan)+", with the L3VNI "+vrf.l3vni+" and "+compute+"’s router MAC. ",
      inboundFact:"Type-5 IP prefix (/32 host route)",
    },
    esiPort:(es,ips)=>"ES destination "+es.esi+" → vteps "+ips,
    dfShare:(es,vlan)=>" SR Linux elects per EVI (each mac-vrf"+(vlan!==undefined?"; here evi "+vlan+" = VLAN "+vlan:"")+"), so the members share BUM across mac-vrfs.",
    pair:"shared-VTEP pair", member:"pair member", memberWord:"member", orphanParen:" (single-homed)", members:"pair members", pairOf:(n)=>"the lab’s shared-VTEP pair "+n, peerLink:"pair link",
    peerLinkPort:(p)=>"pair link "+srlPort(p), portChannel:"pair LAG", vtepWord:"shared VTEP",
    vniMap:(vlan,vni)=>" (a bridged subinterface in "+srlMacvrf(vlan)+", whose vxlan-interface vxlan1."+vni+" has ingress vni "+vni+")", hashedTo:(pair,names)=>"lab pair "+pair.name+", "+names,
    gatewayMacSrc:"anycast-gw anycast-gw-mac on every leaf’s irb0 subinterface",
    // The IRB answers ARP for its anycast-gw address whatever the proxy-ARP setting.
    gatewayArpAnswer:(vlan)=>srlIrb(vlan)+" answers ARP for its anycast-gw address whatever the proxy-ARP setting.",
    unknownFlood:"Unknown unicast is flooded like BUM traffic to the mac-vrf’s flooding list, the SR Linux default. ",
    macSync:"the lab’s pair shares MAC entries between its members (not an SR Linux design)",
    vtepPort:(ip)=>"vxlan-interface (vtep "+ip+")", pointsTo:(ip)=>"points to the mac-vrf’s vxlan-interface, vtep "+ip,
    survivingMember:"other leaf of its ethernet-segment",
    dualNote:(dst,pair,pips,ingress)=>" "+dst+" is dual-attached to the lab’s pair "+pair.name+", which shares VTEP "+pair.vip+" (members "+pips+"). SR Linux never shares a VTEP between leaves: it dual-homes hosts with an ethernet-segment, where each leaf keeps its own system0.0 address (see the ESI card).",
    orphanNote:(dst,leaf,pair)=>" "+dst+" is single-homed to "+leaf+", a member of the lab’s pair "+pair.name+" (an SR Linux leaf advertises its own system0.0 address).",
    nextHopFact:(pair)=>pair.vip+" = shared VTEP of the lab’s pair "+pair.name,
    rmacNote:(leaf,rmac)=>" The twin uses "+leaf+"’s router MAC "+rmac+".",
    survivorTransit:(down,egress,pair)=>" "+down+" is down, so only "+egress+" still advertises the lab pair’s shared VTEP "+pair.vip+" into the underlay.",
    ecmpTransit:(pair,names,egress)=>" Both members of the lab’s pair "+pair.name+" advertise its shared VTEP "+pair.vip+" into the underlay; the twin shows "+egress+".",
    vipReached:"Shared VTEP reached via",
    decapOn:(pair)=>"on the lab pair’s shared VTEP "+pair.vip,
    peerRmac:(rmac)=>", the other pair member’s router MAC; the twin assumes the member routes it. ",
    peerRmacFact:" = pair member’s router MAC → route",
    arpSync:" The twin assumes the pair members share ARP entries.",
    peerLinkTitle:(leaf)=>"Cross the pair link to "+leaf,
    peerLinkWhy:(from,pair)=>"The packet landed on "+from+" because the route’s next hop is the pair’s shared VTEP "+pair.vip+". ",
    peerLinkEnd:"SR Linux fabrics avoid this: with an ethernet-segment each leaf keeps its own VTEP and there is no link between them.",
    memberLink:" (its link of the pair LAG)", upOnOne:" The LAG keeps forwarding on the surviving member.",
    peerLinkLabel:(pair)=>"pair link "+srlPort(pair.peerLink??"")+" · lab design, not SR Linux",
    orphan:"single-homed", orphanOn:(leaf)=>"a single-homed port on "+leaf,
    port:srlPort, supOn:"Proxy-ARP is on (bridge-table proxy-arp in the mac-vrf, filled from EVPN MAC/IP routes)", supOff:"Proxy-ARP is off",
    cache:"proxy-ARP table", cacheTitle:"Proxy-ARP table", supLabel:"Proxy-ARP", supFact:"Proxy-ARP",
    underlay:"underlay routing in the default network-instance (eBGP in most SR Linux designs)",
    svi:srlIrb, sviIf:(v)=>srlIrb(v)+" (the anycast-gw subinterface)", sviNamed:(vni)=>srlIrb(vni.vlan)+" subinterface (in "+srlMacvrf(vni.vlan)+" and the ip-vrf)",
    esi:(es)=>"ESI "+es.esi, esiFact:(es)=>es.esi+" (type 0)",
    dfTimer:"≈ after the ES activation timer (df-election timers activation-timer, 3 s by default)",
    esConfig:(es)=>" The segment is configured on both leaves as ethernet-segment "+es.name+" (system network-instance protocols evpn ethernet-segments bgp-instance 1) with esi "+es.esi+", multi-homing-mode all-active and interface "+srlPort(es.port)+", the LAG with the same lacp system-id on both leaves, so the host’s LACP sees one partner and bundles both links.",
  };

  // SR Linux CLI. Output wording quoted in why is from the Nokia documentation and learn.srlinux.dev; approx where it is not
  // (proxy-ARP, the route-table and arpnd output details, lacp-state, mac-vrf interfaces).
  const SRL_BGP="show network-instance default protocols bgp routes evpn route-type ";
  const srlVxif=(vni,what)=>"show tunnel-interface vxlan1 vxlan-interface vxlan1."+vni+" "+what;
  const srlTunnels="show tunnel vxlan-tunnel all";
  const srlRoute=(vrf,prefix)=>"show network-instance "+vrf+" route-table ipv4-unicast prefix "+prefix;
  const srlUnderlay=(vtep)=>srlRoute("default",vtep+"/32");
  const srlArp=(vlan)=>"show arpnd arp-entries interface irb0 subinterface "+vlan;
  const srlCounters=(port)=>"show interface "+port+" detail";
  const srlEs=(es)=>"show system network-instance ethernet-segments "+es.name;
  function srlCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macTable=(vni)=>"show network-instance "+srlMacvrf(vni.vlan)+" bridge-table mac-table all";
    const flooding=ck(srlVxif(c.srcVni.vni,"bridge-table multicast-destinations destination *"),"The flooding list of vxlan1."+c.srcVni.vni+": one entry per remote VTEP that sent a Type-3 (IMET) route for evi "+c.srcVni.vlan+". BUM traffic gets one unicast copy per entry (ingress replication).");
    const vteps=(list)=>list.map((l)=>l.vtep).join(", ");
    const sub=(port)=>port+".0";
    switch (s.id) {
      case "ingress":
        if (c.srcEs) return ck(srlEs(c.srcEs),"ES "+c.srcEs.name+": esi "+c.srcEs.esi+", multi-homing-mode all-active, interface "+srlPort(c.srcEs.port)+", oper state up, with Candidates "+vteps(c.esMembers(c.srcEs))+" (this leaf and the other member).");
        return ck("show interface "+sub(c.src.port),sub(c.src.port)+" is up, a bridged subinterface (vlan encap untagged) in "+srlMacvrf(c.srcVni.vlan)+"; that mac-vrf’s vxlan-interface vxlan1."+c.srcVni.vni+" has ingress vni "+c.srcVni.vni+".");
      case "gateway": return ck("show interface "+srlIrb(c.srcVni.vlan),srlIrb(c.srcVni.vlan)+" is up in ip-vrf "+vrf+" with "+c.srcVni.gateway+" (anycast-gw true), configured the same on every leaf. info from state interface irb0 subinterface "+c.srcVni.vlan+" anycast-gw shows the anycast-gw-mac.");
      case "lookup":
        if (c.gatewayArp) return ck("show interface "+srlIrb(c.srcVni.vlan),"The ARP target "+c.srcVni.gateway.split("/")[0]+" is the anycast-gw address of "+srlIrb(c.srcVni.vlan)+", configured identically on every leaf.");
        if (c.suppressed) return ck(SRL_BGP+"2 summary","The MAC/IP route for "+c.dst.ip+" → "+c.dst.mac+" from "+c.dstLeaf.vtep+": the mac-vrf’s proxy-ARP entry (bridge-table proxy-arp) is built from it, and the leaf answers on the host’s behalf. The proxy-ARP table and its own show command are not verified here.",true);
        if (c.localHit) return ck(macTable(c.srcVni),c.dst.mac+" is a local entry on "+sub(c.dst.port)+", so proxy-ARP does not answer: the request goes to that port only.",true);
        if (c.unknown) return ck(macTable(c.srcVni),"No entry for "+c.dst.mac+". That is why the frame is flooded.");
        if (c.arpFlood) return flooding;
        if (c.glean) return ck(srlRoute(vrf,Util.subnet(c.dstVni.gateway)),"Only the local route for the "+srlIrb(c.dstVni.vlan)+" subnet; there is no /32 for "+c.dst.ip+" yet ("+srlRoute(vrf,c.dst.ip+"/32")+" returns nothing).",true);
        if (c.aliasing&&c.bridged) return ck(srlVxif(c.srcVni.vni,"bridge-table unicast-destinations destination *"),"Ethernet Segment Destinations: ESI "+c.dstEs.esi+" → vteps "+c.esVteps.join(", ")+
          (c.esVteps.length>1?" (aliasing, from each member’s A-D routes).":": "+c.esGone.name+(c.esLink?" withdrew its per-ES A-D route (mass withdrawal).":" is down, so its routes are gone."))+" The mac-table entry for "+c.dst.mac+" points to this ESI.");
        if (c.aliasing) return ck(srlRoute(vrf,c.dst.ip+"/32"),"Owner bgp-evpn, next hop"+(c.esVteps.length>1?"s "+c.esVteps.join(" and ")+" (a Type-5 /32 from each ES leaf, ECMP)":" "+c.esVteps[0]+" only (the other leaf of the segment is withdrawn)")+", VXLAN tunnels with VNI "+c.vrf.l3vni+".",true);
        if (c.bridged) return c.local?ck(macTable(c.srcVni),c.dst.mac+", type learnt, on "+sub(c.dst.port)+"."):
          ck(macTable(c.srcVni),c.dst.mac+", type evpn, destination vxlan-interface:vxlan1."+c.srcVni.vni+" vtep:"+c.dstLeaf.vtep+" vni:"+c.srcVni.vni+": it came from a BGP EVPN Type-2 route.");
        return c.local?ck(srlArp(c.dstVni.vlan),c.dst.ip+" on "+srlIrb(c.dstVni.vlan)+", a dynamic (local) entry.",true):
          ck(srlRoute(vrf,c.dst.ip+"/32"),c.dst.ip+"/32, owner bgp-evpn, next hop a VXLAN tunnel to "+c.dstLeaf.vtep+" with VNI "+c.vrf.l3vni+". "+SRL_BGP+"5 detail shows the Type-5 route behind it, with Router MAC "+c.dstLeaf.rmac+".",true);
      case "stop":
        if (c.evpnCut) return ck(SRL_BGP+(c.bridged?"2":"5")+" summary",(c.evpnSrc?"No "+(c.bridged?"MAC/IP (Type-2)":"Type-5 /32")+" route for "+c.dst.ip+" on this leaf: its BGP EVPN sessions are down, so it has received none.":"No "+(c.bridged?"MAC/IP (Type-2)":"Type-5 /32")+" route for "+c.dst.ip+": "+c.evpnLeaf.name+"’s BGP EVPN sessions are down, so it advertises none (and no Type-3 route: it is missing from the flood list)."),true);
        if (c.outcome==="unsupported") return ck("show network-instance summary","The two hosts are in different ip-vrfs.");
        if (c.leafDown) return ck(srlTunnels,"The failed leaf’s system0.0 address is no longer listed; a host single-homed to it is unreachable.");
        if (c.glean) return ck(SRL_BGP+"5 summary","No Type-5 /32 for "+c.dst.ip+" yet. When the host answers the glean ARP, its reply is unsolicited on its own leaf, so that leaf learns it (ipv4 arp learn-unsolicited true, required with anycast-gw), adds the ARP entry on "+srlIrb(c.dstVni.vlan)+", makes it a host route and advertises it ("+srlArp(c.dstVni.vlan)+" on that leaf shows it first).",true);
        return ck(srlTunnels,"Check which VTEPs are listed, and the uplinks to the spines.");
      case "encap":
        if (c.flood) return flooding;
        if (c.aliasing) return ck(SRL_BGP+"1 summary","Ethernet A-D routes for ESI "+c.dstEs.esi+", per ES and per EVI, from "+c.esVteps.join(" and ")+
          (c.esLink?". "+c.esGone.vtep+"’s per-ES route is gone (mass withdrawal).":c.esGone?". "+c.esGone.name+" is down, so its routes are gone.":": the VTEPs the MAC is aliased to. "+srlTunnels+" lists both."),true);
        return c.bridged?ck(srlVxif(c.srcVni.vni,"bridge-table unicast-destinations destination *"),"vtep "+c.dstLeaf.vtep+" with vni "+c.srcVni.vni+": the unicast destination the Type-2 route created. "+srlTunnels+" lists the tunnel."):
          ck(srlTunnels,c.dstLeaf.vtep+" is listed. The router MAC "+c.dstLeaf.rmac+" (the inner destination MAC) comes from the Type-5 route’s EVPN Router’s MAC extended community: "+SRL_BGP+"5 detail.",true);
      case "transit": return ck(srlUnderlay(c.dstLeaf.vtep),c.dstLeaf.name+"’s system0.0 address in the default network-instance, learned through the underlay (eBGP in most designs), often with ECMP next hops. The spine uses only this table.");
      case "decap": return c.bridged||c.arp?ck(srlVxif(c.dstVni.vni,"detail"),"Type bridged, ingress vni "+c.dstVni.vni+", in network-instance "+srlMacvrf(c.dstVni.vlan)+": the VNI maps back to the mac-vrf."):
        ck(srlVxif(c.vrf.l3vni,"detail"),"Type routed, ingress vni "+c.vrf.l3vni+", in network-instance "+vrf+" (ip-vrf): the L3VNI selects the VRF.");
      case "egress-lookup":
        if (c.arpFlood) return ck("show network-instance "+srlMacvrf(c.dstVni.vlan)+" interfaces","The subinterfaces of "+srlMacvrf(c.dstVni.vlan)+": all of them receive the flooded request.",true);
        if (c.unknown) return ck(macTable(c.dstVni),"No entry here either, so the frame is flooded to every subinterface of "+srlMacvrf(c.dstVni.vlan)+".");
        // A segment leaf that did not learn the host installs it from the Type-2 route's ESI: type evpn, on the local ES.
        return c.bridged?ck(macTable(c.dstVni),c.dstEs&&c.outLeaf.id!==c.dstLearner?c.dst.mac+", type evpn, on "+sub(c.dst.port)+" (the local ES).":c.dst.mac+", type learnt, on "+sub(c.dst.port)+".",Boolean(c.dstEs)):
          ck(srlArp(c.dstVni.vlan),c.dst.ip+" on "+srlIrb(c.dstVni.vlan)+", a dynamic (local) entry.",true);
      case "deliver":
        if (c.gatewayArp) return ck(srlArp(c.srcVni.vlan),"The leaf learned "+c.src.name+" ("+c.src.ip+") from its ARP request.",true);
        if (c.suppressed) return ck(SRL_BGP+"2 summary","The MAC/IP route for "+c.dst.ip+": the source of the proxy-ARP reply.",true);
        if (c.dstEs) return ck("show lag "+c.dst.port+" lacp-state",c.dst.port+" has its member link on "+on+" collecting and distributing; "+srlEs(c.dstEs)+" shows the segment up on this leaf.",true);
        return ck(srlCounters(c.dst.port),"The output counters go up as packets leave toward "+c.dst.name+".");
      case "df": return ck(srlEs(c.dstEs)+" detail","ES "+c.dstEs.name+": Candidates "+c.esDf.list.map((l)=>l.vtep).join(", ")+", DF election modulo per EVI: for evi "+c.dstVni.vlan+" the DF is "+c.esDf.leaf.vtep+". "+SRL_BGP+"4 summary lists the Type-4 routes the election uses.");
      case "local-bias": return ck(SRL_BGP+"1 summary","Per-ES Ethernet A-D routes for ESI "+c.srcEs.esi+" from "+vteps(c.esMembers(c.srcEs))+": "+c.srcLeaf.vtep+" originates one, so BUM from that VTEP is never sent to "+srlPort(c.srcEs.port)+" (local bias).",true);
      case "peer-link": return ck("show interface "+srlPort((c.dstPair??c.srcPair)?.peerLink??"lag1"),"The lab pair’s link, carrying VLAN "+c.dstVni.vlan+" to "+on+": a lab design, not SR Linux (SR Linux dual-homes with an ethernet-segment).",true);
      default: return null;
    }
  }

  function srlExternal(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.vrf.name;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const subIf=c.ext?c.ext.port+"."+(c.ext.vlan??0):"";
    switch (s.id) {
      case "ingress": return c.inbound?ck("show network-instance "+vrf+" protocols bgp neighbor","The session to "+c.ext.peer+" is established in "+vrf+", and the router receives the fabric subnets."):
        ck("show interface "+c.host.port+".0",c.host.port+".0 is up, a bridged subinterface in "+srlMacvrf(c.host.vni.vlan)+" (vxlan1."+c.host.vni.vni+").");
      case "gateway": return ck("show interface "+srlIrb(c.host.vni.vlan),srlIrb(c.host.vni.vlan)+" is up with "+c.host.vni.gateway+" (anycast-gw true), the same on every leaf.");
      case "lookup":
        if (c.inbound) return c.local?ck(srlArp(c.host.vni.vlan),"A local entry for "+c.host.ip+".",true):
          ck(srlRoute(vrf,c.host.ip+"/32"),c.host.ip+"/32, owner bgp-evpn, a VXLAN tunnel to "+c.compute.vtep+" with VNI "+c.vrf.l3vni+": the Type-5 host route.",true);
        if (!c.route) return ck("show network-instance "+vrf+" route-table ipv4-unicast summary","No route covers "+c.externalIp+".");
        return ck(srlRoute(vrf,c.route.text),c.local?"The route "+c.route.text+" via "+c.ext.peer+" on "+subIf+", owner bgp ("+c.ext.protocol+").":
          "The route "+c.route.text+", owner bgp-evpn, a VXLAN tunnel to "+c.border.vtep+" with VNI "+c.vrf.l3vni+". "+SRL_BGP+"5 summary shows the Type-5 route behind it.",!c.local);
      case "encap": return ck(srlTunnels,(c.inbound?c.compute:c.border).vtep+" is listed.");
      case "transit": return ck(srlUnderlay((c.inbound?c.compute:c.border).vtep),"The leaf’s system0.0 address, learned through the underlay.");
      case "decap": return ck(srlVxif(c.vrf.l3vni,"detail"),"Type routed, ingress vni "+c.vrf.l3vni+", in ip-vrf "+vrf+".");
      case "egress-lookup": return c.inbound?ck(srlArp(c.host.vni.vlan),"A local entry for "+c.host.ip+" on "+srlIrb(c.host.vni.vlan)+".",true):
        ck(srlRoute(vrf,c.route.text),"The border leaf’s own route "+c.route.text+" via "+c.ext.peer+" on "+subIf+".",true);
      case "deliver": return c.inbound?ck(srlCounters(c.host.port),"The output counters go up toward "+c.host.name+"."):
        ck("show arpnd arp-entries interface "+c.ext.port+" subinterface "+(c.ext.vlan??0),"The router "+c.ext.peer+" is resolved on "+subIf+".",true);
      case "stop": return ck("show network-instance "+vrf+" route-table ipv4-unicast summary","Check which prefixes the ip-vrf has.");
      default: return null;
    }
  }

  // ---- Edgecore Enterprise SONiC (Broadcom Enterprise SONiC, Management Framework CLI, sonic-cli). Words and commands from the
  // Supermicro Enterprise Advanced SONiC 4.5 guide, Dell's Enterprise SONiC guides and KB articles, and Celestica's SONiC CLI
  // reference (docs/design/specs/2026-12-06-edgecore-sonic-design.md); approx where the command is not shown verbatim there.
  // MCLAG is the lab's shared-VTEP pair: both peers configure the same source-ip on interface vxlan vtep1 (the anycast VTEP)
  // and each keeps its own primary-ip, the VIP/PIP split of the model. BUM goes by ingress replication only. ----
  const SONIC={
    irOnly:true, macText:(m)=>colon(m),
    groupNote:(vni)=>" The lab’s group "+vni.replication+" is not used: the cited Enterprise SONiC designs replicate BUM at the ingress VTEP, one copy per VTEP that sent a Type-3 (IMET) route.",
    pair:"MCLAG", member:"MCLAG peer", memberWord:"peer", orphanParen:" (an orphan port)", members:"MCLAG peers", pairOf:(n)=>"MCLAG pair "+n, peerLink:"MCLAG peer-link",
    peerLinkPort:(p)=>"MCLAG peer-link "+sonicPort(p), portChannel:"MCLAG port-channel", vtepWord:"anycast VTEP",
    vniMap:(vlan,vni)=>" (map vni "+vni+" vlan "+vlan+" on interface vxlan vtep1)", hashedTo:(pair,names)=>"MCLAG domain "+pair.domain+", "+names,
    gatewayMacSrc:"the global ip anycast-mac-address",
    unknownFlood:"Unknown unicast is flooded like BUM traffic, by ingress replication to the VNI’s remote VTEPs. ",
    macSync:"MCLAG synchronizes MAC tables between the peers over the MCLAG session",
    vtepPort:(ip)=>"VxLAN DIP: "+ip, pointsTo:(ip)=>"points to the VXLAN tunnel (VxLAN DIP: "+ip+")",
    survivingMember:"surviving MCLAG peer",
    dualNote:(dst,pair,pips,ingress)=>" "+dst+" is dual-attached to both peers of MCLAG pair "+pair.name+". Both advertise it with the anycast VTEP "+pair.vip+" as next hop: the source-ip of interface vxlan vtep1, configured the same on both peers (each peer’s primary-ip, "+pips+", is its own). So "+ingress+" sees one next hop and the underlay may deliver to either peer.",
    orphanNote:(dst,leaf,pair)=>" "+dst+" is on an orphan port of "+leaf+" (not an MCLAG interface). Its route still carries the pair’s anycast VTEP "+pair.vip+" as next hop, so the packet may land on either peer.",
    nextHopFact:(pair)=>pair.vip+" = anycast VTEP of MCLAG pair "+pair.name+" (the shared source-ip, not a primary-ip)",
    rmacNote:(leaf,rmac)=>" The twin shows the receiving peer’s own router MAC, here "+leaf+"’s "+rmac+". With primary-ip configured, show bgp l2vpn evpn vni lists Advertise-pip on the L3VNI; which router MAC each route type then carries depends on the release and is not modelled (≈).",
    srcPairEncap:(ingress,pair,own)=>ingress+" is an MCLAG peer, so the outer source is the pair’s anycast VTEP "+pair.vip+" (the source-ip of vtep1, the same on both peers), not its own primary-ip "+own+". Remote leaves see one VTEP for the pair, and return traffic to it can land on either peer. ",
    srcPairFact:(own)=>" (anycast VTEP, not primary-ip "+own+")",
    survivorTransit:(down,egress,pair)=>" "+down+" is down, so only "+egress+" still advertises the anycast VTEP "+pair.vip+" into the underlay, and every packet to it lands there. Remote leaves keep the same next hop: their EVPN routes still point to the anycast VTEP, now advertised by one peer.",
    ecmpTransit:(pair,names,egress)=>" Both peers of MCLAG pair "+pair.name+" advertise the anycast VTEP "+pair.vip+" into the underlay, so the spine has equal-cost paths to "+names+". The ECMP hash of the outer header picks one; the twin shows "+egress+".",
    vipReached:"Anycast VTEP reached via",
    decapOn:(pair)=>"on the anycast VTEP "+pair.vip+" (the source-ip of vtep1, on the loopback both peers share)",
    peerRmac:(rmac)=>", its MCLAG peer’s router MAC; the twin assumes the peer routes it (≈). ",
    peerRmacFact:" = MCLAG peer’s router MAC → route (≈)",
    arpSync:" MCLAG peers keep the same ARP entries (the twin assumes ARP is synchronized between the peers).",
    peerLinkTitle:(leaf)=>"Cross the MCLAG peer-link to "+leaf,
    peerLinkWhy:(from,pair)=>"The packet landed on "+from+" because the route’s next hop is the pair’s anycast VTEP "+pair.vip+", and the underlay may deliver it to either peer. ",
    peerLinkEnd:"This is normal for orphan hosts, which is why the MCLAG peer-link must carry every VNI’s VLAN, including the L3VNI’s.",
    memberLink:" (its link of the MCLAG port-channel)", upOnOne:" The MCLAG interface is up on this peer only: the port-channel keeps forwarding on the surviving links.",
    peerLinkLabel:(pair)=>"peer-link "+sonicPort(pair.peerLink??"")+" · VTEP "+pair.vip,
    orphan:"an orphan port", orphanOn:(leaf)=>"an orphan port on "+leaf,
    port:sonicPort, supOn:"ARP suppression is on (neigh-suppress on the VLAN)", supOff:"ARP suppression is off (no neigh-suppress on the VLAN)",
    cache:"ARP table (remote EVPN entry)", cacheTitle:"ARP table (remote EVPN entry)", supLabel:"neigh-suppress", supFact:"neigh-suppress",
    underlay:"underlay BGP (often unnumbered on the uplinks)",
    svi:(v)=>"Vlan"+v, sviIf:(v)=>"Vlan"+v+" SVI", sviNamed:(vni)=>vni.name+" SVI",
    // EVPN multihoming is not in the cited Enterprise SONiC designs: its presets are unavailable; a custom trace to a segment
    // host still walks, in neutral words marked ≈.
    esi:(es)=>"ESI "+es.esi, esiFact:(es)=>es.esi+" (lab value, ≈)",
    dfTimer:"≈ after the DF election timer",
    esConfig:(es)=>" The lab’s segment on "+sonicPort(es.port)+" is shown as generic EVPN multihoming (≈): the cited Enterprise SONiC designs dual-home hosts with MCLAG.",
  };

  const SONIC_EVPN="show bgp l2vpn evpn route";
  const SONIC_ES="(≈: EVPN multihoming is not shown for Enterprise SONiC here)";
  function sonicCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=sonicVrf(c.vrf.name);
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const macCmd=(ep)=>"show mac address-table address "+colon(ep.mac);
    const remoteVni=ck("show vxlan remote vni","Vlan"+c.srcVni.vlan+" (VNI "+c.srcVni.vni+") lists the remote VTEPs it replicates BUM to: each came from that VTEP’s Type-3 (IMET) route.");
    const vip=c.dstPair?.vip, pairLink=()=>sonicPort((c.dstPair??c.srcPair)?.peerLink??"the peer-link");
    const vteps=(list)=>list.map((l)=>l.vtep).join(", ");
    switch (s.id) {
      case "ingress":
        if (c.srcEs) return ck("show PortChannel summary",sonicPort(c.srcEs.port)+" is up with its member port on "+on+" "+SONIC_ES+".",true);
        if (c.src?.vpc) return ck("show mclag brief","Domain "+(c.srcPair?.domain??"")+": Session Status up, Peer Link "+pairLink()+", and MCLAG Interface "+sonicPort(c.src.port)+" up/up.");
        return ck("show vxlan vlanvnimap","Vlan"+c.srcVni.vlan+" is mapped to VNI "+c.srcVni.vni+" (map vni "+c.srcVni.vni+" vlan "+c.srcVni.vlan+" on vtep1).");
      case "gateway": return ck("show running-configuration interface Vlan "+c.srcVni.vlan,"interface Vlan"+c.srcVni.vlan+" has ip anycast-address "+c.srcVni.gateway+", the same on every leaf; the shared MAC is the global ip anycast-mac-address.",true);
      case "lookup":
        if (c.gatewayArp) return ck("show running-configuration interface Vlan "+c.srcVni.vlan,"The ARP target "+c.srcVni.gateway.split("/")[0]+" is the ip anycast-address of Vlan"+c.srcVni.vlan+", configured identically on every leaf.",true);
        if (c.suppressed) return ck("show ip arp vrf "+vrf,c.dst.ip+" → "+colon(c.dst.mac)+" on Vlan"+c.srcVni.vlan+", a remote entry (Type R) with egress VxLAN DIP: "+c.dstLeaf.vtep+". It came from a Type-2 MAC/IP route, and with neigh-suppress the leaf answers from it.");
        if (c.localHit) return ck("show ip arp vrf "+vrf,c.dst.ip+" is a local entry on Vlan"+c.srcVni.vlan+", so the leaf forwards the request to the port instead of replying.",true);
        if (c.unknown) return ck(macCmd(c.dst),"No entry. That is why the frame is flooded.");
        if (c.arpFlood) return remoteVni;
        if (c.glean) return ck("show ip route vrf "+vrf,"Only the "+Util.subnet(c.dstVni.gateway)+" subnet route (connected, Vlan"+c.dstVni.vlan+"). There is no /32 for "+c.dst.ip+" yet.");
        if (c.aliasing&&c.bridged) return ck("show vxlan remote mac",colon(c.dst.mac)+" resolves to "+c.esVteps.join(" and ")+" "+SONIC_ES+".",true);
        if (c.aliasing) return ck("show ip route vrf "+vrf,c.dst.ip+"/32 via "+c.esVteps.join(" and via ")+" "+SONIC_ES+".",true);
        if (c.peerHop&&c.local) return ck(macCmd(c.dst),"The interface is the MCLAG peer-link "+pairLink()+": the MAC was learned on the peer’s orphan port and synchronized.");
        if (vip&&c.bridged) return ck("show vxlan remote mac",colon(c.dst.mac)+" in Vlan"+c.srcVni.vlan+", RemoteVTEP "+vip+" (the pair’s anycast VTEP), VNI "+c.srcVni.vni+": from the Type-2 routes "+(c.dst.vpc?"both MCLAG peers advertise":"the peer with the orphan port advertises")+".");
        if (c.bridged) return c.local?ck(macCmd(c.dst),"A local entry: "+colon(c.dst.mac)+", DYNAMIC, on "+sonicPort(c.dst.port)+"."):
          ck(macCmd(c.dst),colon(c.dst.mac)+" on interface VxLAN DIP: "+c.dstLeaf.vtep+": the MAC came from a BGP EVPN Type-2 route (show vxlan remote mac lists it too).");
        return c.local?ck("show ip arp vrf "+vrf,c.dst.ip+" is a local entry on Vlan"+c.dstVni.vlan+"."):
          ck("show ip route vrf "+vrf,c.dst.ip+"/32 via "+c.dstLeaf.vtep+", learned from BGP EVPN: the Type-2 MAC/IP route with L3VNI "+c.vrf.l3vni+".");
      case "stop":
        if (c.evpnCut) return ck(SONIC_EVPN,(c.evpnMcast?"No EVPN route to or from "+c.evpnLeaf.name+": its BGP EVPN sessions are down. This VNI floods through a multicast group, which the twin does not model with this fault.":c.evpnSrc?"No Type-2 route for "+c.dst.ip+" on this leaf: its BGP EVPN sessions are down, so it has received none.":"No Type-2 route for "+c.dst.ip+": "+c.evpnLeaf.name+"’s BGP EVPN sessions are down, so it advertises none (and no Type-3 route: it is missing from the flood list)."));
        if (c.outcome==="unsupported") return ck("show vxlan vrfvnimap","The two hosts are in different VRFs, each with its own L3VNI.");
        if (c.leafDown) return ck("show vxlan tunnel","The failed leaf’s VTEP is gone (an MCLAG pair’s anycast VTEP stays while one peer is up); a host attached only to the failed leaf is unreachable.");
        if (c.glean) return ck(SONIC_EVPN,"No Type-2 MAC/IP route for "+c.dst.ip+" yet. When the host answers the glean ARP, its leaf learns it and advertises one (show ip arp vrf "+vrf+" on that leaf shows it first).");
        return ck("show vxlan tunnel","Check which remote VTEPs are listed, and the uplinks to the spines.");
      case "encap":
        if (c.flood) return remoteVni;
        if (c.aliasing) return ck(SONIC_EVPN,"Ethernet A-D routes for the segment from "+c.esVteps.join(" and ")+" "+SONIC_ES+".",true);
        if (c.srcPair) return ck("show vxlan interface","vtep1: source-ip "+c.srcPair.vip+" (the anycast VTEP, the outer source) and primary-ip "+c.nodes[s.at].tep+" (this peer’s own address).",true);
        return ck("show vxlan tunnel",c.bridged?c.dstLeaf.vtep+" is listed: the tunnel came from that VTEP’s EVPN routes.":
          c.dstLeaf.vtep+" is listed. The router MAC "+colon(c.dstLeaf.rmac)+" (the inner destination MAC for routed packets) comes from the Type-2 route’s Router MAC extended community: "+SONIC_EVPN+".");
      case "transit":
        if (vip) return ck("show ip route","The anycast VTEP "+vip+"/32 is advertised by every MCLAG peer that is up: two equal-cost next hops toward both peers, or one while a peer is down.");
        return ck("show ip route",c.dstLeaf.vtep+"/32, "+c.dstLeaf.name+"’s VTEP loopback, learned through the underlay BGP, often with ECMP paths. The spine uses only this table.");
      case "decap":
        if (vip&&!c.flood) return ck("show vxlan interface","vtep1 on "+on+": source-ip "+vip+" (the anycast VTEP) and primary-ip "+c.nodes[s.at].tep+": packets sent to the anycast VTEP are decapsulated here.",true);
        return c.bridged||c.arp?ck("show vxlan vlanvnimap","VNI "+c.dstVni.vni+" maps back to Vlan"+c.dstVni.vlan+" on this leaf."):
          ck("show vxlan vrfvnimap","VNI "+c.vrf.l3vni+" maps to "+vrf+": the L3VNI selects the VRF.");
      case "egress-lookup":
        if (c.arpFlood) return ck("show Vlan "+c.dstVni.vlan,"The ports in Vlan"+c.dstVni.vlan+": all of them receive the flooded request.",true);
        if (c.unknown) return ck(macCmd(c.dst),"No entry here either, so the frame is flooded to every port in Vlan"+c.dstVni.vlan+".");
        if (c.peerHop) return ck(macCmd(c.dst),"The interface is the MCLAG peer-link "+pairLink()+": "+c.dst.name+" is on an orphan port of "+c.outLeaf.name+", and MCLAG synchronized the MAC entry.");
        return c.bridged?ck(macCmd(c.dst),"A local entry: "+colon(c.dst.mac)+", Vlan"+c.dstVni.vlan+", on "+sonicPort(c.dst.port)+"."):
          ck("show ip arp vrf "+vrf,c.dst.ip+" is a local entry on Vlan"+c.dstVni.vlan+".");
      case "deliver":
        if (c.gatewayArp) return ck("show ip arp vrf "+vrf,"The leaf learned "+c.src.name+" ("+c.src.ip+") from its ARP request.");
        if (c.suppressed) return ck("show ip arp vrf "+vrf,"The remote (R) entry for "+c.dst.ip+": the source of the reply.");
        if (c.dst.vpc) return ck("show mclag brief","MCLAG Interface "+sonicPort(c.dst.port)+": up/up on both peers, or up on this peer only while the other is down.");
        if (c.dstEs) return ck("show PortChannel summary",sonicPort(c.dst.port)+" is up with its member port on "+on+" "+SONIC_ES+".",true);
        return ck("show interface counters","The output counters of "+sonicPort(c.dst.port)+" go up as packets leave toward "+c.dst.name+".");
      case "df": return ck(SONIC_EVPN,"Ethernet Segment (Type-4) routes from "+c.esDf.list.map((l)=>l.vtep).join(", ")+": the DF for VLAN "+c.dstVni.vlan+" is "+c.esDf.leaf.vtep+" "+SONIC_ES+".",true);
      case "local-bias": return ck(SONIC_EVPN,"Per-ES Ethernet A-D routes from "+vteps(c.esMembers(c.srcEs))+": "+c.srcLeaf.vtep+" originates one, so BUM from that VTEP is never sent to "+sonicPort(c.srcEs.port)+" (local bias) "+SONIC_ES+".",true);
      case "peer-link": return ck("show mclag brief","Peer Link "+pairLink()+" is up. "+sonicPort(c.dst.port)+" on "+on+" is not listed as an MCLAG interface: an orphan port, reached from the peer across the peer-link.");
      default: return null;
    }
  }

  function sonicExternal(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=sonicVrf(c.vrf.name);
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const sub=c.ext?sonicPort(c.ext.port)+(c.ext.vlan?"."+c.ext.vlan:""):"";
    switch (s.id) {
      case "ingress": return c.inbound?ck("show bgp ipv4 unicast vrf "+vrf+" summary","The session to "+c.ext.peer+" is Established in "+vrf+", and the router receives the fabric subnets.",true):
        ck("show vxlan vlanvnimap","Vlan"+c.host.vni.vlan+" is mapped to VNI "+c.host.vni.vni+".");
      case "gateway": return ck("show running-configuration interface Vlan "+c.host.vni.vlan,"interface Vlan"+c.host.vni.vlan+" has ip anycast-address "+c.host.vni.gateway+", the same on every leaf.",true);
      case "lookup":
        if (c.inbound) return c.local?ck("show ip arp vrf "+vrf,"A local entry for "+c.host.ip+"."):
          ck("show ip route vrf "+vrf,c.host.ip+"/32 via "+c.compute.vtep+", learned from BGP EVPN: the host’s Type-2 MAC/IP route with L3VNI "+c.vrf.l3vni+".");
        if (!c.route) return ck("show ip route vrf "+vrf,"No route covers "+c.externalIp+".");
        return ck("show ip route vrf "+vrf,c.local?"The route "+c.route.text+" via "+c.ext.peer+", learned over "+c.ext.protocol+".":
          "The route "+c.route.text+" via "+c.border.vtep+", learned from BGP EVPN. "+SONIC_EVPN+" shows the Type-5 route behind it.");
      case "encap": return ck("show vxlan tunnel",(c.inbound?c.compute:c.border).vtep+" is listed.");
      case "transit": return ck("show ip route",(c.inbound?c.compute:c.border).vtep+"/32, the VTEP loopback, learned through the underlay BGP.");
      case "decap": return ck("show vxlan vrfvnimap","VNI "+c.vrf.l3vni+" maps to "+vrf+".");
      case "egress-lookup": return c.inbound?ck("show ip arp vrf "+vrf,"A local entry for "+c.host.ip+" on Vlan"+c.host.vni.vlan+"."):
        ck("show ip route vrf "+vrf,"The border leaf’s own route "+c.route.text+" via "+c.ext.peer+" on "+sub+".");
      case "deliver": return c.inbound?ck("show interface counters","The output counters of "+sonicPort(c.host.port)+" go up toward "+c.host.name+"."):
        ck("show ip arp vrf "+vrf,"The router "+c.ext.peer+" is resolved on "+sub+".");
      case "stop": return ck("show ip route vrf "+vrf,"Check which prefixes the VRF has.");
      default: return null;
    }
  }

  return {util:Util,
    nxos:{id:"nxos",label:"Cisco NX-OS",terms:NX,check:nxCheck,externalCheck:nxExternal},
    eos:{id:"eos",label:"Arista EOS",terms:EOS,check:eosCheck,externalCheck:eosExternal},
    junos:{id:"junos",label:"Juniper Junos",terms:JUNOS,check:junosCheck,externalCheck:junosExternal},
    aoscx:{id:"aoscx",label:"HPE Aruba AOS-CX",terms:AOSCX,check:aoscxCheck,externalCheck:aoscxExternal},
    srl:{id:"srl",label:"Nokia SR Linux",terms:SRL,check:srlCheck,externalCheck:srlExternal},
    sonic:{id:"sonic",label:"Edgecore Enterprise SONiC",terms:SONIC,check:sonicCheck,externalCheck:sonicExternal}};
})();

if (typeof module!=="undefined") module.exports=EvpnDialects;
