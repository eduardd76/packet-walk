"use strict";
// VXLAN EVPN use cases: presets, verify commands, and the mapping-form schema.
// Generic helpers (find, label, applyValues, resolve) come from the core use-case kit.
const EvpnPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"leaf",label:"Leaf",type:"ref",of:"leaves"},{key:"ip",label:"IPv4 address",type:"text"},
      {key:"mac",label:"MAC (xxxx.xxxx.xxxx)",type:"text"},{key:"port",label:"Interface (Po10 for a vPC)",type:"text"},{key:"vpc",label:"Dual-attached (vPC)",type:"bool",optional:true}],
    vnis:[{key:"name",label:"Name",type:"text"},{key:"vlan",label:"VLAN",type:"int"},{key:"vni",label:"L2VNI",type:"int"},
      {key:"gateway",label:"Anycast gateway / prefix",type:"text"},
      {key:"replication",label:"Replication (ingress, or a multicast group)",type:"text"},
      {key:"suppressArp",label:"ARP suppression",type:"bool",optional:true}],
    vrfs:[{key:"name",label:"Name",type:"text"},{key:"l3vni",label:"L3VNI",type:"int"},{key:"vlan",label:"L3VNI VLAN",type:"int"}],
    externals:[{key:"name",label:"Name",type:"text"},{key:"leaf",label:"Border leaf",type:"ref",of:"leaves"},{key:"port",label:"Interface",type:"text"},
      {key:"vlan",label:"Sub-interface VLAN",type:"int",optional:true},{key:"ip",label:"Interface IP / prefix",type:"text"},
      {key:"peer",label:"Peer router IP",type:"text"},{key:"protocol",label:"Routing protocol",type:"enum",options:["eBGP","iBGP","OSPF","Static"]},
      {key:"routes",label:"Prefixes learned from the peer (Type-5)",type:"list"}],
    leaves:[{key:"name",label:"Name",type:"text"},{key:"vtep",label:"VTEP address (NVE source)",type:"text"},{key:"rmac",label:"Router MAC",type:"text"}],
    vpcPairs:[{key:"name",label:"Name",type:"text"},{key:"domain",label:"vPC domain",type:"int"},{key:"vip",label:"VIP (anycast VTEP, NVE secondary IP)",type:"text"},
      {key:"peerLink",label:"Peer-link",type:"text",optional:true}],
    ethernetSegments:[{key:"name",label:"Name",type:"text"},{key:"esi",label:"ESI (10 bytes, 00:00:00:00:00:00:00:00:01:01)",type:"text"},
      {key:"port",label:"Port-channel",type:"text"}]
  };
  const typeLabels = {endpoints:"Endpoint",vnis:"L2VNI",vrfs:"VRF",leaves:"Leaf",externals:"Border connection",vpcPairs:"vPC pair",ethernetSegments:"Ethernet segment"};

  const packs = [
    {id:"bridging",group:"Overlay forwarding",title:"Bridging across VTEPs (L2VNI)",
      summary:"Two hosts in one L2VNI on different leaves. The ingress leaf knows the remote MAC from a BGP EVPN Type-2 route, wraps the frame with the L2VNI, and the spines route only the outer header.",
      presets:[
        {id:"bridge",label:"Bridge Web-1 → Web-2",flow:{source:"web1",destination:"web2",protocol:"TCP",dstPort:443}},
        {id:"local-bridge",label:"Same leaf",flow:{source:"web1",destination:"web3",protocol:"TCP",dstPort:443}}],
      verify:["show nve peers  (both leaves: the other VTEP is Up, learn type CP)",
        "show mac address-table address {endpoints.web2.mac}  ({leaves.leaf1.name}: nve1({leaves.leaf2.vtep}))",
        "show l2route evpn mac all | include {endpoints.web2.mac}  ({leaves.leaf1.name}: Prod BGP, next hop {leaves.leaf2.vtep})",
        "show nve vni {vnis.v10.vni}  (either leaf: mode CP, type L2 [{vnis.v10.vlan}])"]},
    {id:"routing",group:"Overlay forwarding",title:"Routing with symmetric IRB (L3VNI)",
      summary:"Hosts in different VNIs of one VRF. The host first ARPs for the anycast gateway. The ingress leaf then routes into the L3VNI with the egress leaf’s router MAC, and the egress leaf routes again. The reply does the same in reverse.",
      presets:[
        {id:"gateway",label:"ARP for the gateway",flow:{source:"web1",destination:"app1",traffic:"arp"}},
        {id:"route",label:"Route Web-1 → App-1",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080}},
        {id:"return",label:"Return App-1 → Web-1",flow:{source:"app1",destination:"web1",protocol:"TCP",dstPort:51000,srcPort:8080}},
        {id:"alternate",label:"Alternate spine",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080,unavailableSpine:"spine1"}},
        {id:"local-route",label:"Routed on one leaf",flow:{source:"web1",destination:"app2",protocol:"TCP",dstPort:8080}}],
      verify:["show ip route vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf1.name}: /32 via {leaves.leaf2.vtep}, segid {vrfs.t1.l3vni}, encap VXLAN)",
        "show bgp l2vpn evpn {endpoints.app1.ip}  ({leaves.leaf1.name}: Type-2 MAC/IP route, Router MAC {leaves.leaf2.rmac})",
        "show nve peers  ({leaves.leaf1.name}: {leaves.leaf2.vtep} with Router-Mac {leaves.leaf2.rmac})",
        "show nve vni {vrfs.t1.l3vni}  (both leaves: type L3 [{vrfs.t1.name}])",
        "show running-config | include anycast-gateway-mac  (every leaf: {anycastGatewayMac})"]},
    {id:"arp",group:"BUM and ARP",title:"ARP suppression and flooding",
      summary:"How an ARP request for a host in the same subnet is handled: answered by the ingress leaf from its suppression cache, flooded by ingress replication on a cache miss, or flooded to a multicast group when suppression is off.",
      presets:[
        {id:"suppressed",label:"Suppression hit",flow:{source:"web1",destination:"web2",traffic:"arp"}},
        {id:"miss",label:"Suppression miss (flooded)",flow:{source:"web1",destination:"web2",traffic:"arp",learned:false}},
        {id:"flooded",label:"Suppression off (multicast)",flow:{source:"app2",destination:"app1",traffic:"arp"}}],
      verify:["show ip arp suppression-cache detail  ({leaves.leaf1.name}: remote entries built from Type-2 MAC/IP routes)",
        "show l2route evpn mac-ip all  ({leaves.leaf1.name}: the MAC/IP bindings behind the cache)",
        "show nve vni ingress-replication  (either leaf: the flood list for VNI {vnis.v10.vni}, source BGP-IMET)",
        "show bgp l2vpn evpn route-type 3  (either leaf: one Type-3 route per VTEP for ingress-replication VNIs such as {vnis.v10.vni}; none for multicast VNIs)",
        "show ip mroute {vnis.v20.replication}  (spine: the leaves that joined the group)"]},
    {id:"silent",group:"BUM and ARP",title:"Silent hosts",
      summary:"Traffic to a host no leaf has learned yet. Bridged traffic is flooded as unknown unicast and still arrives; routed traffic triggers a glean ARP and the first packet is dropped.",
      presets:[
        {id:"unknown",label:"Bridged: unknown unicast",flow:{source:"web1",destination:"web2",protocol:"TCP",dstPort:443,learned:false}},
        {id:"first",label:"Routed: first packet dropped",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080,learned:false}},
        {id:"after",label:"Routed: after it is learned",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080}}],
      verify:["show ip route vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf1.name}: only the subnet route until the host is learned)",
        "show bgp l2vpn evpn {endpoints.app1.ip}  ({leaves.leaf1.name}: no route, then the Type-2 route)",
        "show fabric forwarding ip local-host-db vrf {vrfs.t1.name}  ({leaves.leaf2.name}: the host appears once it answers)",
        "show mac address-table vlan {vnis.v10.vlan}  (both leaves: no entry for the silent MAC)"]},
    {id:"border",group:"North-south",title:"Border leaf and Type-5 routes",
      summary:"Traffic between a host and outside networks. The border leaf learns prefixes from the WAN router over eBGP and re-advertises them as Type-5 IP prefix routes; inbound, it reaches hosts through their Type-2 /32 routes.",
      presets:[
        {id:"partner",label:"To the partner /24",flow:{source:"web1",destination:"ext",via:"wan",route:1,protocol:"TCP",dstPort:443}},
        {id:"internet",label:"To the internet (0/0)",flow:{source:"web1",destination:"ext",via:"wan",route:0,protocol:"TCP",dstPort:443}},
        {id:"inbound",label:"Inbound to Web-1",flow:{source:"ext",destination:"web1",via:"wan",route:1,protocol:"TCP",dstPort:443}},
        {id:"on-border",label:"From a host on the border leaf",flow:{source:"app1",destination:"ext",via:"wan",route:0,protocol:"TCP",dstPort:443}}],
      verify:["show bgp vrf {vrfs.t1.name} ipv4 unicast summary  ({leaves.leaf2.name}: {externals.wan.peer} Established)",
        "show bgp l2vpn evpn route-type 5  ({leaves.leaf1.name}: the prefixes from {externals.wan.name}, next hop {leaves.leaf2.vtep}, Router MAC {leaves.leaf2.rmac})",
        "show ip route vrf {vrfs.t1.name} 0.0.0.0/0  ({leaves.leaf1.name}: via {leaves.leaf2.vtep}, segid {vrfs.t1.l3vni}, encap VXLAN)",
        "show ip route vrf {vrfs.t1.name} 0.0.0.0/0  ({leaves.leaf2.name}: via {externals.wan.peer}, the eBGP route)"]},
    {id:"vpc",group:"Multihoming",title:"vPC with anycast VTEP",
      summary:"Two leaves form a vPC pair that shares one VTEP address, the VIP. Remote leaves see one next hop for every host behind the pair; traffic to the VIP lands on either member, crosses the peer-link to reach an orphan host, and still arrives when one member is down.",
      presets:[
        {id:"vpc-dual",label:"To a dual-attached host",flow:{source:"web1",destination:"web4",protocol:"TCP",dstPort:443}},
        {id:"vpc-orphan",label:"To an orphan (peer-link)",flow:{source:"web1",destination:"web5",protocol:"TCP",dstPort:443}},
        {id:"vpc-down",label:"One member down",flow:{source:"web1",destination:"web4",protocol:"TCP",dstPort:443,unavailableSpine:"leaf3"}},
        {id:"vpc-from",label:"From the dual-attached host",flow:{source:"web4",destination:"web1",protocol:"TCP",dstPort:443}},
        {id:"vpc-route",label:"Routed to the vPC host",flow:{source:"app1",destination:"web4",protocol:"TCP",dstPort:8080}}],
      verify:["show vpc brief  ({leaves.leaf3.name}, {leaves.leaf4.name}: domain {vpcPairs.vpc34.domain}, peer adjacency formed, peer-link {vpcPairs.vpc34.peerLink} up)",
        "show interface nve1  ({leaves.leaf3.name}: primary {leaves.leaf3.vtep}, secondary {vpcPairs.vpc34.vip})",
        "show nve peers  ({leaves.leaf1.name}: {vpcPairs.vpc34.vip} for the pair, not {leaves.leaf3.vtep} or {leaves.leaf4.vtep})",
        "show bgp l2vpn evpn {endpoints.web4.ip}  ({leaves.leaf1.name}: two paths, one from each member, both with next hop {vpcPairs.vpc34.vip})",
        "show ip route vrf {vrfs.t1.name} {endpoints.web4.ip}  ({leaves.leaf2.name}: /32 via {vpcPairs.vpc34.vip}, segid {vrfs.t1.l3vni}, encap VXLAN)",
        "show port-channel summary  ({leaves.leaf3.name}: {endpoints.web4.port} up)",
        "show vpc orphan-ports  ({leaves.leaf4.name}: {endpoints.web5.port})"]},
    // es:true = needs a multihomed host (an endpoint on an Ethernet segment) in the active config.
    {id:"esi",group:"Multihoming",title:"ESI all-active multihoming",
      summary:"The standards-based alternative to vPC: a host on an Ethernet segment with a link to each of two leaves that keep their own VTEPs (no shared address, no peer-link). Remote leaves load-balance to both by aliasing, drop one at once by mass withdrawal, and BUM reaches the host once (DF election) and never loops back to it (local bias).",
      presets:[
        {id:"esi-alias",label:"ESI all-active (aliasing)",es:true,flow:{source:"web5",destination:"web6",protocol:"TCP",dstPort:443}},
        {id:"esi-down",label:"ES link down (mass withdrawal)",es:true,flow:{source:"web5",destination:"web6",protocol:"TCP",dstPort:443,unavailableSpine:"es-link:leaf1"}},
        {id:"esi-df",label:"Flooding toward the ES (DF)",es:true,flow:{source:"web5",destination:"web6",traffic:"arp",learned:false}},
        {id:"esi-bias",label:"Flooding from the ES host (local bias)",es:true,flow:{source:"web6",destination:"web2",traffic:"arp",learned:false}}],
      verify:["show nve ethernet-segment  ({leaves.leaf1.name}, {leaves.leaf2.name}: the segment on {ethernetSegments.es1.port} Up, DF List {leaves.leaf1.vtep} {leaves.leaf2.vtep})",
        "show bgp l2vpn evpn route-type 1  ({leaves.leaf4.name}: per-ES and per-EVI A-D routes for ESI {ethernetSegments.es1.esi} from {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show bgp l2vpn evpn route-type 4  (either ES leaf: one Ethernet Segment route per member, the DF candidates)",
        "show l2route evpn mac all  ({leaves.leaf4.name}: {endpoints.web6.mac} with next hops {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show nve peers  ({leaves.leaf4.name}: {leaves.leaf1.vtep} and {leaves.leaf2.vtep}, each its own VTEP)",
        "show running-config interface {ethernetSegments.es1.port}  (both ES leaves: ethernet-segment and system-mac, with evpn esi multihoming global; NX-OS derives the ESI from them)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const inFabric=(cfg,ip)=>cfg.vnis.some((v)=>{const p=Core.net.parsePrefix(v.gateway);return Core.net.inPrefix(p,Core.net.ipNumber(ip));});
  // An outside address for a preset: a host inside the external's route number `route`, chosen so that
  // longest-prefix match really selects that route on the active config (it follows a learner's mapped routes).
  function outsideAddress(cfg,via,route) {
    const ext=find(cfg,"externals",via), text=ext?.routes[route];
    if (!text) return null;
    const p=Core.net.parsePrefix(text);
    const candidates=p.length===0?["192.0.2.10","198.18.0.10","100.64.0.10"]:
      [50,10,1,100].filter((n)=>n<p.size-1).map((n)=>[24,16,8,0].map((shift)=>Math.floor((p.network+n)/2**shift)%256).join("."));
    const Lab=typeof EvpnLab!=="undefined"?EvpnLab:require("./model.js");
    return candidates.find((ip)=>!inFabric(cfg,ip)&&Lab.routeOut(cfg,ext.vrf,ip)[0]?.text===text)??null;
  }
  // No contracts in EVPN: a preset's ports are fixed. Defaults fill whatever the preset leaves out.
  function resolveFlow(preset,cfg) {
    const {via,route,...flow}=preset.flow;
    if (via!==undefined) flow.externalIp=outsideAddress(cfg,via,route);
    return {protocol:"TCP",dstPort:443,traffic:"unicast",...flow};
  }
  const side=(id,preset,cfg)=>id==="ext"?Boolean(outsideAddress(cfg,preset.flow.via,preset.flow.route)):Boolean(find(cfg,"endpoints",id));
  const onSegment=(preset,cfg)=>[preset.flow.source,preset.flow.destination].some((id)=>{
    const es=find(cfg,"endpoints",id)?.es;
    return Boolean(es&&find(cfg,"ethernetSegments",es));
  });
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&
    side(preset.flow.source,preset,cfg)&&side(preset.flow.destination,preset,cfg)&&(!preset.es||onSegment(preset,cfg));
  // The config a use case needs: its endpoints → their VNIs → VRFs, any border connection it uses, plus every leaf.
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),vnis:new Set(),vrfs:new Set(),externals:new Set(),vpcPairs:new Set(),ethernetSegments:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg))) {
      if (preset.flow.via) ids.externals.add(preset.flow.via);
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id), vni=ep&&find(cfg,"vnis",ep.vni);
        if (ep) ids.endpoints.add(ep.id);
        if (vni) { ids.vnis.add(vni.id); ids.vrfs.add(vni.vrf); }
        const pair=ep&&(cfg.vpcPairs??[]).find((p)=>p.leaves.includes(ep.leaf));
        if (pair) ids.vpcPairs.add(pair.id);
        if (ep?.es&&find(cfg,"ethernetSegments",ep.es)) ids.ethernetSegments.add(ep.es);
      }
    }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.leaves.map(({id})=>({type:"leaves",id}))];
  }

  // ---- Arista EOS: the same use cases and presets, with EOS words and verify commands ----
  const eosSchemaLabels={endpoints:{port:"Interface (Po10 for an MLAG port-channel)",vpc:"Dual-attached (MLAG)"},
    leaves:{vtep:"VTEP address (Loopback1; an MLAG peer’s own Loopback0)"},
    vpcPairs:{domain:"MLAG domain",vip:"Shared VTEP (Loopback1, the same on both peers)"}};
  const eos={
    bridging:{verify:["show vxlan vtep  (both leaves: the other VTEP is listed)",
      "show vxlan address-table vlan {vnis.v10.vlan}  ({leaves.leaf1.name}: {endpoints.web2.mac}, type EVPN, VTEP {leaves.leaf2.vtep})",
      "show bgp evpn route-type mac-ip {endpoints.web2.mac}  ({leaves.leaf1.name}: the Type-2 route, next hop {leaves.leaf2.vtep})",
      "show vxlan vni  (either leaf: VNI {vnis.v10.vni} on VLAN {vnis.v10.vlan}, interface Vxlan1)"]},
    routing:{verify:["show ip route vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf1.name}: B I /32 [200/0] via VTEP {leaves.leaf2.vtep}, VNI {vrfs.t1.l3vni}, router-mac {leaves.leaf2.rmac} in colon form)",
      "show bgp evpn route-type mac-ip {endpoints.app1.ip}  ({leaves.leaf1.name}: Type-2 MAC/IP route, Router MAC {leaves.leaf2.rmac})",
      "show vxlan vni  (both leaves: VNI {vrfs.t1.l3vni} mapped to VRF {vrfs.t1.name})",
      "show ip interface vlan {vnis.v20.vlan}  (every leaf: virtual address {vnis.v20.gateway})",
      "show running-config | include ip virtual-router mac-address  (every leaf: {anycastGatewayMac})"]},
    arp:{verify:["show arp vrf {vrfs.t1.name} {endpoints.web2.ip}  ({leaves.leaf1.name}: on Vlan{vnis.v10.vlan}, Vxlan1, learned from EVPN: the entry the leaf answers ARP from)",
      "show vxlan flood vtep vlan {vnis.v10.vlan}  (either leaf: the flood list for VNI {vnis.v10.vni}, from Type-3 routes)",
      "show bgp evpn route-type imet  (either leaf: one Type-3 route per VTEP for head-end replication VNIs such as {vnis.v10.vni})",
      "show ip mroute {vnis.v20.replication}  (spine: the leaves that joined the group)"]},
    silent:{verify:["show ip route vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf1.name}: only the subnet route until the host is learned)",
      "show bgp evpn route-type mac-ip {endpoints.app1.ip}  ({leaves.leaf1.name}: no route, then the Type-2 route)",
      "show arp vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf2.name}: the host appears once it answers)",
      "show mac address-table vlan {vnis.v10.vlan}  (both leaves: no entry for the silent MAC)"]},
    border:{verify:["show ip bgp summary vrf {vrfs.t1.name}  ({leaves.leaf2.name}: {externals.wan.peer} Estab)",
      "show bgp evpn route-type ip-prefix ipv4  ({leaves.leaf1.name}: the prefixes from {externals.wan.name}, next hop {leaves.leaf2.vtep}, Router MAC {leaves.leaf2.rmac})",
      "show ip route vrf {vrfs.t1.name} 0.0.0.0/0  ({leaves.leaf1.name}: B I via VTEP {leaves.leaf2.vtep}, VNI {vrfs.t1.l3vni})",
      "show ip route vrf {vrfs.t1.name} 0.0.0.0/0  ({leaves.leaf2.name}: via {externals.wan.peer}, the eBGP route)"]},
    vpc:{title:"MLAG with a shared VTEP",
      summary:"Two leaves form an MLAG pair that shares one VTEP address on Loopback1. Remote leaves see one next hop for every host behind the pair; traffic to the shared VTEP lands on either peer, crosses the peer-link to reach a single-attached host, and still arrives when one peer is down.",
      labels:{"vpc-orphan":"To a single-attached host (peer-link)","vpc-down":"One peer down","vpc-route":"Routed to the MLAG host"},
      verify:["show mlag  ({leaves.leaf3.name}, {leaves.leaf4.name}: domain {vpcPairs.vpc34.domain}, state active, peer-link {vpcPairs.vpc34.peerLink} up)",
        "show interfaces vxlan 1  ({leaves.leaf3.name}: source interface Loopback1, {vpcPairs.vpc34.vip}, the same on {leaves.leaf4.name})",
        "show vxlan vtep  ({leaves.leaf1.name}: {vpcPairs.vpc34.vip} for the pair, not {leaves.leaf3.vtep} or {leaves.leaf4.vtep})",
        "show bgp evpn route-type mac-ip {endpoints.web4.ip}  ({leaves.leaf1.name}: two paths, one from each peer, both with next hop {vpcPairs.vpc34.vip})",
        "show ip route vrf {vrfs.t1.name} {endpoints.web4.ip}  ({leaves.leaf2.name}: B I /32 via VTEP {vpcPairs.vpc34.vip}, VNI {vrfs.t1.l3vni})",
        "show mlag interfaces  ({leaves.leaf3.name}: {endpoints.web4.port} active-full)",
        "show mlag interfaces  ({leaves.leaf4.name}: {endpoints.web5.port} is not listed: a single-attached port)"]},
    esi:{title:"EVPN all-active multihoming (ESI)",
      summary:"The standards-based alternative to MLAG: a host on an Ethernet segment with a link to each of two leaves that keep their own VTEPs (no shared address, no peer-link). Remote leaves load-balance to both by aliasing, drop one at once by mass withdrawal, and BUM reaches the host once (DF election) and never loops back to it (local bias).",
      verify:["show running-config interfaces {ethernetSegments.es1.port}  ({leaves.leaf1.name}, {leaves.leaf2.name}: evpn ethernet-segment: identifier, route-target import and lacp system-id, the same on both)",
        "show bgp evpn route-type auto-discovery  ({leaves.leaf4.name}: per-ES and per-EVI A-D routes for the segment from {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show bgp evpn route-type ethernet-segment  (either ES leaf: one Type-4 route per member, the DF candidates)",
        "show bgp evpn instance vlan {vnis.v10.vlan}  (either ES leaf: DF election modulus, the designated forwarder for VLAN {vnis.v10.vlan})",
        "show vxlan address-table vlan {vnis.v10.vlan}  ({leaves.leaf4.name}: {endpoints.web6.mac} behind {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show interfaces {ethernetSegments.es1.port}  ({leaves.leaf1.name}, {leaves.leaf2.name}: up, one member link each)"]},
  };
  // ---- Juniper Junos: the same use cases, Junos words and verify commands. Junos EVPN-VXLAN fabrics dual-home hosts
  // with ESI-LAG, not with two leaves sharing one VTEP, so the vPC/MLAG use case is unavailable (Call 1). ----
  const JUNOS_REASON="Junos EVPN-VXLAN fabrics do not share one VTEP between two leaves (vPC/MLAG style); they dual-home hosts with EVPN multihoming (ESI-LAG), which Juniper recommends over MC-LAG. See the ESI card.";
  const junosSchemaLabels={endpoints:{port:"Interface (Eth1/5 or Po20; shown as xe-0/0/5, ae20)",vpc:"Dual-attached to the lab’s shared-VTEP pair (not used on Junos)"},
    vnis:{gateway:"Anycast IRB address / prefix (irb.<VLAN>)"},
    leaves:{vtep:"VTEP address (lo0.0)"},
    externals:{port:"Interface (Eth1/49 is shown as xe-0/0/49)",vlan:"Logical unit / VLAN ID",protocol:"Routing protocol"},
    vpcPairs:{domain:"Pair domain",vip:"Shared VTEP address (not used on Junos)",peerLink:"Pair link"},
    ethernetSegments:{esi:"ESI (10 bytes, 00:00:00:00:00:00:00:00:01:01)",port:"Aggregated Ethernet (Po20 is shown as ae20)"}};
  const junos={
    bridging:{verify:["show ethernet-switching vxlan-tunnel-end-point remote  (both leaves: the other VTEP is listed, with VNID {vnis.v10.vni})",
      "show ethernet-switching table vlan-id {vnis.v10.vlan}  ({leaves.leaf1.name}: {endpoints.web2.mac} on a vtep.327xx interface, flags DR)",
      "show evpn database mac-address {endpoints.web2.mac}  ({leaves.leaf1.name}: source {leaves.leaf2.vtep}, the Type-2 route)",
      "show route table bgp.evpn.0 evpn-mac-address {endpoints.web2.mac}  ({leaves.leaf1.name}: the Type-2 route, next hop {leaves.leaf2.vtep})"]},
    routing:{verify:["show route table {vrfs.t1.name}.inet.0 {endpoints.app1.ip}  ({leaves.leaf1.name}: /32, protocol EVPN, via {leaves.leaf2.vtep} on a vtep.327xx interface)",
      "show route table bgp.evpn.0 evpn-mac-address {endpoints.app1.mac} extensive  ({leaves.leaf1.name}: Type-2 MAC/IP route, Router MAC {leaves.leaf2.rmac})",
      "show evpn l3-context {vrfs.t1.name} extensive  (both leaves: encapsulation VXLAN, VNI {vrfs.t1.l3vni})",
      "show interfaces irb.{vnis.v20.vlan} terse  (every leaf: inet {vnis.v20.gateway})",
      "show configuration interfaces irb unit {vnis.v20.vlan}  (every leaf: the same address and mac {anycastGatewayMac})"]},
    arp:{verify:["show evpn arp-table  ({leaves.leaf1.name}: {endpoints.web2.ip} → {endpoints.web2.mac}, learned from the Type-2 MAC/IP route: the entry the leaf answers ARP from)",
      "show ethernet-switching vxlan-tunnel-end-point remote  (either leaf: every remote VTEP with VNID {vnis.v10.vni}: the flood list, from Type-3 routes)",
      "show route table bgp.evpn.0 match-prefix 3:*  (either leaf: one Type-3 route per VTEP for ingress-replication VNIs such as {vnis.v10.vni})",
      "show pim join extensive {vnis.v20.replication}  (spine: the leaves that joined the group)"]},
    silent:{verify:["show route table {vrfs.t1.name}.inet.0 {endpoints.app1.ip}  ({leaves.leaf1.name}: only the Direct subnet route until the host is learned)",
      "show route table bgp.evpn.0 evpn-mac-address {endpoints.app1.mac}  ({leaves.leaf1.name}: no route, then the Type-2 route)",
      "show evpn arp-table  ({leaves.leaf2.name}: the host appears once it answers)",
      "show ethernet-switching table vlan-id {vnis.v10.vlan}  (both leaves: no entry for the silent MAC)"]},
    border:{verify:["show bgp summary instance {vrfs.t1.name}  ({leaves.leaf2.name}: {externals.wan.peer} Establ)",
      "show route table bgp.evpn.0 match-prefix 5:*  ({leaves.leaf1.name}: the prefixes from {externals.wan.name}, next hop {leaves.leaf2.vtep}, Router MAC {leaves.leaf2.rmac})",
      "show route table {vrfs.t1.name}.inet.0 0.0.0.0/0 exact  ({leaves.leaf1.name}: protocol EVPN, via {leaves.leaf2.vtep}, VNI {vrfs.t1.l3vni})",
      "show route table {vrfs.t1.name}.inet.0 0.0.0.0/0 exact  ({leaves.leaf2.name}: via {externals.wan.peer} on {externals.wan.port}.{externals.wan.vlan}, the BGP route)"]},
    vpc:{title:"vPC / MLAG (not used on Junos)",
      summary:"Two leaves sharing one VTEP address with a link between them is a design of the other vendor modes. Junos EVPN-VXLAN fabrics dual-home hosts with EVPN multihoming (ESI-LAG): each leaf keeps its own lo0.0 VTEP, and an ESI on the ae interface ties the two links together. The pair and its hosts stay in the lab; the ESI card shows the Junos way.",
      labels:{"vpc-orphan":"To a single-homed host (pair link)","vpc-down":"One pair member down","vpc-route":"Routed to the dual-attached host"},
      verify:["show evpn instance extensive  (see the ESI card: ESI-LAG is how Junos dual-homes a host)"]},
    esi:{title:"EVPN multihoming (ESI-LAG)",
      summary:"How Junos dual-homes a host: an ae interface with the same ESI (all-active) and the same LACP system-id on two leaves that keep their own lo0.0 VTEPs (no shared address, no link between them). Remote leaves load-balance to both by aliasing, drop one at once by mass withdrawal, and BUM reaches the host once (DF election) and never loops back to it (local bias).",
      verify:["show configuration interfaces {ethernetSegments.es1.port}  ({leaves.leaf1.name}, {leaves.leaf2.name}: esi {ethernetSegments.es1.esi}; all-active; and the same lacp system-id)",
        "show evpn instance extensive  ({leaves.leaf1.name}, {leaves.leaf2.name}: the ESI with Designated forwarder and Backup forwarder)",
        "show route table bgp.evpn.0 match-prefix 1:*  ({leaves.leaf4.name}: per-ES and per-EVI A-D routes for the ESI from {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show route table bgp.evpn.0 match-prefix 4:*  (either ES leaf: one Type-4 route per member, the DF candidates)",
        "show evpn database mac-address {endpoints.web6.mac} extensive  ({leaves.leaf4.name}: source ESI {ethernetSegments.es1.esi}, VTEPs {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show lacp interfaces {ethernetSegments.es1.port}  ({leaves.leaf1.name}, {leaves.leaf2.name}: Collecting distributing, one member link each)"]},
  };
  const vpcPresets=new Set(packs.find((u)=>u.id==="vpc").presets.map((p)=>p.id));
  // ---- HPE Aruba AOS-CX: the same use cases, AOS-CX words and verify commands. The lab's pair is a VSX pair with a logical
  // VTEP (Call 1); its segment is EVPN multihoming, which AOS-CX runs on the 8325 and 10000 series (not on a VSX member). ----
  const aoscxSchemaLabels={endpoints:{port:"Interface (Eth1/5 or Po10; shown as 1/1/5, lag10)",vpc:"Dual-attached (VSX multi-chassis LAG)"},
    vnis:{gateway:"Active gateway / prefix (interface vlan)"},
    leaves:{vtep:"VTEP address (interface vxlan 1 source ip; a VSX member’s own loopback0)"},
    externals:{port:"Interface (Eth1/49 is shown as 1/1/49)"},
    vpcPairs:{domain:"Pair number (VSX has no domain ID)",vip:"Logical VTEP (the same source ip on both VSX members)",peerLink:"ISL (Po1 is shown as lag1)"},
    ethernetSegments:{esi:"ESI (10 bytes; shown as 0000.0000.0000.0000.0101)",port:"LAG (Po20 is shown as lag20)"}};
  const aoscx={
    bridging:{verify:["show interface vxlan vteps  (both leaves: the other VTEP is listed for VNI {vnis.v10.vni}, origin evpn)",
      "show mac-address-table address {endpoints.web2.mac}  ({leaves.leaf1.name}: on vxlan1, toward VTEP {leaves.leaf2.vtep})",
      "show evpn mac-ip  ({leaves.leaf1.name}: {endpoints.web2.mac} with next hop {leaves.leaf2.vtep}, from its Type-2 route)",
      "show interface vxlan vni  (either leaf: VNI {vnis.v10.vni} on VLAN {vnis.v10.vlan})"]},
    routing:{verify:["show ip route {endpoints.app1.ip} vrf {vrfs.t1.name}  ({leaves.leaf1.name}: /32 via {leaves.leaf2.vtep}, learned from BGP EVPN)",
      "show bgp l2vpn evpn  ({leaves.leaf1.name}: the Type-2 MAC/IP route for {endpoints.app1.ip}, Router MAC {leaves.leaf2.rmac})",
      "show interface vxlan vni  (both leaves: VNI {vrfs.t1.l3vni} mapped to VRF {vrfs.t1.name}, routing)",
      "show running-config interface vlan{vnis.v20.vlan}  (every leaf: active-gateway ip for {vnis.v20.gateway}, and active-gateway ip mac {anycastGatewayMac})",
      "show evpn evi  (every leaf: one EVI per VLAN, rd auto and route-target auto)"]},
    arp:{verify:["show evpn mac-ip  ({leaves.leaf1.name}: {endpoints.web2.ip} → {endpoints.web2.mac}, from the Type-2 MAC/IP route: the binding the leaf answers ARP from)",
      "show interface vxlan vteps  (either leaf: the head-end replication list for VNI {vnis.v10.vni}, from Type-3 routes)",
      "show bgp l2vpn evpn  (either leaf: one Type-3 route per VTEP and VNI)",
      "show ip mroute  (spine: group {vnis.v20.replication}, PIM-BIDIR, where replication-mode underlay-multicast is set)"]},
    silent:{verify:["show ip route {endpoints.app1.ip} vrf {vrfs.t1.name}  ({leaves.leaf1.name}: only the subnet route until the host is learned)",
      "show evpn mac-ip  ({leaves.leaf1.name}: no entry for {endpoints.app1.ip}, then the one from its Type-2 route)",
      "show arp vrf {vrfs.t1.name}  ({leaves.leaf2.name}: the host appears once it answers)",
      "show mac-address-table vlan {vnis.v10.vlan}  (both leaves: no entry for the silent MAC)"]},
    border:{verify:["show bgp vrf {vrfs.t1.name} ipv4 unicast summary  ({leaves.leaf2.name}: {externals.wan.peer} Established)",
      "show bgp l2vpn evpn  ({leaves.leaf1.name}: Type-5 routes for the prefixes from {externals.wan.name}, next hop {leaves.leaf2.vtep}, Router MAC {leaves.leaf2.rmac})",
      "show ip route 0.0.0.0/0 vrf {vrfs.t1.name}  ({leaves.leaf1.name}: via {leaves.leaf2.vtep}, learned from BGP EVPN)",
      "show ip route 0.0.0.0/0 vrf {vrfs.t1.name}  ({leaves.leaf2.name}: via {externals.wan.peer} on {externals.wan.port}.{externals.wan.vlan}, the eBGP route)"]},
    vpc:{title:"VSX with a logical VTEP",
      summary:"Two leaves form a VSX pair whose members source interface vxlan 1 from one shared address, the logical VTEP. Remote leaves see one next hop for every host behind the pair; traffic to the logical VTEP lands on either member, crosses the ISL to reach a single-attached host, and still arrives when one member is down.",
      labels:{"vpc-dual":"To a host on a multi-chassis LAG","vpc-orphan":"To a single-attached host (ISL)","vpc-down":"One VSX member down","vpc-from":"From the multi-chassis LAG host","vpc-route":"Routed to the VSX host"},
      verify:["show vsx status  ({leaves.leaf3.name}, {leaves.leaf4.name}: ISL {vpcPairs.vpc34.peerLink} in sync, both members up)",
        "show interface vxlan 1  ({leaves.leaf3.name}: source IP {vpcPairs.vpc34.vip}, the same on {leaves.leaf4.name})",
        "show interface vxlan vteps  ({leaves.leaf1.name}: {vpcPairs.vpc34.vip} for the pair, not {leaves.leaf3.vtep} or {leaves.leaf4.vtep})",
        "show bgp l2vpn evpn  ({leaves.leaf1.name}: the Type-2 routes for {endpoints.web4.mac} from both members, next hop {vpcPairs.vpc34.vip})",
        "show ip route {endpoints.web4.ip} vrf {vrfs.t1.name}  ({leaves.leaf2.name}: /32 via {vpcPairs.vpc34.vip})",
        "show lacp interfaces multi-chassis  ({leaves.leaf3.name}: {endpoints.web4.port} up on both members)",
        "show mac-address-table address {endpoints.web5.mac}  ({leaves.leaf3.name}: on the ISL {vpcPairs.vpc34.peerLink}; {endpoints.web5.name} is single-attached to {leaves.leaf4.name})"]},
    esi:{title:"EVPN multihoming (ESI)",
      summary:"Where AOS-CX dual-homes a host without VSX (8325 and 10000 series): a LAG with the same ESI on two leaves that keep their own VTEPs (no shared address, no ISL). Remote leaves load-balance to both by aliasing, drop one at once by mass withdrawal, and BUM reaches the host once (DF election) and never loops back to it (local bias).",
      verify:["show running-config interface {ethernetSegments.es1.port}  ({leaves.leaf1.name}, {leaves.leaf2.name}: no routing and evpn-ethernet-segment esi type-0 with the same ESI on both)",
        "show evpn ethernet-segment  (either ES leaf: the segment up, both member VTEPs, the designated forwarder)",
        "show bgp l2vpn evpn  ({leaves.leaf4.name}: per-ES and per-EVI A-D routes (Type-1) from {leaves.leaf1.vtep} and {leaves.leaf2.vtep}; on the ES leaves, one Type-4 route per member)",
        "show mac-address-table address {endpoints.web6.mac}  ({leaves.leaf4.name}: on vxlan1, resolved to {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show interface vxlan vteps  ({leaves.leaf4.name}: {leaves.leaf1.vtep} and {leaves.leaf2.vtep}, each its own VTEP)"]},
  };

  // ---- Nokia SR Linux: the same use cases, SR Linux words and verify commands. SR Linux has no MC-LAG and never shares one
  // VTEP between two leaves, so the vPC/MLAG use case is unavailable (Call 1), as on Junos. ----
  const SRL_REASON="SR Linux has no MC-LAG and never shares one VTEP between two leaves: it dual-homes a host with EVPN multihoming, an ethernet-segment on a LAG of both leaves (all-active). See the ESI card.";
  const srlSchemaLabels={endpoints:{port:"Interface (Eth1/5 or Po20; shown as ethernet-1/5, lag20)",vpc:"Dual-attached to the lab’s shared-VTEP pair (not used on SR Linux)"},
    vnis:{gateway:"Anycast gateway / prefix (irb0.<VLAN>, anycast-gw)"},
    leaves:{vtep:"VTEP address (system0.0)"},
    externals:{port:"Interface (Eth1/49 is shown as ethernet-1/49)",vlan:"Subinterface / VLAN ID"},
    vpcPairs:{domain:"Pair domain",vip:"Shared VTEP (not used on SR Linux)",peerLink:"Pair link"},
    ethernetSegments:{esi:"ESI (10 bytes, 00:00:00:00:00:00:00:00:01:01)",port:"LAG (Po20 is shown as lag20)"}};
  const BGP_EVPN="show network-instance default protocols bgp routes evpn route-type ";
  const srl={
    bridging:{verify:["show tunnel vxlan-tunnel all  (both leaves: the other leaf’s system0.0 address, {leaves.leaf2.vtep}, is listed)",
      "show network-instance mac-vrf-{vnis.v10.vlan} bridge-table mac-table all  ({leaves.leaf1.name}: {endpoints.web2.mac}, type evpn, vxlan-interface vxlan1.{vnis.v10.vni} vtep {leaves.leaf2.vtep})",
      BGP_EVPN+"2 summary  ({leaves.leaf1.name}: the Type-2 route for {endpoints.web2.mac}, next hop {leaves.leaf2.vtep})",
      "show tunnel-interface vxlan1 vxlan-interface vxlan1.{vnis.v10.vni} detail  (either leaf: type bridged, ingress vni {vnis.v10.vni}, in mac-vrf-{vnis.v10.vlan})"]},
    routing:{verify:["show network-instance {vrfs.t1.name} route-table ipv4-unicast prefix {endpoints.app1.ip}/32  ({leaves.leaf1.name}: bgp-evpn, a VXLAN tunnel to {leaves.leaf2.vtep}, VNI {vrfs.t1.l3vni})",
      BGP_EVPN+"5 detail  ({leaves.leaf1.name}: the Type-5 /32 for {endpoints.app1.ip}, Router MAC {leaves.leaf2.rmac})",
      "show tunnel-interface vxlan1 vxlan-interface vxlan1.{vrfs.t1.l3vni} detail  (both leaves: type routed, in ip-vrf {vrfs.t1.name})",
      "show interface irb0.{vnis.v20.vlan}  (every leaf: {vnis.v20.gateway}, anycast-gw)",
      "info from state interface irb0 subinterface {vnis.v20.vlan} anycast-gw  (every leaf: anycast-gw-mac {anycastGatewayMac})"]},
    arp:{title:"Proxy-ARP and flooding",
      summary:"How an ARP request for a host in the same subnet is handled: answered by the ingress leaf from its proxy-ARP table (built from EVPN MAC/IP routes), or flooded by ingress replication to the mac-vrf’s flooding list on a miss or when proxy-ARP is off. SR Linux has no underlay multicast for VXLAN BUM.",
      labels:{suppressed:"Proxy-ARP hit",miss:"Proxy-ARP miss (flooded)",flooded:"Proxy-ARP off (flooded)"},
      verify:[BGP_EVPN+"2 summary  ({leaves.leaf1.name}: the MAC/IP route for {endpoints.web2.ip} → {endpoints.web2.mac}, behind the mac-vrf’s proxy-ARP entry)",
      "show tunnel-interface vxlan1 vxlan-interface vxlan1.{vnis.v10.vni} bridge-table multicast-destinations destination *  (either leaf: the flooding list, from Type-3 routes)",
      BGP_EVPN+"3 summary  (either leaf: one Type-3 (IMET) route per VTEP and mac-vrf)",
      "show tunnel-interface vxlan1 vxlan-interface vxlan1.{vnis.v20.vni} bridge-table multicast-destinations destination *  (either leaf: VNI {vnis.v20.vni} floods by ingress replication too; the lab’s group {vnis.v20.replication} is not used)"]},
    silent:{verify:["show network-instance {vrfs.t1.name} route-table ipv4-unicast summary  ({leaves.leaf1.name}: only the irb0.{vnis.v20.vlan} subnet until the host is learned)",
      BGP_EVPN+"5 summary  ({leaves.leaf1.name}: no /32 for {endpoints.app1.ip}, then the Type-5 host route)",
      "show arpnd arp-entries interface irb0 subinterface {vnis.v20.vlan}  ({leaves.leaf2.name}: the host appears once it answers)",
      "show network-instance mac-vrf-{vnis.v10.vlan} bridge-table mac-table all  (both leaves: no entry for the silent MAC)"]},
    border:{summary:"Traffic between a host and outside networks. The border leaf learns prefixes from the WAN router over eBGP and re-advertises them as Type-5 IP prefix routes; inbound, it reaches hosts through their Type-5 /32 host routes.",
      verify:["show network-instance {vrfs.t1.name} protocols bgp neighbor  ({leaves.leaf2.name}: {externals.wan.peer} established)",
      BGP_EVPN+"5 summary  ({leaves.leaf1.name}: the prefixes from {externals.wan.name}, next hop {leaves.leaf2.vtep})",
      "show network-instance {vrfs.t1.name} route-table ipv4-unicast prefix 0.0.0.0/0  ({leaves.leaf1.name}: bgp-evpn, via {leaves.leaf2.vtep}, VNI {vrfs.t1.l3vni})",
      "show network-instance {vrfs.t1.name} route-table ipv4-unicast prefix 0.0.0.0/0  ({leaves.leaf2.name}: bgp, via {externals.wan.peer} on {externals.wan.port}.{externals.wan.vlan})"]},
    vpc:{title:"Shared-VTEP pair / MC-LAG (not used on SR Linux)",
      summary:"Two leaves sharing one VTEP address with a link between them is a design of the other vendor modes. SR Linux has no MC-LAG: it dual-homes hosts with EVPN multihoming, an ethernet-segment on a LAG of both leaves, and each leaf keeps its own system0.0 VTEP. The pair and its hosts stay in the lab; the ESI card shows the SR Linux way.",
      labels:{"vpc-orphan":"To a single-homed host (pair link)","vpc-down":"One pair member down","vpc-route":"Routed to the dual-attached host"},
      verify:["show system network-instance ethernet-segments  (see the ESI card: EVPN multihoming is how SR Linux dual-homes a host)"]},
    esi:{title:"EVPN multihoming (ethernet-segment)",
      summary:"How SR Linux dual-homes a host: an ethernet-segment with the same ESI (all-active) on a LAG of two leaves that keep their own system0.0 VTEPs (no shared address, no link between them). Remote leaves load-balance to both by aliasing, drop one at once by mass withdrawal, and BUM reaches the host once (DF election, per EVI) and never loops back to it (local bias).",
      verify:["show system network-instance ethernet-segments {ethernetSegments.es1.name} detail  ({leaves.leaf1.name}, {leaves.leaf2.name}: esi {ethernetSegments.es1.esi}, all-active, interface {ethernetSegments.es1.port}, Candidates and DF)",
        BGP_EVPN+"1 summary  ({leaves.leaf4.name}: per-ES and per-EVI A-D routes for the ESI from {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        BGP_EVPN+"4 summary  (either ES leaf: one Ethernet Segment route per member, the DF candidates)",
        "show tunnel-interface vxlan1 vxlan-interface vxlan1.{vnis.v10.vni} bridge-table unicast-destinations destination *  ({leaves.leaf4.name}: Ethernet Segment Destinations, the ESI → {leaves.leaf1.vtep} and {leaves.leaf2.vtep})",
        "show lag {ethernetSegments.es1.port} lacp-state  ({leaves.leaf1.name}, {leaves.leaf2.name}: one member link each, the same lacp system-id)"]},
  };
  // ---- Edgecore Enterprise SONiC: the same use cases, Enterprise SONiC words and sonic-cli verify commands. The lab's pair is an
  // MCLAG pair with an anycast VTEP (the source-ip both peers share); EVPN multihoming is not in the cited Enterprise SONiC
  // designs, so the ESI use case is unavailable in this mode, with the reason. VRF names in commands get SONiC's Vrf prefix. ----
  const SONIC_ES_REASON="The cited Enterprise SONiC designs dual-home hosts with MCLAG (see the MCLAG card); EVPN multihoming with an ESI is not modelled for Enterprise SONiC here.";
  const sonicSchemaLabels={endpoints:{port:"Interface (Eth1/5 or Po10; shown as Eth1/5, PortChannel10)",vpc:"Dual-attached (MCLAG interface)"},
    vnis:{gateway:"Anycast gateway / prefix (ip anycast-address on interface Vlan<n>)"},
    leaves:{vtep:"VTEP address (vtep1 source-ip; an MCLAG peer’s own primary-ip)"},
    externals:{port:"Interface (Eth1/49, standard naming)"},
    vpcPairs:{domain:"MCLAG domain ID",vip:"Anycast VTEP (the source-ip both MCLAG peers share)",peerLink:"MCLAG peer-link (Po1 is shown as PortChannel1)"},
    ethernetSegments:{esi:"ESI (10 bytes; not used on Enterprise SONiC here)",port:"Port-channel (not used on Enterprise SONiC here)"}};
  const sonic={
    bridging:{verify:["show vxlan tunnel  (both leaves: the other leaf’s VTEP, {leaves.leaf2.vtep}, is listed)",
      "show vxlan remote mac  ({leaves.leaf1.name}: {endpoints.web2.mac} in Vlan{vnis.v10.vlan}, RemoteVTEP {leaves.leaf2.vtep}, VNI {vnis.v10.vni})",
      "show mac address-table address {endpoints.web2.mac}  ({leaves.leaf1.name}: on interface VxLAN DIP: {leaves.leaf2.vtep})",
      "show vxlan vlanvnimap  (either leaf: Vlan{vnis.v10.vlan} mapped to VNI {vnis.v10.vni})"]},
    routing:{verify:["show ip route vrf {vrfs.t1.name}  ({leaves.leaf1.name}: {endpoints.app1.ip}/32 via {leaves.leaf2.vtep}, learned from BGP EVPN)",
      "show bgp l2vpn evpn route  ({leaves.leaf1.name}: the Type-2 MAC/IP route for {endpoints.app1.ip}, with L3VNI {vrfs.t1.l3vni} and Router MAC {leaves.leaf2.rmac})",
      "show vxlan vrfvnimap  (both leaves: {vrfs.t1.name} mapped to VNI {vrfs.t1.l3vni})",
      "show running-configuration interface Vlan {vnis.v20.vlan}  (every leaf: ip anycast-address {vnis.v20.gateway}; the global ip anycast-mac-address is {anycastGatewayMac})"]},
    arp:{title:"ARP suppression (neigh-suppress) and flooding",
      summary:"How an ARP request for a host in the same subnet is handled: answered by the ingress leaf from a remote neighbour entry built from an EVPN MAC/IP route (neigh-suppress on the VLAN), or flooded by ingress replication to the VNI’s remote VTEPs on a miss or when suppression is off.",
      verify:["show ip arp vrf {vrfs.t1.name}  ({leaves.leaf1.name}: {endpoints.web2.ip} → {endpoints.web2.mac}, Type R, egress VxLAN DIP: {leaves.leaf2.vtep}: the entry the leaf answers from)",
      "show vxlan remote vni  (either leaf: the remote VTEPs of each VLAN and VNI, the ingress-replication list from Type-3 routes)",
      "show bgp l2vpn evpn route  (either leaf: one Type-3 (IMET) route per VTEP and VNI)",
      "show running-configuration interface Vlan {vnis.v10.vlan}  (every leaf: neigh-suppress, the per-VLAN suppression knob)"]},
    silent:{verify:["show ip route vrf {vrfs.t1.name}  ({leaves.leaf1.name}: only the Vlan{vnis.v20.vlan} subnet until the host is learned)",
      "show bgp l2vpn evpn route  ({leaves.leaf1.name}: no MAC/IP route for {endpoints.app1.ip}, then the one from its Type-2 route)",
      "show ip arp vrf {vrfs.t1.name}  ({leaves.leaf2.name}: the host appears once it answers)",
      "show mac address-table  (both leaves: no entry for the silent MAC)"]},
    border:{verify:["show bgp ipv4 unicast vrf {vrfs.t1.name} summary  ({leaves.leaf2.name}: {externals.wan.peer} Established)",
      "show bgp l2vpn evpn route  ({leaves.leaf1.name}: Type-5 routes for the prefixes from {externals.wan.name}, next hop {leaves.leaf2.vtep}, Router MAC {leaves.leaf2.rmac})",
      "show ip route vrf {vrfs.t1.name}  ({leaves.leaf1.name}: 0.0.0.0/0 via {leaves.leaf2.vtep}, learned from BGP EVPN)",
      "show ip route vrf {vrfs.t1.name}  ({leaves.leaf2.name}: 0.0.0.0/0 via {externals.wan.peer} on {externals.wan.port}.{externals.wan.vlan}, the eBGP route)"]},
    vpc:{title:"MCLAG with an anycast VTEP",
      summary:"Two leaves form an MCLAG pair whose peers configure the same source-ip on interface vxlan vtep1, the anycast VTEP, and keep their own primary-ip. Remote leaves see one next hop for every host behind the pair; traffic to the anycast VTEP lands on either peer, crosses the MCLAG peer-link to reach an orphan host, and still arrives when one peer is down.",
      labels:{"vpc-dual":"To a host on an MCLAG interface","vpc-orphan":"To an orphan host (peer-link)","vpc-down":"One MCLAG peer down","vpc-from":"From the MCLAG host","vpc-route":"Routed to the MCLAG host"},
      verify:["show mclag brief  ({leaves.leaf3.name}, {leaves.leaf4.name}: domain {vpcPairs.vpc34.domain}, Session Status up, Peer Link {vpcPairs.vpc34.peerLink}, MCLAG Interface {endpoints.web4.port} up/up)",
        "show vxlan interface  ({leaves.leaf3.name}: source-ip {vpcPairs.vpc34.vip}, the same on {leaves.leaf4.name}; primary-ip {leaves.leaf3.vtep})",
        "show vxlan tunnel  ({leaves.leaf1.name}: {vpcPairs.vpc34.vip} for the pair, not {leaves.leaf3.vtep} or {leaves.leaf4.vtep})",
        "show vxlan remote mac  ({leaves.leaf1.name}: {endpoints.web4.mac}, RemoteVTEP {vpcPairs.vpc34.vip})",
        "show ip route vrf {vrfs.t1.name}  ({leaves.leaf2.name}: {endpoints.web4.ip}/32 via {vpcPairs.vpc34.vip})",
        "show mac address-table address {endpoints.web5.mac}  ({leaves.leaf3.name}: on the peer-link {vpcPairs.vpc34.peerLink}; {endpoints.web5.name} is on an orphan port of {leaves.leaf4.name})"]},
    esi:{title:"EVPN multihoming (not modelled on Enterprise SONiC)",
      summary:"The cited Enterprise SONiC designs dual-home a host with MCLAG and an anycast VTEP (see the MCLAG card). EVPN multihoming with an ESI is not modelled for Enterprise SONiC here, so these traces are unavailable in this mode; the segment stays in the lab for the other vendor modes.",
      verify:["show mclag brief  (see the MCLAG card: how the cited Enterprise SONiC designs dual-home a host)"]},
  };
  const esPresets=new Set(packs.find((u)=>u.id==="esi").presets.map((p)=>p.id));

  // Dialects without shared-VTEP pairs: their vPC presets are unavailable, with a reason.
  const noPairs={junos:{reason:JUNOS_REASON,typeLabel:"Shared-VTEP pair (not used on Junos)"},srl:{reason:SRL_REASON,typeLabel:"Shared-VTEP pair (not used on SR Linux)"}};
  // Dialects without EVPN multihoming in the twin: their ESI presets are unavailable, with a reason.
  const noEs={sonic:{reason:SONIC_ES_REASON,typeLabel:"Ethernet segment (not used on Enterprise SONiC)"}};

  const kit=(d)=>{
    if (d!=="eos"&&d!=="junos"&&d!=="aoscx"&&d!=="srl"&&d!=="sonic") return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,outsideAddress,entitiesFor});
    const [labels,over]=d==="eos"?[eosSchemaLabels,eos]:d==="aoscx"?[aoscxSchemaLabels,aoscx]:d==="srl"?[srlSchemaLabels,srl]:d==="sonic"?[sonicSchemaLabels,sonic]:[junosSchemaLabels,junos];
    const dSchema=Object.fromEntries(Object.entries(schema).map(([type,fields])=>[type,fields.map((f)=>({...f,label:labels[type]?.[f.key]??f.label}))]));
    const dPacks=packs.map((u)=>{
      const o=over[u.id]??{};
      return {...u,title:o.title??u.title,summary:o.summary??u.summary,verify:o.verify??u.verify,
        presets:u.presets.map((p)=>({...p,label:o.labels?.[p.id]??p.label}))};
    });
    // Verify lines name ports the vendor's way (EOS: Eth1/5 → Ethernet5; Junos: xe-0/0/5, ae20; AOS-CX: 1/1/5, lag10; SR Linux: ethernet-1/5, lag20; MACs in colon form but on EOS), like the walk itself.
    const Dialects=typeof EvpnDialects!=="undefined"?EvpnDialects:require("./dialects.js");
    const np=noPairs[d], ne=noEs[d];
    const dAvailable=np?(preset,cfg)=>!vpcPresets.has(preset.id)&&available(preset,cfg):
      ne?(preset,cfg)=>!esPresets.has(preset.id)&&available(preset,cfg):available;
    const base=Core.useCaseKit({schema:dSchema,typeLabels:{...typeLabels,vpcPairs:np?np.typeLabel:d==="aoscx"?"VSX pair":d==="sonic"?"MCLAG pair":"MLAG pair",...(ne?{ethernetSegments:ne.typeLabel}:{})},packs:dPacks,
      available:dAvailable,resolveFlow,outsideAddress,entitiesFor,
      ...(np?{unavailableReason:(preset)=>vpcPresets.has(preset.id)?np.reason:undefined}:
        ne?{unavailableReason:(preset)=>esPresets.has(preset.id)?ne.reason:undefined}:{})});
    const portOf={junos:Dialects.util.junosPort,aoscx:Dialects.util.cxPort,srl:Dialects.util.srlPort,sonic:Dialects.util.sonicPort}[d]??Dialects.util.eosPort, colonMacs=d!=="eos";
    const resolve=(template,cfg)=>base.resolve(template.replace(/\{(\w+\.\w+\.(?:port|peerLink))\}/g,(m)=>{
      const v=base.resolve(m,cfg); return v===m?m:portOf(v);
    }).replace(/\{((?:\w+\.\w+\.(?:mac|rmac))|anycastGatewayMac)\}/g,(m)=>{
      if (!colonMacs) return m;
      const v=base.resolve(m,cfg); return v===m?m:Dialects.util.colon(v);
    }).replace(/\{(vrfs\.\w+\.name)\}/g,(m)=>{
      // Enterprise SONiC VRF names start with Vrf: TENANT1 is VrfTENANT1 in a command.
      if (d!=="sonic") return m;
      const v=base.resolve(m,cfg); return v===m?m:Dialects.util.sonicVrf(v);
    }),cfg);
    return {...base,resolve};
  };
  const kits={nxos:kit("nxos"),eos:kit("eos"),junos:kit("junos"),aoscx:kit("aoscx"),srl:kit("srl"),sonic:kit("sonic")};
  return {...kits.nxos,forDialect:(d)=>kits[d]??kits.nxos};
})();

if (typeof module!=="undefined") module.exports=EvpnPacks;
