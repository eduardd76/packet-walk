"use strict";
// VXLAN EVPN use cases: presets, verify commands, and the mapping-form schema.
// Generic helpers (find, label, applyValues, resolve) come from the core use-case kit.
const EvpnPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"leaf",label:"Leaf",type:"ref",of:"leaves"},{key:"ip",label:"IPv4 address",type:"text"},
      {key:"mac",label:"MAC (xxxx.xxxx.xxxx)",type:"text"},{key:"port",label:"Interface",type:"text"}],
    vnis:[{key:"name",label:"Name",type:"text"},{key:"vlan",label:"VLAN",type:"int"},{key:"vni",label:"L2VNI",type:"int"},
      {key:"gateway",label:"Anycast gateway / prefix",type:"text"},
      {key:"replication",label:"Replication (ingress, or a multicast group)",type:"text"},
      {key:"suppressArp",label:"ARP suppression",type:"bool",optional:true}],
    vrfs:[{key:"name",label:"Name",type:"text"},{key:"l3vni",label:"L3VNI",type:"int"},{key:"vlan",label:"L3VNI VLAN",type:"int"}],
    externals:[{key:"name",label:"Name",type:"text"},{key:"leaf",label:"Border leaf",type:"ref",of:"leaves"},{key:"port",label:"Interface",type:"text"},
      {key:"vlan",label:"Sub-interface VLAN",type:"int",optional:true},{key:"ip",label:"Interface IP / prefix",type:"text"},
      {key:"peer",label:"Peer router IP",type:"text"},{key:"protocol",label:"Routing protocol",type:"enum",options:["eBGP","iBGP","OSPF","Static"]},
      {key:"routes",label:"Prefixes learned from the peer (Type-5)",type:"list"}],
    leaves:[{key:"name",label:"Name",type:"text"},{key:"vtep",label:"VTEP address (NVE source)",type:"text"},{key:"rmac",label:"Router MAC",type:"text"}]
  };
  const typeLabels = {endpoints:"Endpoint",vnis:"L2VNI",vrfs:"VRF",leaves:"Leaf",externals:"Border connection"};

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
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&
    side(preset.flow.source,preset,cfg)&&side(preset.flow.destination,preset,cfg);
  // The config a use case needs: its endpoints → their VNIs → VRFs, any border connection it uses, plus every leaf.
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),vnis:new Set(),vrfs:new Set(),externals:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg))) {
      if (preset.flow.via) ids.externals.add(preset.flow.via);
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id), vni=ep&&find(cfg,"vnis",ep.vni);
        if (ep) ids.endpoints.add(ep.id);
        if (vni) { ids.vnis.add(vni.id); ids.vrfs.add(vni.vrf); }
      }
    }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.leaves.map(({id})=>({type:"leaves",id}))];
  }

  return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,outsideAddress,entitiesFor});
})();

if (typeof module!=="undefined") module.exports=EvpnPacks;
