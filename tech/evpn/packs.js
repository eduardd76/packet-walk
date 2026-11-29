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
    leaves:[{key:"name",label:"Name",type:"text"},{key:"vtep",label:"VTEP address (NVE source)",type:"text"},{key:"rmac",label:"Router MAC",type:"text"}]
  };
  const typeLabels = {endpoints:"Endpoint",vnis:"L2VNI",vrfs:"VRF",leaves:"Leaf"};

  const packs = [
    {id:"bridging",group:"Overlay forwarding",title:"Bridging across VTEPs (L2VNI)",
      summary:"Two hosts in one L2VNI on different leaves. The ingress leaf knows the remote MAC from a BGP EVPN Type-2 route, wraps the frame with the L2VNI, and the spines route only the outer header.",
      presets:[
        {id:"bridge",label:"Bridge Web-1 → Web-2",flow:{source:"web1",destination:"web2",protocol:"TCP",dstPort:443}},
        {id:"unknown",label:"Unknown unicast (flooded)",flow:{source:"web1",destination:"web2",protocol:"TCP",dstPort:443,learned:false}},
        {id:"local-bridge",label:"Same leaf",flow:{source:"web1",destination:"web3",protocol:"TCP",dstPort:443}}],
      verify:["show nve peers  (both leaves: the other VTEP is Up)",
        "show mac address-table address {endpoints.web2.mac}  ({leaves.leaf1.name}: nve1({leaves.leaf2.vtep}))",
        "show bgp l2vpn evpn {endpoints.web2.mac}  ({leaves.leaf1.name}: the Type-2 MAC route from {leaves.leaf2.vtep})",
        "show l2route evpn mac all  (either leaf: local and BGP-learned MACs)"]},
    {id:"routing",group:"Overlay forwarding",title:"Routing with symmetric IRB (L3VNI)",
      summary:"Hosts in different VNIs of one VRF. The ingress leaf routes into the L3VNI with the egress leaf’s router MAC; the egress leaf routes again into the destination VLAN.",
      presets:[
        {id:"route",label:"Route Web-1 → App-1",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080}},
        {id:"alternate",label:"Alternate spine",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080,unavailableSpine:"spine1"}},
        {id:"local-route",label:"Routed on one leaf",flow:{source:"web1",destination:"app2",protocol:"TCP",dstPort:8080}}],
      verify:["show ip route vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf1.name}: /32 via {leaves.leaf2.vtep}, segid {vrfs.t1.l3vni})",
        "show bgp l2vpn evpn {endpoints.app1.ip}  ({leaves.leaf1.name}: Type-2 MAC/IP route, Router MAC {leaves.leaf2.rmac})",
        "show nve vni {vrfs.t1.l3vni}  (both leaves: type L3 [{vrfs.t1.name}])",
        "show ip arp vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf2.name}: the local host)"]},
    {id:"arp",group:"BUM and ARP",title:"ARP, suppression, and flooding",
      summary:"How an ARP request is handled: answered by the ingress leaf from its suppression cache, flooded through a multicast group when suppression is off, or answered by the anycast gateway.",
      presets:[
        {id:"suppressed",label:"ARP suppressed",flow:{source:"web1",destination:"web2",traffic:"arp"}},
        {id:"flooded",label:"ARP flooded (multicast)",flow:{source:"app2",destination:"app1",traffic:"arp"}},
        {id:"gateway",label:"ARP for the gateway",flow:{source:"web1",destination:"app1",traffic:"arp"}}],
      verify:["show ip arp suppression-cache detail  ({leaves.leaf1.name}: remote entries from Type-2 routes; syntax varies by release)",
        "show nve vni  (either leaf: the multicast group or ingress replication per VNI)",
        "show bgp l2vpn evpn route-type 3  (either leaf: one Type-3 route per VTEP per VNI)",
        "show ip mroute {vnis.v20.replication}  (spine: the leaves that joined the group)"]},
    {id:"glean",group:"BUM and ARP",title:"Silent host (glean)",
      summary:"Routing to a host no leaf has learned yet. The ingress leaf has only the subnet route, so it ARPs for the host from the anycast gateway and drops the first packet. Once the host answers, its leaf advertises a Type-2 route.",
      presets:[
        {id:"first",label:"First packet (dropped)",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080,learned:false}},
        {id:"after",label:"After the host is learned",flow:{source:"web1",destination:"app1",protocol:"TCP",dstPort:8080}}],
      verify:["show ip route vrf {vrfs.t1.name} {endpoints.app1.ip}  ({leaves.leaf1.name}: only the subnet route until the host is learned)",
        "show bgp l2vpn evpn {endpoints.app1.ip}  ({leaves.leaf1.name}: no route, then the Type-2 route)",
        "show ip arp vrf {vrfs.t1.name}  ({leaves.leaf2.name}: the host appears after it answers)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  // No contracts in EVPN: a preset's ports are fixed. Defaults fill whatever the preset leaves out.
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&
    Boolean(find(cfg,"endpoints",preset.flow.source))&&Boolean(find(cfg,"endpoints",preset.flow.destination));
  // The config a use case needs: its endpoints → their VNIs → VRFs, plus every leaf.
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),vnis:new Set(),vrfs:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg))) {
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id), vni=ep&&find(cfg,"vnis",ep.vni);
        if (ep) ids.endpoints.add(ep.id);
        if (vni) { ids.vnis.add(vni.id); ids.vrfs.add(vni.vrf); }
      }
    }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.leaves.map(({id})=>({type:"leaves",id}))];
  }

  return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
})();

if (typeof module!=="undefined") module.exports=EvpnPacks;
