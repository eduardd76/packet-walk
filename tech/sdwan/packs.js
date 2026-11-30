"use strict";
// Cisco SD-WAN use cases: presets, verify commands, and the mapping-form schema.
// Generic helpers (find, label, applyValues, resolve) come from the core use-case kit.
const SdwanPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    lans:[{key:"prefix",label:"Service-side prefix",type:"text"},{key:"interface",label:"LAN interface",type:"text"}],
    vpns:[{key:"name",label:"Name",type:"text"},{key:"vpn",label:"VPN number",type:"int"}],
    edges:[{key:"name",label:"Name",type:"text"},{key:"systemIp",label:"System IP",type:"text"},{key:"siteId",label:"Site ID",type:"int"}],
    tlocs:[{key:"ip",label:"WAN interface address",type:"text"},{key:"interface",label:"WAN interface",type:"text"},
      {key:"preference",label:"TLOC preference",type:"int",optional:true}]
  };
  const typeLabels = {endpoints:"Host",lans:"Service LAN",vpns:"VPN",edges:"WAN Edge",tlocs:"TLOC"};

  const packs = [
    {id:"site",group:"Overlay forwarding",title:"Site to site (one VPN)",
      summary:"A host at a branch talks to a server in the DC, in the same service VPN. The branch edge finds an OMP route whose next hops are the DC edge's TLOCs, picks a tunnel, encrypts with IPsec, and the DC edge reads the VPN label to deliver it.",
      presets:[
        {id:"s2s",label:"PC-1 → App-1",flow:{source:"pc1",destination:"app1",protocol:"TCP",dstPort:443}},
        {id:"return",label:"Return App-1 → PC-1",flow:{source:"app1",destination:"pc1",protocol:"TCP",dstPort:51000,srcPort:443}},
        {id:"local",label:"Same site",flow:{source:"pc1",destination:"pc2",protocol:"TCP",dstPort:443}}],
      verify:["show sdwan omp routes vpn {vpns.corp.vpn} {lans.dc-corp.prefix}  ({edges.br1.name}: one path per TLOC of {edges.dc1.systemIp}; the mpls path C,I,R, the biz-internet path R only; LABEL column = the VPN label)",
        "show sdwan bfd sessions  ({edges.br1.name}: system IP {edges.dc1.systemIp}, colors mpls and biz-internet, state up)",
        "show sdwan omp tlocs  ({edges.br1.name}: {edges.dc1.systemIp} mpls with preference {tlocs.dc1-mpls.preference})",
        "show ip route vrf {vpns.corp.vpn} {endpoints.app1.ip}  ({edges.br1.name}: Known via \"omp\", distance 251, next hop {edges.dc1.systemIp}, the DC edge's system IP)",
        "show sdwan control connections  (every edge: vSmart up; the controller carries routes, never data)"]},
    {id:"segmentation",group:"Overlay forwarding",title:"VPN segmentation",
      summary:"Service VPNs are separate routing tables end to end. A POS terminal in VPN 20 reaches the payment server in VPN 20, but has no route to a corporate server in VPN 10.",
      presets:[
        {id:"cross",label:"POS-1 → App-1 (VPN 20 → 10)",flow:{source:"pos1",destination:"app1",protocol:"TCP",dstPort:443}},
        {id:"inside",label:"POS-1 → Pay-1 (VPN 20)",flow:{source:"pos1",destination:"pay1",protocol:"TCP",dstPort:443}}],
      verify:["show ip route vrf {vpns.pos.vpn} {endpoints.app1.ip}  ({edges.br1.name}: % Network not in table, or % Subnet not in table)",
        "show sdwan omp routes vpn {vpns.pos.vpn}  ({edges.br1.name}: only VPN {vpns.pos.vpn} prefixes, such as {lans.dc-pos.prefix})",
        "show vrf brief  ({edges.br1.name}: VRFs {vpns.corp.vpn} and {vpns.pos.vpn}, each with its own interfaces, plus Mgmt-intf (VPN 512) and an internal SD-WAN VRF 65528)"]},
    {id:"policy",group:"Policy",title:"Centralized data policy",
      summary:"vSmart pushes a data policy to the branch edges (apply-policy site-list, from-service). It runs on ingress, before the route lookup, and sequences are checked in order, first match wins: SSH to the DC servers is dropped and counted; everything else follows the default action (accept here; unset, it is drop).",
      presets:[
        {id:"ssh",label:"Deny SSH to the DC",flow:{source:"pc1",destination:"app1",protocol:"TCP",dstPort:22}},
        {id:"https",label:"HTTPS is accepted",flow:{source:"pc1",destination:"app1",protocol:"TCP",dstPort:443}}],
      verify:["show sdwan policy service-path vpn {vpns.corp.vpn} interface GigabitEthernet0/0/2 source-ip {endpoints.pc1.ip} dest-ip {endpoints.app1.ip} protocol 6 dest-port 22  ({edges.br1.name}: Next Hop: Blackhole)",
        "show sdwan policy from-vsmart  ({edges.br1.name}: the data policy for VPN {vpns.corp.vpn}, sequence 10 drop; vManage may prefix the policy name)",
        "show sdwan policy data-policy-filter  ({edges.br1.name}: counter ssh-drop, from the count action of sequence 10, goes up)",
        "show sdwan policy from-vsmart  ({edges.dc1.name}: no data policy: vSmart pushes it only to sites in the site-list)"]},
    {id:"transports",group:"Transports",title:"Transports and color restrict",
      summary:"Which tunnel a packet takes depends on the TLOCs at both ends. MPLS wins on TLOC preference; when it fails, traffic moves to biz-internet. The mpls color is restrict, so an MPLS-only branch cannot build a tunnel to an Internet-only branch.",
      presets:[
        {id:"mpls-down",label:"MPLS down",flow:{source:"pc1",destination:"app1",protocol:"TCP",dstPort:443,unavailableSpine:"mpls"}},
        {id:"inet-only",label:"Internet-only branch",flow:{source:"pc4",destination:"app1",protocol:"TCP",dstPort:443}},
        {id:"restrict",label:"MPLS-only → Internet-only",flow:{source:"pc3",destination:"pc4",protocol:"TCP",dstPort:443}}],
      verify:["show sdwan bfd sessions  ({edges.br2.name}: sessions on mpls only; none to {edges.br3.systemIp})",
        "show sdwan omp tlocs  ({edges.br2.name}: {edges.br3.systemIp} biz-internet is received but cannot be used from mpls restrict)",
        "show sdwan control local-properties  ({edges.br2.name}: COLOR mpls, RESTRICT column yes; the column set varies by release, e.g. RESTRICT/CONTROL/STUN yes/yes/no)",
        "show sdwan bfd sessions  ({edges.br1.name}: with MPLS down only the biz-internet sessions stay up)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  // The flow a preset runs. Ports are fixed: the data policy matches lans and ports, not contracts.
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&
    Boolean(find(cfg,"endpoints",preset.flow.source))&&Boolean(find(cfg,"endpoints",preset.flow.destination))&&
    (preset.flow.unavailableSpine===undefined||[...cfg.edges,...cfg.transports].some(({id})=>id===preset.flow.unavailableSpine));
  // The config a use case needs: its hosts → their lans → VPNs, plus every edge and TLOC.
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),lans:new Set(),vpns:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id), lan=ep&&find(cfg,"lans",ep.lan);
        if (ep) ids.endpoints.add(ep.id);
        if (lan) { ids.lans.add(lan.id); ids.vpns.add(lan.vpn); }
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),
      ...cfg.edges.map(({id})=>({type:"edges",id})),...cfg.tlocs.map(({id})=>({type:"tlocs",id}))];
  }

  return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
})();

if (typeof module!=="undefined") module.exports=SdwanPacks;
