"use strict";
// End-to-end walk (ACI → L3Out → SD-WAN → branch): the combined config and its validation.
// The sample is built from the ACI and SD-WAN samples plus a few patches (no third copy of either): an L3Out toward the
// DC edge on the ACI border leaf, an external EPG for the branch prefixes and two contracts; the SD-WAN Internet TLOCs
// move out of the ACI sample's address ranges. One hand-off maps one VRF to one VPN. expand() derives the rest.
const E2eConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Aci = typeof TwinConfig!=="undefined" ? TwinConfig : require("../aci/config.js");
  const Wan = typeof SdwanConfig!=="undefined" ? SdwanConfig : require("../sdwan/config.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const network=(cidr)=>{const p=parsePrefix(cidr);return ipString(p.network)+"/"+p.length;};
  const overlap=(a,b)=>{const p=parsePrefix(a), q=parsePrefix(b);return Boolean(p&&q)&&(inPrefix(p,q.network)||inPrefix(q,p.network));};

  function build() {
    const aci=structuredClone(Aci.demo), sdwan=structuredClone(Wan.demo);
    // The border leaf is wherever the sample's existing L3Out is: the new L3Out goes on the same leaf.
    const wan=aci.l3outs.find((o)=>o.id==="wan")??aci.l3outs[0];
    aci.l3outs.push({id:"sdwan",name:"L3Out-SDWAN",vrf:wan.vrf,leaf:wan.leaf,port:"Eth1/47",vlan:2047,ip:"198.19.254.1/30",peer:"198.19.254.2",
      protocol:"BGP",advertise:["web","api"]});
    // Classification: the VPN-10 branch prefixes, as the SD-WAN sample has them.
    aci.externalEpgs.push({id:"branches",name:"Branches",l3out:"sdwan",pcTag:16393,
      subnets:sdwan.lans.filter((l)=>l.vpn==="corp"&&l.edge!=="dc1").map((l)=>l.prefix)});
    aci.contracts.push({id:"branches-web",name:"Branches-to-Web",consumer:"branches",provider:"web",protocol:"TCP",ports:[443]},
      {id:"web-branches",name:"Web-to-Branches",consumer:"web",provider:"branches",protocol:"TCP",ports:[443]});
    // The SD-WAN sample's Internet TLOCs sit in ACI's documentation ranges (203.0.113.100 is inside BD-API,
    // 198.51.100.201/.203 inside BD-Web): move them to 198.18.0.0/24 here, so no address means two things.
    const moved={"dc1-inet":"198.18.0.100","br1-inet":"198.18.0.201","br3-inet":"198.18.0.203"};
    for (const t of sdwan.tlocs) if (moved[t.id]) t.ip=moved[t.id];
    return {version:1,name:"DC to branch",aci,sdwan,
      handoffs:[{id:"dc",name:"DC hand-off",l3out:"sdwan",edge:"dc1",vpn:"corp",interface:"Gi0/0/4"}]};
  }
  const demo=build();

  // The neighbor ID the hand-off becomes on the SD-WAN side.
  const neighborId=(h)=>"handoff-"+h.id;
  // The two configs as each pack sees them. ACI: the hand-off L3Out learns the VPN's prefixes on the other edges.
  // SD-WAN: the DC edge has a BGP neighbor on the hand-off sub-interface (addresses swapped, the L3Out's VLAN) that
  // advertises the BD subnets the L3Out advertises.
  function expand(cfg) {
    const aci=structuredClone(cfg.aci), sdwan=structuredClone(cfg.sdwan);
    for (const h of cfg.handoffs??[]) {
      const out=(aci.l3outs??[]).find((o)=>o.id===h.l3out);
      if (!out||typeof out.ip!=="string"||!parsePrefix(out.ip)) continue;
      const leaf=(aci.leaves??[]).find((l)=>l.id===out.leaf);
      const bds=(out.advertise??[]).map((id)=>(aci.bds??[]).find((b)=>b.id===id)).filter((b)=>b&&parsePrefix(b.gateway??""));
      sdwan.neighbors=[...(sdwan.neighbors??[]),{id:neighborId(h),name:(leaf?.name??out.leaf)+" · "+out.name,edge:h.edge,vpn:h.vpn,interface:h.interface,
        ...(out.vlan!==undefined?{vlan:out.vlan}:{}),ip:out.peer+"/"+parsePrefix(out.ip).length,peer:out.ip.split("/")[0],protocol:"BGP",
        routes:bds.map((b)=>network(b.gateway))}];
      out.routes=(sdwan.lans??[]).filter((l)=>l.vpn===h.vpn&&l.edge!==h.edge).map((l)=>l.prefix);
    }
    return {aci,sdwan};
  }

  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    check(cfg&&cfg.version===1&&cfg.aci&&typeof cfg.aci==="object"&&cfg.sdwan&&typeof cfg.sdwan==="object",
      "Use version 1 with an aci section (an ACI config) and an sdwan section (an SD-WAN config).");
    check(Array.isArray(cfg.handoffs)&&cfg.handoffs.length===1,"Use exactly one hand-off in handoffs: one VRF to one VPN.");
    const h=cfg.handoffs[0];
    check(h&&typeof h.id==="string"&&/^[a-zA-Z][\w-]{0,23}$/.test(h.id)&&text(h.interface),"The hand-off needs an ID and the DC edge's interface (for example Gi0/0/4).");
    const out=(cfg.aci.l3outs??[]).find((o)=>o.id===h.l3out);
    check(out,"The hand-off's l3out must be the ID of an ACI L3Out.");
    check(out.protocol==="BGP","The hand-off runs eBGP: set protocol BGP on "+(out.name??out.id)+" (OSPF on the hand-off is not modelled).");
    check(Array.isArray(out.advertise)&&out.advertise.length>0,(out.name??out.id)+" must advertise at least one BD (advertise), or the branches have nothing to reach.");
    check((cfg.sdwan.edges??[]).some((e)=>e.id===h.edge)&&(cfg.sdwan.vpns??[]).some((v)=>v.id===h.vpn),"The hand-off needs an existing SD-WAN edge and VPN.");
    const ex=expand(cfg);
    let aci, sdwan;
    try { aci=Aci.validate(ex.aci); } catch (e) { throw new Error("ACI: "+e.message); }
    try { sdwan=Wan.validate(ex.sdwan); } catch (e) { throw new Error("SD-WAN: "+e.message); }
    const l3out=aci.l3outs.get(h.l3out), neighbor=sdwan.neighbors.get(neighborId(h)), vrf=aci.vrfs.get(l3out.vrf), vpn=sdwan.vpns.get(h.vpn);
    check(![...aci.firewalls.values()].some((f)=>f.interfaces.some((i)=>i.l3out===l3out.id)),
      l3out.name+"'s peer is a firewall: a firewall between the L3Out and the DC edge is not modelled yet.");
    // One routing domain on each side: the VRF's routed BD subnets and the VPN's LANs must not overlap.
    const bdNets=ex.aci.bds.filter((b)=>b.vrf===vrf.id&&b.gateway).map((b)=>[b.name,network(b.gateway)]);
    for (const lan of ex.sdwan.lans.filter((l)=>l.vpn===vpn.id)) for (const [name,net] of bdNets)
      check(!overlap(lan.prefix,net),"SD-WAN LAN "+lan.id+" ("+lan.prefix+") overlaps "+name+" ("+net+") in VRF "+vrf.name+" ↔ VPN "+vpn.vpn+".");
    // The hand-off subnet is used by nothing else; no TLOC address sits inside a fabric subnet.
    const link=network(l3out.ip);
    const used=[...ex.aci.bds.filter((b)=>b.gateway).map((b)=>[b.name,b.gateway]),...ex.aci.l3outs.filter((o)=>o.id!==l3out.id).map((o)=>[o.name,o.ip]),
      ...ex.sdwan.lans.map((l)=>["LAN "+l.id,l.prefix]),...ex.aci.firewalls?.flatMap((f)=>f.interfaces.map((i)=>[f.name+" "+i.id,i.ip]))??[]];
    for (const [name,net] of used) check(!overlap(link,net),"The hand-off subnet "+link+" overlaps "+name+" ("+network(net)+").");
    // Every address the fabric owns or classifies: all BD subnets, firewall interfaces, L3Out links, external EPG subnets (not 0/0).
    const fabric=[...ex.aci.bds.filter((b)=>b.gateway).map((b)=>[b.name,b.gateway]),...ex.aci.l3outs.map((o)=>[o.name,o.ip]),
      ...(ex.aci.firewalls??[]).flatMap((f)=>f.interfaces.map((i)=>[f.name+" "+i.id,i.ip])),...(ex.aci.externalEpgs??[]).flatMap((e)=>e.subnets.filter((s)=>parsePrefix(s).length>0).map((s)=>["external EPG "+e.name,s]))];
    for (const t of ex.sdwan.tlocs) {
      check(!inPrefix(parsePrefix(link),ipNumber(t.ip)),"TLOC "+t.id+" ("+t.ip+") is inside the hand-off subnet "+link+".");
      for (const [name,net] of fabric) check(!inPrefix(parsePrefix(net),ipNumber(t.ip)),"TLOC "+t.id+" ("+t.ip+") is inside "+name+" ("+network(net)+"): give the WAN a different address.");
    }
    // Device and endpoint IDs are looked up in both configs: an endpoint ID names one host.
    const shared=ex.aci.endpoints.map(({id})=>id).filter((id)=>sdwan.endpoints.has(id));
    check(!shared.length,"Endpoint ID "+shared[0]+" is used in both aci and sdwan: endpoint IDs must differ.");
    return {aci,sdwan,expanded:ex,handoff:h,l3out,neighbor,vrf,vpn};
  }

  return {demo,expand,validate,neighborId};
})();

if (typeof module!=="undefined") module.exports=E2eConfig;
