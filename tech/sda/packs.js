"use strict";
// Cisco SD-Access use cases: presets, verify commands, and the mapping-form schema.
// Generic helpers (find, label, applyValues, resolve) come from the core use-case kit.
const SdaPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  const schema = {
    endpoints:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"},{key:"mac",label:"MAC address",type:"text"},
      {key:"port",label:"Access port",type:"text"}],
    pools:[{key:"prefix",label:"Pool prefix",type:"text"},{key:"gateway",label:"Anycast gateway",type:"text"},{key:"vlan",label:"VLAN",type:"int"}],
    vns:[{key:"name",label:"Name (VRF)",type:"text"},{key:"instanceId",label:"L3 instance-id",type:"int"}],
    groups:[{key:"name",label:"Name",type:"text"},{key:"sgt",label:"SGT",type:"int"}],
    edges:[{key:"name",label:"Name",type:"text"},{key:"rloc",label:"RLOC (Loopback0)",type:"text"}],
    borders:[{key:"name",label:"Name",type:"text"},{key:"rloc",label:"RLOC (Loopback0)",type:"text"}]
  };
  const typeLabels = {endpoints:"Host",pools:"IP pool",vns:"Virtual network",groups:"Scalable group",edges:"Fabric edge",borders:"Border/CP"};
  const OUT="203.0.113.10";

  const packs = [
    {id:"known",group:"Fabric forwarding",title:"Known destination",
      summary:"An employee reaches a server on another edge. The ingress edge finds the server's /32 in its LISP map-cache, encapsulates in VXLAN-GPO with the employee's SGT in the header, and the IS-IS underlay carries it to the server's edge, which applies the SGACL and delivers.",
      presets:[
        {id:"https",label:"Emp-1 → Srv-1 HTTPS",flow:{source:"emp1",destination:"srv1",protocol:"TCP",dstPort:443}},
        {id:"return",label:"Return Srv-1 → Emp-1",flow:{source:"srv1",destination:"emp1",protocol:"TCP",dstPort:51000,srcPort:443}},
        {id:"int-down",label:"Int-1 down",flow:{source:"emp1",destination:"srv1",protocol:"TCP",dstPort:443,unavailableSpine:"int1"}}],
      verify:["show lisp instance-id {vns.campus.instanceId} ipv4 map-cache {endpoints.srv1.ip}/32  ({edges.edge1.name}: locator {edges.edge2.rloc}, state up)",
        "show access-session interface {endpoints.emp1.port} details  ({edges.edge1.name}: Authorized, SGT Value {groups.employees.sgt})",
        "show isis neighbors  ({edges.edge1.name}: Int-1 and Int-2 UP; with Int-1 down only Int-2)",
        "show ip route {edges.edge2.rloc}  ({edges.edge1.name}: IS-IS /32, equal cost via both intermediates)",
        "Catalyst Center: Provision > Fabric Sites shows the edge, border and control-plane roles of each device"]},
    {id:"first",group:"Fabric forwarding",title:"First packet (map-cache miss)",
      summary:"The ingress edge has no map-cache entry for the server yet. It sends a Map-Request to the control plane on Border/CP-1, which answers for the server's edge (proxy reply); the edge installs the entry, then encapsulates. Data never goes through the control plane.",
      presets:[
        {id:"miss",label:"Emp-1 → Srv-1, map-cache empty",flow:{source:"emp1",destination:"srv1",protocol:"TCP",dstPort:443,learned:false}}],
      verify:["show lisp instance-id {vns.campus.instanceId} ipv4 server {endpoints.srv1.ip}/32  ({borders.bcp1.name}: registered by {edges.edge2.rloc}, proxy-reply)",
        "show lisp instance-id {vns.campus.instanceId} ipv4 map-cache  ({edges.edge1.name}: before the first packet, 0.0.0.0/0 static-send-map-request, Encapsulating to proxy ETR {borders.bcp1.rloc}, plus a send-map-request entry per fabric pool prefix; after, {endpoints.srv1.ip}/32)",
        "show lisp session  ({edges.edge1.name}: the session to the Map-Server {borders.bcp1.rloc} is Up)"]},
    {id:"policy",group:"Group-based policy",title:"Group-based policy (SGACL)",
      summary:"ISE pushes the TrustSec matrix. The egress edge reads the source SGT from the VXLAN-GPO header and the destination SGT from its own binding, then applies the cell's SGACL: Employees → Servers allows HTTPS only, Contractors → Servers is denied, and Employees ↔ Employees has no cell, so the default permits it, even on one edge.",
      presets:[
        {id:"ssh",label:"Emp-1 → Srv-1 SSH (dropped at Edge-2)",flow:{source:"emp1",destination:"srv1",protocol:"TCP",dstPort:22}},
        {id:"contractor",label:"Con-1 → Srv-1 HTTPS (Deny_IP)",flow:{source:"con1",destination:"srv1",protocol:"TCP",dstPort:443}},
        {id:"local",label:"Emp-1 → Emp-2 (same edge)",flow:{source:"emp1",destination:"emp2",protocol:"TCP",dstPort:445}}],
      verify:["show cts role-based permissions from {groups.employees.sgt} to {groups.servers.sgt}  ({edges.edge2.name}: Allow_HTTPS, then the catch-all deny ip)",
        "show cts rbacl Allow_HTTPS  ({edges.edge2.name}: permit tcp dst eq 443)",
        "show cts role-based counters from {groups.contractors.sgt} to {groups.servers.sgt}  ({edges.edge2.name}: SW-Denied or HW-Denied goes up)",
        "show cts role-based sgt-map vrf {vns.campus.name} all  ({edges.edge2.name}: {endpoints.srv1.ip} → SGT {groups.servers.sgt})",
        "show running-config | include cts role-based enforcement  ({edges.edge1.name}: the global command and vlan-list {pools.users.vlan}: Emp-1 → Emp-2 is bridged in that VLAN)",
        "Catalyst Center: Policy > Group-Based Access Control (where the matrix is authored), synced to ISE: Work Centers > TrustSec > TrustSec Policy > Egress Policy > Matrix (the cells and their catch-all)"]},
    {id:"outside",group:"Leaving the fabric",title:"Leaving the fabric",
      summary:"Addresses no fabric host owns get a negative Map-Reply (forward-native); with use-petr the edge encapsulates to the border, which decapsulates into the VRF and hands off to the fusion device over VRF-lite. A prefix the internal border registered resolves like a host. A VN reaches only what the fusion advertises into it.",
      presets:[
        {id:"internet",label:"Emp-1 → "+OUT+" (negative reply)",flow:{source:"emp1",destination:"ext",externalIp:OUT,protocol:"TCP",dstPort:443,learned:false}},
        {id:"internal",label:"Emp-1 → 10.200.1.10 (internal prefix)",flow:{source:"emp1",destination:"ext",externalIp:"10.200.1.10",protocol:"TCP",dstPort:443}},
        {id:"iot",label:"Cam-1 → "+OUT+" (IoT: no route)",flow:{source:"cam1",destination:"ext",externalIp:OUT,protocol:"TCP",dstPort:443}},
        {id:"border-down",label:"Border/CP-1 unavailable",flow:{source:"emp1",destination:"ext",externalIp:OUT,protocol:"TCP",dstPort:443,unavailableSpine:"bcp1"}}],
      verify:["show lisp instance-id {vns.campus.instanceId} ipv4 map-cache  ({edges.edge1.name}: a negative entry such as 128.0.0.0/1, forward-native, Encapsulating to proxy ETR {borders.bcp1.rloc})",
        "show ip bgp vpnv4 vrf {vns.campus.name} 203.0.113.10  ({borders.bcp1.name}: 0.0.0.0/0 from Fusion-1)",
        "show ip bgp vpnv4 vrf {vns.iot.name} 203.0.113.10  ({borders.bcp1.name}: % Network not in table)",
        "show lisp instance-id {vns.campus.instanceId} ipv4 server  ({borders.bcp1.name}: 10.200.0.0/16 registered by the internal border)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  // The flow a preset runs. Ports are fixed: the demo matrix matches them, and the form does not edit ACEs.
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const known=(cfg,id)=>id==="ext"||Boolean(find(cfg,"endpoints",id));
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&known(cfg,preset.flow.source)&&known(cfg,preset.flow.destination)&&
    (preset.flow.unavailableSpine===undefined||[...cfg.intermediates,...cfg.borders].some(({id})=>id===preset.flow.unavailableSpine));
  // The config a use case needs: its hosts → their pools → VNs, their groups, plus every edge and the border.
  function entitiesFor(pack,cfg) {
    const ids={endpoints:new Set(),pools:new Set(),vns:new Set(),groups:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const ep=find(cfg,"endpoints",id), pool=ep&&find(cfg,"pools",ep.pool);
        if (ep) { ids.endpoints.add(ep.id); ids.groups.add(ep.group); }
        if (pool) { ids.pools.add(pool.id); ids.vns.add(pool.vn); }
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),
      ...cfg.edges.map(({id})=>({type:"edges",id})),...cfg.borders.map(({id})=>({type:"borders",id}))];
  }

  return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
})();

if (typeof module!=="undefined") module.exports=SdaPacks;
