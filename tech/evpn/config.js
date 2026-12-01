"use strict";
// VXLAN BGP EVPN pack: sample fabric and validation.
// The model is an NX-OS-style fabric: distributed anycast gateway, symmetric IRB with one L3VNI per VRF,
// BGP EVPN route types 2 (MAC/IP) and 3 (inclusive multicast), and spines that route the underlay and
// reflect EVPN routes.
const EvpnConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,isMac}=Core.net;

  const demo = {
    version:1, fabric:"DC1",
    anycastGatewayMac:"2020.0000.00aa",
    leaves:[{id:"leaf1",name:"Leaf-1",vtep:"10.0.0.1",rmac:"5254.0001.0001"},
      {id:"leaf2",name:"Leaf-2",vtep:"10.0.0.2",rmac:"5254.0002.0002"},
      {id:"leaf3",name:"Leaf-3",vtep:"10.0.0.3",rmac:"5254.0003.0003"},
      {id:"leaf4",name:"Leaf-4",vtep:"10.0.0.4",rmac:"5254.0004.0004"}],
    spines:[{id:"spine1",name:"Spine-1"},{id:"spine2",name:"Spine-2"}],
    links:[["leaf1","spine1"],["leaf1","spine2"],["leaf2","spine1"],["leaf2","spine2"],
      ["leaf3","spine1"],["leaf3","spine2"],["leaf4","spine1"],["leaf4","spine2"]],
    // vPC pair with an anycast VTEP: each member keeps its own VTEP address (the primary IP, PIP) and both
    // share the VIP, a secondary IP on the NVE source loopback. Without advertise-pip (the default) every
    // EVPN route from the pair carries the VIP as next hop.
    vpcPairs:[{id:"vpc34",name:"Leaf-3/4",domain:34,leaves:["leaf3","leaf4"],vip:"10.0.0.34",peerLink:"Po1"}],
    // EVPN all-active multihoming (RFC 7432, RFC 8365): an Ethernet segment on two leaves that keep their own
    // VTEPs (no shared address, no peer-link). A host with es is dual-homed over the segment's port-channel.
    ethernetSegments:[{id:"es1",name:"ES-1",esi:"00:00:00:00:00:00:00:00:01:01",leaves:["leaf1","leaf2"],port:"Po20",df:"modulo"}],
    vrfs:[{id:"t1",name:"TENANT1",l3vni:50001,vlan:2500}],
    vnis:[
      {id:"v10",name:"Web",vlan:10,vni:10010,vrf:"t1",gateway:"192.168.10.1/24",replication:"ingress",suppressArp:true},
      {id:"v20",name:"App",vlan:20,vni:10020,vrf:"t1",gateway:"192.168.20.1/24",replication:"239.1.1.20",suppressArp:false}],
    endpoints:[
      {id:"web1",name:"Web-1",vni:"v10",leaf:"leaf1",ip:"192.168.10.11",mac:"0050.0000.1011",port:"Eth1/1"},
      {id:"web2",name:"Web-2",vni:"v10",leaf:"leaf2",ip:"192.168.10.12",mac:"0050.0000.1012",port:"Eth1/1"},
      {id:"web3",name:"Web-3",vni:"v10",leaf:"leaf1",ip:"192.168.10.13",mac:"0050.0000.1013",port:"Eth1/3"},
      {id:"app1",name:"App-1",vni:"v20",leaf:"leaf2",ip:"192.168.20.21",mac:"0050.0000.2021",port:"Eth1/2"},
      {id:"app2",name:"App-2",vni:"v20",leaf:"leaf1",ip:"192.168.20.22",mac:"0050.0000.2022",port:"Eth1/2"},
      // vpc:true = dual-attached over a vPC port-channel to both members of its leaf's pair.
      // Web-5 is an orphan: single-attached to Leaf-4 only.
      {id:"web4",name:"Web-4",vni:"v10",leaf:"leaf3",vpc:true,ip:"192.168.10.14",mac:"0050.0000.1014",port:"Po10"},
      {id:"web5",name:"Web-5",vni:"v10",leaf:"leaf4",ip:"192.168.10.15",mac:"0050.0000.1015",port:"Eth1/5"},
      // es = multihomed on that Ethernet segment (all-active); leaf = the member that learned it (its Type-2 route).
      {id:"web6",name:"Web-6",vni:"v10",leaf:"leaf1",es:"es1",ip:"192.168.10.16",mac:"0050.0000.1016",port:"Po20"}
    ],
    // Border leaf: a VRF-lite handoff (routed sub-interface + eBGP) to an external router. The routes it
    // learns are re-advertised into BGP EVPN as Type-5 IP prefix routes.
    externals:[
      {id:"wan",name:"WAN-Edge",vrf:"t1",leaf:"leaf2",port:"Eth1/49",vlan:3001,ip:"172.16.0.1/30",peer:"172.16.0.2",
        protocol:"eBGP",routes:["0.0.0.0/0","203.0.113.0/24"]}
    ]
  };

  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    check(cfg&&cfg.version===1&&text(cfg.fabric),"Use version 1 and a fabric name.");
    check(isMac(cfg.anycastGatewayMac),"anycastGatewayMac must look like xxxx.xxxx.xxxx.");
    const groups={leaves:[1,24],spines:[1,8],vrfs:[1,8],vnis:[1,32],endpoints:[2,100]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+(Array.isArray(items)?" (found "+items.length+").":"."));
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),
        "Each "+key+" entry needs an ID and name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    check(cfg.leaves.every(({vtep})=>ipNumber(vtep)!==null),"Each leaf needs a VTEP address (the NVE source loopback), as IPv4.");
    unique(cfg.leaves.map(({vtep})=>vtep),"VTEP address");
    check(cfg.leaves.every(({rmac})=>isMac(rmac)),"Each leaf needs a router MAC (rmac) like xxxx.xxxx.xxxx.");
    check(Array.isArray(cfg.links)&&cfg.links.length<=cfg.leaves.length*cfg.spines.length&&
      cfg.links.every((p)=>Array.isArray(p)&&p.length===2&&index.leaves.has(p[0])&&index.spines.has(p[1])),
      "Each link must contain a leaf ID followed by a spine ID.");
    unique(cfg.links.map((link)=>link.join("/")),"fabric link");

    const allVnis=[...cfg.vrfs.map(({l3vni})=>l3vni),...cfg.vnis.map(({vni})=>vni)];
    check(allVnis.every((v)=>integer(v,1,16777215)),"VNIs must be integers between 1 and 16777215.");
    unique(allVnis,"VNI");
    const vlans=[...cfg.vrfs.map(({vlan})=>vlan),...cfg.vnis.map(({vlan})=>vlan)];
    check(vlans.every((v)=>integer(v,1,4094)),"VLANs must be integers between 1 and 4094.");
    unique(vlans,"VLAN (each L2VNI and each VRF's L3VNI needs its own VLAN)");

    const subnets=new Map();
    for (const vni of cfg.vnis) {
      check(index.vrfs.has(vni.vrf),"Unknown VRF on VNI "+vni.id+".");
      const gw=parsePrefix(vni.gateway);
      check(gw&&gw.length>=8&&gw.length<=30&&gw.ip!==gw.network&&gw.ip!==gw.network+gw.size-1,
        "VNI "+vni.id+" needs a gateway like 192.168.10.1/24.");
      check(vni.replication==="ingress"||(ipNumber(vni.replication)!==null&&ipNumber(vni.replication)>=ipNumber("224.0.0.0")&&
        ipNumber(vni.replication)<=ipNumber("239.255.255.255")),
        "VNI "+vni.id+" replication must be \"ingress\" or a multicast group such as 239.1.1.20.");
      check(vni.suppressArp===undefined||typeof vni.suppressArp==="boolean","Set suppressArp on VNI "+vni.id+" to true or false.");
      const list=subnets.get(vni.vrf)??[];
      check(list.every((other)=>!inPrefix(other,gw.network)&&!inPrefix(gw,other.network)),"VNI "+vni.id+" overlaps another subnet in its VRF.");
      list.push(gw);
      subnets.set(vni.vrf,list);
    }
    for (const ep of cfg.endpoints) {
      const vni=index.vnis.get(ep.vni);
      check(vni,"Unknown VNI on endpoint "+ep.id+".");
      check(index.leaves.has(ep.leaf),"Unknown leaf on endpoint "+ep.id+".");
      const gw=parsePrefix(vni.gateway), ip=ipNumber(ep.ip);
      check(ip!==null&&inPrefix(gw,ip)&&ip!==gw.ip&&ip!==gw.network&&ip!==gw.network+gw.size-1,
        "Endpoint "+ep.id+" needs a host address inside "+vni.gateway+".");
      check(isMac(ep.mac),"Endpoint "+ep.id+" needs a MAC like xxxx.xxxx.xxxx.");
      check(text(ep.port),"Endpoint "+ep.id+" needs an interface.");
    }
    unique(cfg.endpoints.map(({ip,vni})=>index.vnis.get(vni).vrf+"/"+ip),"endpoint IP in a VRF");
    // vPC pairs (optional): two existing members, a VIP that is no leaf's own VTEP (PIP), a leaf in one pair at most.
    const pairs=cfg.vpcPairs??[];
    check(Array.isArray(pairs)&&pairs.length<=12,"Expected 0–12 entries in vpcPairs.");
    index.vpcOf=new Map();
    const pips=new Set(cfg.leaves.map(({vtep})=>vtep));
    for (const pair of pairs) {
      check(pair&&/^[a-zA-Z][\w-]{0,31}$/.test(pair.id??"")&&text(pair.name),"Each vpcPairs entry needs an ID and name.");
      check(integer(pair.domain,1,1000),"vPC pair "+pair.id+" needs a domain ID between 1 and 1000.");
      check(Array.isArray(pair.leaves)&&pair.leaves.length===2&&pair.leaves[0]!==pair.leaves[1]&&pair.leaves.every((id)=>index.leaves.has(id)),
        "vPC pair "+pair.id+" needs two different leaves that exist, like [\"leaf3\",\"leaf4\"].");
      check(ipNumber(pair.vip)!==null,"vPC pair "+pair.id+" needs a VIP (the anycast VTEP: a secondary IP on the NVE source loopback), as IPv4.");
      check(!pips.has(pair.vip),"vPC pair "+pair.id+": the VIP "+pair.vip+" is a leaf’s own VTEP address (PIP). Use a separate address that both members share.");
      check(pair.peerLink===undefined||text(pair.peerLink),"vPC pair "+pair.id+" peerLink must be an interface name such as Po1.");
      for (const id of pair.leaves) {
        check(!index.vpcOf.has(id),"Leaf "+index.leaves.get(id).name+" is in two vPC pairs. A leaf can be in only one vPC domain.");
        index.vpcOf.set(id,pair);
      }
    }
    unique(pairs.map(({id})=>id),"vpcPairs ID");
    unique(pairs.map(({vip})=>vip),"vPC VIP");
    index.vpcPairs=new Map(pairs.map((p)=>[p.id,p]));
    for (const ep of cfg.endpoints) {
      check(ep.vpc===undefined||typeof ep.vpc==="boolean","Set vpc on endpoint "+ep.id+" to true or false.");
      check(!ep.vpc||index.vpcOf.has(ep.leaf),"Endpoint "+ep.id+" is dual-attached (vpc: true), so its leaf must be a member of a vPC pair.");
    }
    // Ethernet segments (optional): exactly two existing leaves that are in no vPC pair, a unique type-0 ESI
    // (10 bytes), one segment per leaf. A host with es sits on a member leaf.
    const segments=cfg.ethernetSegments??[];
    check(Array.isArray(segments)&&segments.length<=12,"Expected 0–12 entries in ethernetSegments.");
    index.esOf=new Map();
    for (const es of segments) {
      check(es&&/^[a-zA-Z][\w-]{0,31}$/.test(es.id??"")&&text(es.name),"Each ethernetSegments entry needs an ID and name.");
      check(typeof es.esi==="string"&&/^[0-9a-f]{2}(:[0-9a-f]{2}){9}$/i.test(es.esi),
        "Ethernet segment "+es.id+" needs an ESI of 10 bytes, like 00:00:00:00:00:00:00:00:01:01.");
      check(/^00:/.test(es.esi)&&!/^00(:00){9}$/.test(es.esi),"Ethernet segment "+es.id+": use a type-0 ESI (first byte 00) that is not all zeros (ESI 0 means single-homed).");
      check(Array.isArray(es.leaves)&&es.leaves.length===2&&es.leaves[0]!==es.leaves[1]&&es.leaves.every((id)=>index.leaves.has(id)),
        "Ethernet segment "+es.id+" needs two leaves that exist, like [\"leaf1\",\"leaf2\"] (multihoming on more than two leaves is not modelled).");
      check(text(es.port),"Ethernet segment "+es.id+" needs the port-channel it runs on, such as Po20.");
      check(es.df===undefined||es.df==="modulo","Ethernet segment "+es.id+": df must be \"modulo\" (the default election; preference-based DF is not modelled).");
      for (const id of es.leaves) {
        const leaf=index.leaves.get(id).name;
        check(!index.vpcOf.has(id),"Leaf "+leaf+" is in vPC pair "+index.vpcOf.get(id)?.name+" and in Ethernet segment "+es.name+". Use vPC/MLAG or ESI multihoming on a leaf, not both.");
        check(!index.esOf.has(id),"Leaf "+leaf+" is in two Ethernet segments. The twin models one segment per leaf.");
        index.esOf.set(id,es);
      }
    }
    unique(segments.map(({id})=>id),"ethernetSegments ID");
    unique(segments.map(({esi})=>esi.toLowerCase()),"ESI (each Ethernet segment needs its own)");
    index.ethernetSegments=new Map(segments.map((es)=>[es.id,es]));
    for (const ep of cfg.endpoints) {
      if (ep.es===undefined) continue;
      const es=index.ethernetSegments.get(ep.es);
      check(es,"Endpoint "+ep.id+" names an unknown Ethernet segment ("+ep.es+").");
      check(!ep.vpc,"Endpoint "+ep.id+" is both on a vPC (vpc: true) and on an Ethernet segment (es). Pick one.");
      check(es.leaves.includes(ep.leaf),"Endpoint "+ep.id+" is on Ethernet segment "+es.name+", so its leaf must be a member of it ("+es.leaves.map((id)=>index.leaves.get(id).name).join(" or ")+").");
    }
    const externals=cfg.externals??[];
    check(Array.isArray(externals)&&externals.length<=8,"Expected 0–8 entries in externals.");
    for (const ext of externals) {
      check(ext&&/^[a-zA-Z][\w-]{0,31}$/.test(ext.id??"")&&text(ext.name),"Each externals entry needs an ID and name.");
      check(index.vrfs.has(ext.vrf),"Unknown VRF on external "+ext.id+".");
      check(index.leaves.has(ext.leaf),"Unknown border leaf on external "+ext.id+".");
      check(text(ext.port),"External "+ext.id+" needs an interface.");
      check(ext.vlan===undefined||integer(ext.vlan,1,4094),"External "+ext.id+" sub-interface VLAN must be 1–4094.");
      const link=parsePrefix(ext.ip);
      check(link&&link.length>=24,"External "+ext.id+" needs an interface address like 172.16.0.1/30.");
      check(ipNumber(ext.peer)!==null&&inPrefix(link,ipNumber(ext.peer))&&ipNumber(ext.peer)!==link.ip,"External "+ext.id+" peer must be another address in "+ext.ip+".");
      check(["eBGP","iBGP","OSPF","Static"].includes(ext.protocol),"External "+ext.id+" protocol must be eBGP, iBGP, OSPF, or Static.");
      check(Array.isArray(ext.routes)&&ext.routes.length>=1&&ext.routes.every((r)=>parsePrefix(r)&&parsePrefix(r).ip===parsePrefix(r).network),
        "External "+ext.id+" routes must be prefixes such as 0.0.0.0/0 or 203.0.113.0/24.");
    }
    unique(externals.map(({id})=>id),"externals ID");
    index.externals=new Map(externals.map((e)=>[e.id,e]));
    unique(cfg.endpoints.map(({mac})=>mac.toLowerCase()),"endpoint MAC");
    return index;
  }

  return {demo,validate};
})();

if (typeof module!=="undefined") module.exports=EvpnConfig;
