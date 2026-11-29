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
      {id:"leaf2",name:"Leaf-2",vtep:"10.0.0.2",rmac:"5254.0002.0002"}],
    spines:[{id:"spine1",name:"Spine-1"},{id:"spine2",name:"Spine-2"}],
    links:[["leaf1","spine1"],["leaf1","spine2"],["leaf2","spine1"],["leaf2","spine2"]],
    vrfs:[{id:"t1",name:"TENANT1",l3vni:50001,vlan:2500}],
    vnis:[
      {id:"v10",name:"Web",vlan:10,vni:10010,vrf:"t1",gateway:"192.168.10.1/24",replication:"ingress",suppressArp:true},
      {id:"v20",name:"App",vlan:20,vni:10020,vrf:"t1",gateway:"192.168.20.1/24",replication:"239.1.1.20",suppressArp:false}],
    endpoints:[
      {id:"web1",name:"Web-1",vni:"v10",leaf:"leaf1",ip:"192.168.10.11",mac:"0050.0000.1011",port:"Eth1/1"},
      {id:"web2",name:"Web-2",vni:"v10",leaf:"leaf2",ip:"192.168.10.12",mac:"0050.0000.1012",port:"Eth1/1"},
      {id:"web3",name:"Web-3",vni:"v10",leaf:"leaf1",ip:"192.168.10.13",mac:"0050.0000.1013",port:"Eth1/3"},
      {id:"app1",name:"App-1",vni:"v20",leaf:"leaf2",ip:"192.168.20.21",mac:"0050.0000.2021",port:"Eth1/2"},
      {id:"app2",name:"App-2",vni:"v20",leaf:"leaf1",ip:"192.168.20.22",mac:"0050.0000.2022",port:"Eth1/2"}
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
