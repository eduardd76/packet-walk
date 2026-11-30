"use strict";
// Cisco SD-Access pack: sample fabric and validation.
// The model is one SD-Access fabric site with Catalyst 9000 (IOS XE) nodes: fabric edges, intermediate nodes
// (IS-IS underlay only), one border with the LISP control plane collocated (Border/CP-1), virtual networks (VN =
// VRF = LISP L3 instance-id), IP pools with an anycast gateway, scalable groups (SGTs) and the TrustSec matrix
// with SGACLs, and a fusion device behind the border's VRF-lite hand-off. ISE assigns SGTs and pushes the matrix.
const SdaConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,isMac}=Core.net;

  const demo = {
    version:1, fabric:{name:"Campus-Fabric"},
    // RLOC = Loopback0, advertised as a /32 in the IS-IS underlay.
    edges:[
      {id:"edge1",name:"Edge-1",rloc:"192.168.255.1"},
      {id:"edge2",name:"Edge-2",rloc:"192.168.255.2"}],
    intermediates:[{id:"int1",name:"Int-1"},{id:"int2",name:"Int-2"}],
    // One Anywhere border (internal and external), with the control plane collocated. handoff: VRF-lite toward the
    // fusion device, one VLAN (SVI + eBGP) per VN. internalPrefixes: what the internal border registers in LISP.
    borders:[{id:"bcp1",name:"Border/CP-1",rloc:"192.168.255.10",cp:true,
      handoff:{interface:"Gi1/0/48",vlans:[{vn:"campus",vlan:3001},{vn:"iot",vlan:3002}]},
      internalPrefixes:[{vn:"campus",prefix:"10.200.0.0/16"}]}],
    controlPlane:"bcp1",
    links:[["edge1","int1"],["edge1","int2"],["edge2","int1"],["edge2","int2"],["bcp1","int1"],["bcp1","int2"]],
    vns:[{id:"campus",name:"Campus",instanceId:4099},{id:"iot",name:"IoT",instanceId:4100}],
    // One SVI per pool on every edge: the same gateway IP and MAC everywhere (anycast gateway).
    pools:[
      {id:"users",name:"Users",vn:"campus",prefix:"10.10.10.0/24",gateway:"10.10.10.1",gatewayMac:"0000.0c9f.f45c",vlan:1021,l2InstanceId:8188},
      {id:"servers",name:"Servers",vn:"campus",prefix:"10.10.20.0/24",gateway:"10.10.20.1",gatewayMac:"0000.0c9f.f45d",vlan:1022,l2InstanceId:8189},
      {id:"cams",name:"Cams",vn:"iot",prefix:"10.30.0.0/24",gateway:"10.30.0.1",gatewayMac:"0000.0c9f.f45e",vlan:1031,l2InstanceId:8190}],
    groups:[
      {id:"employees",name:"Employees",sgt:17},{id:"contractors",name:"Contractors",sgt:18},
      {id:"servers",name:"Servers",sgt:20},{id:"cameras",name:"Cameras",sgt:30}],
    // assignedBy: "ise" (802.1X/MAB authorization result) or "static" (a static IP-to-SGT or port binding).
    endpoints:[
      {id:"emp1",name:"Emp-1",edge:"edge1",port:"Gi1/0/10",pool:"users",ip:"10.10.10.11",mac:"0050.56a1.0011",group:"employees",assignedBy:"ise"},
      {id:"emp2",name:"Emp-2",edge:"edge1",port:"Gi1/0/11",pool:"users",ip:"10.10.10.12",mac:"0050.56a1.0012",group:"employees",assignedBy:"ise"},
      {id:"con1",name:"Con-1",edge:"edge1",port:"Gi1/0/12",pool:"users",ip:"10.10.10.21",mac:"0050.56a1.0021",group:"contractors",assignedBy:"ise"},
      {id:"srv1",name:"Srv-1",edge:"edge2",port:"Gi1/0/20",pool:"servers",ip:"10.10.20.10",mac:"0050.56a2.0010",group:"servers",assignedBy:"static"},
      {id:"cam1",name:"Cam-1",edge:"edge2",port:"Gi1/0/30",pool:"cams",ip:"10.30.0.10",mac:"0050.56a3.0010",group:"cameras",assignedBy:"ise"}],
    // SGACLs: ACEs in order, first match wins. protocol TCP, UDP, ICMP or ip; dstPort only with TCP/UDP.
    sgacls:[
      {id:"allow-https",name:"Allow_HTTPS",aces:[{action:"permit",protocol:"TCP",dstPort:443}]},
      {id:"deny-ip",name:"Deny_IP",aces:[{action:"deny",protocol:"ip"}]}],
    // The TrustSec matrix (ISE): one cell per source and destination group; final is the cell's catch-all
    // (permit or deny ip) after its SGACL; a pair with no cell uses defaultAction.
    matrix:{defaultAction:"permit",cells:[
      {src:"employees",dst:"servers",sgacl:"allow-https",final:"deny"},
      {src:"contractors",dst:"servers",sgacl:"deny-ip"}]},
    // What the border learns from the fusion device per VN (eBGP over the hand-off).
    fusion:{id:"fusion1",name:"Fusion-1",routes:[{vn:"campus",prefix:"0.0.0.0/0"},{vn:"iot",prefix:"198.51.100.0/24"}]},
    ise:{name:"ISE-1"}
  };

  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    const idOk=(id)=>typeof id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(id);
    check(cfg&&cfg.version===1&&cfg.fabric&&text(cfg.fabric.name),"Use version 1 and a fabric name (fabric.name).");
    const groups={edges:[1,24],intermediates:[1,8],borders:[1,1],vns:[1,16],pools:[1,64],groups:[1,64],endpoints:[2,100],sgacls:[0,64]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+(Array.isArray(items)?" (found "+items.length+").":"."));
      for (const item of items) check(item&&idOk(item.id)&&text(item.name),"Each "+key+" entry needs an ID and a name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    const devices=[...cfg.edges,...cfg.intermediates,...cfg.borders];
    unique(devices.map(({id})=>id),"device ID (edges, intermediates and borders share one list)");
    const rlocs=[...cfg.edges,...cfg.borders].map(({rloc})=>rloc);
    check(rlocs.every((ip)=>ipNumber(ip)!==null),"Each edge and border needs its RLOC (Loopback0) as IPv4.");
    unique(rlocs,"RLOC");

    // Underlay links: an edge or the border to an intermediate node.
    check(Array.isArray(cfg.links)&&cfg.links.length<=(cfg.edges.length+cfg.borders.length)*cfg.intermediates.length,"links must be a list of [node, intermediate] pairs.");
    const rlocNodes=new Set([...cfg.edges,...cfg.borders].map(({id})=>id));
    for (const l of cfg.links) check(Array.isArray(l)&&rlocNodes.has(l[0])&&index.intermediates.has(l[1]),"Each link joins an edge or border to an intermediate node: "+JSON.stringify(l)+".");
    unique(cfg.links.map(([a,b])=>a+"/"+b),"link");
    for (const id of rlocNodes) check(cfg.links.some(([a])=>a===id),(index.edges.get(id)??index.borders.get(id)).name+" has no link to an intermediate node.");

    // VNs and instance-ids. L3 instance-ids (VNs) and L2 instance-ids (pools) share one space.
    check(cfg.vns.every(({instanceId})=>integer(instanceId,1,16777215)),"Each VN needs an instanceId (the LISP L3 instance-id, a whole number).");
    check(cfg.pools.every(({l2InstanceId})=>integer(l2InstanceId,1,16777215)),"Each pool needs an l2InstanceId (a whole number).");
    unique([...cfg.vns.map(({instanceId})=>instanceId),...cfg.pools.map(({l2InstanceId})=>l2InstanceId)],"instance-id (L3 and L2 instance-ids must all differ)");

    index.poolsOf=new Map(cfg.vns.map(({id})=>[id,[]]));
    for (const pool of cfg.pools) {
      check(index.vns.has(pool.vn),"Pool "+pool.id+" needs an existing VN.");
      const p=parsePrefix(pool.prefix);
      check(p&&p.network===p.ip&&p.length<=30,"Pool "+pool.id+": the prefix must look like 10.10.10.0/24.");
      check(ipNumber(pool.gateway)!==null&&inPrefix(p,ipNumber(pool.gateway)),"Pool "+pool.id+": the gateway "+pool.gateway+" must be inside "+pool.prefix+".");
      check(isMac(pool.gatewayMac),"Pool "+pool.id+": gatewayMac looks like 0000.0c9f.f45c.");
      check(integer(pool.vlan,2,4094),"Pool "+pool.id+": vlan is 2–4094.");
      for (const other of index.poolsOf.get(pool.vn)) {
        const q=parsePrefix(other.prefix);
        check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"Pools "+pool.id+" and "+other.id+" overlap in VN "+index.vns.get(pool.vn).name+".");
      }
      index.poolsOf.get(pool.vn).push(pool);
    }
    unique(cfg.pools.map(({vlan})=>vlan),"pool VLAN");

    check(cfg.groups.every(({sgt})=>integer(sgt,2,65519)),"Each group needs an SGT from 2 to 65519.");
    unique(cfg.groups.map(({sgt})=>sgt),"SGT");

    for (const ep of cfg.endpoints) {
      const pool=index.pools.get(ep.pool);
      check(index.edges.has(ep.edge),ep.name+" needs an existing edge.");
      check(pool,ep.name+" needs an existing pool.");
      check(index.groups.has(ep.group),ep.name+" needs an existing group.");
      check(text(ep.port),ep.name+" needs an access port, such as Gi1/0/10.");
      check(isMac(ep.mac),ep.name+": mac looks like 0050.56a1.0011.");
      check(ipNumber(ep.ip)!==null&&inPrefix(parsePrefix(pool.prefix),ipNumber(ep.ip)),ep.name+": "+ep.ip+" must be inside "+pool.prefix+".");
      check(ep.ip!==pool.gateway,ep.name+": "+ep.ip+" is the pool's gateway.");
      check(ep.assignedBy===undefined||ep.assignedBy==="ise"||ep.assignedBy==="static",ep.name+": assignedBy is ise or static.");
    }
    unique(cfg.endpoints.map((ep)=>index.pools.get(ep.pool).vn+"/"+ep.ip),"host address in one VN");
    unique(cfg.endpoints.map((ep)=>ep.edge+"/"+ep.port),"access port on one edge");
    unique(cfg.endpoints.map(({mac})=>mac.toLowerCase()),"endpoint MAC");

    const actions=["permit","deny"];
    for (const acl of cfg.sgacls) {
      check(Array.isArray(acl.aces),"SGACL "+acl.name+" needs a list of aces.");
      for (const ace of acl.aces) {
        check(actions.includes(ace.action),"SGACL "+acl.name+": each ACE's action is permit or deny.");
        check(["TCP","UDP","ICMP","ip"].includes(ace.protocol),"SGACL "+acl.name+": protocol is TCP, UDP, ICMP or ip.");
        check(ace.dstPort===undefined||(ace.protocol==="TCP"||ace.protocol==="UDP")&&integer(ace.dstPort,1,65535),"SGACL "+acl.name+": dstPort (1–65535) goes with TCP or UDP.");
      }
    }
    const m=cfg.matrix;
    check(m&&actions.includes(m.defaultAction)&&Array.isArray(m.cells),"The matrix needs a defaultAction (permit or deny) and a list of cells.");
    for (const c of m.cells) {
      check(index.groups.has(c.src)&&index.groups.has(c.dst),"Each matrix cell needs existing src and dst groups.");
      check(c.sgacl===undefined||index.sgacls.has(c.sgacl),"Matrix cell "+c.src+" → "+c.dst+" names an SGACL that does not exist.");
      check(c.final===undefined||actions.includes(c.final),"Matrix cell "+c.src+" → "+c.dst+": final is permit or deny.");
      check(c.sgacl!==undefined||c.final!==undefined,"Matrix cell "+c.src+" → "+c.dst+" needs an sgacl or a final action.");
    }
    unique(m.cells.map((c)=>c.src+"/"+c.dst),"matrix cell (one per source and destination group)");

    const border=cfg.borders[0];
    check(ipNumber(border.rloc)!==null,"The border needs an RLOC.");
    check(index.borders.has(cfg.controlPlane)&&index.borders.get(cfg.controlPlane).cp===true,"controlPlane must name the border with cp:true (the control plane is collocated with the border).");
    const h=border.handoff;
    check(h&&text(h.interface)&&Array.isArray(h.vlans),"The border needs a handoff with an interface and vlans.");
    for (const v of h.vlans) check(index.vns.has(v.vn)&&integer(v.vlan,2,4094),"Each hand-off VLAN needs an existing VN and a VLAN 2–4094.");
    unique(h.vlans.map(({vn})=>vn),"hand-off VN");
    unique([...h.vlans.map(({vlan})=>vlan),...cfg.pools.map(({vlan})=>vlan)],"VLAN (hand-off and pool VLANs)");
    check(Array.isArray(border.internalPrefixes??[]),"internalPrefixes is a list.");
    for (const ip of border.internalPrefixes??[]) {
      const p=parsePrefix(ip.prefix);
      check(index.vns.has(ip.vn)&&p&&p.network===p.ip,"Each internal prefix needs an existing VN and a prefix like 10.200.0.0/16.");
      for (const pool of index.poolsOf.get(ip.vn)) {
        const q=parsePrefix(pool.prefix);
        check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"Internal prefix "+ip.prefix+" overlaps pool "+pool.id+".");
      }
    }
    const f=cfg.fusion;
    check(f&&idOk(f.id)&&text(f.name)&&Array.isArray(f.routes),"The fusion device needs an ID, a name and routes.");
    check(!devices.some(({id})=>id===f.id)&&f.id!=="ise","The fusion device's ID must differ from the switches.");
    for (const r of f.routes) {
      const p=parsePrefix(r.prefix);
      check(index.vns.has(r.vn)&&p&&p.network===p.ip,"Each fusion route needs an existing VN and a prefix like 0.0.0.0/0.");
      check(h.vlans.some((v)=>v.vn===r.vn),"Fusion route "+r.prefix+": VN "+r.vn+" has no hand-off VLAN.");
    }
    check(cfg.ise&&text(cfg.ise.name),"ise needs a name.");
    index.border=border;
    return index;
  }

  return {demo,validate};
})();

if (typeof module!=="undefined") module.exports=SdaConfig;
