"use strict";
// AI Fabric forwarding model: one RoCEv2 RDMA WRITE packet through a rail-optimized GPU backend (Cisco NX-OS leaves and
// spines, NVIDIA NICs). trace() is a pure function returning a Packet Walk run.
//
// What it models:
// - Placement: GPU n sits behind NIC n on rail n; a rail leaf per rail per SU. PXN (NCCL): a cross-rail write goes over
//   NVLink to the GPU on the destination's rail and leaves through that rail's NIC, so the fabric sees a rail flow.
// - Routing, derived: connected /31 per NIC on its leaf, every other leaf's /31s via each spine (eBGP ECMP).
// - The uplink decision on the ingress leaf (lb): the model's ECMP hash (≈), BTH-QP hashing, DLB flowlets,
//   per-packet spray, policy-driven (selective) spray, static pinning.
// - Classification by DSCP into the no-drop class or class-default; WRED-ECN on the egress queue, the CNP back to every
//   incast sender and the sender's rate cut; PFC PAUSE walked upstream hop by hop; the losses lossless does not stop.
// Congestion is a picked scenario state (flow.unavailableSpine "state:<id>"), never simulated.
const AiLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof AiConfig!=="undefined" ? AiConfig : require("./config.js");

  // NX-OS words. Phase 2 moves this table to dialects.js and adds the other vendors beside it.
  const T = {
    class:(g)=>"qos-group "+g, port:(p)=>p, cmdPort:(p)=>p.replace(/^Eth/,"ethernet"),
  };

  // The uplink decision on the ingress leaf. o = {leaf, up (usable uplinks in config order), srcIp, dstIp, srcPort, qp (BTH
  // destination QP), downlink (the server port), mode, roce (the packet is in the no-drop class), hot (the loaded spine), gap}.
  // hashUplink: where the model hash (≈) puts this QP, i.e. where its previous packet went. moved: the uplink differs from it.
  function lb(cfg,index,o) {
    const n=o.up.length, at=(h)=>o.up[h%n];
    const hashUplink=at(Config.hash(o.srcIp,o.dstIp,o.srcPort)), pick=(u,why,extra)=>({uplink:u,hashUplink,mode:o.mode,why,moved:u!==hashUplink,...extra});
    // Least loaded: the uplinks after the hash's, in order, skipping the loaded one (ties: the next one, as a per-packet rotation).
    const after=o.up.indexOf(hashUplink), ring=[...o.up.slice(after+1),...o.up.slice(0,after+1)];
    const least=()=>ring.find((u)=>u.spine!==o.hot)??hashUplink;
    switch (o.mode) {
      case "high-entropy": return pick(at(Config.hash(o.srcIp,o.dstIp,o.srcPort,o.qp)),"bth");
      case "dlb": return o.gap?pick(hashUplink.spine===o.hot?least():hashUplink,"flowlet-gap"):pick(hashUplink,"flowlet-no-gap");
      case "spray": return pick(least(),"spray");
      case "selective-spray": return o.roce?pick(least(),"spray",{selective:true}):pick(hashUplink,"not-roce",{selective:true});
      case "pinning": {
        const pin=(cfg.loadBalancing.pins??[]).find((p)=>p.leaf===o.leaf&&p.downlink===o.downlink), u=pin&&o.up.find((x)=>x.spine===pin.uplink);
        return u?pick(u,"pinned",{pin}):pick(hashUplink,pin?"pin-down":"no-pin",{pin});
      }
      default: return pick(hashUplink,"hash");
    }
  }

  function trace(cfg,index,flow) {
    const src=index.endpoints.get(flow.source), dst=index.endpoints.get(flow.destination);
    if (!src||!dst) throw new Error("Pick a source and a destination GPU.");
    if (src.id===dst.id) throw new Error("Pick two different endpoints.");
    const sameServer=src.server&&src.server===dst.server;
    // ---- Placement: the NIC the packet leaves by (PXN: the one on the destination's rail) ----
    const nicOf=(ep)=>ep.storage?{id:ep.id+"-nic",name:ep.name.split(" ")[0]+" NIC",ip:ep.ip,mac:ep.mac,leaf:ep.leaf,leafPort:ep.leafPort,qp:ep.qp,
      reorder:false,model:"storage NIC",dev:"mlx5_0",netdev:"enp1s0f0",rail:ep.rail,storage:true}:index.nics.get(ep.nic);
    const srv=src.server?index.servers.get(src.server):undefined;
    const pxn=!sameServer&&!src.storage&&src.rail!==dst.rail&&(flow.pxn??true)&&Boolean(srv?.nvlink);
    const sNic=pxn?index.nics.get(src.server+"-nic"+dst.rail):nicOf(src), dNic=nicOf(dst);
    const sLeaf=index.leaves.get(sNic.leaf), dLeaf=index.leaves.get(dNic.leaf), local=sLeaf.id===dLeaf.id;
    const sQp=sNic.qp, dQp=dNic.qp, srcPort=flow.srcPort??Config.portOf(sQp);
    const down=/^down:(.+)$/.exec(flow.unavailableSpine??"")?.[1];

    // ---- Nodes ----
    const leafIds=cfg.leaves.map((l)=>l.id), focus=[sLeaf.id,dLeaf.id];
    const plan=Core.layout.fabric(leafIds,cfg.spines.map((s)=>s.id),focus), xyz=plan.xyz;
    const nodes={};
    for (const l of cfg.leaves) nodes[l.id]={type:"Leaf",label:l.name,tag:index.sus.get(l.su).name+" · rail "+l.rail,xyz:xyz[l.id],
      ...(plan.compact.has(l.id)?{compact:true}:{pipeline:true,standby:["Classify","Route + LB","Egress queue"]})};
    for (const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:xyz[s.id],pipeline:true,standby:["Spine"]};
    // NICs in front of their leaf, GPUs in front of the NIC.
    const nics=[sNic,dNic], extra=[];
    const nicNode=(n)=>({type:"NIC",label:n.name,tag:n.model+" · rail "+n.rail,pipeline:true,size:"slim",accent:"steel"});
    const place=()=>{
      const byLeaf=new Map();
      for (const n of [...nics,...extra]) { if (!byLeaf.has(n.leaf)) byLeaf.set(n.leaf,[]); if (!byLeaf.get(n.leaf).includes(n)) byLeaf.get(n.leaf).push(n); }
      for (const [leaf,list] of byLeaf) list.forEach((n,i)=>{ nodes[n.id]={...nicNode(n),xyz:[xyz[leaf][0]+(i-(list.length-1)/2)*3.2,0,2.5]}; });
    };
    place();
    const gpuAt=(nicId,dz=4.6)=>[nodes[nicId].xyz[0],0,dz];
    const nameOf=(ep)=>ep.name;
    nodes.web={type:"Endpoint",label:nameOf(src),port:sNic.name+" → "+sLeaf.name+" "+T.port(sNic.leafPort),xyz:gpuAt(sNic.id)};
    nodes.app={type:"Endpoint",label:nameOf(dst),port:dLeaf.name+" "+T.port(dNic.leafPort)+" → "+dNic.name,xyz:gpuAt(dNic.id)};
    const links=[];
    if (pxn) {
      const nv=src.server+"-nvsw", x=nodes[sNic.id].xyz[0]-2.2;
      nodes[nv]={type:"NVSwitch",label:src.name.split("·")[0]+"·NVSwitch",tag:"NVLink",pipeline:true,size:"slim",xyz:[x,0,3.6]};
      nodes.web.xyz=[x,0,5.2]; nodes.web.port=src.name+" → NVLink";
      links.push(["web",nv],[nv,sNic.id]);
    } else links.push(["web",sNic.id]);
    links.push(["app",dNic.id],[sNic.id,sLeaf.id]);
    if (dNic.id!==sNic.id) links.push([dNic.id,dLeaf.id]);
    for (const k of cfg.links) links.push([k.spine,k.leaf,...(k.spine===down?[{kind:"down",label:"down"}]:[])]);

    // ---- Steps ----
    const steps=[], c={cfg,index,flow,src,dst,sNic,dNic,sLeaf,dLeaf,local,pxn,srcPort,sQp,dQp};
    const add=(at,id,label,title,detail,facts,extra)=>{const s={id,label,title,at,detail,facts,...extra};steps.push(s);return s;};
    let outcome="deliver", spine;
    const result=()=>{
      const legs=steps.some((s)=>s.leg>1);
      if (legs) for (const s of steps) s.leg??=1;
      return {nodes,links,steps,outcome,spine,local,protocol:"UDP",dstPort:4791,srcPort,source:src,destination:dst,host:dst.name,
        ...(down?{unavailableSpine:down}:{}),...(legs?{legs:[{label:"Data · RDMA WRITE"},{label:"CNP back to the senders"},{label:"PFC PAUSE (upstream)"}]}:{}),
        pxn,lb:c.lb?.mode??"ecmp",sNic,dNic,state:c.state};
    };
    if (sameServer) {
      add(sNic.id,"stop","NVLink","Same server: NVLink, not the fabric",src.name+" and "+dst.name+" sit in the same server: NCCL moves the data over NVLink and NVSwitch, never through a NIC. The backend fabric only carries traffic between servers.",[["Path","NVLink"]]);
      outcome="unsupported";
      return result();
    }
    if (pxn) {
      add(src.server+"-nvsw","ingress","NVLink","NVLink to "+src.name.split("·")[0]+"·GPU"+dst.rail+" (PXN)",
        src.name+" writes the buffer over NVLink into the GPU on rail "+dst.rail+", the destination's rail (PXN, PCI × NVLink). The data will enter the fabric on that rail, so the switches see an ordinary rail flow. PXN is NCCL's choice inside the server, not a network feature.",
        [["From",src.name],["To",src.name.split("·")[0]+"·GPU"+dst.rail],["Why","the destination is on rail "+dst.rail]]);
      add(sNic.id,"post","Post","Post the RDMA WRITE on "+sNic.name,sNic.name+"'s proxy posts the RDMA WRITE for "+src.name+": QP "+hex(sQp)+" to QP "+hex(dQp)+".",[["QP",hex(sQp)+" → "+hex(dQp)]],{hop:true});
    } else {
      add(sNic.id,"ingress","Post","Post the RDMA WRITE on "+sNic.name,sNic.name+" turns the posted RDMA WRITE into RoCEv2 packets: QP "+hex(sQp)+" to QP "+hex(dQp)+".",[["QP",hex(sQp)+" → "+hex(dQp)]]);
    }
    add(sLeaf.id,"classify","Classify","Classify on "+sLeaf.name,"",[["Class",T.class(3)]]);
    if (local) {
      add(sLeaf.id,"lookup","Route","Connected /31","",[]);
    } else {
      const up=index.uplinks.get(sLeaf.id).filter((u)=>u.spine!==down&&index.uplinks.get(dLeaf.id).some((v)=>v.spine===u.spine));
      if (!up.length) {
        add(sLeaf.id,"lookup","Route","No uplink","",[],{drop:true});
        outcome="unreachable";
        return result();
      }
      c.lb=lb(cfg,index,{leaf:sLeaf.id,up,srcIp:sNic.ip,dstIp:dNic.ip,srcPort,qp:dQp,downlink:sNic.leafPort,mode:flow.lb??cfg.loadBalancing.mode,roce:true});
      const u=c.lb.uplink;
      spine=u.spine;
      add(sLeaf.id,"lookup","Route + LB","Uplink "+T.port(u.port)+" to "+index.spines.get(u.spine).name,"",[]);
      add(u.spine,"transit","Spine","Spine","",[]);
    }
    add(dLeaf.id,"queue","Egress queue","Egress queue","",[]);
    add(dNic.id,"deliver","Receive","Receive","",[]);
    return result();
  }
  const hex=(n)=>"0x"+n.toString(16);

  return {trace,lib:{T,lb}};
})();

if (typeof module!=="undefined") module.exports=AiLab;
