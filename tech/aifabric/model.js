"use strict";
// AI Fabric forwarding model: one RoCEv2 RDMA WRITE packet through a rail-optimized GPU backend (Cisco NX-OS leaves and
// spines, NVIDIA NICs). trace() is a pure function returning a Packet Walk run.
//
// What it models:
// - Placement: GPU n sits behind NIC n on rail n; a rail leaf per rail per SU. PXN (NCCL): a cross-rail write goes over
//   NVLink to the GPU on the destination's rail and leaves through that rail's NIC, so the fabric sees a rail flow.
// - Routing, derived: connected /31 per NIC on its leaf, every other leaf's /31s via each spine (eBGP ECMP).
// - The uplink decision on the ingress leaf (lb): the model's ECMP hash (≈), RoCEv2 BTH (QP) hashing, DLB flowlets,
//   per-packet load balancing, policy-driven DLB (spray for the RoCE class only), ECMP static pinning.
// - Classification by DSCP into the no-drop class or class-default; WRED-ECN on the egress queue, the CNP back to every
//   incast sender and the sender's rate cut; PFC PAUSE walked upstream hop by hop; the losses lossless does not stop.
// Congestion is a picked scenario state (flow.unavailableSpine "state:<id>"), never simulated: queue depths, DCQCN rates,
// PFC storms over time and deadlocks are text.
const AiLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof AiConfig!=="undefined" ? AiConfig : require("./config.js");
  const {ipNumber,ipString}=Core.net;

  // NX-OS words. Phase 2 moves this table to dialects.js and adds the other vendors beside it.
  const T = {
    class:(g)=>"qos-group "+g, port:(p)=>p, cmdPort:(p)=>p.replace(/^Eth/,"ethernet"),
    noDrop:(p)=>"pause pfc-cos "+p, cnpClass:"qos-group 7, priority level 1 (strict)",
    ecn:(e)=>"random-detect minimum-threshold "+e.kminKB+" kbytes maximum-threshold "+e.kmaxKB+" kbytes drop-probability "+e.pmax+" weight "+e.weight+" ecn",
    pauseMac:"0180.c200.0001",
  };
  // Everything Task 0 ruled on (Unverified 2, 4, 6, 8, 10, 11, 12), in one place: wording, config lines, show commands, releases.
  const R = {
    aboveKmax:"Above the WRED maximum threshold (Kmax) the switch ECN-marks every outgoing ECT packet of the queue; it does not drop them.",
    pmax:(e)=>"marking probability "+e.pmax+" % at Kmax (the "+e.pmax+" in drop-probability … ecn is a marking probability, not a drop rate)",
    quanta:"A pause time counts pause quanta, the time to send 512 bits at the MAC's rate (802.1Qbb §36.1.2), 0 to 65 535; 0 resumes at once. The value a switch sends is implementation-specific (≈ 0xFFFF, the maximum: ≈ 84 µs at 400G); it refreshes the pause before it expires while the buffer stays above xon, and sends 0 to resume.",
    gbn:"The receiving NIC NAKs the PSN gap (sequence error); the sender goes back N and resends from the missing PSN (go-back-N, the default RC behaviour); Selective Repeat (ConnectX-6 Dx and later) resends only the gap, but only when both ends negotiate it.",
    oooYes:(n)=>n.name+" places out-of-order packets directly in memory (out-of-order placement, enabled together with adaptive routing by the Spectrum-X pairing: NVIDIA Spectrum-4 switches, or a Nexus with hardware profile spectrum-x, 10.6(1)F, which needs feature lldp).",
    oooNo:(n)=>n.name+" ("+n.model+") has out-of-order placement off (no adaptive routing negotiated with it), so a PSN ahead of the expected one is a sequence error: it discards the packet.",
    pxn:"PXN is on by default in NCCL (NCCL_PXN_DISABLE=0).",
    tc:"NCCL_IB_TC=106 (set by the operator; NCCL's default is 0/AUTO)",
    flowlet:(us)=>"flowlet-aging "+us+" µs (the N9364E-SG2 is Silicon One: default 255 µs; CloudScale 500 µs)",
    cmd:{hash:(s,d)=>"show routing hash "+s+" "+d,dlb:"show hardware profile dlb",policy:(p)=>"show policy-map interface "+p+" type qos",bth:"show ip load-sharing",spectrumx:"show hardware profile spectrum-x"},
    conf:{dlb:(c)=>"hardware profile dlb · dlb-interface Eth1/33-36 · mode flowlet · flowlet-aging "+c.loadBalancing.flowletUs,
      spray:()=>"hardware profile dlb · mode per-packet",
      policy:(c)=>"hardware profile dlb · mode policy-driven mixed default ecmp; class-map type qos match-all dlb-class · match dscp "+c.hostQos.roceDscp+" · policy-map type qos dlb-policy · class dlb-class · set dlb mode per-packet",
      pin:(p)=>"hardware profile dlb · static-pinning · source ethernet "+p.downlink.replace(/^Eth/,"")+" destination ethernet "+p.port.replace(/^Eth/,""),
      bth:()=>"ip load-sharing address source-destination port source-destination rocev2 queuepair"},
    headroom:"Headroom: xoff sits below the end of the buffer on purpose. After the PAUSE leaves, bytes already in flight still arrive: the cable's propagation delay both ways, an MTU-size frame being sent on each side, and the peer's time to react. The buffer above xoff must absorb them, or the no-drop class drops after all.",
    rel:{dlb:"NX-OS 10.5(1)F on CloudScale, 10.5(3)F on Silicon One",policy:"10.5(3)F on the N9364E-SG2 (Silicon One), 10.6(2)F on CloudScale",
      bth:"RoCEv2 BTH hashing: 10.5(3)F, Silicon One only",pin:"up to 256 pairs on Silicon One"},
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
  const MODE={ecmp:"ECMP (5-tuple hash)","high-entropy":"ECMP on the RoCEv2 BTH destination QP",dlb:"DLB (flowlet)",spray:"per-packet load balancing (PLB)",
    "selective-spray":"policy-driven DLB (selective spray: per-packet for the RoCE class)",pinning:"ECMP static pinning"};

  const hex=(n)=>"0x"+n.toString(16);
  const p31=(ip)=>ipString(ipNumber(ip)-ipNumber(ip)%2)+"/31";
  const leafAddr=(ip)=>ipString(ipNumber(ip)-1);
  // The class a switch puts a DSCP value in: the first class whose match lists it, else class-default.
  const classify=(profile,dscp)=>profile.classes.find((c)=>c.match?.dscp?.includes(dscp))??profile.classes.find((c)=>c.id==="default");

  function trace(cfg,index,flow) {
    const src=index.endpoints.get(flow.source), dst=index.endpoints.get(flow.destination);
    if (!src||!dst) throw new Error("Pick a source and a destination GPU.");
    if (src.id===dst.id) throw new Error("Pick two different endpoints.");
    const H=cfg.hostQos, sameServer=Boolean(src.server)&&src.server===dst.server;
    // ---- Scenario: a congestion state or a spine down ----
    const sel=String(flow.unavailableSpine??""), down=/^down:(.+)$/.exec(sel)?.[1];
    const st=index.states.get(/^state:(.+)$/.exec(sel)?.[1]), gap=st?.kind==="gap", hotSt=gap?index.states.get(st.with):st?.kind==="uplink"?st:undefined;
    // ---- Placement: the NIC the packet leaves by (PXN: the one on the destination's rail) ----
    const nicOf=(ep)=>ep.storage?{id:ep.id+"-nic",name:ep.name.split(" ")[0]+" NIC",ip:ep.ip,mac:ep.mac,leaf:ep.leaf,leafPort:ep.leafPort,qp:ep.qp,
      reorder:false,model:"storage NIC",dev:"mlx5_0",netdev:"enp1s0f0",rail:ep.rail,storage:true,server:ep.id}:index.nics.get(ep.nic);
    const srv=src.server?index.servers.get(src.server):undefined, who=(ep)=>ep.storage?ep.name.split(" ")[0]:index.servers.get(ep.server).name;
    const pxn=!sameServer&&!src.storage&&src.rail!==dst.rail&&(flow.pxn??true)&&Boolean(srv?.nvlink);
    const sNic=pxn?index.nics.get(src.server+"-nic"+dst.rail):nicOf(src), dNic=nicOf(dst);
    const sLeaf=index.leaves.get(sNic.leaf), dLeaf=index.leaves.get(dNic.leaf), local=sLeaf.id===dLeaf.id;
    // One RC QP pair per connection (and per QP index): a NIC's QP number is its base + 0x20 × the peer's slot + 0x10 × (index − 1),
    // so every pair is distinct. The UDP source port is the NIC's choice per QP (≈); presets give the one each row needs.
    const slot=(n)=>n.storage?cfg.servers.length+(cfg.storage??[]).findIndex((s)=>s.id===n.server):cfg.servers.findIndex((s)=>s.id===n.server);
    const qpIdx=Math.min(2,Math.max(1,flow.qpIndex??1)), pairQp=(n,peer)=>n.qp+0x20*slot(peer)+0x10*(qpIdx-1);
    const sQp=pairQp(sNic,dNic), dQp=pairQp(dNic,sNic), srcPort=flow.srcPort??Config.portOf(sQp), dscp=src.storage?src.dscp:H.roceDscp, tos=(dscp<<2)|2;
    const mode=flow.lb??cfg.loadBalancing.mode, S=(id)=>index.spines.get(id).name, L=(id)=>index.leaves.get(id).name;
    const clsOn=(dev)=>classify(index.profileOf(dev,flow),dscp);
    const sCls=clsOn(sLeaf.id), roce=Boolean(sCls.noDrop), profile=index.profileOf(sLeaf.id,flow), roceCls=profile.classes.find((c)=>c.noDrop);
    // The incast senders a marked packet's CNP also goes to (the state's background flows into the same port).
    const senders=(st?.senders??[]).map((id)=>index.background.get(id)).map((b)=>{const g=index.gpus.get(b.src),n=index.nics.get(g.nic);return {b,n,leaf:n.leaf};});

    // ---- Nodes ----
    const plan=Core.layout.fabric(cfg.leaves.map((l)=>l.id),cfg.spines.map((s)=>s.id),[...new Set([sLeaf.id,dLeaf.id,...senders.map((x)=>x.leaf)])]), xyz=plan.xyz;
    const nodes={};
    for (const l of cfg.leaves) nodes[l.id]={type:"Leaf",label:l.name,tag:index.sus.get(l.su).name+" · rail "+l.rail,xyz:xyz[l.id],
      ...(plan.compact.has(l.id)?{compact:true}:{pipeline:true,standby:["Classify","Route + LB","Egress queue"]})};
    for (const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:xyz[s.id],pipeline:true,standby:["Spine"]};
    // NICs in front of their leaf (only the ones the run uses), GPUs in front of the NIC.
    const nicList=[sNic,dNic,...senders.map((x)=>x.n)].filter((n,i,a)=>a.findIndex((m)=>m.id===n.id)===i), byLeaf=new Map();
    for (const n of nicList) byLeaf.set(n.leaf,[...(byLeaf.get(n.leaf)??[]),n]);
    for (const [leaf,list] of byLeaf) list.sort((a,b)=>a.ip.localeCompare(b.ip,undefined,{numeric:true})).forEach((n,i)=>{
      nodes[n.id]={type:"NIC",label:n.name,tag:n.model+" · rail "+n.rail,pipeline:true,size:"slim",accent:"steel",xyz:[xyz[leaf][0]+(i-(list.length-1)/2)*3.2,0,2.5]};
    });
    const front=(id)=>[nodes[id].xyz[0],0,4.6];
    nodes.web={type:"Endpoint",label:src.name,port:sNic.name+" → "+sLeaf.name+" "+T.port(sNic.leafPort),xyz:front(sNic.id)};
    nodes.app={type:"Endpoint",label:dst.name,port:dLeaf.name+" "+T.port(dNic.leafPort)+" → "+dNic.name,xyz:front(dNic.id)};
    const nv=src.server+"-nvsw", links=[];
    if (pxn) {
      const x=nodes[sNic.id].xyz[0]-2.2;
      nodes[nv]={type:"NVSwitch",label:who(src).replace("Server-","")+"·NVSwitch",tag:"NVLink",pipeline:true,size:"slim",xyz:[x,0,3.6]};
      nodes.web.xyz=[x,0,5.4]; nodes.web.port=src.name+" → NVLink";
      links.push(["web",nv],[nv,sNic.id]);
    } else links.push(["web",sNic.id]);
    links.push(["app",dNic.id]);
    const blocked=new Map();   // "a|b" → style, for the PAUSE leg
    const access=[...nicList.map((n)=>[n.id,n.leaf])];
    const uplinkOf=(leaf,spine)=>index.uplinks.get(leaf).find((u)=>u.spine===spine);

    // ---- Steps ----
    const steps=[], c={cfg,index,flow,src,dst,sNic,dNic,sLeaf,dLeaf,local,pxn,srcPort,sQp,dQp,dscp,tos,st,hotSt,mode};
    const add=(at,id,label,title,detail,facts,extra)=>{const s={id,label,title,at,detail,facts,...extra};steps.push(s);return s;};
    let outcome="deliver", spine, deliverText;
    const result=()=>{
      const legs=steps.some((s)=>s.leg>1);
      if (legs) for (const s of steps) s.leg??=1;
      for (const [a,b] of access) links.push([a,b,...(blocked.has(a+"|"+b)?[blocked.get(a+"|"+b)]:[])]);
      for (const k of cfg.links) links.push([k.spine,k.leaf,...(k.spine===down?[{kind:"down",label:"down"}]:blocked.has(k.spine+"|"+k.leaf)?[blocked.get(k.spine+"|"+k.leaf)]:[])]);
      c.spine=spine;
      for (const s of steps) s.check=checkFor(s,c);
      const packet=packetsFor(steps,c);
      return {nodes,links,steps,outcome,spine,local,protocol:"UDP",dstPort:4791,srcPort,source:src,destination:dst,host:dst.name,packet,
        ...(down?{unavailableSpine:down}:{}),...(deliverText?{deliverText}:{}),
        ...(legs?{legs:[{label:"Data · RDMA WRITE"},{label:"CNP · back to the senders"},{label:"PFC PAUSE · upstream"}]}:{}),
        pxn,lb:c.lbr?MODE[c.lbr.mode]??c.lbr.mode:"none (one switch)",sNic,dNic,state:st?.name??(down?S(down)+" down":"none")};
    };
    if (sameServer) {
      add(sNic.id,"stop","NVLink","Same server: NVLink, not the fabric",src.name+" and "+dst.name+" sit in the same server: NCCL moves the data over NVLink and NVSwitch, never through a NIC. The backend fabric only carries traffic between servers.",[["Path","NVLink"]]);
      outcome="unsupported";
      return result();
    }
    const op="RDMA WRITE of 1 MiB = 256 packets at PMTU "+H.mtu+"; the walk follows the first";
    const wire="IPv4 ToS "+tos+" (DSCP "+dscp+", ECN 10 = ECT(0)), UDP source port "+srcPort+" (the NIC derives one per QP, ≈; it is the entropy the fabric hashes on) to destination port 4791, an InfiniBand BTH for destination QP "+hex(dQp)+" with its PSN, and on the first packet the RETH (remote address, R_Key, length)";
    if (pxn) {
      add(nv,"ingress","NVLink","NVLink to "+who(src).replace("Server-","")+"·GPU"+dst.rail+" (PXN)",
        src.name+" needs to write to "+dst.name+" on rail "+dst.rail+". With PXN (PCI × NVLink) NCCL first moves the buffer over NVLink into the GPU on rail "+dst.rail+" in the same server, so the data enters the fabric on the destination's rail and the switches see an ordinary rail flow. PXN is NCCL's choice inside the server, not a network feature. "+R.pxn+" Without it the same write would leave by "+src.name+"'s own NIC on rail "+src.rail+" and cross a spine.",
        [["From",src.name+" (rail "+src.rail+")"],["To",who(src).replace("Server-","")+"·GPU"+dst.rail+" over NVLink"],["Why","the destination is on rail "+dst.rail],["PXN","on (NCCL default)"]]);
      add(sNic.id,"post","Post","Post the RDMA WRITE on "+sNic.name,sNic.name+" posts the RDMA WRITE for "+src.name+" (QP "+hex(sQp)+" to "+dst.name+"'s QP "+hex(dQp)+") and turns it into RoCEv2 packets: "+wire+". The data enters the fabric on rail "+dst.rail+". Classic view: the host marks DSCP itself, as an IP phone marks EF, and the network trusts it.",
        [["Operation",op],["QP",hex(sQp)+" → "+hex(dQp)],["ToS",tos+" = DSCP "+dscp+" + ECT(0)"],["UDP source port",String(srcPort)],["Host PFC","priority "+H.pfcPriority+" (dscp2prio "+dscp+" → "+H.pfcPriority+")"]],{hop:true});
    } else {
      add(sNic.id,"ingress","Post","Post the RDMA WRITE on "+sNic.name,(src.storage?src.name+"'s NIC":sNic.name+", the NIC beside "+src.name+" (GPUDirect RDMA),")+" turns the posted RDMA WRITE (QP "+hex(sQp)+" to "+dst.name+"'s QP "+hex(dQp)+") into RoCEv2 packets: "+wire+". Classic view: the host marks DSCP itself, as an IP phone marks EF, and the network trusts it."+(src.rail!==dst.rail&&!src.storage?" PXN is off, so the write leaves on "+src.name+"'s own rail "+src.rail+", not the destination's rail "+dst.rail+": it has to cross a spine.":""),
        [["Operation",op],["QP",hex(sQp)+" → "+hex(dQp)],["ToS",tos+" = DSCP "+dscp+" + ECT(0)"],["UDP source port",String(srcPort)],["Host PFC","priority "+H.pfcPriority+" (dscp2prio "+dscp+" → "+H.pfcPriority+")"]]);
    }

    // ---- Classify on the ingress leaf ----
    const crc=st?.kind==="crc"&&st.leaf===sLeaf.id&&st.port===sNic.leafPort;
    // A bad FCS: every port in the lab is 400G, so the leaf forwards cut-through (≈ for the G200) and can only stomp the CRC;
    // the next hop discards the frame. Store-and-forward (a speed change) would discard it at the ingress MAC.
    c.crc=crc;
    if (crc) add(sLeaf.id,"classify","Classify","Bad FCS on "+T.port(sNic.leafPort)+": CRC stomped",
      sLeaf.name+" receives the frame from "+sNic.name+" on "+T.port(sNic.leafPort)+" with a bad FCS (a CRC error from a bad optic). Every port in the sample is 400G, so the leaf forwards cut-through (≈ for the G200): it has already started sending the frame on before the FCS arrives. When the FCS turns out bad it stomps the CRC (rewrites it to a known-bad value) so the next hop counts and drops the frame; "+T.port(sNic.leafPort)+" counts an input (FCS) error, the egress port a stomped CRC. A store-and-forward hop (a speed change, e.g. 400G in and 100G out) would discard it right here at the ingress MAC. Lossless is about congestion: PFC pauses a sender when a buffer fills; PFC cannot prevent a bit error on a link.",
      [["FCS","bad (CRC error)"],["Port",T.port(sNic.leafPort)+" from "+sNic.name],["Forwarding","cut-through (400G → 400G, ≈): CRC stomped"],["PFC","cannot help: not congestion"]],{badge:{text:"CRC stomped",tone:"deny"}});
    const clsFacts=(cls,dev)=>[["Trust","dscp"],["DSCP",String(dscp)],["Class",cls.noDrop?cls.id+" → "+T.class(cls.group)+" (no-drop, PFC priority "+cls.pfcPriority+")":"class-default → "+T.class(cls.group)+" (lossy, no ECN, no PFC)"],
      ...(cls.noDrop?[["No-drop",T.noDrop(cls.pfcPriority)]]:[]),...(index.profileOf(dev,flow).mistaken?[["Policy matches","DSCP "+roceCls.match.dscp.join(", ")+" for the RoCE class"]]:[])];
    if (!crc&&roce) add(sLeaf.id,"classify","Classify","DSCP "+dscp+" → "+T.class(sCls.group)+", no-drop",
      sLeaf.name+" trusts DSCP: "+dscp+" matches class "+sCls.id+" → "+T.class(sCls.group)+", the no-drop class ("+T.noDrop(sCls.pfcPriority)+"): this port's ingress buffer for priority "+sCls.pfcPriority+" may send PFC PAUSE upstream instead of dropping, and the egress queue has WRED-ECN. Classic view: a DSCP-to-queue policy, as for voice; the difference is that this queue never drops for congestion."+
        (src.storage?" Storage traffic marked with the same DSCP shares TC3 with the GPU collectives: a storage burst can mark and pause the training traffic. Keep storage on its own network or its own class.":""),
      clsFacts(sCls,sLeaf.id),src.storage?{badge:{text:"shares no-drop TC3",tone:"rewrite"}}:{});
    else if (!crc) add(sLeaf.id,"classify","Classify","DSCP "+dscp+" → class-default (lossy)",
      sLeaf.name+" was built from Cisco's blueprint example (match dscp "+roceCls.match.dscp.join(", ")+" for the RoCE class) and meets NICs left at NVIDIA's default "+dscp+": both values are valid, they only have to agree. Here they do not, so no class matches, so the packet falls into class-default, "+T.class(sCls.group)+": lossy, no ECN profile, no PFC. Nothing fails yet: the packet is forwarded. Under congestion this queue tail-drops instead of marking or pausing, and RoCE recovers only by go-back-N. Fix the match (or the NIC's DSCP) so both sides agree.",
      clsFacts(sCls,sLeaf.id),{badge:{text:"lossy class!",tone:"deny"}});

    // ---- Route and the uplink decision ----
    const bg=hotSt?index.background.get(hotSt.flow):undefined, xoffBg=st?.kind==="xoff"&&st.flow?index.background.get(st.flow):undefined;
    const stateNote=()=>{
      if (!st) return "";
      if (st.kind==="xoff"&&!(dLeaf.id===st.leaf&&spine===st.from)) return " The paused link in this state ("+S(st.from)+" → "+L(st.leaf)+", priority "+st.priority+") is not on this path"+(spine?": this QP hashes to "+S(spine)+".":".");
      if (hotSt&&!(sLeaf.id===hotSt.leaf&&spine===hotSt.spine)) return " The hot uplink in this state ("+L(hotSt.leaf)+" → "+S(hotSt.spine)+") is not on this path"+(spine?": this packet goes to "+S(spine)+".":".");
      return "";
    };
    if (local) {
      const lk=add(sLeaf.id,"lookup","Route","Connected "+p31(dNic.ip)+" on "+T.port(dNic.leafPort),
        dNic.ip+" is in "+p31(dNic.ip)+", connected on "+T.port(dNic.leafPort)+" ("+sLeaf.name+" holds "+leafAddr(dNic.ip)+"): one switch hop, no uplink and no ECMP decision. Same-rail traffic inside an SU never leaves its rail leaf.",
        [["Route","C "+p31(dNic.ip)+" via "+T.port(dNic.leafPort)],["Next hop",dNic.name+" "+dNic.ip]]);
      lk.detail+=stateNote();
    } else {
      const up=index.uplinks.get(sLeaf.id).filter((u)=>u.spine!==down&&index.uplinks.get(dLeaf.id).some((v)=>v.spine===u.spine));
      if (!up.length) {
        add(sLeaf.id,"lookup","Route","No usable uplink to "+dLeaf.name,"Every spine that links "+sLeaf.name+" to "+dLeaf.name+" is down: the BGP route to "+p31(dNic.ip)+" is withdrawn and the packet is dropped.",
          [["Route","none for "+p31(dNic.ip)]],{drop:true,result:"No path: dropped on "+sLeaf.name});
        outcome="unreachable";
        return result();
      }
      const r=c.lbr=lb(cfg,index,{leaf:sLeaf.id,up,srcIp:sNic.ip,dstIp:dNic.ip,srcPort,qp:dQp,downlink:sNic.leafPort,mode,roce,hot:hotSt?.spine,gap});
      const u=r.uplink, hu=r.hashUplink; spine=u.spine; c.up=up; c.uplink=u;
      const hashText="the model hash (≈; the ASIC's fields, hash and seed differ, the lesson does not: one QP = one 5-tuple = one uplink, and the UDP source port is the entropy) puts "+sNic.ip+" → "+dNic.ip+" UDP "+srcPort+" → 4791 on bucket "+up.indexOf(hu)+" of "+up.length+": "+S(hu.spine)+" (the hardware picks one of the "+Math.round(sLeaf.design.up/index.uplinks.get(sLeaf.id).length)*up.length+" next hops, i.e. one 400G member to that spine; which member is ≈)";
      const why={hash:"ECMP: "+hashText+". Every packet of this QP takes the same uplink.",
        bth:"ECMP with RoCEv2 BTH fields in the hash ("+R.conf.bth()+"; "+R.rel.bth+"): the destination QP "+hex(dQp)+" joins the 5-tuple, so QPs between the same two NICs spread even when their UDP ports collide. Result (≈): "+S(u.spine)+". Not the PSN: Cisco warns that hashing on it reorders packets.",
        "flowlet-no-gap":"DLB (flowlet, "+R.rel.dlb+"): a new flowlet, and with it a new uplink choice by load, starts only after an idle gap longer than "+R.flowlet(cfg.loadBalancing.flowletUs)+". A streaming RDMA elephant rarely pauses that long, so this QP keeps its current uplink: "+hashText+".",
        "flowlet-gap":"DLB (flowlet, "+R.rel.dlb+"): this QP has just been idle longer than "+R.flowlet(cfg.loadBalancing.flowletUs)+", so this packet starts a new flowlet and the leaf picks the least-loaded uplink: "+S(u.spine)+" instead of "+S(hu.spine)+". Packets of the old flowlet have drained, so the order is kept.",
        spray:(r.selective?"Policy-driven DLB (Cisco's name for selective spray; "+R.rel.policy+"; "+R.conf.policy(cfg)+"): the class matching DSCP "+H.roceDscp+" goes per-packet, everything else stays on ECMP. ":"Per-packet load balancing (PLB, "+R.rel.dlb+"; "+R.conf.spray()+"). ")+"Every packet now picks an uplink by load: this one "+S(u.spine)+", while a packet one or two PSNs earlier went via "+S(hu.spine)+"."+
          (hotSt?" With spray on, the hash collision is gone: "+(bg?bg.name.split(" (")[0]+"'s elephant is sprayed too, ":"")+"so no single uplink stays hot; the hot uplink is an ECMP problem.":"")+
          " The cost moves to the receiver: packets of one QP take different paths and arrive out of order whenever the paths are skewed, so the receiving NIC needs out-of-order placement (a SuperNIC, enabled toward a Nexus by hardware profile spectrum-x). That is why Cisco pairs PLB with it.",
        "not-roce":"Policy-driven DLB sprays only what the leaf classifies into the RoCE class (match dscp "+H.roceDscp+"). This packet is in class-default, so it misses the spray policy too and uses ECMP: "+hashText+".",
        pinned:"ECMP static pinning ("+R.rel.pin+"): server port "+T.port(sNic.leafPort)+" is pinned to "+S(u.spine)+" ("+R.conf.pin({downlink:sNic.leafPort,port:u.port})+"), whatever the hash says ("+S(hu.spine)+"). The pin is static per port: it does not follow load or failures (if "+S(u.spine)+" fails, the port falls back to the hash).",
        "no-pin":"ECMP static pinning has no pin for "+T.port(sNic.leafPort)+", so the hash decides: "+hashText+".",
        "pin-down":"The pinned uplink is down, so the hash decides: "+hashText+"."}[r.why];
      const collide=hotSt&&sLeaf.id===hotSt.leaf&&u.spine===hotSt.spine&&bg;
      const members=Math.round(sLeaf.design.up/index.uplinks.get(sLeaf.id).length);
      const facts=[["Route","B "+p31(dNic.ip)+" via "+up.length+" spines (eBGP ECMP)"],["Mode",MODE[mode]],["Hash input",sNic.ip+" → "+dNic.ip+" · UDP "+srcPort+" → 4791"+(mode==="high-entropy"?" · QP "+hex(dQp):"")],
        ["Model hash (≈)",S(hu.spine)],["Uplink",T.port(u.port)+" → "+S(u.spine)+" (one of "+members+" parallel 400G members ≈; drawn as one line)"],
        ...(bg&&sLeaf.id===hotSt.leaf?[["Background",bg.name+" on "+S(hotSt.spine)]]:[]),
        ["Oversubscription",index.oversub(sLeaf.id)===1?"1:1 ("+sLeaf.design.down+"×"+sLeaf.design.speed+"G down, "+sLeaf.design.up+"×"+sLeaf.design.speed+"G up = "+members+" parallel 400G links to each spine, drawn as one line)":String(index.oversub(sLeaf.id))]];
      const lk=add(sLeaf.id,"lookup","Route + LB","Uplink "+T.port(u.port)+" to "+S(u.spine),
        dNic.ip+" is in "+p31(dNic.ip)+" on "+dLeaf.name+", learned over eBGP from the spines ("+up.length+" equal paths"+")."+(down?" "+S(down)+" is down: a dead spine cannot withdraw anything; "+sLeaf.name+" removes it as a next hop when the link goes down (or BFD or the BGP hold timer fires). The hash now runs over "+up.length+" spines instead of "+index.uplinks.get(sLeaf.id).length+", so flows that never used "+S(down)+" can move too (≈ the model hash).":"")+" "+why+
          (collide?" The elephant "+bg.name+" also hashes onto "+S(hotSt.spine)+": two 400G flows into one 400G member while the other members sit idle. Classic view: two big flows in one port-channel member.":"")+
          (qpIdx>1?" This is a second QP of the same connection ("+hex(sQp)+" → "+hex(dQp)+", NCCL_IB_QPS_PER_CONNECTION=2; the default is 1): the NIC gave it its own UDP source port "+srcPort+", so it hashes independently of the first QP.":"")+
          (sLeaf.id===hotSt?.leaf&&!collide&&hotSt&&(mode==="ecmp"||mode==="high-entropy")?" This QP avoids the hot uplink."+(qpIdx>1?" More QPs per connection give the hash more to spread; the NIC, not the operator, picks each QP's port.":""):""),
        facts,collide?{badge:{text:"same uplink as "+bg.name.split(" (")[0],tone:"deny"}}:{});
      lk.detail+=stateNote();
      // Hot uplink: the egress queue toward the spine is over Kmin; the server port's ingress buffer crosses xoff.
      if (collide) {
        c.mark="uplink";
        add(sLeaf.id,"uplink","Uplink queue",T.port(u.port)+" to "+S(u.spine)+": over Kmin, CE",
          "The egress queue of "+T.port(u.port)+", the one 400G member to "+S(u.spine)+" that both elephants hash onto, holds both: TC3 is above Kmin, so WRED-ECN marks this ECT packet CE (ECN 10 → 11) instead of dropping it. The mark is made here, at the congested egress queue; the receiving NIC will see it. This is the anomaly in Cisco's deck (DC-AI-Era p.48)\"server-facing interfaces congested due to ECN and PFC counts\", traced back to an uplink hash imbalance: the ECN marks are counted here on the uplink, the PFC pause on the server port.",
          [["Queue",T.class(3)+" on "+T.port(u.port)],["Depth","above Kmin "+roceCls.ecn.kminKB+" KB"],["ECN","10 → 11 (CE)"],["WRED",R.pmax(roceCls.ecn)]],{badge:{text:"ECN CE",tone:"rewrite"}});
      }
      // The spine.
      const xoff=st?.kind==="xoff"&&st.leaf===dLeaf.id&&st.from===u.spine&&roce;
      c.held=xoff;
      const dp=uplinkOf(dLeaf.id,u.spine).spinePort;
      add(u.spine,"transit","Spine",xoff?S(u.spine)+": TC3 toward "+dLeaf.name+" paused":S(u.spine)+" → "+dLeaf.name,
        S(u.spine)+" has "+p31(dNic.ip)+" only via "+dLeaf.name+" ("+T.port(dp)+"), classifies DSCP "+dscp+" into "+T.class(clsOn(u.spine).group)+" again (each switch classifies on its own ingress) and queues it in that class toward "+T.port(dp)+"."+
        (xoff?" But "+dLeaf.name+" has sent PFC PAUSE for priority "+st.priority+" on that link: its ingress buffer for that priority, from "+S(u.spine)+", crossed xoff because of the incast to D·GPU5 ("+(xoffBg?xoffBg.name:"other senders")+" arrives through "+S(u.spine)+" too). The whole priority on the link stops, so this packet waits in "+S(u.spine)+"'s buffer (not dropped) although "+dst.name+" is idle: it is a victim (head-of-line blocking). Other classes on the link keep flowing. It leaves when the pause expires or a resume (time 0) arrives.":""),
        [["Route","B "+p31(dNic.ip)+" via "+dLeaf.name],["Egress",T.port(dp)+" "+T.class(clsOn(u.spine).group)],...(xoff?[["PFC","priority "+st.priority+" paused by "+dLeaf.name]]:[])],
        xoff?{badge:{text:"PAUSED p"+st.priority,tone:"deny"}}:{});
    }

    // ---- The egress queue on the destination leaf ----
    const dCls=local?sCls:clsOn(dLeaf.id), qport=dNic.leafPort, on=(k)=>st?.kind===k&&st.leaf===dLeaf.id&&st.port===qport;
    const qFacts=[["Port",T.port(qport)+" → "+dNic.name],["Class",T.class(dCls.group)+(dCls.noDrop?" (no-drop)":" (lossy)")]];
    const qTitle=T.port(qport)+" → "+dNic.name;
    const routed=local?"":dLeaf.name+" has "+p31(dNic.ip)+" connected on "+T.port(qport)+" and queues the packet in "+T.class(dCls.group)+". ";
    if (on("storm")&&dCls.noDrop) {
      add(dLeaf.id,"queue","Egress queue",qTitle+": PFC watchdog drop",
        routed+dNic.name+" keeps sending PFC PAUSE for priority "+st.priority+" and never resumes (a stuck NIC or host: a PFC storm). The TC3 queue toward it cannot drain. The PFC watchdog (priority-flow-control watch-dog-interval on) sees the queue paused too long and shuts that no-drop queue: it ignores further PAUSE on it and drops what is queued and what arrives for it, so the pause does not spread through the fabric. It restores the queue on its own when the PAUSE frames stop. The RDMA traffic recovers only after the stuck NIC recovers: then the receiver NAKs the gap and the sender goes back N.",
        [...qFacts,["PFC","priority "+st.priority+" paused by "+dNic.name+", no resume"],["Watchdog","queue declared stuck: drop"]],{drop:true,badge:{text:"PFC watchdog: drop",tone:"deny"},result:"Dropped on "+dLeaf.name+" by the PFC watchdog"});
      outcome="deny";
      return result();
    }
    let qDetail=routed, marked=false, badge;
    if (on("queue")&&st.group===dCls.group) {
      const e=dCls.ecn;
      if (st.depthKB==="full") {
        add(dLeaf.id,"queue","Egress queue",qTitle+": class-default full, tail drop",
          routed+"The class-default queue toward "+dNic.name+" is full. It is lossy, with no ECN profile and no PFC, so the packet is tail-dropped: this is not \"PFC failing\", the packet was never in the no-drop class. "+R.gbn+" Every retransmitted packet competes for the same full queue.",
          [...qFacts,["Depth","full"],["Drop","tail drop (lossy class)"]],{drop:true,badge:{text:"tail drop",tone:"deny"},result:"Dropped on "+dLeaf.name+": class-default full"});
        outcome="deny";
        return result();
      }
      qFacts.push(["Depth",st.depthKB+" KB"]);
      if (e) {
        qFacts.push(["WRED-ECN","Kmin "+e.kminKB+" KB, Kmax "+e.kmaxKB+" KB, "+R.pmax(e)]);
        if (st.depthKB<e.kminKB) qDetail+="The queue holds "+st.depthKB+" KB, below Kmin ("+e.kminKB+" KB): no mark, the packet keeps ECN 10.";
        else if (st.depthKB<=e.kmaxKB) {
          const p=Math.round(e.pmax*(st.depthKB-e.kminKB)/(e.kmaxKB-e.kminKB)*10)/10;
          marked=st.thisPacket==="marked";
          qDetail+="The queue holds "+st.depthKB+" KB, between Kmin ("+e.kminKB+" KB) and Kmax ("+e.kmaxKB+" KB): WRED-ECN marks ECT packets with a probability rising linearly to "+e.pmax+" % at Kmax, ≈ "+p+" % at this depth. "+(marked?"The walk follows one of the roughly 1 in "+Math.round(100/p)+" packets that get marked CE (ECN 10 → 11).":"This packet is not marked.")+" WRED with ECN marks instead of dropping ECN-capable packets.";
          qFacts.push(["Mark probability","≈ "+p+" %"]);
        } else { marked=true; c.kmax=true; qDetail+="The queue holds "+st.depthKB+" KB, above Kmax ("+e.kmaxKB+" KB). "+R.aboveKmax+" ECN 10 → 11."; }
        if (st.senders?.length) qDetail+=" It is an incast: "+[src.name,...senders.map((x)=>index.gpus.get(x.b.src).name)].join(" and ")+" both send to "+dst.name+" through this one 400G port.";
      } else qDetail+="The state puts "+st.depthKB+" KB in this lossy queue: no ECN, it just waits.";
      if (marked) { c.mark="queue"; badge={text:"ECN CE",tone:"rewrite"}; qFacts.push(["ECN","10 → 11 (CE)"]); }
      qDetail+=" ECN is decided here, at the egress queue, never at ingress and never by the receiving NIC.";
    } else if (on("queue")) qDetail+="The congestion state is on "+T.class(st.group)+" of this port; this packet is in "+T.class(dCls.group)+", so that queue does not touch it.";
    else if (st?.kind==="queue"||st?.kind==="storm") qDetail+="The congestion state is on "+L(st.leaf)+" "+T.port(st.port)+", not on this packet's egress port.";
    else qDetail+=c.mark==="uplink"?"This port is not congested: the packet keeps the CE mark it got on the uplink.":"No congestion on this port: the queue is shallow, below Kmin, so no mark.";
    add(dLeaf.id,"queue","Egress queue",qTitle+(marked?(c.kmax?": above Kmax, CE":": above Kmin, CE"):""),qDetail.trim(),qFacts,badge?{badge}:{});

    // ---- The receiving NIC ----
    const r=c.lbr, ooo=r&&r.moved&&(r.why==="spray"), mk=Boolean(c.mark);
    if (crc) {
      add(dNic.id,"deliver","Receive","Stomped CRC: discarded",
        dNic.name+" receives the frame with the CRC "+sLeaf.name+" stomped and discards it at its MAC (rx_crc_errors_phy grows). The packet is lost although no buffer was full: "+R.gbn+" On a lossy optic this repeats: replace it.",
        [["FCS","stomped (bad) → discarded"],["Recovery","NAK sequence error → go-back-N"]],{drop:true,badge:{text:"CRC: discarded",tone:"deny"},result:"Discarded by "+dNic.name+": stomped CRC"});
      outcome="deny";
      return result();
    }
    if (ooo&&!dNic.reorder) {
      add(dNic.id,"deliver","Receive","PSN ahead of expected: discarded",
        "A packet one or two PSNs earlier went via "+S(r.hashUplink.spine)+", whose queue was deeper (or path slower) at that instant: path skew. This one, via "+S(r.uplink.spine)+", arrives first, with a PSN ahead of the one "+dNic.name+" expects. Skew needs no congestion state: any difference in queue depth between the paths is enough. "+R.oooNo(dNic)+" "+R.gbn+" Spraying is not free: it needs a NIC with out-of-order placement.",
        [["PSN","ahead of expected (out of order)"],["Out-of-order placement","off ("+dNic.model+")"],["Recovery","NAK sequence error → go-back-N"]],{drop:true,badge:{text:"out of order: NAK",tone:"deny"},result:"Discarded by "+dNic.name+": out of order"});
      outcome="deny";
      return result();
    }
    add(dNic.id,"deliver","Receive",mk?"Receive with CE: notification point":"Receive into "+dst.name,
      (ooo?"This packet overtook one sent a PSN or two earlier via "+S(r.hashUplink.spine)+" (path skew). "+R.oooYes(dNic)+" ":"")+
      dNic.name+" checks the ICRC and the PSN ("+(ooo?"out of order, placed anyway":"in order")+") and writes the 4096-byte payload straight into "+dst.name+"'s memory at the RETH address (GPUDirect RDMA): no CPU, no copy."+
      (mk?" The IP header carries CE (ECN 11): "+dNic.name+" is the notification point and will send a CNP to the sender's QP.":"")+(c.held?" It arrives late: it waited at "+S(spine)+" while priority 3 was paused.":""),
      [["ICRC","ok"],["PSN",ooo?"out of order, placed":"in order"],["ECN",mk?"11 (CE): send a CNP":"10 (ECT(0))"],["Write","4096 bytes into "+dst.name+" (GPUDirect RDMA)"],["Out-of-order placement",dNic.reorder?"on":"off"]]);
    if (c.held) deliverText="Delivered to "+dst.name+" after the pause";

    // ---- CNP leg: the receiving NIC notifies each sender whose QP it saw CE on; the switches only forward it ----
    if (mk) {
      const cnpUp=(leaf)=>T.port(uplinkOf(leaf,spine)?.port??"");
      const cnpTxt=(sender)=>dNic.name+" (the receiving NIC, the notification point) saw CE on its QP "+(sender.rcv?hex(sender.rcv):"for that flow")+" and sends a CNP addressed to the sender's QP "+hex(sender.qp)+": a RoCEv2 packet with BTH opcode 0x81, DSCP "+H.cnpDscp+", priority "+H.cnpPriority+". The switch that marked CE does not send it. CNPs are rate-limited per QP (≈).";
      add(dNic.id,"cnp","CNP","CNP to "+sNic.name+" (QP "+hex(sQp)+")",cnpTxt({qp:sQp,rcv:dQp}),[["Opcode","0x81 (CNP)"],["To QP",hex(sQp)+" on "+sNic.name],["DSCP",H.cnpDscp+" (priority "+H.cnpPriority+")"]],{leg:2,result:"CNP sent to "+sNic.name});
      const fwd=(at,id,title,port)=>add(at,id,"CNP",title,
        (index.leaves.has(at)?L(at):S(at))+" classifies DSCP "+H.cnpDscp+" into "+T.cnpClass+" and sends the CNP out of "+port+" ahead of the data: a strict-priority class, never in the no-drop TC3 and never paused behind the traffic it is meant to slow down.",
        [["Class",T.cnpClass],["Out",port]],{hop:true,leg:2,result:"CNP forwarded in the strict class"});
      fwd(dLeaf.id,"cnp-leaf","CNP on "+dLeaf.name,local?T.port(sNic.leafPort):cnpUp(dLeaf.id));
      if (!local) {
        const sp=fwd(spine,"cnp-spine","CNP on "+S(spine),T.port(uplinkOf(sLeaf.id,spine).spinePort));
        sp.detail+=" The CNP is routed like any packet; the twin draws it back through the data's spine (≈: its own hash may pick another).";
        fwd(sLeaf.id,"cnp-leaf-2","CNP on "+sLeaf.name,T.port(sNic.leafPort));
      }
      add(sNic.id,"rate-cut","Rate cut",sNic.name+" lowers QP "+hex(sQp)+"'s rate",
        sNic.name+" (the reaction point) receives the CNP for QP "+hex(sQp)+" and cuts that QP's send rate (DCQCN); it climbs back in steps while no CNP arrives. Only this QP slows down; the rate curve is not simulated. Classic view: a TCP sender halving its window on an ECN echo, but done in NIC hardware within microseconds.",
        [["QP",hex(sQp)],["Reaction","rate cut (DCQCN)"]],{hop:true,leg:2,result:"QP "+hex(sQp)+" slows down"});
      // One CNP per other incast sender, branching off the destination leaf.
      for (const x of senders) {
        const sfx=x.n.server, b=x.b, bLeaf=index.leaves.get(x.leaf), g=index.gpus.get(b.src);
        const bq=b.qp;
        (c.branch??={})[sfx]={sfx,nic:x.n,qp:bq,leaf:x.leaf};
        if (x.leaf===dLeaf.id) {
          add(x.n.id,"rate-cut-"+sfx,"Rate cut",x.n.name+" lowers QP "+hex(bq)+"'s rate","The CNP "+dNic.name+" sent for "+g.name+"'s QP "+hex(bq)+" reaches "+x.n.name+", which cuts that QP's rate.",[["QP",hex(bq)]],{from:"cnp-leaf",leg:2,result:"QP "+hex(bq)+" slows down"});
          continue;
        }
        const bUp=index.uplinks.get(x.leaf).filter((u)=>u.spine!==down), bs=bUp[Config.hash(x.n.ip,dNic.ip,b.srcPort)%bUp.length].spine;
        c.branch[sfx].spine=bs;
        add(bs,"cnp-"+sfx,"CNP","CNP to "+x.n.name+" via "+S(bs),cnpTxt({qp:bq})+" This one goes to "+g.name+"'s QP. It crossed "+dLeaf.name+" in the strict class like the first CNP (shown once, on the step it branches from) and reaches "+S(bs)+" (≈: the spine "+b.name.split(" (")[0]+"'s data uses).",
          [["Opcode","0x81 (CNP)"],["To QP",hex(bq)+" on "+x.n.name],["Class",T.cnpClass],["Out",T.port(uplinkOf(x.leaf,bs).spinePort)]],{from:"cnp-leaf",leg:2,result:"CNP forwarded toward "+x.n.name});
        add(x.leaf,"cnp-"+sfx+"-leaf","CNP","CNP on "+bLeaf.name,bLeaf.name+" forwards the CNP to "+x.n.name+" on "+T.port(x.n.leafPort)+" in "+T.cnpClass+".",[["Class",T.cnpClass],["Out",T.port(x.n.leafPort)]],{hop:true,leg:2,result:"CNP forwarded in the strict class"});
        add(x.n.id,"rate-cut-"+sfx,"Rate cut",x.n.name+" lowers QP "+hex(bq)+"'s rate",x.n.name+" (reaction point) cuts QP "+hex(bq)+"'s rate. Every sender of the incast gets its own CNP and slows down, so the queue at "+dLeaf.name+" "+T.port(qport)+" drains.",[["QP",hex(bq)],["Reaction","rate cut (DCQCN)"]],{hop:true,leg:2,result:"QP "+hex(bq)+" slows down"});
      }
    }

    // ---- PFC PAUSE leg: hop by hop, upstream, from the device whose ingress buffer crossed xoff ----
    const pauseLabel={kind:"blocked",label:"PAUSE p"+H.pfcPriority};
    const pauseFacts=(from,to,port)=>[["From",from],["To",to+" (the link partner that feeds it)"],["Out",port],["Frame","MAC Control 0x8808, opcode 0x0101, priority "+H.pfcPriority]];
    if (c.held) {
      c.pause=true;
      const sp=uplinkOf(st.leaf,st.from);
      blocked.set(st.from+"|"+st.leaf,{...pauseLabel,at:st.from});
      add(dLeaf.id,"pause","PAUSE","PFC PAUSE p"+st.priority+" to "+S(st.from),
        dLeaf.name+"'s ingress buffer for priority "+st.priority+" on "+T.port(sp.port)+" (from "+S(st.from)+") crossed xoff: "+(xoffBg?xoffBg.name+" arrives from "+S(st.from)+" into the incast to D·GPU5":"the incast to D·GPU5 arrives")+" faster than D's port can drain. So "+dLeaf.name+" sends a PFC PAUSE for priority "+st.priority+" out of that same port, upstream, to "+S(st.from)+": hop by hop, never end to end, never toward the receiver. Classic view: 802.3x pause, but for one priority. This PAUSE was sent before the packet reached "+S(st.from)+" (that is why it waited there); the walk shows it after the delivery to keep the data path in one line. "+R.headroom+" "+R.quanta,
        pauseFacts(dLeaf.name,S(st.from),T.port(sp.port)),{from:"queue",leg:3,result:"PAUSE p"+st.priority+" sent to "+S(st.from)});
      add(st.from,"pause-2","Paused",S(st.from)+" stops TC3 toward "+dLeaf.name,
        S(st.from)+" stops sending priority "+st.priority+" on "+T.port(sp.spinePort)+": every TC3 flow on that link waits, including this one to idle "+dst.name+" (victim flows, head-of-line blocking); other classes keep flowing."+
        (st.spread>=2?" Its own ingress buffer for priority "+st.priority+" from "+sLeaf.name+" now fills and crosses xoff, so it pauses "+sLeaf.name+" in turn.":" If the pause lasted, its ingress buffer from the senders' leaf would fill and the pause would spread upstream.")+
        " If a failure made traffic bounce leaf → spine → leaf → spine, paused buffers could wait on each other in a cycle (PFC deadlock): text only, not walked.",
        [["Paused","priority "+st.priority+" on "+T.port(sp.spinePort)],["Other classes","flowing"]],{hop:true,leg:3,result:S(st.from)+" holds TC3 toward "+dLeaf.name});
      if (st.spread>=2) {
        blocked.set(spine+"|"+sLeaf.id,{...pauseLabel,at:sLeaf.id});
        add(sLeaf.id,"pause-3","Paused",sLeaf.name+" paused by "+S(spine),
          S(spine)+" sent PFC PAUSE for priority "+st.priority+" to "+sLeaf.name+": its TC3 egress toward "+S(spine)+" stops, and every RoCE flow from this leaf through "+S(spine)+" waits."+(st.spread>=3?" Its ingress buffer from the server ports fills in turn, so it pauses the senders' NICs.":""),
          [["Paused","priority "+st.priority+" on "+T.port(uplinkOf(sLeaf.id,spine).port)]],{hop:true,leg:3,result:sLeaf.name+" holds TC3 toward "+S(spine)});
      }
      if (st.spread>=3) {
        blocked.set(sNic.id+"|"+sLeaf.id,{...pauseLabel,at:sLeaf.id});
        add(sNic.id,"pause-4","Paused",sNic.name+" stops every priority-3 QP",
          sLeaf.name+" sent PFC PAUSE for priority "+st.priority+" to "+sNic.name+" on "+T.port(sNic.leafPort)+". The NIC stops every priority-3 QP on that port, whatever its destination: the pause has spread from one congested port to the senders.",
          [["Paused","every priority-"+st.priority+" QP on "+sNic.name]],{hop:true,leg:3,result:"Every priority-3 QP on "+sNic.name+" stops"});
      }
    }
    if (c.mark==="uplink"&&hotSt.spread==="server") {
      c.pause=true;
      const victim=[...index.gpus.values()].find((g)=>g.server!==src.server&&g.leaf===sLeaf.id&&g.rail===sNic.rail);
      blocked.set(sNic.id+"|"+sLeaf.id,{...pauseLabel,at:sLeaf.id});
      add(sLeaf.id,"pause","PAUSE","PFC PAUSE p"+H.pfcPriority+" to "+sNic.name,
        "The uplink queue cannot drain as fast as two servers fill it, so "+sLeaf.name+"'s ingress buffer for priority "+H.pfcPriority+" on server port "+T.port(sNic.leafPort)+" crosses xoff: it sends PFC PAUSE upstream, to "+sNic.name+". ECN reacts first, PFC is the fail-safe when the buffer still fills. "+R.headroom+" "+R.quanta,
        pauseFacts(sLeaf.name,sNic.name,T.port(sNic.leafPort)),{from:"uplink",leg:3,result:"PAUSE p"+H.pfcPriority+" sent to "+sNic.name});
      add(sNic.id,"pause-4","Paused",sNic.name+" stops every priority-3 QP",
        sNic.name+" stops every priority-"+H.pfcPriority+" QP on its port, not only this one: its QP to "+(victim?.name??"a GPU on the same leaf")+" never uses "+S(spine)+" yet waits too (a victim flow). This is why the anomaly shows on server-facing interfaces: ECN and PFC counts there, caused by a hash collision on one uplink.",
        [["Paused","every priority-"+H.pfcPriority+" QP on "+sNic.name],["Victim",victim?src.name+" → "+victim.name+" (never uses "+S(spine)+")":"other QPs"]],{hop:true,leg:3,result:"Every priority-3 QP on "+sNic.name+" stops, including the QP to "+(victim?.name??"other GPUs")+" that never uses "+S(spine)});
    }
    return result();
  }

  // One command per step: NX-OS on the switches, Linux (NVIDIA NIC tools) on host steps ("<server> (host)").
  function checkFor(s,c) {
    const {index,sNic,dNic,sLeaf,dLeaf,src,dst}=c, H=c.cfg.hostQos;
    const ck=(on,cmd,why,approx=false)=>({on,cmd,why,approx});
    const dev=(id)=>index.leaves.get(id)?.name??index.spines.get(id)?.name;
    const host=(nic)=>(nic.storage?nic.name.replace(/ NIC$/,""):index.servers.get(nic.server).name)+" (host)";
    const nicOfStep=(id)=>[sNic,dNic,...Object.values(c.branch??{}).map((b)=>b.nic)].find((n)=>n.id===id);
    const hw=(n,counter)=>"cat /sys/class/infiniband/"+n.dev+"/ports/1/hw_counters/"+counter;
    const q=(on,port,why)=>ck(dev(on),"show queuing interface "+T.cmdPort(port),why,true);
    const out=s.facts.find(([k])=>k==="Out")?.[1];
    const pfcWhy=(rx)=>(rx?"RxPPP":"TxPPP")+" for priority "+H.pfcPriority+" grows on the port: PAUSE frames "+(rx?"received":"sent")+"; show queuing pfc-queue detail shows the paused queue";
    switch (s.id) {
      case "ingress": if (s.at.endsWith("-nvsw")) return ck(index.servers.get(src.server).name+" (host)","nvidia-smi topo -m","GPU"+src.rail+" ↔ GPU"+dst.rail+": NV# (NVLink through NVSwitch); NCCL uses it for PXN",true);
      // falls through
      case "post": return ck(host(sNic),"mlnx_qos -i "+sNic.netdev,"Priority trust state: dscp; PFC enabled on priority "+H.pfcPriority+"; dscp2prio maps "+c.dscp+" → "+H.pfcPriority+" and "+H.cnpDscp+" → "+H.cnpPriority,true);
      case "classify": return c.crc?ck(dev(s.at),"show interface "+T.cmdPort(sNic.leafPort)+" counters errors","FCS-Err grows on "+T.port(sNic.leafPort)+": frames with a bad CRC from "+sNic.name+"; the egress port counts them as stomped CRC")
        :ck(dev(s.at),"show policy-map interface "+T.cmdPort(sNic.leafPort)+" input type qos","class-map "+(s.badge?.text==="lossy class!"?"class-default matches the packets (set qos-group 0)":"matching dscp "+c.dscp+" counts the packets, set qos-group 3"));
      case "lookup": {
        if (c.local||s.drop) return ck(dev(s.at),"show ip route "+dNic.ip,s.drop?"no route: every path to "+dLeaf.name+" is down":"directly connected via "+T.cmdPort(dNic.leafPort));
        const m=c.lbr.mode, why="the uplink this QP uses";
        if (m==="high-entropy") return ck(dev(s.at),R.cmd.bth,"the ECMP hash includes the RoCEv2 queue pair ("+R.conf.bth()+")");
        if (m==="dlb"||m==="spray"||m==="pinning") return ck(dev(s.at),R.cmd.dlb,"DLB mode "+(m==="dlb"?"flowlet, flowlet-aging "+c.cfg.loadBalancing.flowletUs:m==="spray"?"per-packet":"with static-pinning "+T.port(sNic.leafPort)+" → the pinned uplink")+", DLB interfaces Eth1/33-36");
        if (m==="selective-spray"&&c.lbr.why==="spray") return ck(dev(s.at),R.cmd.policy(T.cmdPort(sNic.leafPort)),"class dlb-class (match dscp "+H.roceDscp+") with set dlb mode per-packet counts the packets");
        return ck(dev(s.at),R.cmd.hash(sNic.ip,dNic.ip),why+": the outgoing interface the hardware hash picks (≈ syntax; not for DLB groups)",true);
      }
      case "uplink": return q(s.at,c.uplink.port,"qos-group 3 toward "+index.spines.get(c.spine).name+": queue depth above Kmin, WRED/ECN counters for the queue grow (≈ row names)");
      case "transit": return c.held?ck(dev(s.at),"show interface priority-flow-control",pfcWhy(true)+" from "+dLeaf.name)
        :q(s.at,index.uplinks.get(dLeaf.id).find((u)=>u.spine===c.spine).spinePort,"qos-group 3 toward "+dLeaf.name+": transmitted packets grow");
      case "queue": return s.badge?.text==="PFC watchdog: drop"?ck(dev(s.at),"show queuing pfc-queue interface "+T.cmdPort(dNic.leafPort)+" detail","the watchdog shows the queue stuck and shut, with dropped packets")
        :q(s.at,dNic.leafPort,s.drop?"class-default (qos-group 0): tail drops grow":"qos-group "+(s.facts.find(([k])=>k==="Class")?.[1].match(/qos-group (\d)/)?.[1]??"3")+": depth and WRED/ECN counters for the queue (≈ row names)");
      case "deliver": return c.crc?ck(host(dNic),"ethtool -S "+dNic.netdev+" | grep rx_crc_errors_phy","rx_crc_errors_phy grows: frames received with a bad (stomped) CRC")
        :s.drop?ck(host(dNic),hw(dNic,"out_of_sequence"),"grows: packets with a PSN ahead of the expected one, discarded and NAKed")
        :c.mark?ck(host(dNic),hw(dNic,"np_ecn_marked_roce_packets"),"grows: RoCE packets that arrived with CE")
        :ck(host(dNic),"ibv_devinfo -d "+dNic.dev,"state PORT_ACTIVE, active_mtu "+H.mtu+", link_layer Ethernet");
      case "cnp": return ck(host(dNic),hw(dNic,"np_cnp_sent"),"grows: CNPs sent by the notification point");
      case "pause": case "pause-3": return ck(dev(s.at),"show interface priority-flow-control",pfcWhy(false));
      case "pause-2": return ck(dev(s.at),"show interface priority-flow-control",pfcWhy(true));
      case "pause-4": return ck(host(sNic),"ethtool -S "+sNic.netdev+" | grep prio"+H.pfcPriority+"_pause","rx_prio"+H.pfcPriority+"_pause grows: PAUSE frames received from "+sLeaf.name);
      case "stop": return ck(index.servers.get(src.server).name+" (host)","nvidia-smi topo -m","GPU"+src.rail+" ↔ GPU"+dst.rail+": NVLink inside the server",true);
      default:
        if (s.id.startsWith("rate-cut")) { const n=nicOfStep(s.at); return ck(host(n),hw(n,"rp_cnp_handled"),"grows: CNPs this reaction point acted on"); }
        if (s.id.startsWith("cnp")) return q(s.at,(out??"Eth1/1").split(" ")[0],"qos-group 7 (priority level 1): the CNPs go out ahead of the data");
        return ck(dev(s.at)??s.at,"show interface","the port");
    }
  }

  // The header stack per step, outermost first. Group names: Ethernet · IPv4, RoCEv2 (IBTA Annex A17), RoCEv2 CNP, MAC Control.
  const EI="Ethernet · IPv4", RG="RoCEv2 (IBTA Annex A17)", CG="RoCEv2 CNP";
  function packetsFor(steps,c) {
    const {cfg,index,sNic,dNic,sLeaf,dLeaf,spine,local}=c, H=cfg.hostQos, S=(id)=>index.spines.get(id).name;
    const up=(leaf,sp)=>index.uplinks.get(leaf).find((u)=>u.spine===sp);
    const mac=(dev,port)=>(index.leaves.get(dev)?.name??S(dev))+" "+T.port(port)+" MAC";
    const set=(stack,id,key,val)=>stack.map((l)=>l.id===id?{...l,fields:l.fields.map(([k,v])=>[k,k===key?val:v])}:l);
    const get=(stack,id,key)=>stack.find((l)=>l.id===id)?.fields.find(([k])=>k===key)?.[1];
    const eth=(src,dst,type)=>({id:"eth",name:"Ethernet",group:EI,fields:[["src",src.v],["dst",dst.v],["type",type??"0x0800 (IPv4)"]],
      desc:[...(src.d?["src"]:[]),...(dst.d?["dst"]:[])]});
    const D=(v)=>({v,d:true}), M=(v)=>({v});
    const hop=(stack,src,dst)=>stack.map((l)=>l.id==="eth"?eth(src,dst):l.id==="ip"?{...l,fields:l.fields.map(([k,v])=>[k,k==="TTL"?String(Number(v)-1):v])}:l);
    const ce=(stack)=>set(stack,"ip","ECN","11 CE");
    const psn=(qp)=>"0x"+((qp*7919+0x3a7c1)%0xffffff).toString(16);
    const ipL=(src,dst,dscp,ecn,len,extra)=>({id:"ip",name:"IPv4",group:EI,fields:[["src",src],["dst",dst],["DSCP",String(dscp)],["ECN",ecn],["TTL","64"],["DF","set"],["length",String(len)]],approx:["TTL"],...extra});
    const payload=H.mtu, ipLen=20+8+12+16+payload+4;
    const arrival=[eth(M(sNic.mac),D(mac(sLeaf.id,sNic.leafPort))),ipL(sNic.ip,dNic.ip,c.dscp,"10 ECT(0)",ipLen),
      {id:"l4",name:"UDP",group:RG,fields:[["src port",String(c.srcPort)],["dst port","4791"],["length",String(ipLen-20)]]},
      {id:"bth",name:"BTH",group:RG,fields:[["opcode","0x06 RDMA WRITE First"],["dest QP",hex(c.dQp)],["PSN",psn(c.sQp)],["A","0"],["P_Key","0xFFFF"],["TVer","0"]],approx:["PSN"]},
      {id:"reth",name:"RETH",group:RG,fields:[["VA","remote buffer address (from the peer)"],["R_Key","remote key (from the peer)"],["DMA length","1048576 (1 MiB)"]],desc:["VA","R_Key"]},
      {id:"payload",name:"Payload",group:RG,fields:[["bytes",String(payload)]]},
      {id:"icrc",name:"ICRC",group:RG,fields:[["value","CRC over the invariant fields"]],desc:["value"]}];
    // A CNP from the receiving NIC to a sender's QP. ttl: hops already routed.
    const cnp=(to,qp,hops,src,dst)=>[eth(src,dst),ipL(dNic.ip,to.ip,H.cnpDscp,"set by the NIC (≈)",60,{desc:["ECN"],approx:["TTL"]}),
      {id:"l4",name:"UDP",group:CG,fields:[["src port","chosen by the NIC"],["dst port","4791"],["length","40"]],desc:["src port"]},
      {id:"bth",name:"BTH",group:CG,fields:[["opcode","0x81 CNP"],["dest QP",hex(qp)],["PSN","0"],["P_Key","0xFFFF"]],approx:["PSN"]},
      {id:"cnp-rsvd",name:"Reserved",group:CG,fields:[["bytes","16 (reserved, zero)"]],approx:["bytes"]},
      {id:"icrc",name:"ICRC",group:CG,fields:[["value","CRC over the invariant fields"]],desc:["value"]}].map((l)=>l.id==="ip"?{...l,fields:l.fields.map(([k,v])=>[k,k==="TTL"?String(64-hops):v])}:l);
    const pause=(src)=>[eth(D(src),M(T.pauseMac),"0x8808 (MAC Control)"),
      {id:"pfc",name:"PFC",group:"MAC Control (802.1Qbb)",fields:[["opcode","0x0101 (PFC)"],["class-enable vector","0x"+(1<<H.pfcPriority).toString(16).padStart(4,"0")+" (priority "+H.pfcPriority+")"],
        ["time["+H.pfcPriority+"]","0xFFFF quanta"],["other times","0"]],approx:["time["+H.pfcPriority+"]"]}];
    const byId=new Map();
    return Xray.walk(steps,arrival,(s,prev)=>{
      const base=s.from?byId.get(s.from):prev, out=(r)=>{const v=r??{stack:base};byId.set(s.id,v.stack??base);return v;};
      const sp=spine, pfcRead={pfc:["class-enable vector","time["+H.pfcPriority+"]"]};
      const br=c.branch?.[s.id.replace(/^(cnp|rate-cut)-/,"").replace(/-leaf$/,"")];
      switch (s.id) {
        case "ingress": return out({read:{ip:["DSCP","ECN"],l4:["src port"]}});
        case "post": return out({read:{bth:["dest QP"]}});
        case "classify": return out({read:{ip:["DSCP"],...(s.drop?{icrc:["value"]}:{})}});
        case "lookup": return out(local?{stack:hop(base,D(mac(sLeaf.id,dNic.leafPort)),M(dNic.mac)),read:{ip:["dst"]}}
          :{stack:hop(base,D(mac(sLeaf.id,c.uplink?.port??sNic.leafPort)),D(sp?mac(sp,up(sLeaf.id,sp).spinePort):"next hop MAC")),read:{ip:["dst"],l4:["src port"],...(c.mode==="high-entropy"?{bth:["dest QP"]}:{})}});
        case "uplink": return out({stack:ce(base),read:{ip:["ECN"]}});
        case "transit": return out({stack:hop(base,D(mac(sp,up(dLeaf.id,sp).spinePort)),D(mac(dLeaf.id,up(dLeaf.id,sp).port))),read:{ip:["dst","DSCP"]}});
        case "queue": { let st=local?base:hop(base,D(mac(dLeaf.id,dNic.leafPort)),M(dNic.mac)); if (c.mark==="queue") st=ce(st); return out({stack:st,read:{ip:["DSCP","ECN"]}}); }
        case "deliver": return out({read:{ip:["ECN"],bth:["PSN"],icrc:["value"]}});
        case "cnp": return out({stack:cnp(sNic,c.sQp,0,M(dNic.mac),D(mac(dLeaf.id,dNic.leafPort))),read:{bth:["opcode","dest QP"]}});
        case "cnp-leaf": return out({stack:local?hop(base,D(mac(dLeaf.id,sNic.leafPort)),M(sNic.mac)):hop(base,D(mac(dLeaf.id,up(dLeaf.id,sp).port)),D(mac(sp,up(dLeaf.id,sp).spinePort))),read:{ip:["DSCP"]}});
        case "cnp-spine": return out({stack:hop(base,D(mac(sp,up(sLeaf.id,sp).spinePort)),D(mac(sLeaf.id,up(sLeaf.id,sp).port))),read:{ip:["dst","DSCP"]}});
        case "cnp-leaf-2": return out({stack:hop(base,D(mac(sLeaf.id,sNic.leafPort)),M(sNic.mac)),read:{ip:["dst","DSCP"]}});
        case "rate-cut": return out({read:{bth:["dest QP"]}});
        case "pause": return out({stack:c.held?pause(mac(dLeaf.id,up(dLeaf.id,c.st.from).port)):pause(mac(sLeaf.id,sNic.leafPort)),read:pfcRead});
        case "pause-2": return out({read:pfcRead});
        case "pause-3": return out({stack:pause(mac(sp,up(sLeaf.id,sp).spinePort)),read:pfcRead});
        case "pause-4": return out({stack:pause(mac(sLeaf.id,sNic.leafPort)),read:pfcRead});
        case "stop": return out();
        default: {
          if (!br) return out();
          if (s.id==="cnp-"+br.sfx) return out({stack:cnp(br.nic,br.qp,2,D(mac(br.spine,up(br.leaf,br.spine).spinePort)),D(mac(br.leaf,up(br.leaf,br.spine).port))),read:{bth:["dest QP"],ip:["dst"]}});
          if (s.id==="cnp-"+br.sfx+"-leaf") return out({stack:hop(base,D(mac(br.leaf,br.nic.leafPort)),M(br.nic.mac)),read:{ip:["dst"]}});
          if (br.leaf===dLeaf.id) return out({stack:cnp(br.nic,br.qp,1,D(mac(dLeaf.id,br.nic.leafPort)),M(br.nic.mac)),read:{bth:["dest QP"]}});
          return out({read:{bth:["dest QP"]}});
        }
      }
    });
  }

  return {trace,lib:{T,R,lb,classify,MODE}};
})();

if (typeof module!=="undefined") module.exports=AiLab;
