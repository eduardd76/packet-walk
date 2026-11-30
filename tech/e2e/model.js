"use strict";
// End-to-end walk: one packet from a host in the ACI data centre, through the fabric and an L3Out, into Cisco SD-WAN at
// the DC edge, across the overlay to a branch, and back. trace() is a pure function returning a Packet Walk run.
//
// It never re-implements either technology: each segment is the pack's own trace (AciLab.trace, SdwanLab.trace) on the
// expanded config, unchanged, so its facts, switch commands and header stacks are the standalone pack's. This file only
// stitches: the segment that leaves its domain ends in a "handoff" step, the next one starts with a hop across the
// hand-off link and receives that step's packet as flow.arrival, so the x-ray is one continuous packet. Renaming rule:
// SD-WAN steps get "wan-" except the run's first and last; the ACI step that receives from the DC edge is "l3out-in".
const E2eLab = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Aci = typeof AciLab!=="undefined" ? AciLab : require("../aci/model.js");
  const Wan = typeof SdwanLab!=="undefined" ? SdwanLab : require("../sdwan/model.js");
  const LEGS={aci:{label:"Data centre · ACI",color:"#5cc8e6"},wan:{label:"WAN · SD-WAN overlay",color:"#b28cff"}};
  const aciStandby=["Decap","VRF lookup","EPG / BD","Deliver"], wanStandby=["Decap","VPN lookup","Deliver"];
  // flow.unavailableSpine is namespaced, one select for both domains: "aci:<spine>" or "wan:<transport or edge>".
  const unavailable=(value)=>{const m=/^(aci|wan):(.+)$/.exec(value??"");return {aci:m?.[1]==="aci"?m[2]:undefined,wan:m?.[1]==="wan"?m[2]:undefined};};

  // One name per device MAC on the hand-off link, in both directions (the packs name them from their own side).
  function macNames(index) {
    const out=index.l3out, nb=index.neighbor, subIf=nb.interface+(nb.vlan?"."+nb.vlan:"");
    const edgeMac=index.sdwan.edges.get(index.handoff.edge).name+" "+subIf+" MAC", leafMac=index.aci.leaves.get(out.leaf).name+" L3Out MAC ("+out.port+")";
    const map={"router MAC":edgeMac,[subIf+" MAC"]:edgeMac,"BGP peer MAC":leafMac,"L3Out interface MAC":leafMac};
    return (stack)=>stack?.map((l)=>l.id==="eth"?{...l,fields:l.fields.map(([k,v])=>[k,map[v]??v])}:l);
  }
  function trace(cfg,index,flow) {
    const {aci,sdwan}=index.expanded, out=index.l3out, nb=index.neighbor, h=index.handoff;
    const down=unavailable(flow.unavailableSpine);
    const domain=(id)=>index.aci.endpoints.has(id)?"aci":index.sdwan.endpoints.has(id)?"wan":null;
    const from=domain(flow.source), to=domain(flow.destination);
    if (!from||!to) throw new Error("Choose a host in the data centre (ACI) or behind an SD-WAN edge.");
    const aciTrace=(f)=>Aci.trace(aci,index.aci,{...f,unavailableSpine:down.aci});
    const wanTrace=(f)=>Wan.trace(sdwan,index.sdwan,{...f,unavailableSpine:down.wan});
    // Inside one domain the walk is that pack's own trace.
    if (from===to) return from==="aci"?aciTrace(flow):wanTrace(flow);
    const base={protocol:flow.protocol??"TCP",dstPort:flow.dstPort??443,srcPort:flow.srcPort??51000,traffic:"unicast"};
    const ep=(id)=>(domain(id)==="aci"?index.aci:index.sdwan).endpoints.get(id);
    const srcEp=ep(flow.source), dstEp=ep(flow.destination);

    // ---- The segments, in the order the packet crosses them ----
    const segs=[];
    const add=(dom,f)=>{const run=dom==="aci"?aciTrace(f):wanTrace(f);segs.push({domain:dom,flow:f,run,steps:run.steps});return run;};
    if (from==="aci") {
      const a=add("aci",{...base,source:flow.source,destination:"ext",externalIp:dstEp.ip});
      if (a.outcome==="deliver"&&a.external?.l3out===out.id)
        add("wan",{...base,source:"ext",externalIp:srcEp.ip,neighbor:nb.id,destination:flow.destination,arrival:a.steps.at(-1).packet});
    } else {
      const w=add("wan",{...base,source:flow.source,destination:"ext",externalIp:dstEp.ip});
      if (w.outcome==="deliver"&&w.external?.to===nb.id)
        add("aci",{...base,source:"ext",externalIp:srcEp.ip,destination:flow.destination,l3out:out.id,arrival:w.steps.at(-1).packet});
    }
    // The fabric routed it out of another L3Out (e.g. 0.0.0.0/0 via FW-Edge): the walk stops where it leaves the fabric.
    const first=segs[0], other=first.domain==="aci"&&first.run.external?.l3out&&first.run.external.l3out!==out.id?index.aci.l3outs.get(first.run.external.l3out):null;
    const cut=other?first.steps.findIndex((s)=>s.id==="egress-lookup"):-1;
    let stopText=segs.at(-1).run.stopText;
    if (cut>=0) {
      const at=first.steps[cut], route=at.facts.find(([k])=>k==="Route")?.[1], wanEp=dstEp, lan=index.sdwan.lans.get(wanEp.lan);
      const vpnNo=index.sdwan.vpns.get(lan.vpn).vpn, leafName=index.aci.leaves.get(other.leaf).name;
      const peerFw=[...index.aci.firewalls.values()].find((f)=>f.interfaces.some((i)=>i.l3out===other.id));
      stopText="Left via "+other.name+(peerFw?" (to "+peerFw.name+")":"")+", not the SD-WAN hand-off";
      const dcName=index.sdwan.edges.get(h.edge).name;
      const why=lan.vpn!==index.vpn.id?dstEp.name+" ("+dstEp.ip+") is in VPN "+vpnNo+" behind "+index.sdwan.edges.get(lan.edge).name+", but the hand-off carries only VRF "+index.vrf.name+" ↔ VPN "+index.vpn.vpn+
          ": "+out.name+" learns only VPN "+index.vpn.vpn+"'s prefixes from "+dcName+". ":
        dstEp.name+" ("+dstEp.ip+") is on "+dcName+"'s own LAN "+lan.prefix+": "+dcName+" advertises to "+out.name+" only what it learns from OMP (redistribute omp in the BGP VRF address family: the other edges' prefixes in VPN "+vpnNo+"), not its connected LANs. ";
      first.steps=[...first.steps.slice(0,cut+1),{id:"stop",label:"Not handed off",title:stopText,at:at.at,
        detail:why+"In "+index.vrf.name+" the longest match for "+dstEp.ip+" is "+route+" via "+other.name+
          ", so "+leafName+" sends the packet to "+other.peer+" and it never reaches the SD-WAN. The walk stops where it leaves the fabric (the ACI pack shows that L3Out's own path). "+
          (lan.vpn!==index.vpn.id?"To reach VPN "+vpnNo+" you would hand off a second VRF ↔ VPN pair, or leak routes between VPNs.":
            "To reach it, "+dcName+" would also redistribute connected into BGP toward the fabric."),
        facts:[["Destination",dstEp.ip+" · "+dstEp.name+" · VPN "+vpnNo],["Matched route",route+" · "+other.name],["Hand-off",out.name+" ↔ VPN "+index.vpn.vpn+" only"]],
        check:{on:leafName,cmd:"show ip route vrf "+aci.tenant+":"+index.vrf.name+" "+dstEp.ip,
          why:"The best route is "+route+" with next hop "+other.peer+" ("+other.name+"). No route via "+out.peer+" ("+out.name+") covers "+dstEp.ip+".",approx:false},
        packet:at.packet}];
    }

    // ---- Stitch: rename, legs, hops, the hand-off ----
    const aciIds=new Set([...index.aci.leaves.keys(),...index.aci.spines.keys()]);
    // SD-WAN node IDs are namespaced only where they collide with an ACI device (or the web/app endpoint keys).
    const wid=(id)=>aciIds.has(id)||id==="web"||id==="app"?"wan-"+id:id;
    const steps=[], names=macNames(index);
    segs.forEach((seg,i)=>{
      const isFirst=i===0, isLast=i===segs.length-1, wan=seg.domain==="wan";
      seg.from=steps.length;
      seg.steps.forEach((s,k)=>{
        const st={...s,leg:i+1,packet:names(s.packet)};
        if (wan) { st.at=wid(s.at); if (s.id==="transit") st.via=wid(seg.run.spine); }
        if (!isLast&&k===seg.steps.length-1) st.id="handoff";
        else if (wan&&!(isFirst&&k===0)&&!(isLast&&k===seg.steps.length-1)) st.id="wan-"+s.id;
        else if (!wan&&!isFirst&&k===0) st.id="l3out-in";
        if (!isFirst&&k===0) st.hop=true;
        steps.push(st);
      });
      seg.to=steps.length;
    });
    const lastSeg=segs.at(-1), outcome=cut>=0?"unreachable":lastSeg.run.outcome;
    // A drop is marked where it happens (an SD-WAN drop is not a step called "policy").
    if (outcome==="deny"&&!steps.some((s)=>s.drop)) steps.at(-1).drop=true;
    const edge=index.sdwan.edges.get(h.edge), leaf=index.aci.leaves.get(out.leaf);
    const subIf=nb.interface+(nb.vlan?"."+nb.vlan:""), aciIf=out.port+(out.vlan?" vlan-"+out.vlan:"");
    const handText="VRF "+index.vrf.name+" ↔ VPN "+index.vpn.vpn+" · "+out.name+" ↔ "+edge.name+" "+subIf;
    const hand=steps.find((s)=>s.id==="handoff");
    if (hand&&first.domain==="aci") Object.assign(hand,{label:"Hand-off",title:"Hand off to "+edge.name+" (VPN "+index.vpn.vpn+")",
      badge:{text:"→ "+edge.name+" · VPN "+index.vpn.vpn,tone:"rewrite"},
      detail:hand.detail+" The peer "+out.peer+" is "+edge.name+"'s "+subIf+" in VPN "+index.vpn.vpn+": this eBGP hand-off maps VRF "+index.vrf.name+" to VPN "+index.vpn.vpn+
        " (one VRF, one VPN). The fabric's contract has already been applied; from here SD-WAN forwards the packet."});
    if (hand&&first.domain==="wan") Object.assign(hand,{label:"Hand-off",title:"Hand off to "+leaf.name+" ("+out.name+")",
      badge:{text:"→ "+leaf.name+" · VRF "+index.vrf.name,tone:"rewrite"},
      detail:hand.detail+" The peer "+out.ip.split("/")[0]+" is "+leaf.name+"'s "+out.name+" interface ("+aciIf+") in VRF "+index.vrf.name+": this eBGP hand-off maps VPN "+index.vpn.vpn+
        " to VRF "+index.vrf.name+". From here ACI forwards the packet and applies the contract on the leaf where the host is."});

    // ---- Scene: the data centre on the left, the DC edge beside the fabric, transports raised, the branch on the right ----
    const aciEp=from==="aci"?srcEp:dstEp, wanEp=from==="aci"?dstEp:srcEp, wanLan=index.sdwan.lans.get(wanEp.lan);
    const focus=[...new Set([aciEp.leaf,out.leaf,...steps.filter((s)=>index.aci.leaves.has(s.at)).map((s)=>s.at)])];
    const plan=Core.layout.fabric(aci.leaves.map(({id})=>id),aci.spines.map(({id})=>id),focus);
    const nodes={};
    for (const l of aci.leaves) nodes[l.id]={...l,type:"Leaf",label:l.name,xyz:plan.xyz[l.id],
      ...(plan.compact.has(l.id)?{compact:true}:{pipeline:true,...(focus.includes(l.id)?{standby:aciStandby}:{})}),...(l.role?{tag:l.role}:{})};
    for (const s of aci.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:plan.xyz[s.id]};
    const fabricRight=Math.max(...aci.leaves.filter((l)=>!plan.compact.has(l.id)).map((l)=>plan.xyz[l.id][0]))+3.3;
    const dcX=fabricRight+5+2.62, tX=dcX+7, tn=sdwan.transports.length, branchX=tX+(tn-1)*4.4+7;
    const usedEdges=new Set([h.edge,wanLan.edge,...steps.filter((s)=>index.sdwan.edges.has(s.at)).map((s)=>s.at)]);
    const far=[...usedEdges].filter((id)=>id!==h.edge), rest=sdwan.edges.filter((e)=>!usedEdges.has(e.id));
    const edgeX=new Map([[h.edge,dcX],...far.map((id,i)=>[id,branchX+i*7])]);
    sdwan.edges.forEach((e)=>{
      const open=usedEdges.has(e.id), j=rest.indexOf(e);
      const xyz=open?[edgeX.get(e.id),.6,.1]:[branchX+(j-(rest.length-1)/2)*2.6,.6,-3.1];
      const busy=steps.some((s)=>s.at===wid(e.id));
      nodes[wid(e.id)]={type:"Edge",label:e.name,tep:e.systemIp,xyz,...(!open?{compact:true}:e.id===down.wan&&!busy?{}:{pipeline:true,standby:wanStandby})};
    });
    sdwan.transports.forEach((t,i)=>{ nodes[wid(t.id)]={type:"Transport",label:t.name+" · "+t.color,xyz:[tX+i*4.4,3.1,-2.9]}; });
    const ctl=sdwan.controllers[0];
    nodes[wid(ctl.id)]={type:"Controller",label:ctl.name,xyz:[tX+(tn-1)*2.2,4.7,-5.3]};
    const aciPort=aciEp.port+" · VLAN "+aciEp.vlan, wanPort=wanLan.interface+" · VPN "+index.sdwan.vpns.get(wanLan.vpn).vpn;
    // Hosts stand in front of their device and a little outward, so their labels clear the device's name.
    const host=(e,port,x)=>({type:"Endpoint",label:e.name,port,xyz:[x,0,4.6]});
    const aciHost=host(aciEp,aciPort,plan.xyz[aciEp.leaf][0]-1.8), wanHost=host(wanEp,wanPort,edgeX.get(wanLan.edge)+1.8);
    nodes.web=from==="aci"?aciHost:wanHost; nodes.app=from==="aci"?wanHost:aciHost;
    // Centre the whole walk on x = 0.
    const xs=Object.values(nodes).map((n)=>n.xyz[0]), shift=(Math.min(...xs)+Math.max(...xs))/2;
    for (const n of Object.values(nodes)) n.xyz=[Math.round((n.xyz[0]-shift)*1000)/1000,n.xyz[1],n.xyz[2]];
    const links=[["web",from==="aci"?aciEp.leaf:wid(wanLan.edge)],["app",from==="aci"?wid(wanLan.edge):aciEp.leaf],...aci.links.map(([a,b])=>[a,b]),
      ...sdwan.tlocs.map((t)=>[wid(t.edge),wid(t.transport)]),
      ...sdwan.edges.filter((e)=>usedEdges.has(e.id)&&e.id!==down.wan).map((e)=>[wid(e.id),wid(ctl.id),{kind:"control"}]),
      [out.leaf,wid(h.edge),{kind:"peer",label:aciIf+" ↔ "+subIf+" · eBGP"}]];

    const aciSeg=segs.find((s)=>s.domain==="aci");
    return {nodes,links,steps,outcome,spine:steps.some((s)=>s.id==="transit")?aciSeg.run.spine:undefined,
      unavailableSpine:down.aci??(down.wan&&wid(down.wan)),local:false,learned:true,traffic:"unicast",flooded:false,
      protocol:base.protocol,dstPort:base.dstPort,srcPort:base.srcPort,source:srcEp,destination:dstEp,host:dstEp.name,
      legs:segs.map((s)=>LEGS[s.domain]),packet:names(segs[0].run.packet),handoff:{text:handText,l3out:out.id,edge:h.edge,vrf:index.vrf.name,vpn:index.vpn.vpn},
      segments:segs.map(({domain:d,flow:f,from:a,to:b,run})=>({domain:d,flow:f,from:a,to:b,outcome:run.outcome})),
      ...(stopText?{stopText}:{}),...(outcome==="deliver"&&lastSeg.run.deliverText?{deliverText:lastSeg.run.deliverText}:{})};
  }
  return {trace,unavailable,macNames};
})();

if (typeof module!=="undefined") module.exports=E2eLab;
