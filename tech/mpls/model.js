"use strict";
// MPLS L3VPN + Segment Routing forwarding model (IOS XR provider core). trace() is a pure function returning a
// Packet Walk run.
//
// What it models:
// - The CE-facing interface puts the packet in a VRF. The VRF table holds the routes of its own sites and the
//   VPNv4 routes it imports: a route is imported when one of its export route targets is in the VRF's import list.
//   The RD only makes the VPNv4 route unique; it never decides import.
// - Longest-prefix match in the VRF. A VPNv4 route's next hop is the egress PE's loopback, and it carries the VPN
//   label that PE allocated (per prefix or per VRF).
// - IS-IS SPF from the ingress PE (equal-cost ties keep the first path found: lower distance, then config order), skipping an unavailable router.
// - Transport: SR-MPLS (label = SRGB base + the egress PE's prefix-SID index, the same on every router) or LDP
//   (labels local to each router, so they change hop by hop). P routers swap the top label only; the penultimate
//   hop pops it (PHP) or swaps it to explicit-null (0); the egress PE reads the VPN label.
// - TTL in the uniform model (IOS XR default): P routers decrement the label TTL, never the IP TTL.
// Simplifications are listed in the pack's Model scope notes.
const MplsLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const standbyPE=["VRF lookup","Push","VPN label"], standbyP=["Swap"];
  const ARRIVAL_TTL=64;
  const Dialects = typeof MplsDialects!=="undefined" ? MplsDialects : require("./dialects.js");

  // VPN labels: each PE allocates from its dynamic range (24000 and up on IOS XR), after the LDP bindings. Values
  // are deterministic but illustrative: one per site (per-prefix) or one per VRF (per-vrf), in config order.
  function vpnLabel(cfg,site) {
    const vrfOf=(id)=>cfg.vrfs.find((v)=>v.id===id), pe=vrfOf(site.vrf).pe;
    let next=24000+cfg.routers.length;
    for (const v of cfg.vrfs.filter((x)=>x.pe===pe)) {
      const sites=cfg.sites.filter((s)=>s.vrf===v.id);
      if (v.labelMode==="per-vrf") { if (v.id===site.vrf) return next; next++; continue; }
      for (const s of sites) { if (s.id===site.id) return next; next++; }
    }
    return next;
  }
  // The LDP label router r binds locally to FEC <loopback of f>/32 (illustrative, but different on every router).
  function ldpLabel(cfg,r,f) {
    const n=cfg.routers.length, i=cfg.routers.findIndex(({id})=>id===r), j=cfg.routers.findIndex(({id})=>id===f);
    return 24000+((j-i-1+n)%n);
  }

  // The VPNv4 table: one route per site, with the RD and export RTs of its VRF and the PE loopback as next hop.
  const vpnv4=(cfg,index)=>cfg.sites.map((site)=>{
    const vrf=index.vrfs.get(site.vrf), pe=index.routers.get(vrf.pe);
    return {rd:vrf.rd,prefix:site.prefix,p:parsePrefix(site.prefix),nh:pe.loopback,pe,vrf,site,export:vrf.export,label:vpnLabel(cfg,site)};
  });

  // Longest-prefix match in one VRF on its PE: its own sites, and the remote routes it imports by route target.
  // Routes that cover the address but are not imported are kept to explain the miss.
  function vrfLookup(cfg,index,vrf,ip) {
    const n=ipNumber(ip), covering=vpnv4(cfg,index).filter((r)=>inPrefix(r.p,n));
    const own=(r)=>r.vrf.id===vrf.id, remote=(r)=>r.pe.id!==vrf.pe;
    const imports=(r)=>remote(r)&&r.export.some((rt)=>vrf.import.includes(rt));
    const usable=covering.filter((r)=>own(r)||imports(r)).sort((a,b)=>b.p.length-a.p.length||Number(own(b))-Number(own(a)));
    const best=usable[0]??null;
    const rejected=covering.filter((r)=>remote(r)&&!imports(r)&&(!best||r.p.length>best.p.length));
    return {best,rejected};
  }

  // IS-IS SPF from one router. Ties keep the first predecessor (lower distance first, then config order);
  // ties[] records equal-cost alternatives so the trace can say a real router would load-share.
  function spf(cfg,index,from,down) {
    const order=new Map(cfg.routers.map((r,i)=>[r.id,i]));
    const dist=new Map([[from,0]]), prev=new Map(), ties=new Map([[from,[]]]), done=new Set();
    for (;;) {
      let u=null;
      for (const [id,d] of dist) if (!done.has(id)&&(u===null||d<dist.get(u)||d===dist.get(u)&&order.get(id)<order.get(u))) u=id;
      if (u===null) break;
      done.add(u);
      for (const {to,metric} of index.adjacent.get(u)) {
        if (to===down||done.has(to)) continue;
        const d=dist.get(u)+metric;
        if (!dist.has(to)||d<dist.get(to)) { dist.set(to,d); prev.set(to,u); ties.set(to,[u]); }
        else if (d===dist.get(to)) ties.get(to).push(u);
      }
    }
    const path=(to)=>{
      if (!dist.has(to)) return null;
      const p=[to];
      while (p[0]!==from) p.unshift(prev.get(p[0]));
      return p;
    };
    return {dist,path,ecmp:(p)=>p.some((id)=>ties.get(id).length>1)};
  }

  // ---- One CLI command per step (IOS XR), filled from the trace ----
  function checkFor(s,c) {
    const on=c.nodes[s.at]?.label??c.srcPe.name;
    const ck=(cmd,why,approx=false,where=on)=>({on:where,cmd,why,approx});
    const vrf=c.vrf.name, r=c.route;
    const hop=c.hops.find((h)=>h.step===s.id);
    switch (s.id) {
      case "ingress": return ck("show running-config interface "+c.srcSite.interface,
        "vrf "+vrf+" under the interface: packets from this CE are looked up in VRF "+vrf+". IOS XE: vrf forwarding "+vrf+"; Junos: the interface is listed in routing-instances "+vrf+".");
      case "lookup":
        if (!r) return ck("show route vrf "+vrf+" "+c.dstIp,"% Network not in table: VRF "+vrf+" holds no route that covers "+c.dstIp+". IOS XE: show ip route vrf "+vrf+" "+c.dstIp+"; Junos: show route table "+vrf+".inet.0 "+c.dstIp+".");
        if (c.local) return ck("show route vrf "+vrf+" "+c.dstIp,"The route to "+r.prefix+" is learned from the CE on "+r.site.interface+": the packet never enters the core.",true);
        if (c.nhDown) return ck("show bgp vpnv4 unicast vrf "+vrf+" "+r.prefix,"No usable path: the one via "+r.nh+" is gone (BGP session down, or next hop "+r.nh+" inaccessible once its /32 leaves the IGP).",true);
        return ck("show bgp vpnv4 unicast vrf "+vrf+" "+r.prefix,"Listed under this VRF's RD "+c.vrf.rd+" with Source RD "+r.rd+": one path from "+r.nh+", Received Label "+r.label+", Extended community RT:"+r.export.join(" RT:")+
          ". The same command works on IOS XE; Junos: show route table "+vrf+".inet.0 "+r.prefix+" detail.",true);
      case "resolve":
        if (!c.ldp&&!c.sid) return ck("show isis segment-routing label table","No entry for "+r.nh+"/32: "+r.pe.name+" advertises no prefix-SID, so there is no SR label to it. show mpls forwarding prefix "+r.nh+"/32 shows no SR label either.",true);
        if (c.ldp&&c.ldpBreak===0) return ck("show mpls ldp neighbor",c.srcPe.name+" runs no LDP, so it has no label bindings at all.",true);
        if (c.ldp&&c.ldpBreak===1) return ck("show mpls ldp bindings "+r.nh+"/32","No remote binding from "+c.next.name+": it runs no LDP (show mpls ldp neighbor does not list it), so the outgoing label is Unlabelled.",true);
        if (c.ldp) return ck("show mpls ldp bindings "+r.nh+"/32","Remote binding from "+c.next.name+" ("+c.next.loopback+":0): "+(c.path.length===2?(c.expNull?"ExpNull: "+c.srcPe.name+" pushes label 0 above the VPN label.":"ImpNull: "+c.srcPe.name+" pushes only the VPN label."):"label "+c.out(0)+", the label "+c.srcPe.name+" pushes.")+" Its own local binding is different: LDP labels are local to each router. IOS XE: show mpls ldp bindings "+r.nh+" 32; Junos: show ldp database.",true);
        return ck("show mpls forwarding prefix "+r.nh+"/32","Outgoing Label "+c.outText(0)+" toward "+c.next.name+(c.path.length===2?": "+r.pe.name+" is the next hop and asked for "+(c.expNull?"explicit-null":"implicit-null")+", so its SR label "+c.sidLabel+" is not used":
          ": prefix-SID index "+r.pe.sidIndex+" + SRGB base "+c.srgb.base)+". show isis segment-routing label table lists "+c.sidLabel+" for "+r.nh+"/32. IOS XE: show mpls forwarding-table "+r.nh+" 32; Junos: show route table inet.3 "+r.nh+".",c.path.length===2);
      case "impose": return ck("show cef vrf "+vrf+" "+c.dstIp,"via "+r.nh+"/32, next hop "+c.next.name+", labels imposed {"+(c.imposed.length===1?"ImplNull ":"")+c.imposed.join(" ")+"}. IOS XE: show ip cef vrf "+vrf+" "+c.dstIp+" detail; Junos: show route forwarding-table vpn "+vrf+" destination "+c.dstIp+".",true);
      case "unlabelled": return ck("show mpls forwarding labels "+hop.in,"Outgoing Label Unlabelled toward "+hop.nextName+": no LDP binding from it. The router removes the label stack and sends a plain IP packet.",true);
      case "vpn-label": return ck("show mpls forwarding labels "+r.label,c.perVrf?"Outgoing Label Aggregate, Prefix or ID "+vrf+": Per-VRF Aggr[V]: the label selects the VRF, then an IP lookup.":
        "Outgoing Label Unlabelled, Prefix or ID "+r.prefix+"[V], via the CE on "+r.site.interface+": the label points straight at the CE, no IP lookup.",true);
      case "egress-lookup": return ck("show route vrf "+vrf+" "+c.dstIp,r.prefix+" learned from the CE on "+r.site.interface+".",true);
      case "deliver": return ck("show arp vrf "+vrf,"The CE's address on "+r.site.interface+" is Dynamic ARPA: "+on+" rewrites the Ethernet header to the CE's MAC (the twin does not hold the CE's addresses). IOS XE: show ip arp vrf "+vrf+"; Junos: show arp vpn "+vrf+".",true);
      case "stop":
        if (c.srcDown) return ck("show isis neighbors","On a neighbour: no adjacency to "+c.srcPe.name+" any more; show bgp vpnv4 unicast summary on the other PEs shows the session to "+c.srcPe.loopback+" down.",true,c.neighbour);
        if (c.ldpBreak>1) return ck("show route "+c.dstIp,"% Network not in table: the global table has no route for a customer address, so the unlabelled packet is dropped.",true);
        if (!r&&c.rtMiss) return ck("show bgp vpnv4 unicast rd "+c.rtMiss.rd+" "+c.rtMiss.prefix+" detail","On "+c.rtMiss.pe.name+": Extended community RT:"+c.rtMiss.export.join(" RT:")+". "+c.srcPe.name+(c.retained?" keeps the route but does not import it into "+vrf:
          " discards the update: no VRF on it imports that RT (automatic route-target filtering; retain route-target all keeps it)")+". Compare show running-config vrf "+vrf+" on "+c.srcPe.name+": import route-target "+c.vrf.import.join(", ")+".",true,c.rtMiss.pe.name);
        if (!r) return ck("show route vrf "+vrf+" "+c.dstIp,"% Network not in table.");
        if (c.nhDown) return ck("show route "+r.nh+"/32","% Network not in table: the next hop "+r.nh+" is not reachable in the IGP.",true);
        if (c.noLabel) return ck("show mpls forwarding prefix "+r.nh+"/32","No labelled path to "+r.nh+": the outgoing label is missing or Unlabelled.",true);
        if (c.noHost) return ck("show route vrf "+vrf+" "+c.dstIp,"The route covers "+c.dstIp+" and points at the CE, but no host has that address: the twin stops here.",true);
        return ck("show route vrf "+vrf+" "+c.dstIp,"The route to "+c.dstIp+".",true);
      default:
        if (hop) return ck("show mpls forwarding labels "+hop.in,"Local Label "+hop.in+", Outgoing Label "+hop.outText+", next hop "+hop.nextName+(c.ldp?" (LDP: the label changes hop by hop).":" (SR: the same label on every router with a uniform SRGB).")+
          " IOS XE: show mpls forwarding-table labels "+hop.in+"; Junos: show route table mpls.0 label "+hop.in+".",true);
        return null;
    }
  }

  // ---- The same, in Arista EOS: one command per step, filled from the trace ----
  // Route targets print as Route-Target-AS:65000:100 (or Route-Target-IP:10.0.0.1:100); output wording is from memory (≈).
  const eosRt=(list)=>list.map((rt)=>(/^\d+:/.test(rt)?"Route-Target-AS:":"Route-Target-IP:")+rt).join(" ");
  function checkForEos(s,c) {
    const on=c.nodes[s.at]?.label??c.srcPe.name;
    const ck=(cmd,why,approx=true,where=on)=>({on:where,cmd,why,approx});
    const vrf=c.vrf.name, r=c.route, tunnel=c.ldp?"LDP tunnel":"IS-IS SR tunnel";
    const hop=c.hops.find((h)=>h.step===s.id);
    switch (s.id) {
      case "ingress": return ck("show running-config interfaces "+c.srcSite.interface,
        "no switchport and vrf "+vrf+" under the interface: packets from this CE are looked up in VRF "+vrf+". The VRF itself is vrf instance "+vrf+"; its rd and route-target import/export vpn-ipv4 live under vrf "+vrf+" in router bgp.",false);
      case "lookup":
        if (!r) return ck("show ip route vrf "+vrf+" "+c.dstIp,"No route in VRF "+vrf+" covers "+c.dstIp+": nothing is listed under the codes.");
        if (c.local) return ck("show ip route vrf "+vrf+" "+c.dstIp,"The route to "+r.prefix+" is the CE's, on "+r.site.interface+": the packet never enters the core.");
        if (c.nhDown) return ck("show bgp vpn-ipv4 "+r.prefix+" detail","No usable path: the one via "+r.nh+" is gone (the BGP session is down, or the next hop "+r.nh+" is unresolved once its /32 leaves the IGP).");
        return ck("show bgp vpn-ipv4 "+r.prefix+" detail","Route distinguisher "+r.rd+": one path from "+r.nh+", remote label "+r.label+", Extended Community: "+eosRt(r.export)+
          ". show ip route vrf "+vrf+" "+c.dstIp+" lists it as B I "+r.prefix+" via "+r.nh+" with its labels.");
      case "resolve":
        if (!c.ldp&&!c.sid) return ck("show isis segment-routing prefix-segments","No entry for "+r.nh+"/32: "+r.pe.name+" advertises no prefix segment, so there is no SR label to it, and show isis segment-routing tunnel has no tunnel to "+r.nh+"/32.");
        if (c.ldp&&c.ldpBreak===0) return ck("show mpls ldp neighbor",c.srcPe.name+" runs no LDP, so it has no label bindings at all.");
        if (c.ldp&&c.ldpBreak===1) return ck("show mpls ldp bindings "+r.nh+"/32","No remote binding from "+c.next.name+": it runs no LDP (show mpls ldp neighbor does not list it), so there is no outgoing label.");
        if (c.ldp) return ck("show mpls ldp bindings "+r.nh+"/32","Remote binding from "+c.next.name+" ("+c.next.loopback+":0): "+(c.path.length===2?(c.expNull?"explicit-null: "+c.srcPe.name+" pushes label 0 above the VPN label.":"implicit-null: "+c.srcPe.name+" pushes only the VPN label."):"label "+c.out(0)+", the label "+c.srcPe.name+" pushes.")+
          " Its own local binding is different: LDP labels are local to each router. show mpls ldp tunnel lists the LDP tunnel to "+r.nh+"/32.");
        return ck("show isis segment-routing tunnel","Endpoint "+r.nh+"/32 via "+c.next.name+", labels "+(c.out(0)==="pop"?"[ ] (implicit-null)":"["+c.out(0)+"]")+(c.path.length===2?": "+r.pe.name+" is the next hop and asked for "+(c.expNull?"explicit-null":"implicit-null")+", so its SR label "+c.sidLabel+" is not used":
          ": prefix-SID index "+r.pe.sidIndex+" + SRGB base "+c.srgb.base+" (mpls label range isis-sr; EOS default 900000)")+". show isis segment-routing prefix-segments lists index "+r.pe.sidIndex+" for "+r.nh+"/32.");
      case "impose": return ck("show ip route vrf "+vrf+" "+c.dstIp,"B I "+r.prefix+" via "+r.nh+"/32, "+tunnel+", label "+r.label+"; via "+c.next.name+", labels ["+c.imposed.join(" ")+"] (the "+tunnel+" adds "+(c.imposed.length===1?"none: implicit-null":c.imposed[0])+"). show tunnel fib lists the tunnel to "+r.nh+"/32.");
      case "unlabelled": return ck("show mpls lfib route "+hop.in,"No outgoing label toward "+hop.nextName+": no LDP binding from it. The router removes the label stack and sends a plain IP packet.");
      case "vpn-label": return ck("show mpls lfib route "+r.label,c.perVrf?"BGP VPN label "+r.label+" for VRF "+vrf+" (one label per VRF): pop, then an IP lookup in "+vrf+".":
        "BGP VPN label "+r.label+" for "+r.prefix+" in VRF "+vrf+": pop and forward to the CE on "+r.site.interface+", no IP lookup (the twin's per-prefix mode; EOS allocates one VPN label per VRF by default: show mpls lfib route lists it as B3 … via I, ipv4, vrf "+vrf+").");
      case "egress-lookup": return ck("show ip route vrf "+vrf+" "+c.dstIp,r.prefix+" learned from the CE on "+r.site.interface+".");
      case "deliver": return ck("show arp vrf "+vrf,"The CE's address on "+r.site.interface+": "+on+" rewrites the Ethernet header to the CE's MAC (the twin does not hold the CE's addresses).");
      case "stop":
        if (c.srcDown) return ck("show isis neighbors","On a neighbour: no adjacency to "+c.srcPe.name+" any more; show bgp vpn-ipv4 summary on the other PEs shows the session to "+c.srcPe.loopback+" down.",true,c.neighbour);
        if (c.ldpBreak>1) return ck("show ip route "+c.dstIp,"No route in the default VRF: the global table has no route for a customer address, so the unlabelled packet is dropped.");
        if (!r&&c.rtMiss) return ck("show bgp vpn-ipv4 "+c.rtMiss.prefix+" detail","On "+c.rtMiss.pe.name+": route distinguisher "+c.rtMiss.rd+", Extended Community: "+eosRt(c.rtMiss.export)+". "+c.srcPe.name+(c.retained?" keeps the route for another VRF but does not import it into "+vrf:
          " imports it into no VRF")+". Compare show running-config section router bgp on "+c.srcPe.name+": vrf "+vrf+", route-target import vpn-ipv4 "+c.vrf.import.join(", ")+".",true,c.rtMiss.pe.name);
        if (!r) return ck("show ip route vrf "+vrf+" "+c.dstIp,"No route in VRF "+vrf+" covers "+c.dstIp+".");
        if (c.nhDown) return ck("show ip route "+r.nh+"/32","No route: the next hop "+r.nh+" is not reachable in the IGP.");
        if (c.noLabel) return c.ldp?ck("show mpls ldp bindings "+r.nh+"/32","No labelled path to "+r.nh+": no binding from the next hop."):ck("show isis segment-routing tunnel","No tunnel to "+r.nh+"/32: no labelled path.");
        if (c.noHost) return ck("show ip route vrf "+vrf+" "+c.dstIp,"The route covers "+c.dstIp+" and points at the CE, but no host has that address: the twin stops here.");
        return ck("show ip route vrf "+vrf+" "+c.dstIp,"The route to "+c.dstIp+".");
      default:
        if (hop) return ck("show mpls lfib route "+hop.in,"In label "+hop.in+": "+(hop.out==="pop"?"pop":hop.out===0?"swap to explicit-null (0)":"swap to "+hop.out)+", next hop "+hop.nextName+(c.ldp?" (LDP: the label changes hop by hop).":" (SR: the same label on every router with a uniform SRGB)."));
        return null;
    }
  }

  // ---- The same, in Juniper Junos (MX, Junos 23.x): one operational command per step, filled from the trace ----
  // A VRF is a routing instance (CUST-A.inet.0); received VPN routes sit in bgp.l3vpn.0 and resolve their protocol next
  // hop in inet.3 only (an LSP: L-ISIS for SR, LDP); P routers switch on mpls.0. Output wording is from memory (≈).
  const jnRt=(list)=>list.map((rt)=>"target:"+rt).join(" ");
  function checkForJunos(s,c) {
    const on=c.nodes[s.at]?.label??c.srcPe.name;
    const ck=(cmd,why,approx=true,where=on)=>({on:where,cmd,why,approx});
    const vrf=c.vrf.name, r=c.route, table=vrf+".inet.0", proto=c.ldp?"LDP/9":"L-ISIS/14";
    const hop=c.hops.find((h)=>h.step===s.id);
    const hidden=(x)=>"show route table bgp.l3vpn.0 "+x.rd+":"+x.prefix+" hidden extensive";
    const push=(v)=>v==="pop"?"Pop":v===0?"Swap 0":"Swap "+v;
    switch (s.id) {
      case "ingress": return ck("show route instance "+vrf+" detail",
        vrf+": Type vrf, Interfaces: "+c.srcSite.interface+", Route-distinguisher: "+c.vrf.rd+" (the instance's vrf-target or vrf-import and vrf-export policies follow). The interface is listed in routing-instances "+vrf+" (instance-type vrf), so packets from this CE are looked up in "+table+".");
      case "lookup":
        if (!r) return ck("show route table "+table+" "+c.dstIp,"Nothing is listed: no route in "+table+" covers "+c.dstIp+".");
        if (c.local) return ck("show route table "+table+" "+c.dstIp,"The route to "+r.prefix+" is the CE's, out of "+r.site.interface+": the packet never enters the core.");
        if (c.nhDown) return ck(hidden(r),"The path from "+r.nh+" is hidden: Next hop type: Unusable, because its protocol next hop "+r.nh+" no longer resolves in inet.3 (its lo0.0 left the IGP, so the LSP is gone); once the BGP session to "+r.nh+" drops the route is withdrawn altogether. Nothing for "+r.prefix+" is active in "+table+".");
        if (c.noLabel) return ck("show route table "+table+" "+c.dstIp+" hidden detail",r.prefix+" from "+r.nh+" is listed only with hidden: Route Distinguisher: "+r.rd+", Protocol next hop "+r.nh+", Next hop type: Unusable, VPN Label: "+r.label+", Communities: "+jnRt(r.export)+
          ". BGP resolves the protocol next hop in inet.3 only, and there is no LSP to "+r.nh+" (next step), so show route table "+table+" "+c.dstIp+" lists nothing.");
        return ck("show route table "+table+" "+c.dstIp+" detail",r.prefix+" *[BGP/170] from "+r.nh+": Route Distinguisher: "+r.rd+", Protocol next hop "+r.nh+", VPN Label: "+r.label+", Communities: "+jnRt(r.export)+", Primary Routing Table bgp.l3vpn.0 (show route table bgp.l3vpn.0 lists it as "+r.rd+":"+r.prefix+"). "+
          "BGP resolves the protocol next hop in inet.3 only (next step): without an LSP to "+r.nh+" the route would stay hidden.");
      case "resolve":
        if (!c.ldp&&!c.sid) return ck("show route table inet.3 "+r.nh+"/32","No route: "+r.pe.name+" advertises no prefix-SID for its lo0.0, so there is no L-ISIS (SR) route to "+r.nh+" in inet.3. The VPN route stays hidden in bgp.l3vpn.0 (Next hop type: Unusable) and never becomes active in "+table+".");
        if (c.ldp&&c.ldpBreak===0) return ck("show ldp neighbor",c.srcPe.name+" runs no LDP: no neighbours, no LDP routes in inet.3, so the VPN route is hidden.");
        if (c.ldp&&c.ldpBreak>0) return ck("show route table inet.3 "+r.nh+"/32","No LDP route to "+r.nh+"/32 in inet.3. LDP ordered control: "+c.breaker.name+" runs no LDP, so the router before it never received a label for the FEC and advertised none upstream; show ldp database on "+c.srcPe.name+" has no input label for "+r.nh+"/32. The VPN route stays hidden (Next hop type: Unusable).");
        if (c.ldp) return ck("show route table inet.3 "+r.nh+"/32",r.nh+"/32 *["+proto+"] to "+c.next.name+", "+(c.path.length===2?(c.expNull?"Push 0: "+r.pe.name+" advertised explicit-null.":"no label pushed: "+r.pe.name+" advertised implicit-null (label 3)."):"Push "+c.out(0)+": the label "+c.next.name+" advertised.")+
          " show ldp database session "+c.next.loopback+" lists it as the input label for "+r.nh+"/32; "+c.srcPe.name+"'s own output label differs: LDP labels are local to each router. With SR running too, L-ISIS/14 would also be in inet.3 and LDP/9 wins by default ≈.");
        return ck("show route table inet.3 "+r.nh+"/32",r.nh+"/32 *["+proto+"] to "+c.next.name+(c.path.length===2?": "+r.pe.name+" is the next hop and asked for "+(c.expNull?"explicit-null: Push 0":"implicit-null: no label pushed")+", so its SR label "+c.sidLabel+" is not used":
          ", Push "+c.sidLabel+": prefix-SID index "+r.pe.sidIndex+" + SRGB "+c.srgb.base+" (source-packet-routing srgb start-label "+c.srgb.base+" index-range "+c.srgb.size+" under protocols isis)")+". BGP resolves "+r.nh+" here, in inet.3, never in inet.0.",c.path.length===2);
      case "impose": return ck("show route forwarding-table vpn "+vrf+" destination "+c.dstIp+" extensive","Destination "+r.prefix+": indirect next hop via "+r.nh+", to "+c.next.name+", Label operation: "+(c.imposed.length>1?"Push "+r.label+", Push "+c.imposed[0]+"(top)":"Push "+r.label)+
        ". The VPN label is at the bottom (S=1)"+(c.imposed.length>1?", the transport label on top.":"; "+r.pe.name+" asked for implicit-null, so no transport label goes on top."));
      case "vpn-label": return ck("show route table mpls.0 label "+r.label,c.perVrf?r.label+" *[VPN/0] to table "+vrf+".inet.0 via lsi.0 ("+vrf+"), Pop: vrf-table-label gives the routing instance one label; it points at an lsi logical interface, so "+on+" pops it and does an IP lookup in "+vrf+".inet.0.":
        r.label+" *[VPN/170] Pop, to the CE via "+r.site.interface+": Junos's default per-next-hop label (one VPN label per CE next hop, the twin's per-prefix mode): pop and send straight to the CE, no IP lookup.");
      case "egress-lookup": return ck("show route table "+vrf+".inet.0 "+c.dstIp,r.prefix+" via the CE on "+r.site.interface+".");
      case "deliver": return ck("show arp vpn "+vrf,"The CE's address on "+r.site.interface+": "+on+" rewrites the Ethernet header to the CE's MAC (the twin does not hold the CE's addresses).");
      case "stop":
        if (c.srcDown) return ck("show isis adjacency","On a neighbour: no adjacency to "+c.srcPe.name+" any more; show bgp summary on the other PEs shows the session to "+c.srcPe.loopback+" down (Active or Connect).",true,c.neighbour);
        if (!r&&c.rtMiss) return ck("show route table bgp.l3vpn.0 "+c.rtMiss.rd+":"+c.rtMiss.prefix+" detail","On "+c.rtMiss.pe.name+": Communities: "+jnRt(c.rtMiss.export)+". "+c.srcPe.name+(c.retained?" keeps the route in bgp.l3vpn.0 for another routing instance, but the vrf-import of "+vrf+" rejects it":
          " does not keep it: no vrf-import on it accepts that target (keep all under the BGP group would keep it, still not imported)")+". Compare show route instance "+vrf+" detail on "+c.srcPe.name+": it imports "+jnRt(c.vrf.import)+".",true,c.rtMiss.pe.name);
        if (!r) return ck("show route table "+table+" "+c.dstIp,"Nothing is listed: no route in "+table+" covers "+c.dstIp+".");
        if (c.nhDown) return ck("show route table inet.3 "+r.nh+"/32","No route: "+r.nh+" is not reachable, so there is no LSP to it.");
        if (c.noLabel) return ck(hidden(r),r.rd+":"+r.prefix+" is hidden: Next hop type: Unusable, protocol next hop "+r.nh+" has no route in inet.3. The route never becomes active in "+table+", so "+on+" has nothing to forward with.");
        if (c.noHost) return ck("show route table "+table+" "+c.dstIp,"The route covers "+c.dstIp+" and points at the CE, but no host has that address: the twin stops here.");
        return ck("show route table "+table+" "+c.dstIp,"The route to "+c.dstIp+".");
      default:
        if (hop) {
          const pen=hop.step==="penultimate";
          return ck("show route table mpls.0 label "+hop.in,hop.in+" *["+proto+"] to "+hop.nextName+", "+push(hop.out)+(pen?"; the entry used is "+hop.in+"(S=0) (same action): mpls.0 lists every label twice, and the (S=0) twin matches when more labels follow, here the VPN label.":
            c.ldp?" (LDP: the label changes hop by hop).":" (SR: the same label on every router with a uniform SRGB)."));
        }
        return null;
    }
  }

  // ---- The same, in Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): one show command per step, filled from the trace ----
  // A VRF is a VPRN service (numeric service-id, customer "1") whose CE interface sits on a SAP; a received VPN-IPv4
  // route resolves its next hop only through the tunnel table (auto-bind-tunnel), never the route table. Output
  // wording is from memory (≈).
  const srRt=(list)=>list.map((rt)=>"target:"+rt).join(" ");
  function checkForSros(s,c) {
    const on=c.nodes[s.at]?.label??c.srcPe.name;
    const ck=(cmd,why,approx=true,where=on)=>({on:where,cmd,why,approx});
    const vrf=c.vrf.name, r=c.route, svc=c.svcOf(c.vrf), owner=c.ldp?"ldp":"isis (0)", tunneled=c.ldp?"LDP":"SR-ISIS";
    const hop=c.hops.find((h)=>h.step===s.id);
    const bgp=(x)=>"show router bgp routes vpn-ipv4 "+x.prefix+" hunt";
    const ce=(site)=>"interface \"to-ce-"+site.id+"\" (sap "+site.interface+")";
    const filter="auto-bind-tunnel resolution filter with resolution-filter "+(c.ldp?"ldp true":"sr-isis true");
    switch (s.id) {
      case "ingress": return ck("show service id "+svc+" base",
        "Service "+svc+", type VPRN, customer 1, name "+vrf+": "+ce(c.srcSite)+" is up, so packets from this CE are looked up in VPRN "+vrf+". Configured as vprn \""+vrf+"\" service-id "+svc+" customer \"1\" with route-distinguisher "+c.vrf.rd+" and vrf-target (or vrf-import and vrf-export policies) under bgp-ipvpn mpls.",false);
      case "lookup":
        if (!r) return ck("show router "+svc+" route-table "+c.dstIp,"No entry: VPRN "+vrf+"'s route table holds no route that covers "+c.dstIp+".");
        if (c.local) return ck("show router "+svc+" route-table "+c.dstIp,"The route to "+r.prefix+" is the CE's, on "+ce(r.site)+": the packet never enters the core.");
        if (c.nhDown) return ck(bgp(r),"The path from "+r.nh+" is not used: its next hop is unreachable (no tunnel to "+r.nh+" once its /32 leaves the IGP), and once the BGP session to it drops the route is withdrawn. Nothing for "+r.prefix+" is in VPRN "+vrf+"'s route table.");
        if (c.noLabel) return ck(bgp(r),"RIB In: "+r.prefix+" from "+r.nh+", route distinguisher "+r.rd+", label "+r.label+", communities "+srRt(r.export)+", but the next hop is unresolved: there is no tunnel to "+r.nh+" in the tunnel table (next step), so the route is not in VPRN "+vrf+"'s route table.");
        return ck("show router "+svc+" route-table "+r.prefix+" extensive",r.prefix+" via BGP VPN: Next Hop "+r.nh+" (tunneled:"+tunneled+"), VPN label "+r.label+" (route distinguisher "+r.rd+", communities "+srRt(r.export)+"; "+bgp(r)+" on "+c.srcPe.name+" lists it). The next hop resolves through the tunnel table (next step), never the route table.");
      case "resolve":
        if (!c.ldp&&!c.sid) return ck("show router tunnel-table "+r.nh+"/32","No entry: "+r.pe.name+" advertises no node SID for its system address "+r.nh+", so there is no SR-ISIS tunnel to it, and the VPRN's "+filter+" finds nothing to resolve the VPN-IPv4 next hop with (never the route table).");
        if (c.ldp&&c.ldpBreak===0) return ck("show router ldp session",c.srcPe.name+" runs no LDP: no sessions, no LDP tunnels in the tunnel table, so the VPN-IPv4 route is unresolved.");
        if (c.ldp&&c.ldpBreak>0) return ck("show router tunnel-table "+r.nh+"/32","No entry: no LDP tunnel to "+r.nh+". SR OS LDP uses ordered control: "+c.breaker.name+" runs no LDP, so the router before it never receives a label for "+r.nh+"/32 and advertises none upstream; show router ldp bindings active prefixes prefix "+r.nh+"/32 on "+c.srcPe.name+" lists nothing. The VPN-IPv4 route stays unresolved.");
        return ck("show router tunnel-table "+r.nh+"/32",r.nh+"/32, owner "+owner+", encap MPLS, Pref "+c.tunnelPref+", next hop "+c.next.name+(c.path.length===2?": "+r.pe.name+" is the next hop and asked for "+(c.expNull?"explicit-null, so label 0 goes on top":"implicit-null, so no transport label is pushed"):
          ", label "+c.out(0))+". The VPRN's "+filter.replace("auto-bind-tunnel resolution filter with ","auto-bind-tunnel resolution filter and ")+" lets BGP resolve the VPN-IPv4 next hop here, in the tunnel table, never the route table"+(c.ldp?"; LDP (Pref 9 ≈) beats SR-ISIS (Pref 11) unless tunnel-table-pref is lowered under IS-IS segment-routing.":
          " (SR-ISIS preference 11; LDP 9 ≈ would win if both ran)."),c.path.length===2||c.ldp);
      case "impose": return ck("show router fp-tunnel-table 1 "+r.nh+"/32",r.nh+"/32 via "+c.next.name+", "+(c.imposed.length>1?"label "+c.imposed[0]+" ("+tunneled+")":"no transport label (implicit-null)")+"; the VPN label "+r.label+" goes underneath (S=1). "+bgp(r)+" on "+c.srcPe.name+" shows that VPN label, received from "+r.nh+".");
      case "unlabelled": return ck("show router ldp bindings active prefixes prefix "+r.nh+"/32","No label from "+hop.nextName+": the router removes the label stack and sends a plain IP packet.");
      case "vpn-label": return ck(bgp(r),c.perVrf?"Advertised with label "+r.label+" for VPRN "+vrf+": label-mode vrf (the SR OS default), one label per VPRN, so "+on+" pops it and does an IP lookup in VPRN "+vrf+".":
        "Advertised with label "+r.label+" for "+r.prefix+": the lab's per-prefix label reads as label-mode next-hop under bgp-ipvpn mpls (one label per CE next hop): "+on+" pops it and sends the packet straight to the CE on "+r.site.interface+", no IP lookup. SR OS's default is label-mode vrf (one label per VPRN, then an IP lookup).");
      case "egress-lookup": return ck("show router "+c.svcOf(r.vrf)+" route-table "+c.dstIp,r.prefix+" via the CE on "+ce(r.site)+".");
      case "deliver": return ck("show router "+c.svcOf(r.vrf)+" arp","The CE's address on interface \"to-ce-"+r.site.id+"\": "+on+" rewrites the Ethernet header to the CE's MAC (the twin does not hold the CE's addresses).");
      case "stop":
        if (c.srcDown) return ck("show router isis adjacency","On a neighbour: no adjacency to "+c.srcPe.name+" any more; show router bgp summary on the other PEs shows the session to "+c.srcPe.loopback+" down (Active or Connect).",true,c.neighbour);
        if (!r&&c.rtMiss) return ck("show router bgp routes vpn-ipv4 "+c.rtMiss.prefix+" hunt","On "+c.rtMiss.pe.name+": route distinguisher "+c.rtMiss.rd+", communities "+srRt(c.rtMiss.export)+". "+c.srcPe.name+(c.retained?" keeps the route for another VPRN, but the vrf-target (or vrf-import policy) of "+vrf+" does not accept it":
          " does not keep it: no VPRN's vrf-target or vrf-import accepts that target (mp-bgp-keep under bgp would keep it ≈, still not imported)")+". Compare show service id "+svc+" base and the VPRN's vrf-target on "+c.srcPe.name+": it imports "+srRt(c.vrf.import)+".",true,c.rtMiss.pe.name);
        if (!r) return ck("show router "+svc+" route-table "+c.dstIp,"No entry: no route in VPRN "+vrf+" covers "+c.dstIp+".");
        if (c.nhDown) return ck(bgp(r),"The path via "+r.nh+" is unusable: next hop unreachable (no tunnel to it, its system address left the IGP), then the route is withdrawn.");
        if (c.noLabel) return ck(bgp(r),r.rd+":"+r.prefix+" is received but unresolved: no tunnel to "+r.nh+" in the tunnel table, so it never enters VPRN "+vrf+"'s route table and "+on+" has nothing to forward with.");
        if (c.noHost) return ck("show router "+c.svcOf(r.vrf)+" route-table "+c.dstIp,"The route covers "+c.dstIp+" and points at the CE, but no host has that address: the twin stops here.");
        return ck("show router "+svc+" route-table "+c.dstIp,"The route to "+c.dstIp+".");
      default:
        if (hop) {
          const pen=hop.step==="penultimate", lbl=(v)=>v==="pop"?"pop":v===0?"swap to 0":"swap to "+v;
          if (c.ldp) return ck("show router ldp bindings active prefixes prefix "+r.nh+"/32","Ingress label "+hop.in+", egress label "+(hop.out==="pop"?"implicit null":hop.out)+" from "+hop.nextName+": "+lbl(hop.out)+(pen?
            ". PHP needs implicit-null-label enabled on "+r.pe.name+" (believed disabled by default ≈: SR OS then signals a real label and pops at the egress, UHP)"+(hop.out===0?"; the lab's label 0 stands for that real label ≈":"")+".":" (LDP: the label changes hop by hop)."));
          return ck("show router isis prefix-sids","SID index "+r.pe.sidIndex+" for "+r.nh+"/32 ("+r.pe.name+": interface \"system\" ipv4-node-sid index "+r.pe.sidIndex+"; label = "+c.srgb.base+" + "+r.pe.sidIndex+" with mpls-labels sr-labels start "+c.srgb.base+" and prefix-sid-range global). In label "+hop.in+": "+lbl(hop.out)+" toward "+hop.nextName+(pen?
            hop.out===0?". The lab's explicit-null makes "+on+" swap to 0; SR OS's own non-PHP form keeps the transport label to the egress (implicit-null-label disabled for LDP and RSVP, a no-PHP node SID for SR): a real label rather than 0 (UHP ≈).":
            ". SR-ISIS node SIDs request PHP by default ≈ (for LDP and RSVP the same is implicit-null-label, believed disabled by default ≈: ultimate-hop popping); the lab's PHP reads as that enabled.":
            " (SR: the same label on every router with a uniform SRGB)."));
        }
        return null;
    }
  }

  // Packet x-ray: the customer's IP packet, then the label stack the ingress PE pushes. No Ethernet: the model
  // holds no MAC addresses, and each link rewrites them anyway.
  function packetsFor(steps,c) {
    const orig="Original packet", mpls="MPLS label stack";
    const l4=c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",c.srcPort+" → "+c.dstPort]]};
    const ip=(ttl)=>({id:"ip",name:"IP",group:orig,fields:[["src",c.srcIp],["dst",c.dstIp],["TTL",String(ttl)]],approx:["TTL"]});
    const lsp=(label,ttl)=>({id:"lsp",name:c.ldp?"Transport label (LDP)":"Transport label (SR)",group:mpls,
      fields:[["label",String(label)],["TC","0"],["S","0"],["TTL",String(ttl)]],approx:c.ldp&&label!==0?["label","TC","TTL"]:["TC","TTL"]});
    const vpn=(ttl)=>({id:"vpn",name:"VPN label",group:mpls,fields:[["label",String(c.route?.label)],["TC","0"],["S","1"],["TTL",String(ttl)]],approx:["label","TC","TTL"]});
    const ttl0=ARRIVAL_TTL-1;
    const swapTo=(stack,h)=>stack.map((l)=>l.id==="lsp"?lsp(h.out,ttl0-h.i):l);
    return Xray.walk(steps,[ip(ARRIVAL_TTL),l4],(s,stack)=>{
      const h=c.hops.find((x)=>x.step===s.id);
      if (s.id==="lookup") return {stack:c.forwarded?[ip(ttl0),l4]:stack,read:{ip:["dst"]}};
      if (s.id==="impose") return {stack:[...(c.imposed.length>1?[lsp(c.imposed[0],ttl0)]:[]),vpn(ttl0),...stack]};
      if (s.id==="unlabelled") return {stack:[ip(ttl0-h.i),l4],read:{lsp:["label"]}};
      if (h&&h.out==="pop") return {stack:stack.filter((l)=>l.id!=="lsp").map((l)=>l.id==="vpn"?vpn(ttl0-h.i):l),read:{lsp:["label"]}};
      if (h) return {stack:swapTo(stack,h),read:{lsp:["label"]}};
      // The egress PE reads the VPN label and pops it (with explicit-null, label 0 first): both show as removed.
      if (s.id==="vpn-label") return {stack:[ip(ttl0-c.path.length+1),l4]};
      if (s.id==="egress-lookup") return {read:{ip:["dst"]}};
      return null;
    });
  }

  // flow.flavor (te, rsvp, l2vpn) hands the walk to that flavor's own model; l3vpn (or none) is this file.
  function trace(cfg,index,flow) {
    // Arista EOS: the same walk over the lab as an EOS router names it (Ethernet1, not Gi0/0/0/1).
    if (flow.dialect==="eos"||flow.dialect==="junos"||flow.dialect==="sros") ({cfg,index}=Dialects.labFor(flow.dialect,cfg,index));
    // Junos and SR OS: their words in the shared prose, and MACs in colon form.
    const words=(run)=>flow.dialect==="junos"?Dialects.junosRun(run):flow.dialect==="sros"?Dialects.srosRun(run):run;
    if (flow.flavor&&flow.flavor!=="l3vpn") {
      const Flavors=typeof MplsFlavors!=="undefined"?MplsFlavors:require("./flavors.js"), f=Flavors.get(flow.flavor);
      if (!f) throw new Error("Unknown MPLS flavor "+flow.flavor+".");
      return words(f.trace(cfg,index,flow));
    }
    return words(traceL3vpn(cfg,index,flow));
  }
  function traceL3vpn(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine}=flow;
    const srcPort=flow.srcPort??51000, down=unavailableSpine, ldp=Boolean(flow.ldp), expNull=Boolean(flow.explicitNull);
    const eos=flow.dialect==="eos", junos=flow.dialect==="junos", sros=flow.dialect==="sros", dx=Dialects.picker(flow.dialect);
    const src=index.hosts.get(flow.source), dstEp=index.hosts.get(flow.destination);
    const srcSite=index.sites.get(src.site), vrf=index.vrfs.get(srcSite.vrf), srcPe=index.routers.get(vrf.pe);
    const dstIp=dstEp.ip, intendedPe=index.routers.get(index.vrfs.get(index.sites.get(dstEp.site).vrf).pe);
    const srcDown=srcPe.id===down;
    const {best:route,rejected}=srcDown?{best:null,rejected:[]}:vrfLookup(cfg,index,vrf,dstIp);
    const local=Boolean(route)&&route.pe.id===srcPe.id;
    const tree=spf(cfg,index,srcPe.id,down);
    const nhDown=Boolean(route)&&!local&&(route.pe.id===down||!tree.dist.has(route.pe.id));
    const path=route&&!local&&!nhDown?tree.path(route.pe.id):[srcPe.id];
    const routers=path.map((id)=>index.routers.get(id));
    const dstPe=route?route.pe:intendedPe;
    const host=route&&cfg.hosts.find((h)=>h.site===route.site.id&&h.ip===dstIp);
    const noHost=Boolean(route)&&!host&&!nhDown;
    const hostLabel=route?host?host.name:dstIp+" (no host)":dstEp.name;
    const perVrf=route?.vrf.labelMode==="per-vrf";
    // A route the VRF should have had: same customer VRF name elsewhere, but no route target in common (a typo).
    const rtMiss=!route?rejected.find((x)=>x.vrf.name===vrf.name)??null:null, other=!route&&!rtMiss?rejected[0]??null:null;
    const retained=rtMiss&&cfg.vrfs.some((v)=>v.pe===srcPe.id&&rtMiss.export.some((rt)=>v.import.includes(rt)));

    // ---- Transport labels along the path ----
    const remote=Boolean(route)&&!local&&!nhDown;
    const sid=remote?route.pe.sidIndex:undefined, sidLabel=sid===undefined?null:cfg.srgb.base+sid;
    // LDP: the first router on the path that runs no LDP. 0 or 1: the ingress has no binding; later: the router before it has none.
    const ldpBreak=remote&&ldp?routers.findIndex((r)=>!r.ldp):-1;
    // Junos and SR OS LDP use ordered control: a hole anywhere on the path leaves the ingress PE without an LSP.
    const ordered=Dialects.orderedLdp(flow.dialect)&&ldpBreak>1;
    const k=path.length-1;
    // The label router i sends toward router i+1 (i = 0 is the ingress PE): a label, "pop" (implicit-null) or 0 (explicit-null).
    const out=(i)=>i===k-1?(expNull?0:"pop"):ldp?ldpLabel(cfg,path[i+1],route.pe.id):sidLabel;
    const outText=(v)=>v==="pop"?"Pop":v===0?dx("Exp-Null-v4","Explicit-null (0)","Swap 0 (explicit-null)","explicit-null (0)"):String(v);
    const outLabel=(i)=>{const v=out(i);return v==="pop"?"Pop (implicit-null from "+route.pe.name+")":v===0?dx("Exp-Null-v4 (label 0)","explicit-null (label 0)","explicit-null (label 0)","explicit-null (label 0)"):"label "+v;};
    const hasLabel=remote&&(ldp?ldpBreak<0||ldpBreak>1&&!ordered:sidLabel!==null);
    const imposed=hasLabel?[...(out(0)==="pop"?[]:[out(0)]),route.label]:[];
    const hops=[];
    if (hasLabel) {
      let swaps=0;
      for (let i=1;i<k;i++) {
        if (ldp&&ldpBreak===i+1) { hops.push({i,at:path[i],step:"unlabelled",in:out(i-1),nextName:routers[i+1].name}); break; }
        const o=out(i);
        hops.push({i,at:path[i],step:i===k-1?"penultimate":"swap-"+(++swaps),in:out(i-1),out:o,outText:outText(o),nextName:routers[i+1].name});
      }
    }
    const broken=hops.some((h)=>h.step==="unlabelled");
    const outcome=srcDown||!route||nhDown||remote&&!hasLabel||broken||noHost?"unreachable":"deliver";

    // ---- Nodes and links ----
    const pes=cfg.routers.filter((r)=>r.role==="PE").map(({id})=>id), ps=cfg.routers.filter((r)=>r.role==="P").map(({id})=>id);
    const lastHop=broken?path[hops.at(-1).i+1]:null;
    const focus=[...new Set([srcPe.id,dstPe.id,...path,...(lastHop?[lastHop]:[])])].filter((id)=>pes.includes(id));
    const plan=Core.layout.fabric(pes,ps,focus), xyz=plan.xyz;
    const nodes={};
    for (const r of cfg.routers) {
      const pe=r.role==="PE";
      nodes[r.id]={type:pe?"PE router":"P router",label:r.name,xyz:xyz[r.id],
        ...(plan.compact.has(r.id)?{compact:true}:r.id===down&&r.id!==srcPe.id?{}:pe?{pipeline:true,standby:standbyPE}:{pipeline:true,standby:standbyP,size:"slim"})};
    }
    const port=(site)=>site.interface+(junos?" · ":sros?" · vprn ":" · vrf ")+index.vrfs.get(site.vrf).name;
    const appSite=route?route.site:index.sites.get(dstEp.site);
    nodes.web={type:"Endpoint",label:src.name,port:port(srcSite),xyz:[xyz[srcPe.id][0]+(local?-1.5:0),0,3.5]};
    nodes.app={type:"Endpoint",label:hostLabel,port:port(appSite),xyz:[xyz[dstPe.id][0]+(local?1.5:0),0,3.5]};
    const links=[["web",srcPe.id],["app",dstPe.id],...cfg.links.map(({a,b})=>[a,b])];

    // ---- Steps ----
    const steps=[];
    const add=(at,id,label,title,detail,facts,extra)=>steps.push({id,label,title,at,detail,facts,...extra});
    const inStep=(...a)=>add(srcPe.id,...a);
    const rts=(list)=>list.length?list.join(", "):"none";
    const transport=ldp?"LDP":"SR-MPLS";
    const neighbour=index.adjacent.get(srcPe.id).find(({to})=>to!==down)?.to;
    const result=(extra)=>{
      const ctx={noLabel:remote&&!hasLabel,nodes,vrf,srcPe,srcSite,route,local,nhDown,noHost,srcDown,dstIp,ldp,expNull,sid,sidLabel,srgb:cfg.srgb,path,hops,imposed,ldpBreak,perVrf,rtMiss,retained,
        svcOf:(v)=>Dialects.srosServiceId(cfg,"vprn",v.id),tunnelPref:ldp?9:11,
        next:routers[1]??srcPe,breaker:ldpBreak>0?routers[ldpBreak]:null,outLabel,outText:(i)=>outText(out(i)),out,neighbour:neighbour?index.routers.get(neighbour).name:srcPe.name};
      for (const s of steps) s.check=(eos?checkForEos:junos?checkForJunos:sros?checkForSros:checkFor)(s,ctx);
      const packet=packetsFor(steps,{...ctx,protocol,srcPort,dstPort,srcIp:src.ip,forwarded:Boolean(route)&&!nhDown});
      return {nodes,links,steps,outcome,unavailableSpine,local,protocol,dstPort,srcPort,source:src,destination:dstEp,host:hostLabel,
        vrfName:vrf.name,rd:vrf.rd,importRts:rts(vrf.import),exportRts:rts(vrf.export),srcPeName:srcPe.name,transport:remote?transport+(expNull?" · explicit-null":""):"—",packet,...extra};
    };

    inStep("ingress","CE port","Put the packet in VRF "+vrf.name,
      src.name+" ("+src.ip+") sends a packet to "+dstIp+". It arrives from the CE on "+srcPe.name+" "+srcSite.interface+", an interface in VRF "+vrf.name+
      ". The incoming interface alone picks the routing table: nothing in the packet names the customer. P routers never see this table.",
      [["Interface",srcSite.interface],["VRF",vrf.name+" on "+srcPe.name],["RD",vrf.rd],["Source",src.ip]]);
    if (srcDown) {
      inStep("stop","PE down",srcPe.name+" is unavailable",srcPe.name+" is down, so nothing from this site enters the provider network. Its neighbours lose their IS-IS adjacency, its loopback "+srcPe.loopback+
        " leaves the IGP, and the other PEs drop the VPNv4 routes whose next hop it was.",[["PE",srcPe.name+" · down"]],{badge:{text:srcPe.name+" down",tone:"deny"}});
      return result({stopText:srcPe.name+" is down"});
    }
    const lookupTitle="Look up "+dstIp+" in VRF "+vrf.name;
    if (!route) {
      const why=rejected.map((x)=>x.prefix+" (RD "+x.rd+", from "+x.pe.name+") is not imported: RT "+x.export.join(", ")+" ≠ "+rts(vrf.import)).join("; ");
      inStep("lookup","VRF lookup",lookupTitle,
        "VRF "+vrf.name+" on "+srcPe.name+" has no route that covers "+dstIp+". A VRF imports a VPNv4 route only when one of the route's export route targets is in its import list; the RD does not matter for import. "+
        (why?why+".":"No PE advertises a prefix that covers "+dstIp+" with a route target this VRF imports."),
        [["VRF",vrf.name],["Destination",dstIp],["Route","None"],["Import RT",rts(vrf.import)],...(rejected.length?[["Not imported",rejected[0].prefix+" · RT "+rejected[0].export.join(", ")]]:[])]);
      inStep("stop","No route","Dropped: no route in VRF "+vrf.name,
        srcPe.name+" drops the packet: VRF "+vrf.name+" has no route for "+dstIp+". "+(rtMiss?
          "The route exists in VPNv4 ("+rtMiss.prefix+", RD "+rtMiss.rd+", RT "+rtMiss.export.join(", ")+") but "+vrf.name+" on "+srcPe.name+" imports only "+rts(vrf.import)+". "+
          (retained?srcPe.name+" keeps the update for another VRF that imports it, but not in "+vrf.name+".":srcPe.name+" does not even keep the update: "+dx("by default a PE discards VPNv4 routes whose route targets no local VRF imports (retain route-target all changes that).",
            "by default a PE discards VPNv4 routes whose route targets no local VRF imports (retain route-target all changes that).","by default a PE keeps in bgp.l3vpn.0 only the VPN routes that some vrf-import accepts (keep all under the BGP group changes that).",
            "by default a PE keeps only the VPN-IPv4 routes whose targets some VPRN's vrf-target or vrf-import accepts (mp-bgp-keep under bgp changes that ≈).")+"")+
          " Fix the import or export route target and the route appears without any change to the RD.":
          dstEp.name+" is in VRF "+index.vrfs.get(index.sites.get(dstEp.site).vrf).name+(other?", whose route "+other.prefix+" carries RT "+other.export.join(", ")+" that "+vrf.name+" does not import":"")+
          ": separate VRFs are separate tables, and only route targets can leak routes between them. That is the separation an L3VPN sells."),
        [["VRF",vrf.name],["Result","No route → drop"]],{badge:{text:rtMiss?"RT "+rtMiss.export[0]+" not imported":"no route in "+vrf.name,tone:"deny"}});
      return result({stopText:rtMiss?"Route target not imported":"No route in VRF "+vrf.name});
    }
    const viaBgp="MP-BGP VPNv4 from "+route.pe.name+" ("+route.nh+")";
    if (local) {
      inStep("lookup","VRF lookup",lookupTitle,
        dstIp+" matches "+route.prefix+", learned from the CE on "+route.site.interface+" of this PE. The packet is routed inside "+srcPe.name+" and never gets a label.",
        [["VRF",vrf.name],["Destination",dstIp],["Route",route.prefix],["Learned via","CE on "+route.site.interface]]);
    } else {
      const rtWhy=route.export.filter((rt)=>vrf.import.includes(rt));
      inStep("lookup","VRF lookup",nhDown?lookupTitle:"VPNv4 route "+route.prefix,
        dstIp+" matches "+route.prefix+" in VRF "+vrf.name+". "+route.pe.name+" advertised it in MP-BGP as VPNv4 route "+route.rd+":"+route.prefix+" with RT "+route.export.join(", ")+", next hop its loopback "+route.nh+", and VPN label "+route.label+". "+
        (junos?"vrf-import accepts it (target:"+rtWhy.join(", target:")+"); the route distinguisher only keeps "+route.prefix+" apart from other customers' copies of the same prefix. ":
          sros?"VPRN "+vrf.name+"'s vrf-target (or vrf-import policy) accepts it (target:"+rtWhy.join(", target:")+"); the route distinguisher only keeps "+route.prefix+" apart from other customers' copies of the same prefix. ":
          "It is in this VRF because RT "+rtWhy.join(", ")+" is in the import list; the RD only keeps "+route.prefix+" apart from other customers' copies of the same prefix. ")+
        (nhDown?"But the next hop "+route.nh+" is unreachable: "+(route.pe.id===down?route.pe.name+" is down":"no IGP path leads to it")+dx(", so BGP marks the path inaccessible and the route is not used.",", so BGP marks the path inaccessible and the route is not used.",
            ", so its protocol next hop no longer resolves in inet.3: the route is hidden (Next hop type: Unusable) and is not active in "+vrf.name+".inet.0.",
            ", so the next hop no longer resolves to a tunnel in the tunnel table: the route is not used and is not in VPRN "+vrf.name+"'s route table.")+"":
          dx("","",remote&&!hasLabel?"But BGP resolves its protocol next hop "+route.nh+" in inet.3 only, and there is no LSP to it (next step): the route stays hidden in bgp.l3vpn.0 (Next hop type: Unusable) and nothing is active in "+vrf.name+".inet.0. ":
            "The route sits in bgp.l3vpn.0 and is active in "+vrf.name+".inet.0 once its protocol next hop "+route.nh+" resolves in inet.3 (next step). ",
            remote&&!hasLabel?"But a VPN-IPv4 next hop resolves only through the tunnel table (auto-bind-tunnel), and there is no tunnel to "+route.nh+" (next step): the route stays unresolved and VPRN "+vrf.name+"'s route table has no entry for it. ":
            "The route enters VPRN "+vrf.name+"'s route table once its next hop "+route.nh+" resolves to a tunnel in the tunnel table (auto-bind-tunnel, next step). ")+"The ingress PE decrements the IP TTL; inside the core only label TTLs are decremented."),
        [["VRF",vrf.name],["Destination",dstIp],["Route",route.prefix],["RD",route.rd],["Route target",route.export.join(", ")],["Next hop",route.nh+" ("+route.pe.name+")"],
          ["VPN label",route.label+" (illustrative)"],["Learned via",viaBgp]]);
      if (nhDown) {
        inStep("stop","NH down","Dropped: next hop "+route.nh+" unreachable",
          srcPe.name+" drops the packet: the only path to "+route.prefix+" is via "+route.nh+", which is no longer in the IGP. "+(route.pe.id===down?"With "+route.pe.name+" down its VPNv4 routes are withdrawn; a second PE advertising the same site (multihoming) would take over. ":"")+dx("An IGP summary or default route covering the loopbacks would keep "+route.nh+" looking reachable and black-hole the traffic instead.","An IGP summary or default route covering the loopbacks would keep "+route.nh+" looking reachable and black-hole the traffic instead.",
            "An IGP summary or default route in inet.0 changes nothing here: BGP resolves VPN next hops in inet.3 only, so the route stays hidden until an LSP to "+route.nh+" returns.",
            "An IGP summary or default route changes nothing here: a VPN-IPv4 next hop resolves through the tunnel table only (auto-bind-tunnel), never the route table, so the route stays unresolved until a tunnel to "+route.nh+" returns."),
          [["Next hop",route.nh],["Result","Next hop unreachable → drop"]],{badge:{text:"next hop "+route.nh+" down",tone:"deny"}});
        return result({stopText:"Next hop "+route.nh+" unreachable"});
      }
    }
    // The egress side: deliver to the CE, or stop when no host has the address.
    const finish=(at)=>{
      if (noHost) {
        add(at,"stop","No host","Unreachable: nothing at "+dstIp,
          "The route "+route.prefix+" covers "+dstIp+" and points at the CE on "+route.site.interface+", but no host in the twin has that address. The CE would drop it or ARP for it in vain.",
          [["Interface",route.site.interface],["Result","No host → drop"]],{badge:{text:"no host at "+dstIp,tone:"deny"}});
        return result({stopText:"No host at "+dstIp});
      }
      add(at,"deliver","Deliver","Deliver to "+hostLabel,index.routers.get(at).name+" sends the IP packet out of "+route.site.interface+" (VRF "+route.vrf.name+") to the CE, which delivers it to "+hostLabel+".",
        [["Interface",route.site.interface],["VRF",route.vrf.name],["Host",hostLabel+" · "+dstIp]]);
      return result(host.id!==dstEp.id?{deliverText:"Delivered to "+host.name+" in "+vrf.name+" (not "+dstEp.name+")"}:{});
    };
    if (local) return finish(srcPe.id);

    // ---- Resolve the next hop to a transport label ----
    const pathText=routers.map(({name})=>name).join(" → ");
    const cost=tree.dist.get(route.pe.id), ecmp=tree.ecmp(path);
    const spfText="IS-IS SPF gives "+pathText+" (metric "+cost+")"+(ecmp?"; another path has the same metric, and a real router would load-share between them (the twin draws the first)":"")+
      (down&&!path.includes(down)?", avoiding "+index.routers.get(down).name+", which is down":"")+". ";
    const resolveFacts=[["BGP next hop",route.nh+"/32"],["IGP path",pathText+" · metric "+cost],["Transport",transport]];
    if (!hasLabel) {
      const why=sros?ldp?ldpBreak===0?srcPe.name+" runs no LDP, so the tunnel table holds no LDP tunnel.":
          ordered?"LDP on SR OS uses ordered control: a router advertises a label for "+route.nh+"/32 only when it is the egress or already has a label from its downstream neighbour. "+routers[ldpBreak].name+" runs no LDP, so "+routers[ldpBreak-1].name+" never gets a label for the FEC and advertises none upstream, and no binding reaches "+srcPe.name+": there is no LDP tunnel to "+route.nh+" in the tunnel table.":
          routers[1].name+" runs no LDP, so "+srcPe.name+" has no binding for "+route.nh+"/32 from its next hop and no LDP tunnel in the tunnel table.":
          route.pe.name+" advertises no node SID for its system address "+route.nh+", so there is no SR-ISIS tunnel to it in the tunnel table.":
        junos?ldp?ldpBreak===0?srcPe.name+" runs no LDP, so inet.3 holds no LDP route.":
          ordered?"LDP on Junos uses ordered control: a router advertises a label for "+route.nh+"/32 only when it is the egress or already has a label from its downstream neighbour. "+routers[ldpBreak].name+" runs no LDP, so "+routers[ldpBreak-1].name+" never gets a label for the FEC and advertises none upstream, and no binding reaches "+srcPe.name+": there is no LDP route to "+route.nh+" in inet.3.":
          routers[1].name+" runs no LDP, so "+srcPe.name+" has no binding for "+route.nh+"/32 from its next hop and no LDP route in inet.3.":
          route.pe.name+" advertises no prefix-SID for its lo0.0 "+route.nh+", so there is no L-ISIS (SR) route to it in inet.3.":
        ldp?ldpBreak===0?srcPe.name+" runs no LDP, so it holds no label bindings.":routers[1].name+" runs no LDP, so "+srcPe.name+" has no binding for "+route.nh+"/32 from its next hop: the outgoing label is Unlabelled.":
        route.pe.name+" advertises no prefix-SID for its loopback "+route.nh+", so no router has an SR label for it.";
      inStep("resolve","Resolve",
        "No transport label for "+route.nh,spfText+why+dx(" Real routers typically forward with only the VPN label; the first P drops it, or misforwards it if it has bound that value locally. The twin stops at the ingress to show where the LSP is missing. ",
          " Real routers typically forward with only the VPN label; the first P drops it, or misforwards it if it has bound that value locally. The twin stops at the ingress to show where the LSP is missing. ",
          " BGP resolves VPN routes in inet.3 only, so the route to "+route.prefix+" is hidden in bgp.l3vpn.0 (Next hop type: Unusable) and never becomes active in "+vrf.name+".inet.0: "+srcPe.name+" has nothing to forward with and drops the packet itself. ",
          " A VPN-IPv4 next hop resolves only through the tunnel table (the VPRN's auto-bind-tunnel resolution filter), never the route table, so the route to "+route.prefix+" stays unresolved, VPRN "+vrf.name+"'s route table has no entry for it, and "+srcPe.name+" drops the packet itself. ")+
        (ldp?dx("Enable LDP on every core interface (mpls ldp, interface …).","Enable LDP on every core interface (mpls ldp, no shutdown, and mpls ldp interface on each core link ≈).",
            "Enable LDP on every core interface (protocols ldp interface …, with family mpls on the interface and the interface under protocols mpls).",
            "Enable LDP on every core interface (router ldp interface-parameters interface … ipv4, with the interface under router mpls ≈)."):
          dx("Give "+route.pe.name+"'s loopback a prefix-SID (router isis, interface Loopback0, address-family ipv4 unicast, prefix-sid index n), or run LDP and let SR and LDP interwork.",
            "Give "+route.pe.name+"'s loopback a prefix-SID (interface Loopback0, node-segment ipv4 index n, with segment-routing mpls under router isis), or run LDP.",
            "Give "+route.pe.name+"'s lo0.0 a prefix-SID (source-packet-routing node-segment ipv4-index n under protocols isis), or run LDP.",
            "Give "+route.pe.name+"'s system interface a node SID (router isis 0 interface \"system\" ipv4-node-sid index n, with segment-routing admin-state enable and prefix-sid-range global), or run LDP.")),
        [...resolveFacts,["Transport label","None"]]);
      inStep("stop","No label","Dropped: no labelled path to "+route.pe.name,dx(srcPe.name+" has a VPN route to "+route.prefix+" but no LSP to its next hop "+route.nh+". Without a transport label the P routers cannot carry the VPN label to "+route.pe.name+".",
          srcPe.name+" has a VPN route to "+route.prefix+" but no LSP to its next hop "+route.nh+". Without a transport label the P routers cannot carry the VPN label to "+route.pe.name+".",
          srcPe.name+" holds the VPN route to "+route.prefix+" only as a hidden route: its protocol next hop "+route.nh+" has no route in inet.3, so no LSP. Nothing for "+dstIp+" is active in "+vrf.name+".inet.0 and the packet is dropped on "+srcPe.name+"; no P router ever sees it.",
          srcPe.name+" has the VPN-IPv4 route to "+route.prefix+" but no tunnel to its next hop "+route.nh+" in the tunnel table, so the route is unresolved: nothing for "+dstIp+" is in VPRN "+vrf.name+"'s route table and the packet is dropped on "+srcPe.name+"; no P router ever sees it."),
        [["Next hop",route.nh],["Result","No transport label → drop"]],{badge:{text:"no label for "+route.nh,tone:"deny"}});
      return result({stopText:"No transport label for "+route.nh});
    }
    const labelWhy=ldp?"With LDP every router binds its own local label to "+route.nh+"/32 and tells its neighbours; "+srcPe.name+" uses the label its next hop "+routers[1].name+" advertised: "+outLabel(0)+". "+dx("When SR and LDP both run, IOS XR prefers the LDP label unless segment-routing mpls sr-prefer is set.","When SR and LDP both run, one tunnel resolves the next hop (EOS tunnel-RIB preference decides which tunnel resolves the next hop; LDP is commonly preferred by default ≈); the twin uses one or the other.",
        "The route sits in inet.3 as "+route.nh+"/32 [LDP/9]. When SR and LDP both run, both install a route in inet.3 and the lower preference wins: LDP (9) over L-ISIS (14) by default ≈; the twin uses one or the other.",
        "The tunnel table holds "+route.nh+"/32 as an LDP tunnel (preference 9 ≈). When SR and LDP both run, both are in the tunnel table and the lower preference wins: LDP (9) over SR-ISIS (11), unless tunnel-table-pref is lowered under IS-IS segment-routing; the twin uses one or the other. LDP originates only the system address by default (an export policy adds others).")+"":
      "With SR the label is the SRGB base "+cfg.srgb.base+" + "+route.pe.name+"'s prefix-SID index "+sid+" = "+sidLabel+", the same on every router (uniform SRGB), advertised in IS-IS."+dx("","",
        " IS-IS puts "+route.nh+"/32 in inet.3 as an L-ISIS route (preference 14), and BGP resolves the VPN route's protocol next hop there.",
        " IS-IS puts "+route.nh+"/32 in the tunnel table as an SR-ISIS tunnel (preference 11), and the VPRN's auto-bind-tunnel (resolution-filter sr-isis true) resolves the VPN-IPv4 next hop there, never in the route table.");
    inStep("resolve","Resolve","Resolve next hop "+route.nh,
      spfText+labelWhy+(k===1?" "+route.pe.name+" is the next hop itself, so "+(expNull?"it asked for explicit-null: label 0 goes on top.":"it asked for implicit-null (PHP): no transport label is pushed."):""),
      [...resolveFacts,["Transport label",out(0)==="pop"?"Implicit-null (PHP: none pushed)":out(0)===0?"0 (explicit-null)":String(out(0))+(ldp?" (from "+routers[1].name+")":" (index "+sid+")")]]);
    const pushText=imposed.length>1?"push "+imposed.join(" | "):"push "+imposed[0];
    inStep("impose","Push","Push "+(imposed.length>1?"two labels":"the VPN label"),
      srcPe.name+" pushes "+(imposed.length>1?"the VPN label "+route.label+" (bottom of stack, S=1) and the transport label "+imposed[0]+" on top":"only the VPN label "+route.label+" (S=1)")+
      ". The transport label gets the packet to "+route.pe.name+"; only "+route.pe.name+" understands the VPN label. "+dx("In the uniform TTL model (the IOS XR default) both labels copy the IP TTL.","In the uniform TTL model (the model the twin uses) both labels copy the IP TTL.",
        "In the uniform TTL model (the Junos default; no-propagate-ttl under protocols mpls turns it off) both labels copy the IP TTL.",
        "In the uniform TTL model both labels copy the IP TTL: on SR OS that is ttl-propagate vprn-local all ≈ (the default is believed to hide the core hops from a customer's traceroute ≈)."),
      [["Label stack",imposed.join(" | ")+" (top first)"],["Next hop",routers[1].name],["VPN label",route.label+" → "+route.vrf.name+" on "+route.pe.name]],{badge:{text:pushText,tone:"rewrite"}});
    for (const h of hops) {
      const r=index.routers.get(h.at), next=index.routers.get(path[h.i+1]);
      if (h.step==="unlabelled") {
        add(h.at,"unlabelled","Unlabelled",r.name+" has no label toward "+next.name,
          r.name+" receives label "+h.in+", but "+next.name+" runs no LDP, so "+r.name+" has no binding from it: the outgoing label is Unlabelled. "+dx("On IOS (No Label) the whole stack is removed; the twin models that: ","The twin models the case where the whole stack is removed: ","The twin models the case where the whole stack is removed: ","The twin models the case where the whole stack is removed: ")+r.name+" removes every label, VPN label included, and sends a plain IP packet to "+next.name+". Check the exact behaviour on your release.",
          [["Incoming label",String(h.in)],["Outgoing","Unlabelled → "+next.name],["VPN label","Removed"]],{hop:true,badge:{text:"unlabelled: stack removed",tone:"deny"}});
        add(next.id,"stop","Global RIB","Dropped: "+dstIp+" is not in the global table",
          next.name+" gets a plain IP packet for "+dstIp+" on a core interface, without the VPN label, which it looks up in its global table → drop: customer routes live only in the VRF"+(next.role==="P"?" and a P router holds none (with a default route it would misforward instead)":"")+
          ". This is why every router on an LDP path needs LDP. SR avoids the problem when SR is enabled on every router on the path and the egress PE's loopback has a prefix-SID; transit routers need no SID of their own.",
          [["Table","Global (no VRF)"],["Result","No route → drop"]],{hop:true,badge:{text:"no route in global table",tone:"deny"}});
        return result({stopText:"Unlabelled at "+r.name+", dropped on "+next.name});
      }
      const pen=h.step==="penultimate";
      add(h.at,h.step,pen?(h.out==="pop"?"PHP":"Exp-null"):"Swap",pen?(h.out==="pop"?"Pop the transport label (PHP)":"Swap to explicit-null"):h.in===h.out?"Swap "+h.in+" (same SID, uniform SRGB)":"Swap "+h.in+" → "+h.out,
        r.name+" switches on the top label "+h.in+" and does not route on the VPN label or the IP header (it may read deeper for the ECMP hash or an ICMP time-exceeded): it holds no VRFs and no customer routes. "+
        (pen?r.name+" is the penultimate hop: "+(h.out==="pop"?route.pe.name+" advertised implicit-null, so "+r.name+" pops the transport label and sends the packet with only the VPN label (Penultimate Hop Popping). The VPN label stays.":
          route.pe.name+" advertised explicit-null"+dx("","",ldp?" (protocols ldp explicit-null)":" (source-packet-routing explicit-null under protocols isis)"," (the lab's label 0; SR OS's own non-PHP form keeps a real transport label to the egress, implicit-null-label disabled ≈)")+", so "+r.name+" swaps to label 0 and the stack keeps two labels: "+route.pe.name+" can still read the TC bits of the transport label (pipe model: the egress PE queues on the core's EXP/TC marking; short-pipe queues on the customer's IP DSCP and does not need explicit-null).")
          :(ldp?"LDP: the outgoing label is the one "+next.name+" bound, so the value changes ("+h.in+" → "+h.out+").":"SR: the outgoing label equals the incoming one, because every router uses the same SRGB."))+
        " The label TTL is decremented; the IP TTL is not.",
        [["Incoming label",String(h.in)],["Outgoing label",h.outText],["Next hop",next.name]],
        {hop:true,badge:{text:pen?(h.out==="pop"?"pop (PHP)":"swap "+h.in+"→0 exp-null"):h.in===h.out?"swap "+h.in+" (same SID)":"swap "+h.in+"→"+h.out,tone:"rewrite"}});
    }
    add(route.pe.id,"vpn-label","VPN label","Read VPN label "+route.label,
      route.pe.name+" receives "+(expNull?"label 0 on top of ":"")+"VPN label "+route.label+(expNull?", pops the explicit-null label":"")+" and looks the VPN label up in its label table: it is the label it allocated for "+
      (perVrf?"VRF "+route.vrf.name+" (per-VRF mode"+dx("","",": vrf-table-label, the label points at an lsi interface",": label-mode vrf, the SR OS default")+"), so it pops it and does an IP lookup in that VRF.":route.prefix+" in VRF "+route.vrf.name+" (per-prefix mode"+dx("","",": on Junos the default per-next-hop label, one per CE",": label-mode next-hop on SR OS, one label per CE next hop; the SR OS default is label-mode vrf")+"), so it pops it and forwards straight to the CE, with no IP lookup.")+
      " The IP TTL is set from the label TTL.",
      [["VPN label",route.label+" (illustrative)"],["Allocation",perVrf?"Per VRF":"Per prefix"],["Result",perVrf?"VRF "+route.vrf.name+" → IP lookup":route.prefix+" → CE on "+route.site.interface]],
      {hop:true,badge:{text:route.label+" → "+route.vrf.name,tone:"permit"}});
    if (perVrf) add(route.pe.id,"egress-lookup","VRF lookup","Look up "+dstIp+" in VRF "+route.vrf.name,
      dstIp+" matches "+route.prefix+", learned from the CE on "+route.site.interface+".",[["Route",route.prefix],["Next hop","CE on "+route.site.interface]]);
    return finish(route.pe.id);
  }
  // Shared with the flavor files: SPF, label allocation, VRF lookup, the SR label of a router, the x-ray walker.
  const sidLabel=(cfg,router)=>router?.sidIndex===undefined?null:cfg.srgb.base+router.sidIndex;
  const lib={spf,vpnLabel,ldpLabel,vrfLookup,sidLabel,Xray};
  return {trace,traceL3vpn,vrfLookup,spf,vpnLabel,ldpLabel,checkFor,checkForEos,checkForJunos,checkForSros,lib};
})();

if (typeof module!=="undefined") module.exports=MplsLab;
