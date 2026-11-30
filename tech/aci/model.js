"use strict";

const AciLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  // Device positions in the 3D scene (core Clos layout). focus = the leaves this trace uses: in a large
  // fabric they stay open chassis in front, and every other leaf is drawn compact behind them.
  const placement = (cfg,focus) => Core.layout.fabric(cfg.leaves.map(({id})=>id), cfg.spines.map(({id})=>id), focus);
  const leafNode = (leaf,plan) => ({...leaf,type:"Leaf",label:leaf.name,xyz:plan.xyz[leaf.id],
    ...(plan.compact.has(leaf.id)?{compact:true}:{pipeline:true,standby})});
  // Leaves are drawn as an open chassis with one block per step ("pipeline"); before a leaf receives
  // traffic it shows these placeholder blocks.
  const standby = ["Decap","VRF lookup","EPG / BD","Deliver"];

  // ---- Prefix helpers for L3Out routing and external-EPG classification ----
  const ip4=(value)=>{
    if (typeof value!=="string"||!/^\d{1,3}(\.\d{1,3}){3}$/.test(value)) return null;
    const parts=value.split(".").map(Number);
    return parts.every((p)=>p<=255)?parts.reduce((a,b)=>a*256+b,0):null;
  };
  const prefixOf=(text)=>{const [net,len]=text.split("/");return {text,ip:ip4(net),length:Number(len),size:2**(32-Number(len))};};
  const covers=(prefix,ip)=>Math.floor(ip/prefix.size)===Math.floor(prefix.ip/prefix.size);
  // Longest-prefix match of an address against every external EPG subnet in a VRF. The VRF has one
  // classification table, so external EPGs of different L3Outs in the same VRF compete here.
  // ---- Stateful firewall (vendor-neutral) ----
  // Order on a real firewall: session lookup → route lookup (egress interface) → rule check, first match by seq,
  // then the implicit interzone deny → session created → ARP for the next hop → L2 rewrite.
  // flow = {src, dst, protocol, srcPort, dstPort, reply?}; opposite() answers whether the original flow (the
  // other direction) was permitted end to end, i.e. whether a session exists for this reply.
  function firewallDecide(cfg,index,fw,inIfId,flow,opposite=()=>false) {
    const inIf=fw.interfaces.find((i)=>i.id===inIfId), dst=ip4(flow.dst), src=ip4(flow.src);
    // covers() compares subnet numbers, so an interface address with its length (10.30.1.1/24) names its subnet.
    const connected=fw.interfaces.find((i)=>covers(prefixOf(i.ip),dst));
    // Routes beyond the connected subnets: the fabric's subnets through the L3Out peer, everything else via outside.
    const viaL3out=fw.interfaces.find((i)=>i.l3out&&(cfg.bds??[]).some((bd)=>bd.gateway&&bd.vrf===index.l3outs.get(i.l3out)?.vrf&&
      covers(prefixOf(bd.gateway),dst)));
    const outside=fw.interfaces.find((i)=>!i.epg&&!i.l3out);
    const outIf=connected??viaL3out??outside;
    const tcp=flow.protocol==="TCP", ports=flow.protocol==="ICMP"?"":" "+flow.srcPort+" → "+flow.dstPort;
    const what=flow.protocol+" "+flow.src+" → "+flow.dst+ports;
    const nat=(ok)=>ok&&outIf?.pat&&!flow.reply?{src:outIf.ip.split("/")[0],srcPort:flow.protocol==="ICMP"?null:String(20000+flow.srcPort%10000)}:null;
    const result=(permits,reason,rule,text)=>({permits,reason,rule,inIf,outIf:outIf??null,nat:nat(permits),text});
    if (flow.reply) {
      if (opposite()) return result(true,"session",null,"Session hit: "+what+" is the reply of a permitted connection, so "+fw.name+
        " forwards it from its session table without checking the rules"+(tcp?".":flow.protocol==="UDP"?" (a UDP pseudo-session, kept until its idle timeout).":
        " (ICMP echo-reply: stateful on most firewalls; on ASA only with inspect icmp)."));
      if (tcp) return result(false,"no-session",null,"No session: "+what+" looks like a reply, but no permitted connection created a session for it. "+
        "A TCP packet that is not a SYN and has no session is dropped, even if a rule would match.");
    }
    if (!outIf) return result(false,"no-route",null,fw.name+" has no route to "+flow.dst+", so the packet is dropped before any rule is checked.");
    const inPrefix=(rule,ip)=>rule==="any"||covers(prefixOf(rule),ip);
    const zone=(r,which,iface)=>r[which]===undefined||r[which]==="any"||r[which]===iface.zone;
    const rule=[...fw.rules].sort((a,b)=>a.seq-b.seq).find((r)=>zone(r,"from",inIf)&&zone(r,"to",outIf)&&inPrefix(r.src,src)&&inPrefix(r.dst,dst)&&
      (r.protocol==="any"||r.protocol===flow.protocol)&&(r.ports===undefined||flow.protocol==="ICMP"||r.ports.includes(flow.dstPort)));
    const path="from "+inIf.zone+" ("+inIf.id+") to "+outIf.zone+" ("+outIf.id+")";
    if (!rule) return result(false,"default",null,"No rule matches "+what+" "+path+": the interzone default deny drops it (silently).");
    const permits=rule.action==="permit";
    return result(permits,"rule",rule,"Rule "+rule.seq+" ("+rule.name+") matches "+what+" "+path+": "+
      (permits?"permit. The firewall creates a session, so the reply will be allowed by state.":"deny. The packet is dropped silently."));
  }

  function classifyExternal(cfg,vrfId,address,role="destination") {
    const ip=ip4(address), outs=new Map((cfg.l3outs??[]).filter((o)=>o.vrf===vrfId).map((o)=>[o.id,o]));
    const matches=(cfg.externalEpgs??[]).filter((e)=>outs.has(e.l3out))
      .flatMap((ext)=>ext.subnets.map((s)=>({ext,prefix:prefixOf(s)})))
      .filter(({prefix})=>ip!==null&&covers(prefix,ip)).sort((a,b)=>b.prefix.length-a.prefix.length);
    if (!matches.length) return null;
    const {ext,prefix}=matches[0];
    // 0.0.0.0/0 has no class of its own: as a destination it uses the reserved pcTag 15, and as a source
    // the traffic is classified with the VRF's pcTag.
    const vrf=cfg.vrfs.find((v)=>v.id===vrfId);
    const pcTag=prefix.length>0?ext.pcTag:role==="source"?vrf.pcTag??"VRF pcTag":15;
    return {ext,subnet:prefix.text,pcTag,any:prefix.length===0,others:matches.slice(1).map((m)=>m.prefix.text+" ("+m.ext.name+")")};
  }
  function routeExternal(cfg,vrfId,address) {
    const ip=ip4(address);
    const routes=(cfg.l3outs??[]).filter((o)=>o.vrf===vrfId)
      .flatMap((out)=>out.routes.map((r)=>({out,prefix:prefixOf(r)})))
      .filter(({prefix})=>ip!==null&&covers(prefix,ip)).sort((a,b)=>b.prefix.length-a.prefix.length);
    return routes[0]??null;
  }

  const EPHEMERAL=51000;
  // The one policy decision every trace uses, in the order a leaf's zoning rules effectively apply:
  // an unenforced VRF, intra-EPG rules, contracts (forward, reply direction, vzAny), the preferred group,
  // then the implicit deny. src/dst are groups: {id, name, pcTag, isolated?, preferredGroup?}.
  // A contract side of "any" is the VRF's vzAny. Returns the verdict, the zoning rule that decided it, and why.
  function decide(cfg,vrf,src,dst,flow) {
    const protocol=flow.protocol, dport=flow.dstPort, sport=flow.srcPort??EPHEMERAL;
    const tag=(g)=>g.pcTag??"none", pair=tag(src)+" → "+tag(dst);
    if (vrf.enforced===false) return {permits:true,rule:"VRF unenforced",zoning:"none: "+vrf.name+" is unenforced",
      text:vrf.name+" has policy enforcement turned off, so every packet in the VRF is permitted without checking contracts."};
    if (!src.id||!dst.id) return {permits:false,rule:"No matching contract",zoning:"implicit deny ("+pair+")",
      text:"The outside address is unclassified, so no contract can match it."};
    if (src.id===dst.id) return src.isolated?
      {permits:false,rule:"Intra-EPG isolation",zoning:"intra-EPG deny ("+pair+")",
        text:"Both hosts share "+src.name+", but isolation is enabled inside the group, so the packet is dropped."}:
      {permits:true,rule:"Intra-EPG permit",zoning:"intra-EPG permit ("+pair+")",
        text:"Both hosts are in "+src.name+", and members of one EPG may talk to each other by default."};
    const side=(ref,g)=>ref===g.id||ref==="any";
    const sideTag=(ref,g)=>ref==="any"?"any (vzAny)":tag(g);
    const sameProtocol=cfg.contracts.filter((c)=>c.protocol===protocol);
    const fwd=sameProtocol.find((c)=>side(c.consumer,src)&&side(c.provider,dst)&&c.ports.includes(dport));
    if (fwd) return {permits:true,rule:fwd.name+(fwd.consumer==="any"||fwd.provider==="any"?" (vzAny)":""),
      zoning:sideTag(fwd.consumer,src)+" → "+sideTag(fwd.provider,dst)+" · "+protocol+" dport "+dport+" · permit",
      text:fwd.name+" allows "+(fwd.consumer==="any"?"every EPG in "+vrf.name+" (vzAny, which includes "+src.name+")":src.name)+
        " to send "+protocol+" traffic to port "+dport+" in "+dst.name+"."};
    // Replies: a subject that applies both directions also installs the return rule, provider → consumer.
    const back=sameProtocol.filter((c)=>c.applyBothDirections!==false&&side(c.consumer,dst)&&side(c.provider,src));
    const rev=back.find((c)=>c.reverseFilterPorts!==false?c.ports.includes(sport):c.ports.includes(dport));
    if (rev) return {permits:true,rule:rev.name+" (reply direction)",
      zoning:sideTag(rev.provider,src)+" → "+sideTag(rev.consumer,dst)+" · "+protocol+(rev.reverseFilterPorts!==false?" sport "+sport:" dport "+dport)+" · permit",
      text:rev.name+" applies in both directions. "+(rev.reverseFilterPorts!==false?
        "With reverse filter ports on, its return rule matches source port "+sport+", so "+src.name+"’s reply to "+dst.name+" is allowed.":
        "Reverse filter ports are off, so its return rule matches destination port "+dport+" rather than the source port.")};
    if (vrf.preferredGroup&&src.preferredGroup&&dst.preferredGroup) return {permits:true,rule:"Preferred group",
      zoning:"preferred group · any → any · permit",
      text:src.name+" and "+dst.name+" are both preferred-group members in "+vrf.name+", so they talk freely without a contract."};
    const noReverse=back.find((c)=>c.reverseFilterPorts===false&&c.ports.includes(sport));
    const providerOpens=back.find((c)=>c.ports.includes(dport));
    return {permits:false,rule:"No matching contract",zoning:"implicit deny ("+pair+" · "+protocol+" "+sport+" → "+dport+")",
      text:noReverse?"This is a reply under "+noReverse.name+", but its reverse filter ports are off: the return rule matches destination port "+
          noReverse.ports.join(", ")+" instead of source port "+sport+", so the reply is dropped.":
        providerOpens?providerOpens.name+" lets "+dst.name+" open connections to "+src.name+" on port "+dport+", not the other way round. A provider cannot start a session toward its consumer.":
        "There is no rule allowing "+src.name+" to send "+protocol+" traffic to port "+dport+" in "+dst.name+"."+
        (vrf.preferredGroup&&(src.preferredGroup||dst.preferredGroup)?" Preferred-group members reach non-members only through a contract.":"")};
  }

  // ---- "Check it on your switch": one CLI command per step, filled from the trace ----
  // c = {nodes, tenant, vrf, bd, src, dst, bridged, arp, flooded, learned, local, gipo, outcome, permits, ext}
  // where src/dst are {name, ip, mac, port, vlan, pcTag, epg, leaf} and ext is null or {ip, inbound, l3out, routed}.
  // Returns {on, cmd, why, approx}. approx marks commands whose syntax varies more between releases.
  function checkFor(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.tenant+":"+c.vrf.name, scope=c.vrf.vnid;
    const epCmd=(ep)=>c.bridged&&!c.ext&&!c.arp?"show endpoint mac "+ep.mac:"show endpoint ip "+ep.ip;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const ext=c.ext, inbound=ext?.inbound;
    switch (s.id) {
      case "ingress":
        if (inbound) return ck("show bgp ipv4 unicast summary vrf "+vrf,"The session to "+ext.l3out.peer+" is Established and it sends routes. Without it, nothing arrives on "+ext.l3out.port+".");
        return ck("show vlan extended","VLAN "+c.src.vlan+" on "+c.src.port+" maps to "+c.src.epg+". A missing line means the static port is not deployed.");
      case "source-epg":
        if (inbound) return ck("show system internal policy-mgr prefix","Lists the external EPG subnets with their pcTag. "+ext.ip+" should fall under the class shown here.",true);
        return ck("show system internal epm endpoint ip "+c.src.ip,"The sclass field is the pcTag ("+c.src.pcTag+"). That is the number the zoning rules use."+
          (Number.isInteger(c.src.pcTag)?" The line-card view (vsh_lc, show system internal epmc endpoint ip) prints it in hex: 0x"+c.src.pcTag.toString(16)+".":""));
      case "classify":
        return ck("show system internal policy-mgr prefix","Lists the external EPG subnets with their pcTag. "+ext.ip+" should fall under the class shown here.",true);
      case "source-bd":
        return ck("show ip interface brief vrf "+vrf,"The BD gateway "+c.bd.gateway+" is an SVI on this leaf. Every leaf with the BD has the same address.");
      case "lookup":
        if (ext&&!inbound) return ck("show ip route vrf "+vrf+" "+ext.ip,!ext.routed?"No route: the packet has nowhere to go.":c.local?"This is the border leaf: the next hop is "+ext.l3out.peer+" on the L3Out.":"The next hop is the border leaf’s TEP, learned through MP-BGP.");
        if (ext) return ck("show endpoint ip "+c.dst.ip,c.local?"A local entry with its port.":c.learned?"A remote entry through a tunnel to "+c.dst.leaf+".":"No entry: the border leaf uses the spine proxy.");
        if (c.flooded&&c.arp) return {...ck("moquery -c fvBD -f 'fv.BD.name==\""+c.bd.name+"\"' | grep -E 'arpFlood|unkMacUcastAct'","arpFlood is yes, so ARP is flooded in the BD."),on:"APIC"};
        if (!c.learned&&!c.local&&!c.bridged) return ck("show ip route vrf "+vrf+" "+c.dst.ip,"The host is not learned, so the BD subnet’s pervasive route sends the packet to the spine proxy.");
        return ck(epCmd(c.dst),c.local?"A local entry with the port and VLAN.":c.learned?"A remote entry through a tunnel interface: "+c.dst.name+" is behind "+c.dst.leaf+".":
          c.flooded?"No entry, and the BD floods unknown unicast, so the frame is flooded.":"No entry: the leaf sends the frame to the spine proxy.");
      case "policy":
        if (c.arp) return ck("show zoning-rule scope "+scope,"Look for the implarp rule (any → any, permit). The scope is the VRF VNID.");
        if (!c.permits) return ck("show logging ip access-list internal packet-log deny","Dropped packets from "+c.src.ip+" to "+c.dst.ip+" appear here with the pcTags. Compare with show zoning-rule scope "+scope+".",true);
        const z=c.zoning??"";
        if (c.src.epg===c.dst.epg) return ck("show zoning-rule scope "+scope,"There is no line for "+c.src.pcTag+" → "+c.src.pcTag+": traffic inside one EPG needs no rule.");
        if (/^any|preferred|unenforced/i.test(z)) return ck("show zoning-rule scope "+scope+(/^any \(vzAny\)/.test(z)?" dst-epg "+c.dst.pcTag:""),
          "Look for the rule shown under Zoning rule ("+z+"). It is not a rule for this exact pcTag pair.");
        return ck("show zoning-rule scope "+scope+" src-epg "+c.src.pcTag+" dst-epg "+c.dst.pcTag,"The rule the twin shows under Zoning rule. The hit counters are in show system internal policy-mgr stats.");
      case "encap":
        if (c.flooded) return ck("show isis internal mcast routes gipo | grep -A4 "+c.gipo,"The BD’s GIPo has a multicast tree in the fabric. Flooded copies follow it.",true);
        return ck("show isis dteps vrf overlay-1",c.learned||ext?"The outer destination is a leaf TEP (PHYSICAL).":"The spine proxy addresses are listed as PROXY-ACAST-V4 and PROXY-ACAST-MAC.");
      case "transit":
        if (c.flooded) return ck("show isis internal mcast routes gipo | grep -A4 "+c.gipo,"The spine replicates the GIPo to the leaves listed as outgoing interfaces.",true);
        if (!c.learned&&!c.local) {
          const ep=c.dst;
          return c.bridged&&!c.arp&&!ext?ck("show coop internal info repo ep key "+c.bd.vnid+" "+ep.mac,"COOP knows "+ep.name+" and the publisher is "+ep.leaf+"’s TEP.",true):
            ck("show coop internal info ip-db key "+scope+" "+ep.ip,"COOP knows "+ep.name+" and the publisher is "+ep.leaf+"’s TEP.",true);
        }
        return ck("show ip route vrf overlay-1","The leaf TEPs are reachable through IS-IS. The spine uses only this underlay table.");
      case "decap":
        if (ext) return ck(inbound?"show endpoint ip "+c.dst.ip:"show ip route vrf "+vrf+" "+ext.ip,inbound?"A local entry: the leaf knows the host and its pcTag.":"The border leaf has the route from the peer.");
        return ck(c.bridged?"show endpoint mac "+c.src.mac:"show endpoint ip "+c.src.ip,"A remote entry for "+c.src.name+" through a tunnel to "+c.src.leaf+". That is data-plane learning.");
      case "egress-lookup":
        if (ext&&!inbound) return ck("show ip route vrf "+vrf+" "+ext.ip,"The next hop is "+ext.l3out.peer+" on "+ext.l3out.port+".");
        return ck(epCmd(c.dst),"A local entry on "+c.dst.port+" with VLAN "+c.dst.vlan+".");
      case "destination-epg":
        return ck("show vlan extended","VLAN "+c.dst.vlan+" on "+c.dst.port+" maps to "+c.dst.epg+".");
      case "deliver":
        if (ext&&!inbound) return ck("show ip arp vrf "+vrf+" "+ext.l3out.peer,"The router’s MAC is resolved, so the leaf can build the frame.");
        if (c.arp&&c.local&&!c.bridged) return ck("show ip arp vrf "+vrf+" "+c.src.ip,"The leaf learned "+c.src.name+" from its ARP request.");
        return ck("show interface "+(c.dst.port??"")+" counters","Output counters go up as packets leave toward "+c.dst.name+".");
      case "stop":
        if (c.outcome==="unsupported") return ck("show vrf","The two hosts are in different VRFs.");
        if (ext&&!ext.routed&&!inbound) return ck("show ip route vrf "+vrf+" "+ext.ip,"No route covers "+ext.ip+".");
        return ck("show isis adjacency vrf overlay-1","Check which spine uplinks are up.");
      default: return null;
    }
  }
  // ---- Packet x-ray: the packet as it arrives and the header stack after each step (outermost first) ----
  // Addresses the model does not hold (BD gateway MAC, router MACs, the spine-proxy TEP) are named, not invented.
  const ORIG="Original packet", FAB="iVXLAN · ACI fabric", BCAST="ffff.ffff.ffff";
  const eth=(src,dst,desc)=>({id:"eth",name:"Ethernet",group:ORIG,fields:[["src",src],["dst",dst]],...(desc?.length?{desc}:{})});
  const tag=(vlan)=>({id:"dot1q",name:"802.1Q",group:ORIG,fields:[["VLAN",String(vlan)]]});
  const ipL=(src,dst)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src],["dst",dst]]});
  const l4=(protocol,srcPort,dstPort)=>protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:
    {id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
  const arpL=(fields)=>({id:"arp",name:"ARP",group:ORIG,fields});
  const ivxlan=(src,dst,dstDesc,vnid,sclass,sp)=>[
    {id:"outer-ip",name:"Outer IP",group:FAB,fields:[["src",src],["dst",dst]],...(dstDesc?{desc:["dst"]}:{})},
    {id:"outer-udp",name:"UDP",group:FAB,fields:[["dst port","48879"]]},
    {id:"ivxlan",name:"iVXLAN",group:FAB,fields:[["VNID",String(vnid)],["sclass",String(sclass)],["SP",sp?"1":"0"]]}];
  // Routed across the fabric, the ingress leaf sets both inner MACs to fabric-wide internal router MACs; the egress leaf
  // routes on the inner IP in the VRF the VNID names and ignores them.
  const fabricEth=eth("fabric-internal router MAC","fabric-internal router MAC (egress routes on IP + VNID)",["src","dst"]);
  const swap=(stack,id,layer)=>stack.map((l)=>l.id===id?layer:l);
  const addTag=(stack,vlan)=>stack.some((l)=>l.id==="dot1q")?stack:[stack[0],tag(vlan),...stack.slice(1)];
  const inner=(stack)=>stack.filter((l)=>l.group!==FAB);
  const noTag=(stack)=>stack.filter((l)=>l.id!=="dot1q");
  const retarget=(stack,dst)=>stack.map((l)=>l.id==="outer-ip"?{id:l.id,name:l.name,group:l.group,fields:[l.fields[0],["dst",dst]]}:l);
  function packetsFor(steps,c) {
    const {src,dst}=c, gw="BD gateway MAC";
    const routedEth=c.local?eth("destination BD gateway MAC",dst.mac,["src"]):fabricEth;
    const arrival=c.arp?[eth(src.mac,BCAST),tag(src.vlan),arpL([["op","request"],["target",c.arpTarget]])]:
      [eth(src.mac,c.bridged?dst.mac:gw,c.bridged?[]:["dst"]),tag(src.vlan),ipL(src.ip,dst.ip),l4(c.protocol,c.srcPort,c.dstPort)];
    const tep=c.flooded?c.gipo:c.learned?c.dstTep:c.bridged&&!c.arp?"spine MAC-proxy TEP":"spine IPv4-proxy TEP";
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:{dot1q:["VLAN"]}}),
      "source-epg":()=>({stack:noTag(stack)}),
      "source-bd":()=>c.gatewayArp?{read:{arp:["target"]}}:c.arp||c.bridged?{}:{read:{eth:["dst"]}},
      lookup:()=>c.arp?{read:c.arpFlood?{eth:["dst"]}:{arp:["target"]}}:c.bridged?{read:{eth:["dst"]}}:{stack:swap(stack,"eth",routedEth),read:{ip:["dst"]}},
      encap:()=>({stack:[...ivxlan(c.srcTep,tep,!c.flooded&&!c.learned||c.flooded&&!c.gipoSet,c.vnid,src.pcTag,c.enforceAtIngress),...stack]}),
      transit:()=>c.flooded||c.learned?{read:{"outer-ip":["dst"]}}:{stack:retarget(stack,c.dstTep),read:{"outer-ip":["dst"]}},
      decap:()=>({stack:inner(stack)}),
      "egress-lookup":()=>c.arp?{read:{arp:["target"]}}:{read:c.bridged?{eth:["dst"]}:{ip:["dst"]}},
      "destination-epg":()=>({stack:addTag(c.bridged?stack:swap(stack,"eth",eth("destination BD gateway MAC",dst.mac,["src"])),dst.vlan)}),
      deliver:()=>({stack:c.gatewayArp?[eth(gw,src.mac,["src"]),tag(src.vlan),arpL([["op","reply"],["sender",c.arpTarget+" is at BD gateway MAC"]])]:addTag(stack,c.arp?dst.vlan:src.vlan)}),
    })[s.id]?.());
  }
  // North-south: the compute leaf talks to hosts, the border leaf to the router.
  function externalPackets(steps,c) {
    const gw="BD gateway MAC", toRouter=eth("L3Out interface MAC","router MAC",["src","dst"]);
    const pkt=[ipL(c.inbound?c.externalIp:c.ep.ip,c.inbound?c.ep.ip:c.externalIp),l4(c.protocol,c.srcPort,c.dstPort)];
    const vlan=c.l3out?.vlan;
    const arrival=c.inbound?[eth("router MAC","L3Out interface MAC",["src","dst"]),...(vlan?[tag(vlan)]:[]),...pkt]:[eth(c.ep.mac,gw,["dst"]),tag(c.ep.vlan),...pkt];
    const routed=c.local?(c.inbound?eth(gw,c.ep.mac,["src"]):toRouter):fabricEth;
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:c.inbound?{ip:["src"]}:{dot1q:["VLAN"]}}),
      "source-epg":()=>({stack:noTag(stack),read:c.inbound?{ip:["src"]}:{}}),
      "source-bd":()=>({read:{eth:["dst"]}}),
      lookup:()=>({stack:swap(stack,"eth",routed),read:{ip:["dst"]}}),
      classify:()=>({read:{ip:["dst"]}}),
      encap:()=>({stack:[...ivxlan(c.fromTep,c.proxied?"spine IPv4-proxy TEP":c.toTep,c.proxied,c.vnid,c.sclass,!c.inbound),...stack]}),
      transit:()=>c.proxied?{stack:retarget(stack,c.toTep),read:{"outer-ip":["dst"]}}:{read:{"outer-ip":["dst"]}},
      decap:()=>({stack:inner(stack)}),
      "egress-lookup":()=>c.inbound?{stack:swap(stack,"eth",eth(gw,c.ep.mac,["src"])),read:{ip:["dst"]}}:{stack:swap(stack,"eth",toRouter),read:{ip:["dst"]}},
      "destination-epg":()=>({stack:addTag(stack,c.ep.vlan)}),
      deliver:()=>({stack:!c.inbound&&vlan?addTag(stack,vlan):stack}),
    })[s.id]?.());
  }

  const withChecks=(steps,c)=>{for (const s of steps) s.check=checkFor(s,c);};

  function trace(cfg, index, flow) {
    if (flow.source==="ext"||flow.destination==="ext") return traceExternal(cfg,index,flow);
    const {source:sourceId,destination:destId,protocol,dstPort,unavailableSpine}=flow;
    const srcPort=flow.srcPort??EPHEMERAL;
    function endpoint(id) {
      const ep=index.endpoints.get(id);
      const epg=index.epgs.get(ep.epg);
      const bd=index.bds.get(epg.bd);
      return {...ep,epg,bd,vrf:index.vrfs.get(bd.vrf)};
    }
    const source=endpoint(sourceId), destination=endpoint(destId);
    const traffic=flow.traffic==="arp"?"arp":"unicast", arp=traffic==="arp";
    const sameEpg=source.epg.id===destination.epg.id;
    const sameVrf=source.vrf.id===destination.vrf.id;
    const bridged=source.bd.id===destination.bd.id;
    const bd=source.bd;
    const gatewayAddress=bd.gateway.split("/")[0];
    // A host only ARPs for addresses on its own subnet. For anything else it ARPs for its gateway,
    // which the ingress leaf answers itself, so the destination's leaf is never involved.
    const gatewayArp=arp&&!bridged;
    const local=gatewayArp||source.leaf===destination.leaf;
    // A local destination is always in the leaf's own endpoint table. A remote one is known only once the
    // ingress leaf has learned it; until then the leaf knows neither its TEP nor its pcTag.
    const learned=local||flow.learned!==false;
    // Flooding replaces the spine proxy only for L2 traffic in a BD configured to flood.
    const arpFlood=arp&&bridged&&bd.arpFlooding===true;
    const unknownFlood=!arp&&bridged&&!learned&&bd.unknownUnicast==="flood";
    const flooded=arpFlood||unknownFlood;
    const gipo=bd.gipo??"BD multicast group (GIPo)";
    // ARP is permitted by an implicit any → any rule, so contracts never decide it, and it is checked where it
    // enters. Intra-EPG isolation still blocks it.
    const enforceAtIngress=arp||learned;
    const decision=arp?null:decide(cfg,source.vrf,source.epg,destination.epg,{protocol,dstPort,srcPort});
    const arpBlocked=arp&&sameEpg&&source.epg.isolated;
    const permits=arp?!arpBlocked:decision.permits;
    const candidates=cfg.spines.filter(({id})=>id!==unavailableSpine&&
      [source.leaf,destination.leaf].every((leaf)=>cfg.links.some(([a,b])=>a===leaf&&b===id)));
    const spine=local?undefined:candidates[0]?.id;
    const noPath=!local&&!spine;
    // Ingress enforcement drops before the fabric is used; egress enforcement needs a path to reach the decision.
    const outcome=!sameVrf&&!gatewayArp?"unsupported":
      enforceAtIngress?(!permits?"deny":noPath?"unreachable":"deliver"):
      (noPath?"unreachable":!permits?"deny":"deliver");

    const plan=placement(cfg,gatewayArp?[source.leaf]:[source.leaf,destination.leaf]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((leaf)=>[leaf.id,leafNode(leaf,plan)]));
    for(const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    nodes.web={type:"Endpoint",label:source.name,xyz:[layout[source.leaf][0]-(local?1.5:0),0,3.5]};
    nodes.app=gatewayArp?{type:"Endpoint",label:source.name+" · ARP reply",xyz:[layout[source.leaf][0]+1.5,0,3.5]}:
      {type:"Endpoint",label:destination.name,xyz:[layout[destination.leaf][0]+(local?1.5:0),0,3.5]};
    // The leaf port each endpoint hangs off, shown on its access link in the scene.
    const portOf=(ep)=>ep.port+" · VLAN "+ep.vlan;
    nodes.web.port=portOf(source);
    nodes.app.port=portOf(gatewayArp?source:destination);
    const appLeaf=gatewayArp?source.leaf:destination.leaf;
    const links=[...cfg.links,["web",source.leaf],["app",appLeaf]];
    const ingress=nodes[source.leaf].label, egress=nodes[destination.leaf].label;
    // Spines own separate anycast proxy TEPs: IPv4 for IP lookups (routed traffic, ARP targets), MAC for bridged traffic.
    const proxyTep=bridged&&!arp?"Spine MAC proxy anycast TEP":"Spine IPv4 proxy anycast TEP";
    const egressTep=nodes[destination.leaf].tep;

    // Endpoints that receive a flooded copy: the BD's other ports on a leaf.
    const bdPeers=(leafId,skip)=>cfg.endpoints.filter((ep)=>ep.leaf===leafId&&!skip.includes(ep.id)&&
      index.bds.get(index.epgs.get(ep.epg).bd).id===bd.id).map((ep)=>ep.name);
    const listOrNone=(names)=>names.length?names.join(", "):"None";
    const bdLeaves=cfg.leaves.filter((leaf)=>leaf.id!==source.leaf&&
      cfg.endpoints.some((ep)=>ep.leaf===leaf.id&&index.epgs.get(ep.epg).bd===bd.id)).map((leaf)=>leaf.name);

    const vnidLabel=bridged?"L2 BD VNID":"L3 VRF VNID";
    const vnid=bridged?bd.vnid:source.vrf.vnid;
    const header=[[vnidLabel,vnid],["Source pcTag (iVXLAN)",source.epg.pcTag],
      ["Policy applied",arp?"Yes, implicit ARP permit":enforceAtIngress?"Yes, at "+ingress:"No, "+egress+" decides"]];
    const overlay=[["Outer source TEP",nodes[source.leaf].tep],["Outer destination TEP",flooded?gipo:learned?egressTep:proxyTep],...header];
    const steps=[];
    const add=(at,id,label,title,detail,facts)=>steps.push({id,label,title,at,detail,facts});
    const inStep=(...args)=>add(source.leaf,...args);
    const outStep=(...args)=>add(destination.leaf,...args);
    const lookupLabel=bridged?"MAC lookup":"VRF lookup";
    const view=(ep)=>({name:ep.name,ip:ep.ip,mac:ep.mac,port:ep.port,vlan:ep.vlan,pcTag:ep.epg.pcTag,epg:ep.epg.name,leaf:nodes[ep.leaf].label});
    const result=(extra)=>(withChecks(steps,{nodes,tenant:cfg.tenant,vrf:source.vrf,bd,src:view(source),dst:view(destination),bridged,arp,flooded,
      learned,local,gipo,outcome,permits,zoning:decision?.zoning,ext:null}),{nodes,links,steps,source,destination,host:destination.name,protocol,dstPort,spine,unavailableSpine,
      outcome,local,learned,traffic,flooded,srcPort,arpTarget:gatewayArp?gatewayAddress:destination.ip,
      packet:packetsFor(steps,{src:view(source),dst:view(destination),bridged,arp,gatewayArp,arpFlood,flooded,learned,local,enforceAtIngress,
        protocol,srcPort,dstPort,arpTarget:gatewayArp?gatewayAddress:destination.ip,gipo,gipoSet:Boolean(bd.gipo),vnid,
        srcTep:nodes[source.leaf].tep,dstTep:egressTep}),...extra});

    function policyStep(at) {
      const where=nodes[at].label;
      if (arp) {
        const classes=source.epg.pcTag+" → "+(arpFlood?bd.name+" flood class":destination.epg.pcTag);
        if (arpBlocked) {
          add(at,"policy","Policy","Isolation blocks the ARP request",
            "Contracts do not filter ARP, but intra-EPG isolation does: "+source.epg.name+" is isolated, so its members cannot resolve each other. "+
            "Only proxy ARP on the EPG, where the leaf answers instead of the target, would let them (the twin does not model proxy ARP).",
            [["Enforced on",where],["Policy classes",classes],["Rule","Intra-EPG isolation"],["Zoning rule","intra-EPG deny"],["Action","DENY"]]);
          return;
        }
        add(at,"policy","Policy","ARP needs no contract",
          "Contracts do not filter ARP. Each VRF has an implicit rule that permits ARP between any classes (implarp, any → any, in show zoning-rule), "+
          "so this request is allowed"+(sameEpg?".":" even though "+source.epg.name+" and "+destination.epg.name+" are different EPGs.")+
          (arpFlood?" A flooded request is not tied to one target: its destination class is the BD’s flood class.":""),
          [["Enforced on",where],["Policy classes",classes],["Rule","Implicit ARP permit"],["Zoning rule","implarp · any → any · permit"],["Action","PERMIT"]]);
        return;
      }
      add(at,"policy","Policy",permits?"The packet is allowed":"The packet is dropped",
        (at===destination.leaf&&!local?"With both pcTags now known, "+where+" checks its zoning rules. ":"")+decision.text+
        (permits?"":" The packet stops at "+where+(at===destination.leaf&&!local?", after it has already crossed the fabric.":".")),
        [["Enforced on",where],["Policy classes",source.epg.pcTag+" → "+destination.epg.pcTag],["Rule",decision.rule],
         ["Zoning rule",decision.zoning],["Traffic",protocol+" "+srcPort+" → "+dstPort],["Action",permits?"PERMIT":"DENY"]]);
    }

    inStep("ingress","Access","Use the port and VLAN to identify the sender",
      source.name+" sends "+(arp?"an ARP request":"a frame")+". "+ingress+" reads the incoming port and VLAN tag, then uses that pair to find the endpoint group configured for this connection. "+
      "Inside the switch, the access VLAN maps to an internal VLAN for this EPG's encapsulation, which belongs to the bridge domain's internal VLAN. Those internal IDs are local to each switch (show vlan extended).",
      [["Attachment",source.port+" · VLAN "+source.vlan],["App",index.apps.get(source.epg.app).name]]);
    inStep("source-epg","EPG","Give the sender a policy identity",
      "This connection belongs to "+source.epg.name+". An endpoint group (EPG) groups workloads that share policy. Its numeric ID, the pcTag, identifies the group when the leaf checks rules.",
      [["EPG",source.epg.name],["pcTag",source.epg.pcTag]]);

    if (gatewayArp) {
      inStep("source-bd","BD","ARP for the default gateway",
        destination.name+" ("+destination.ip+") is on another subnet. A host never ARPs for an off-subnet address: "+source.name+
        " ARPs for its default gateway, "+gatewayAddress+", so it can send the packet there.",
        [["BD",bd.name],["ARP target",gatewayAddress],["Real destination",destination.ip]]);
      inStep("deliver","Gateway","The leaf answers for the gateway",
        ingress+" hosts "+bd.name+"’s pervasive anycast gateway: every leaf where the BD is deployed owns the same gateway IP and MAC. "+
        "The leaf answers the ARP request itself, so "+destination.name+" never sees it. "+
        (bd.arpFlooding?"ARP flooding is on for "+bd.name+", so the broadcast is still flooded to the BD’s other ports and, through the GIPo, to the other leaves in the BD. Only the gateway answers.":
          "ARP flooding is off for "+bd.name+", so the request is not flooded and never enters the fabric."),
        [["Answered by",ingress+" · BD SVI"],["Reply MAC","BD gateway MAC"],["Sent to",source.port+" · VLAN "+source.vlan],
         ["Also flooded",bd.arpFlooding?"Yes, in "+bd.name+" (GIPo "+gipo+")":"No"]]);
      // scene.js labels the "app" node with run.host, so name the reply rather than the unreached destination.
      return result({host:source.name+" · ARP reply",deliverText:"Gateway answered "+source.name});
    }

    inStep("source-bd","BD",arp?"Broadcast an ARP request":bridged?"Stay in the same bridge domain":"Send traffic to the gateway",
      arp?destination.name+" is on the same subnet, so "+source.name+" needs its MAC address. It broadcasts an ARP request (who has "+destination.ip+"?) in "+bd.name+".":
      bridged?"Both hosts are on the same subnet. The sender uses the destination host’s MAC address. The bridge domain (BD) defines where the leaf switches that frame.":
        "The hosts are on different subnets. The sender puts the gateway’s MAC on the frame and keeps the destination host’s IP inside it. The bridge domain (BD) tells the leaf which routing table to use.",
      arp?[["BD",bd.name],["ARP flooding",bd.arpFlooding?"On":"Off"],["ARP target",destination.ip]]:
        [["BD",bd.name],["Gateway",bd.gateway],["VRF",source.vrf.name]]);
    if (!sameVrf) {
      inStep("stop","VRF scope","The hosts use separate routing tables",
        "Each host belongs to a different routing context (VRF). To decide whether the packet can cross between them, we would need to check shared routes and policy between those VRFs.",
        [["Source VRF",source.vrf.name],["Destination VRF",destination.vrf.name],["Verdict","Unsupported"]]);
      return result();
    }

    const routing=bridged?"":"The leaf routes at "+bd.name+"’s pervasive anycast gateway, so the packet’s TTL is decremented once, here"+(local?".":" on the first leaf.")+" ";
    const fabricCopy=bdLeaves.length?gipo+" → "+bdLeaves.join(", "):"None, the BD is only on this leaf";
    if (arpFlood) {
      inStep("lookup","BD flood","Flood the request in the bridge domain",
        "ARP flooding is on for "+bd.name+", so the leaf treats the request as a broadcast. It copies it to every other local port in the BD and sends one copy into the fabric, addressed to the BD’s multicast group (GIPo).",
        [["Local copies",listOrNone(bdPeers(source.leaf,[source.id]))],["Fabric copy",fabricCopy]]);
    } else if (arp) {
      inStep("lookup","ARP lookup","Look up the ARP target instead of flooding",
        "ARP flooding is off, so the leaf does not broadcast. It reads the target IP from the ARP payload and looks it up in "+bd.name+". "+
        (local?destination.name+" is attached to this leaf.":learned?destination.name+" is a learned remote endpoint behind "+egress+", so the leaf sends the request straight there.":
          destination.name+" is not learned here yet, so the leaf sends the request to the spine proxy, which looks the IP up in COOP."),
        [["Key",bd.name+" · "+destination.ip],[local?"Local leaf":"Remote TEP",local?egress:learned?egressTep:"Unknown → spine proxy"]]);
    } else if (learned) {
      inStep("lookup",lookupLabel,bridged?"Find the destination by MAC":"Find the destination by IP",
        (bridged?"The leaf looks up the destination MAC inside "+bd.name+". ":
          "The leaf looks up the destination IP in "+source.vrf.name+". A VRF is a separate routing table. "+routing)+
        (local?destination.name+" is attached to this leaf.":destination.name+" is a learned remote endpoint behind "+egress+", so the leaf knows its tunnel endpoint and its pcTag."),
        [["Key",bridged?bd.name+" · "+destination.mac:source.vrf.name+" · "+destination.ip],
         [local?"Local leaf":"Remote TEP",local?egress:egressTep],["Destination pcTag",destination.epg.pcTag]]);
    } else {
      inStep("lookup",lookupLabel,"Miss: the destination is not learned here",
        (bridged?"The leaf looks up the destination MAC inside "+bd.name+". ":
          "The leaf looks up the destination IP in "+source.vrf.name+". "+routing)+
        destination.name+" is not in this leaf’s endpoint table yet, so the leaf knows neither its tunnel endpoint nor its pcTag, and cannot apply policy. "+
        (unknownFlood?bd.name+" is set to flood unknown unicast, so the leaf floods the frame: to its other ports in the BD and, through the BD’s multicast group, to every leaf where the BD is deployed. The leaf that has the destination will decide.":
          "It sends the packet to the spine proxy and lets the egress leaf decide."+(bridged?" ("+bd.name+" uses hardware proxy for unknown unicast, the default.)":"")),
        unknownFlood?[["Key",bd.name+" · "+destination.mac],["Destination pcTag","Unknown"],["Local copies",listOrNone(bdPeers(source.leaf,[source.id]))],["Fabric copy",fabricCopy]]:
          [["Key",bridged?bd.name+" · "+destination.mac:source.vrf.name+" · "+destination.ip],["Remote TEP","Unknown → spine proxy"],["Destination pcTag","Unknown"]]);
    }
    if (enforceAtIngress) policyStep(source.leaf);
    if (outcome==="unreachable") inStep("stop","No path","There is no path between the leaves",
      (enforceAtIngress?"Policy allows this packet. ":"")+"With the configured links and spine availability, there is no spine that both leaves can reach.",
      [["Source leaf",ingress],["Destination leaf",egress]]);
    const crosses=!local&&outcome!=="unreachable"&&(outcome==="deliver"||!enforceAtIngress);
    if (crosses) {
      inStep("encap","Encap","Wrap the traffic in VXLAN",
        (flooded?"The leaf addresses the outer IP header to "+bd.name+"’s multicast group "+gipo+" (GIPo), so the spines can replicate it to every leaf in the BD. ":
          learned?"The leaf adds an outer IP header addressed to "+egress+"’s tunnel endpoint. ":
          "The leaf does not know which leaf has "+destination.name+", so it addresses the outer IP header to the spine-proxy anycast TEP. ")+
        "The VXLAN ID (VNID) tells the receiving leaf which "+(bridged?"bridge domain":"routing table")+" to use. "+
        "Cisco’s iVXLAN header also carries the source pcTag and whether policy was already applied.",overlay);
      const eligible=["Eligible spines",candidates.map((s)=>s.name).join(", ")];
      if (flooded) {
        add(spine,"transit","Replicate","Replicate to the leaves in "+bd.name,
          nodes[spine].label+" is on the multicast tree for "+gipo+". It replicates the packet to every leaf where "+bd.name+" is deployed ("+bdLeaves.join(", ")+
          ") without looking inside it. Spines hold no endpoint or policy state for flooded traffic.",
          [["GIPo",gipo],["Replicated to",bdLeaves.join(", ")],...header,eligible]);
      } else if (learned) {
        add(spine,"transit","Spine","Forward across "+nodes[spine].label,
          "This spine reads the outer IP address and sends the wrapped packet toward "+egress+". It holds no contracts and does not look inside. "+
          "The ingress leaf spreads flows across its spine uplinks with an ECMP hash; the twin shows the first available spine.",
          [...overlay,eligible]);
      } else {
        const key=bridged&&!arp?destination.mac:destination.ip;
        add(spine,"transit","Spine proxy","Spine proxy finds "+destination.name,
          nodes[spine].label+" receives the packet on its proxy address and looks up "+key+
          " in its COOP database, which every leaf updates with its local endpoints. It finds "+egress+", rewrites the outer destination to "+egress+"’s TEP, and forwards the packet.",
          [["COOP lookup",key],["Found on",egress],["New outer destination TEP",egressTep],...header,eligible]);
      }
      // Data-plane learning: the egress leaf learns (or refreshes) the sender behind the ingress leaf's TEP.
      // Bridged traffic teaches the MAC, routed traffic the IP. It only helps the reply direction.
      const learnedKey=bridged?"MAC "+source.mac:"IP "+source.ip;
      const firstPacket=!learned||flooded;
      outStep("decap","Decap","Unwrap the packet at the destination leaf",
        egress+" reads the VNID to recover "+(bridged?destination.bd.name+" for switching":destination.vrf.name+" for routing")+
        " and the source pcTag the ingress leaf put in the header, then removes the tunnel headers. "+
        (arp?"":enforceAtIngress?"The header says policy was already applied at "+ingress+", so "+egress+" does not check contracts again. ":
          "The header says policy has not been applied yet, so "+egress+" will check it. ")+
        (firstPacket?egress+" learns "+source.name+" ("+learnedKey+") as a remote endpoint behind "+ingress+"’s TEP. Replies from "+destination.name+
          " can now go straight to "+ingress+". "+ingress+" itself still sends "+source.name+" → "+destination.name+" through the "+(flooded?"flood":"proxy")+
          " until it learns "+destination.name+" from "+destination.name+"’s own traffic.":
          egress+" also refreshes its remote entry for "+source.name+" ("+learnedKey+")."),
        [[vnidLabel,vnid],["Recovered context",bridged?destination.bd.name:destination.vrf.name],["Source pcTag",source.epg.pcTag],
         ["Learns",learnedKey+" → "+ingress]]);
    }
    const egressLookup=()=>outStep("egress-lookup",arp?"ARP lookup":lookupLabel,"Find the receiving host",
      egress+" looks up the "+(arp?"ARP target IP":"destination "+(bridged?"MAC in the bridge domain":"IP"))+" in its endpoint table and finds the local endpoint "+destination.name+
      (enforceAtIngress?".":" and its pcTag, which it needs for the policy check.")+
      (unknownFlood?" The destination is known here, so the leaf forwards the frame only to its port instead of flooding it again.":""),
      [["Lookup key",arp?destination.ip:bridged?destination.mac:destination.ip],["Destination BD",destination.bd.name],["Destination pcTag",destination.epg.pcTag]]);
    if (crosses&&!enforceAtIngress) { egressLookup(); policyStep(destination.leaf); }
    if (outcome==="deliver") {
      if (arpFlood) {
        const copies=bdPeers(destination.leaf,[source.id,destination.id]);
        outStep("deliver","Flood","Flood the request to the BD’s ports",
          (local?ingress+" already flooded the request to its BD ports, including "+destination.name+"’s.":
            egress+" floods the request to its own ports in "+bd.name+", including "+destination.name+"’s.")+
          " Every host in the BD sees it, but only "+destination.name+" owns "+destination.ip+". It answers with a unicast ARP reply to "+source.name+".",
          [["Egress port",destination.port],["802.1Q tag",destination.vlan],["Also received by",listOrNone(copies)],["Reply","Unicast from "+destination.name]]);
        return result({deliverText:"ARP request reached "+destination.name});
      }
      if (enforceAtIngress&&!local) egressLookup();
      if (!arp) outStep("destination-epg","EPG / BD","Pick the host’s port and VLAN",
        (local?"The same endpoint entry the lookup found":"The endpoint entry")+" ties "+destination.name+" to the "+destination.epg.name+" group and its local connection. The leaf selects "+destination.port+" and VLAN "+destination.vlan+".",
        [["EPG",destination.epg.name],["BD",destination.bd.name],["Port",destination.port]]);
      if (arp) {
        outStep("deliver","Deliver","Deliver the request to "+destination.name,
          egress+" sends the ARP request out of "+destination.port+" on VLAN "+destination.vlan+" only, not to the other hosts in the BD. "+
          destination.name+" answers with a unicast ARP reply to "+source.name+".",
          [["Egress port",destination.port],["802.1Q tag",destination.vlan],["Also received by","None"],["Reply","Unicast from "+destination.name]]);
        return result({deliverText:"ARP request reached "+destination.name});
      }
      outStep("deliver","Deliver","Deliver the frame to "+destination.name,
        egress+" rewrites the internal VLAN back to access VLAN "+destination.vlan+" and sends the Ethernet frame with "+destination.name+"’s MAC as the destination"+
        (bridged?". The frame is switched, so the source MAC is still "+source.name+"’s.":
          " and the bridge domain gateway MAC as the source, because the packet was routed.")+" The host receives the original IP traffic.",
        [["Egress port",destination.port],["802.1Q tag",destination.vlan],["Destination MAC",destination.mac],
         ["Source MAC",bridged?source.mac:"BD gateway MAC"]]);
    }
    return result();
  }
  // North-south traffic through an L3Out. One side is a fabric endpoint, the other an outside address.
  // With the default ingress enforcement, policy runs on the compute leaf (where the endpoint is) in both
  // directions: before the fabric for outbound traffic, after it for inbound traffic.
  function traceExternal(cfg,index,flow) {
    const {protocol,dstPort,unavailableSpine,externalIp}=flow;
    const srcPort=flow.srcPort??EPHEMERAL;
    const inbound=flow.source==="ext";
    const ep=index.endpoints.get(inbound?flow.destination:flow.source);
    const epg=index.epgs.get(ep.epg), bd=index.bds.get(epg.bd), vrf=index.vrfs.get(bd.vrf);
    const endpoint={...ep,epg,bd,vrf};
    const outs=(cfg.l3outs??[]).filter((o)=>o.vrf===vrf.id);
    const route=inbound?null:routeExternal(cfg,vrf.id,externalIp);
    const l3out=inbound?outs[0]:route?.out;
    const match=classifyExternal(cfg,vrf.id,externalIp,inbound?"source":"destination");
    const outside={id:"ext",name:"External "+externalIp,ip:externalIp,epg:{id:match?.ext.id,name:match?match.ext.name:"Unclassified",pcTag:match?.pcTag}};
    const source=inbound?outside:endpoint, destination=inbound?endpoint:outside;
    const decision=decide(cfg,vrf,source.epg,destination.epg,{protocol,dstPort,srcPort});
    const permits=decision.permits;
    const border=l3out?.leaf, compute=ep.leaf;
    const local=border===compute;
    const learned=local||flow.learned!==false;
    const candidates=cfg.spines.filter(({id})=>id!==unavailableSpine&&
      [border,compute].every((leaf)=>cfg.links.some(([a,b])=>a===leaf&&b===id)));
    const spine=local||!l3out?undefined:candidates[0]?.id;
    const noPath=!local&&!spine;
    const outcome=!outs.length?"unsupported":!inbound&&!route?"unreachable":
      inbound?(noPath?"unreachable":!permits?"deny":"deliver"):(!permits?"deny":noPath?"unreachable":"deliver");

    const plan=placement(cfg,[compute,border]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((leaf)=>[leaf.id,leafNode(leaf,plan)]));
    for(const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    const routerLabel=l3out?"Router "+l3out.peer:"External network";
    const routerLeaf=border??compute;
    const endpointXyz=[layout[compute][0]-(local?1.5:0)*(inbound?-1:1),0,3.5];
    const routerXyz=[layout[routerLeaf][0]+(local?1.5:0)*(inbound?-1:1),0,3.5];
    nodes.web=inbound?{type:"Endpoint",label:routerLabel+" · "+externalIp,xyz:routerXyz}:{type:"Endpoint",label:ep.name,xyz:endpointXyz};
    nodes.app=inbound?{type:"Endpoint",label:ep.name,xyz:endpointXyz}:{type:"Endpoint",label:routerLabel,xyz:routerXyz};
    const epPort=ep.port+" · VLAN "+ep.vlan, routerPort=l3out?l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:" · routed"):null;
    nodes.web.port=inbound?routerPort:epPort;
    nodes.app.port=inbound?epPort:routerPort;
    const links=[...cfg.links,["web",inbound?routerLeaf:compute],["app",inbound?compute:routerLeaf]];
    const label=(id)=>nodes[id].label;
    const steps=[];
    const add=(at,id,stepLabel,title,detail,facts)=>steps.push({id,label:stepLabel,title,at,detail,facts});
    const host=inbound?ep.name:routerLabel+" → "+externalIp;
    const view=(e)=>e.id==="ext"?{name:e.name,ip:e.ip,pcTag:e.epg.pcTag,epg:e.epg.name}:
      {name:e.name,ip:e.ip,mac:e.mac,port:e.port,vlan:e.vlan,pcTag:e.epg.pcTag,epg:e.epg.name,leaf:nodes[e.leaf].label};
    const result=(extra)=>(withChecks(steps,{nodes,tenant:cfg.tenant,vrf,bd,src:view(source),dst:view(destination),bridged:false,arp:false,flooded:false,
      learned,local,gipo:null,outcome,permits,zoning:decision.zoning,ext:{ip:externalIp,inbound,l3out:l3out??{},routed:!!route}}),{nodes,links,steps,source,destination,host,protocol,dstPort,srcPort,spine,unavailableSpine,outcome,local,learned,
      traffic:"unicast",flooded:false,external:{inbound,ip:externalIp,l3out:l3out?.id,match:match?.ext.id??null,pcTag:match?.pcTag??null},
      packet:externalPackets(steps,{inbound,local,ep,l3out,externalIp,protocol,srcPort,dstPort,vnid:vrf.vnid,sclass:source.epg.pcTag??"none",
        proxied:inbound&&!learned,fromTep:nodes[inbound?border:compute]?.tep,toTep:nodes[inbound?compute:border]?.tep}),...extra});
    const vnid=vrf.vnid;
    const via=l3out?l3out.name+" ("+l3out.protocol+" from "+l3out.peer+")":"";

    const classifyStep=(at,id)=>add(at,id,"Ext EPG",match?"Classify "+externalIp+" by longest prefix":"No external EPG matches "+externalIp,
      (match?"An outside address has no endpoint entry, so "+label(at)+" finds its policy group by matching "+externalIp+
        " against the subnets of every external EPG in "+vrf.name+". The longest match wins: "+match.subnet+" → "+match.ext.name+". "+
        (match.any?(inbound?"0.0.0.0/0 has no class of its own: traffic from it is classified with the VRF’s pcTag ("+match.pcTag+"), so zoning rules for "+match.ext.name+" use that tag inbound. ":
          "Traffic toward 0.0.0.0/0 is classified with the reserved pcTag 15, so zoning rules for "+match.ext.name+" use 15 outbound. "):"")+
        (match.others.length?"Shorter matches lose: "+match.others.join(", ")+".":""):
        "None of the external EPG subnets in "+vrf.name+" contain "+externalIp+", so it gets no pcTag and no contract can permit it."),
      [["Matched subnet",match?.subnet??"None"],["External EPG",match?.ext.name??"Unclassified"],["Class pcTag",match?.pcTag??"None"],
       ["Shorter matches",match?.others.join(", ")||"None"]]);
    const policyStep=(at)=>add(at,"policy","Policy",permits?"The packet is allowed":"The packet is dropped",
      (!inbound||local?"":"With the source class from the iVXLAN header and the destination endpoint now known, "+label(at)+" checks its zoning rules. ")+
      decision.text+(permits?"":" The packet stops at "+label(at)+(inbound&&!local?", after it has already crossed the fabric.":"."))+
      " With the default ingress policy enforcement direction, L3Out traffic is checked on the leaf that hosts the endpoint, not on the border leaf, unless the endpoint is on the border leaf itself.",
      [["Enforced on",label(at)],["Policy classes",(source.epg.pcTag??"none")+" → "+(destination.epg.pcTag??"none")],
       ["Rule",decision.rule],["Zoning rule",decision.zoning],["Traffic",protocol+" "+srcPort+" → "+dstPort],["Action",permits?"PERMIT":"DENY"]]);
    const header=(dst)=>[["Outer source TEP",nodes[inbound?border:compute].tep],["Outer destination TEP",dst],["L3 VRF VNID",vnid],
      ["Source pcTag (iVXLAN)",source.epg.pcTag??"none"],["Policy applied",inbound?"No, "+label(compute)+" decides":"Yes, at "+label(compute)]];
    const fabric=(from,to,toTep,proxied)=>{
      const facts=header(proxied?"Spine IPv4 proxy anycast TEP":toTep);
      add(from,"encap","Encap","Wrap the traffic in VXLAN",
        (proxied?label(from)+" has not learned "+ep.name+", so it addresses the outer header to the spines’ IPv4 proxy anycast TEP. ":
          label(from)+" adds an outer IP header addressed to "+label(to)+"’s tunnel endpoint. ")+
        "The VRF VNID tells "+label(to)+" which routing table to use, and the iVXLAN header carries the source pcTag.",facts);
      add(spine,"transit",proxied?"Spine proxy":"Spine",proxied?"Spine proxy finds "+ep.name:"Forward across "+nodes[spine].label,
        proxied?nodes[spine].label+" looks up "+ep.ip+" in its COOP database, finds "+label(to)+", and rewrites the outer destination to its TEP.":
          "This spine routes on the outer IP header only. It holds no contracts, and although spines carry the external routes in MP-BGP as route reflectors, they do not use them to forward.",
        proxied?[["COOP lookup",ep.ip],["Found on",label(to)],["New outer destination TEP",toTep],...facts.slice(2),["Eligible spines",candidates.map((s)=>s.name).join(", ")]]:
          [...facts,["Eligible spines",candidates.map((s)=>s.name).join(", ")]]);
      add(to,"decap","Decap","Unwrap the packet at "+label(to),
        label(to)+" reads the VRF VNID to recover "+vrf.name+" for routing and keeps the source pcTag, then removes the tunnel headers. "+
        (inbound?"Policy has not been applied yet, so "+label(to)+" will check it.":"Policy was already applied at "+label(from)+", so "+label(to)+" does not check contracts again."),
        [["L3 VRF VNID",vnid],["Recovered context",vrf.name],["Source pcTag",source.epg.pcTag??"none"]]);
    };
    const stop=(at,title,detail,facts,stopText)=>{add(at,"stop","Stop",title,detail,facts);return result({stopText});};

    if (!outs.length) return stop(compute,"No L3Out in this VRF",
      vrf.name+" has no L3Out, so it has no path to outside addresses. Reaching another VRF’s L3Out needs shared services, which the twin does not model.",
      [["VRF",vrf.name],["L3Outs","None"]],"No L3Out in VRF");

    if (!inbound) {
      add(compute,"ingress","Access","Use the port and VLAN to identify the sender",
        ep.name+" sends a packet to "+externalIp+". "+label(compute)+" reads the incoming port and VLAN tag and finds the endpoint group configured for this connection.",
        [["Attachment",ep.port+" · VLAN "+ep.vlan],["App",index.apps.get(epg.app).name]]);
      add(compute,"source-epg","EPG","Give the sender a policy identity",
        "This connection belongs to "+epg.name+", whose pcTag identifies the sender when the leaf checks rules.",[["EPG",epg.name],["pcTag",epg.pcTag]]);
      add(compute,"source-bd","BD","Send traffic to the gateway",
        externalIp+" is outside every subnet in the fabric, so "+ep.name+" sends the packet to its gateway, "+bd.gateway.split("/")[0]+", the pervasive gateway on "+label(compute)+".",
        [["BD",bd.name],["Gateway",bd.gateway],["VRF",vrf.name]]);
      add(compute,"lookup","VRF lookup",route?"Route toward "+l3out.name:"No route to "+externalIp,
        route?externalIp+" is not an endpoint in "+vrf.name+". The longest matching route is "+route.prefix.text+", which "+label(border)+" learned over "+via+
          (local?". This leaf is the border leaf, so the route points straight out of the L3Out.":
            " and shared with the other leaves through MP-BGP. Its next hop is "+label(border)+"’s TEP."):
          "No L3Out in "+vrf.name+" has a route that covers "+externalIp+", so the leaf has nowhere to send the packet.",
        [["Key",vrf.name+" · "+externalIp],["Matched route",route?.prefix.text??"None"],["Learned via",route?via:"None"],
         ["Next hop",route?(local?"Local L3Out":nodes[border].tep+" ("+label(border)+")"):"None"]]);
      if (!route) return stop(compute,"No route","The packet is dropped because no route covers "+externalIp+". Routes and external EPG subnets are separate: a subnet in an external EPG classifies traffic but does not route it.",
        [["Destination",externalIp],["Verdict","No route"]],"No route to "+externalIp);
      classifyStep(compute,"classify");
      policyStep(compute);
      if (outcome==="unreachable") return stop(compute,"No path to the border leaf","Policy allows this packet, but with the configured links and spine availability no spine reaches both "+label(compute)+" and "+label(border)+".",
        [["Compute leaf",label(compute)],["Border leaf",label(border)]],"No fabric path");
      if (outcome!=="deliver") return result();
      if (!local) fabric(compute,border,nodes[border].tep,false);
    } else {
      add(border,"ingress","L3Out","Receive from the external router",
        l3out.peer+" routes a packet from "+externalIp+" to "+label(border)+" over "+l3out.name+". It arrives on "+l3out.port+
        (l3out.vlan?" tagged with VLAN "+l3out.vlan+", the border leaf’s routed sub-interface (encap vlan-"+l3out.vlan+") "+l3out.ip+".":", the border leaf’s routed interface "+l3out.ip+"."),
        [["Interface",l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:"")],["Peer",l3out.peer+" · "+l3out.protocol],["L3Out",l3out.name]]);
      classifyStep(border,"source-epg");
      add(border,"lookup","VRF lookup","Find the destination endpoint",
        label(border)+" looks up "+ep.ip+" in "+vrf.name+". "+(local?ep.name+" is attached to this leaf.":
          learned?ep.name+" is a known endpoint behind "+label(compute)+", so the border leaf sends the packet straight there.":
          "The border leaf has not learned "+ep.name+" (fabrics with the “Disable Remote EP Learning” setting do not learn remote endpoints on border leaves), so it routes to the spine proxy.")+
        (local?"":" It does not apply policy: the destination’s leaf will."),
        [["Key",vrf.name+" · "+ep.ip],[local?"Local leaf":"Remote TEP",local?label(compute):learned?nodes[compute].tep:"Unknown → spine proxy"]]);
      if (local) policyStep(compute);
      if (outcome==="unreachable") return stop(border,"No path to the compute leaf","No spine reaches both "+label(border)+" and "+label(compute)+" with the configured links and spine availability.",
        [["Border leaf",label(border)],["Compute leaf",label(compute)]],"No fabric path");
      if (!local) {
        fabric(border,compute,nodes[compute].tep,!learned);
        add(compute,"egress-lookup","VRF lookup","Find the receiving host",
          label(compute)+" finds "+ep.name+" in its endpoint table, with its pcTag, which it needs for the policy check.",
          [["Lookup key",ep.ip],["Destination BD",bd.name],["Destination pcTag",epg.pcTag]]);
        policyStep(compute);
      }
      if (outcome!=="deliver") return result();
    }

    if (!inbound) {
      add(border,"egress-lookup","L3Out","Route out of "+l3out.name,
        label(border)+" looks up "+externalIp+" in "+vrf.name+" and uses its own route "+route.prefix.text+" toward "+l3out.peer+" on "+l3out.port+(l3out.vlan?" VLAN "+l3out.vlan:"")+".",
        [["Next hop",l3out.peer],["Interface",l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:"")],["Protocol",l3out.protocol],["Route",route.prefix.text]]);
      add(border,"deliver","Deliver","Send to the external router",
        label(border)+" rewrites the destination MAC to the router’s MAC and the source MAC to its L3Out interface MAC, then sends the packet out of "+
        l3out.port+(l3out.vlan?" tagged with VLAN "+l3out.vlan:"")+". "+l3out.peer+" carries it on toward "+externalIp+".",
        [["Egress interface",l3out.port],["802.1Q tag",l3out.vlan??"None (routed port)"],["Next hop",l3out.peer],["Source MAC","L3Out interface MAC"]]);
      return result({deliverText:"Sent to "+l3out.peer+" via "+l3out.name});
    }
    add(compute,"destination-epg","EPG / BD","Pick the host’s port and VLAN",
      "The endpoint entry ties "+ep.name+" to the "+epg.name+" group and its local connection on "+ep.port+", VLAN "+ep.vlan+".",
      [["EPG",epg.name],["BD",bd.name],["Port",ep.port]]);
    add(compute,"deliver","Deliver","Deliver the packet to "+ep.name,
      label(compute)+" sends the frame on VLAN "+ep.vlan+" with "+ep.name+"’s MAC as the destination and the BD gateway MAC as the source, because the packet was routed.",
      [["Egress port",ep.port],["802.1Q tag",ep.vlan],["Destination MAC",ep.mac],["Source MAC","BD gateway MAC"]]);
    return result();
  }

  return {trace,classifyExternal,routeExternal,firewallDecide};
})();

if(typeof module!=="undefined") module.exports=AciLab;
