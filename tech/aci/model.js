"use strict";

const AciLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof TwinConfig!=="undefined" ? TwinConfig : require("./config.js");
  // Device positions in the 3D scene (core Clos layout). focus = the leaves this trace uses: in a large
  // fabric they stay open chassis in front, and every other leaf is drawn compact behind them.
  const placement = (cfg,focus) => ({...Core.layout.fabric(cfg.leaves.map(({id})=>id), cfg.spines.map(({id})=>id), focus),focus:new Set(focus??[])});
  const leafNode = (leaf,plan) => ({...leaf,type:"Leaf",label:leaf.name,xyz:plan.xyz[leaf.id],
    ...(plan.compact.has(leaf.id)?{compact:true}:{pipeline:true,...(plan.focus.has(leaf.id)?{standby}:{})}),...(leaf.role?{tag:leaf.role}:{})});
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
  // "198.51.100.1/24" → "198.51.100.0/24": the network a BD gateway's subnet advertises.
  const prefixText=(gateway)=>{const p=prefixOf(gateway), n=Math.floor(p.ip/p.size)*p.size;return [24,16,8,0].map((s)=>Math.floor(n/2**s)%256).join(".")+"/"+p.length;};
  const covers=(prefix,ip)=>Math.floor(ip/prefix.size)===Math.floor(prefix.ip/prefix.size);
  // Longest-prefix match of an address against every external EPG subnet in a VRF. The VRF has one
  // classification table, so external EPGs of different L3Outs in the same VRF compete here.
  // ---- Stateful firewall (vendor-neutral) ----
  // Order on a real firewall: session lookup → route lookup (egress interface) → rule check, first match by seq,
  // then the implicit interzone deny → session created → ARP for the next hop → L2 rewrite.
  // flow = {src, dst, protocol, srcPort, dstPort, reply?}; opposite() answers whether the original flow (the
  // other direction) was permitted end to end, i.e. whether a session exists for this reply.
  // A load balancer's decision (BIG-IP style): the virtual server's pool, round robin from the client's source port
  // (deterministic for teaching; a real BIG-IP takes the next member per new connection, each TMM keeping its own rotation),
  // then SNAT (automap: the self IP). A reply belongs to the connection the first packet created.
  // flow.memberDown: true marks the member the rotation would pick as down, "all" every member.
  function adcDecide(cfg,index,adc,vs,flow) {
    const pool=index.pools.get(vs.pool), members=pool.members, n=members.length;
    const snat=vs.snat==="automap"?adc.selfIp.split("/")[0]:null;
    const name=(m)=>index.endpoints.get(m.endpoint).name;
    if (flow.reply) return {member:null,snat,reason:"conn",text:adc.name+" finds the connection this reply belongs to and translates it back: the pool and monitor are not consulted again."};
    const start=(flow.srcPort??EPHEMERAL)%n;
    const down=(i)=>flow.memberDown==="all"||(flow.memberDown===true&&i===start);
    const pick=Array.from({length:n},(_,k)=>(start+k)%n).find((i)=>!down(i));
    if (pick===undefined) return {member:null,snat,reason:"no-member",text:"Every member of "+pool.name+" is marked down by the "+(pool.monitor??"")+" monitor, so the pool and "+vs.name+" show offline (red). "+adc.name+" answers new TCP connections with a RST (reset cause \"No pool member available\", logged with db tm.rstcause.log). Existing connections follow the pool's Action On Service Down."};
    const member=members[pick], skipped=pick!==start;
    return {member,snat,reason:skipped?"down-skip":"pick",
      text:(skipped?"The "+(pool.monitor??"")+" monitor marks "+name(members[start])+" down, so "+adc.name+" skips it and picks "+name(member)+". Monitor probes come from the self IP "+adc.selfIp.split("/")[0]+", so the contract toward the members must allow them too; without it every member goes down. ":
        "Round robin picks "+name(member)+" from "+pool.name+". ")+
        (snat?"SNAT automap replaces the client's address with the self IP "+snat+", so the server's reply comes back to "+adc.name+".":
          "SNAT is off: the server sees the client's own address and replies to it directly.")};
  }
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
    if (vrf.enforced===false) return {permits:true,rule:"VRF unenforced",zoning:"any → any implicit permit (VRF unenforced)",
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
    // Steps on the perimeter firewall: vendor-neutral, with the ASA/FTD and PAN-OS equivalents.
    if (c.fwEdge&&s.at===c.fwEdge.id) {
      const src=inbound?ext.ip:c.src.ip, dst=inbound?c.dst.ip:ext.ip, inIf=(inbound?c.fwOut:c.fwIn);
      const proto=c.protocol==="ICMP"?"icmp "+src+" 8 0 "+dst:c.protocol.toLowerCase()+" "+src+" "+c.srcPort+" "+dst+" "+c.dstPort;
      if (s.id==="deliver") return {on:c.fwEdge.name,cmd:"show xlate",why:"The PAT entry maps "+c.src.ip+":"+c.srcPort+" to "+(c.fwd?.nat?.src??"")+
        ". show conn lists the session. PAN-OS: show session all filter source "+c.src.ip+".",approx:true};
      if (s.id==="firewall"&&c.fwd?.reason==="session") return {on:c.fwEdge.name,cmd:"show conn address "+(inbound?c.dst.ip:c.src.ip),why:"The connection the reply belongs to, keyed client to server; with PAT, show xlate local "+c.dst.ip+". PAN-OS: show session all filter destination-port "+c.srcPort+". packet-tracer and test security-policy-match only simulate a new connection.",approx:false};
      if (s.id==="firewall"&&c.fwd?.reason==="no-session") return {on:c.fwEdge.name,cmd:"show asp drop",why:"Counter tcp-not-syn (First TCP packet not SYN) goes up. PAN-OS: show counter global filter delta yes | match non_syn (flow_tcp_non_syn_drop).",approx:false};
      return {on:c.fwEdge.name,cmd:"packet-tracer input "+inIf.id+" "+proto,why:"ASA/FTD syntax; it walks route, NAT, rules and session for this flow. PAN-OS: test security-policy-match from "+
        inIf.zone+" to "+(c.fwd?.outIf?.zone??"")+" source "+src+" destination "+dst+" protocol "+(c.protocol==="UDP"?17:c.protocol==="ICMP"?1:6)+
        (c.protocol==="ICMP"?"":" destination-port "+c.dstPort)+".",approx:true};
    }
    switch (s.id) {
      case "to-firewall":
        return ck("show ip arp vrf "+vrf+" "+ext.l3out.peer,"The next hop "+ext.l3out.peer+" resolves to "+c.fwEdge.name+"’s MAC "+c.fwEdge.mac+": the L3Out peer is the firewall.");
      case "from-firewall":
        return ck("show bgp ipv4 unicast summary vrf "+vrf,"The session to "+ext.l3out.peer+" ("+c.fwEdge.name+") is Established: the firewall routes the partner traffic to this leaf.");
      case "ingress":
        if (inbound) return ck("show bgp ipv4 unicast summary vrf "+vrf,"The session to "+ext.l3out.peer+" is Established and it sends routes. Without it, nothing arrives on "+ext.l3out.port+".");
        return ck("show vlan extended","VLAN "+c.src.vlan+" on "+c.src.port+" maps to "+c.src.epg+". A missing line means the static port is not deployed.");
      case "source-epg":
        if (inbound) return ck("show system internal policy-mgr prefix","Lists the external EPG subnets with their pcTag. "+ext.ip+" should fall under the class shown here.",true);
        if (c.bd.unicastRouting===false) return ck("show system internal epm endpoint mac "+c.src.mac,"The sclass field is the pcTag ("+c.src.pcTag+"). Only the MAC is learned: unicast routing is off in "+c.bd.name+".");
        return ck("show system internal epm endpoint ip "+c.src.ip,"The sclass field is the pcTag ("+c.src.pcTag+"). That is the number the zoning rules use."+
          (Number.isInteger(c.src.pcTag)?" The line-card view (vsh_lc, show system internal epmc endpoint ip) prints it in hex: 0x"+c.src.pcTag.toString(16)+".":""));
      case "classify":
        return ck("show system internal policy-mgr prefix","Lists the external EPG subnets with their pcTag. "+ext.ip+" should fall under the class shown here.",true);
      case "source-bd":
        if (c.bd.unicastRouting===false) return {on:"APIC",cmd:"moquery -c fvBD -f 'fv.BD.name==\""+c.bd.name+"\"' | egrep 'unicastRoute|unkMacUcastAct|arpFlood'",
          why:"unicastRoute no: the BD only bridges, so there is no SVI on the leaf. The subnet's gateway is the firewall.",approx:false};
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
        if (c.vrf.enforced===false) return ck("show zoning-rule scope "+scope,c.vrf.name+" is unenforced: the leaf has an implicit any → any (0 → 0) permit, so no contract is checked."+
          (c.src.epg===c.dst.epg?" Both hosts are in "+c.src.epg+" anyway, so even enforced it would pass.":""));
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
    const fw=c.fwEdge, toFw=fw?eth("L3Out interface MAC",fw.mac,["src"]):toRouter;
    const natPkt=c.unpat?[ipL(c.externalIp,c.unpat.ip),{...l4(c.protocol,c.srcPort,c.unpat.port??c.dstPort),...(c.unpat.port?{approx:["ports"]}:{})}]:pkt;
    // flow.arrival: the packet as another domain hands it over (e.g. the end-to-end walk), instead of a generic router frame.
    const arrival=c.inbound&&!fw&&c.arrival?c.arrival.map(({read:_,...l})=>({...l,fields:l.fields.map((f)=>[...f])})):c.inbound?(fw?[eth("upstream router MAC",fw.mac,["src"]),...natPkt]:[eth("router MAC","L3Out interface MAC",["src","dst"]),...(vlan?[tag(vlan)]:[]),...pkt]):
      [eth(c.ep.mac,gw,["dst"]),tag(c.ep.vlan),...pkt];
    const routed=c.local?(c.inbound?eth(gw,c.ep.mac,["src"]):toFw):fabricEth;
    // The firewall step: inbound it forwards to the border leaf (tagged on the L3Out), outbound it translates (PAT).
    const fwOps=(stack)=>{
      if (!c.fwd.permits) return {read:{ip:["src","dst"],l4:["ports","type"]}};
      if (c.inbound) return {stack:[eth(fw.mac,"L3Out interface MAC",["dst"]),...(vlan?[tag(vlan)]:[]),...(c.unpat?pkt:stack.slice(1))],read:{ip:["dst"]}};
      const nat=c.fwd.nat, body=noTag(stack).slice(1).map((l)=>
        nat&&l.id==="ip"?{...l,fields:[["src",nat.src],l.fields[1]]}:
        nat&&l.id==="l4"&&nat.srcPort?{...l,fields:[["ports",nat.srcPort+" → "+c.dstPort]],approx:["ports"]}:l);
      return {stack:[eth(fw.mac,"upstream router MAC",["dst"]),...body],read:{ip:["dst"]}};
    };
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>fw&&c.inbound?{read:{ip:["dst"]}}:{read:c.inbound?{ip:["src"]}:{dot1q:["VLAN"]}},
      "from-firewall":()=>({read:{ip:["src"]}}),
      "to-firewall":()=>({stack:vlan?addTag(stack,vlan):stack}),
      firewall:()=>fwOps(stack),
      "source-epg":()=>({stack:noTag(stack),read:c.inbound?{ip:["src"]}:{}}),
      "source-bd":()=>({read:{eth:["dst"]}}),
      lookup:()=>({stack:swap(stack,"eth",routed),read:{ip:["dst"]}}),
      classify:()=>({read:{ip:["dst"]}}),
      encap:()=>({stack:[...ivxlan(c.fromTep,c.proxied?"spine IPv4-proxy TEP":c.toTep,c.proxied,c.vnid,c.sclass,!c.inbound),...stack]}),
      transit:()=>c.proxied?{stack:retarget(stack,c.toTep),read:{"outer-ip":["dst"]}}:{read:{"outer-ip":["dst"]}},
      decap:()=>({stack:inner(stack)}),
      "egress-lookup":()=>c.inbound?{stack:swap(stack,"eth",eth(gw,c.ep.mac,["src"])),read:{ip:["dst"]}}:{stack:swap(stack,"eth",toFw),read:{ip:["dst"]}},
      "destination-epg":()=>({stack:addTag(stack,c.ep.vlan)}),
      deliver:()=>({stack:!c.inbound&&vlan&&!fw?addTag(stack,vlan):stack}),
    })[s.id]?.());
  }

  const withChecks=(steps,c)=>{for (const s of steps) s.check=checkFor(s,c);};

  // ---- Network-centric zones: L2-only BDs whose gateway is a firewall (FW-Int) ----
  // The leaves bridge only (unicast routing off): a host sends off-subnet traffic to the firewall's MAC, the fabric
  // bridges it to the firewall port in the source BD, the firewall routes and checks its rules, and the fabric
  // bridges it again in the destination BD. Two fabric legs, each with its own BD VNID and sclass.
  function zoneCheck(s,c) {
    const on=c.nodes[s.at]?.label??"Leaf", vrf=c.tenant+":"+c.vrf.name, scope=c.vrf.vnid;
    const ck=(cmd,why,approx=false)=>({on,cmd,why,approx});
    const second=/-2$/.test(s.id)||["destination-epg","deliver"].includes(s.id);
    const bd=second?c.dstBd:c.srcBd, fwIf=second?c.outIf:c.inIf, dmac=second?c.dst.mac:c.fw.mac;
    switch (s.id.replace(/-2$/,"")) {
      case "ingress": return second?ck("show vlan extended","VLAN "+fwIf.vlan+" on "+fwIf.port+" (the firewall port) maps to "+c.dst.epg+": frames from "+c.fw.name+"’s "+fwIf.id+" sub-interface are classified into it."):
        ck("show vlan extended","VLAN "+c.src.vlan+" on "+c.src.port+" maps to "+c.src.epg+".");
      case "source-epg": return ck("show system internal epm endpoint mac "+c.src.mac,"The sclass field is the pcTag ("+c.src.pcTag+"). Only the MAC is learned: with unicast routing off, ACI learns no IP addresses in "+c.srcBd.name+".");
      case "source-bd": return {on:"APIC",cmd:"moquery -c fvBD -f 'fv.BD.name==\""+bd.name+"\"' | egrep 'unicastRoute|unkMacUcastAct|arpFlood'",
        why:"unicastRoute no, unkMacUcastAct flood, arpFlood yes: the BD only bridges, the gateway is elsewhere.",approx:false};
      case "lookup": {
        const local=second?c.dstLocal:c.fwLocal, owner=second?c.dstLeafName:c.fwIf.leafName, tep=second?c.dstTep:c.fwTep;
        return ck("show endpoint mac "+dmac,local?"A local entry in "+bd.name+" on "+(second?c.dst.port+" VLAN "+c.dst.vlan:c.inIf.port+" VLAN "+c.inIf.vlan)+".":
          "A remote entry in "+bd.name+" through a tunnel to "+owner+" ("+tep+"). The port and VLAN behind it appear only on "+owner+" (or in the APIC, class fvCEp).");
      }
      case "policy": return ck("show zoning-rule scope "+scope,"VRF "+c.vrf.name+" is unenforced: an any-to-any permit. Even enforced it would pass: the host and the firewall interface are in the same EPG.");
      case "encap": return ck("show isis dteps vrf overlay-1","The outer destination is "+(second?c.dstLeafName:c.fwIf.leafName)+"’s TEP (PHYSICAL).");
      case "transit": return ck("show ip route vrf overlay-1","The spine routes on the outer TEP only (IS-IS underlay). Each leg hashes its own spine.");
      case "decap": return ck("show endpoint mac "+(second?c.fw.mac:c.src.mac),second?"Two rows, one per BD: "+c.fw.name+"’s MAC is learned in "+c.srcBd.name+" and in "+c.dstBd.name+". Read the "+c.dstBd.name+" one: a remote entry through the tunnel to "+c.fwIf.leafName+".":
        "A remote entry through the tunnel: data-plane learning in "+bd.name+".");
      case "egress-lookup": return ck("show endpoint mac "+dmac,"A local entry on "+(second?c.dst.port+" VLAN "+c.dst.vlan:c.inIf.port+" VLAN "+c.inIf.vlan)+".");
      case "to-firewall": return ck("show vlan extended",c.fw.interfaces.filter((i)=>i.port===c.inIf.port&&i.epg).map((i)=>"vlan-"+i.vlan).join(" and ")+" on "+c.inIf.port+
        " map to "+c.fw.interfaces.filter((i)=>i.port===c.inIf.port&&i.epg).map((i)=>i.epg).join(" and ")+", each in its own BD. (show interface … trunk lists the leaf’s internal VLAN IDs, not these encaps.)");
      case "firewall":
        if (c.reason==="session") return {on:c.fw.name,cmd:"show conn address "+c.dst.ip+" port "+c.dstPort,
          why:"The session of the original connection ("+c.dst.ip+" → "+c.src.ip+"), keyed client to server. PAN-OS: show session all filter source "+c.dst.ip+" destination "+c.src.ip+" destination-port "+c.srcPort+". packet-tracer and test security-policy-match only simulate a new connection.",approx:false};
        if (c.reason==="no-session") return {on:c.fw.name,cmd:"show asp drop",
          why:"Counter tcp-not-syn (First TCP packet not SYN) goes up: no session, so the reply is dropped. PAN-OS: show counter global filter delta yes | match non_syn (flow_tcp_non_syn_drop).",approx:false};
        return {on:c.fw.name,cmd:"packet-tracer input "+c.inIf.id+" "+(c.protocol==="ICMP"?"icmp "+c.src.ip+" 8 0 "+c.dst.ip:c.protocol.toLowerCase()+" "+c.src.ip+" "+c.srcPort+" "+c.dst.ip+" "+c.dstPort),
        why:"ASA/FTD syntax; it walks route, rules and session for this flow. PAN-OS: test security-policy-match from "+c.inIf.zone+" to "+c.outIf.zone+
          " source "+c.src.ip+" destination "+c.dst.ip+" protocol "+(c.protocol==="UDP"?17:c.protocol==="ICMP"?1:6)+(c.protocol==="ICMP"?"":" destination-port "+c.dstPort)+". Add detailed for every phase. Sessions: show conn / show session all.",approx:false};
      case "destination-epg": return ck("show vlan extended","VLAN "+c.dst.vlan+" on "+c.dst.port+" maps to "+c.dst.epg+".");
      case "deliver": return ck("show interface "+c.dst.port+" counters","Output counters go up as frames leave toward "+c.dst.name+".");
      default: return ck("show endpoint mac "+c.src.mac,"");
    }
  }
  function zonePackets(steps,c) {
    const arrival=[eth(c.src.mac,c.fw.mac),tag(c.src.vlan),ipL(c.src.ip,c.dst.ip),l4(c.protocol,c.srcPort,c.dstPort)];
    const leg=(srcTep,dstTep,bd,pcTag)=>(stack)=>({stack:[...ivxlan(srcTep,dstTep,false,bd.vnid,pcTag,true),...stack]});
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:{dot1q:["VLAN"]}}),
      "source-epg":()=>({stack:noTag(stack)}),
      "source-bd":()=>({read:{eth:["dst"]}}),
      lookup:()=>({read:{eth:["dst"]}}),
      encap:()=>leg(c.srcTep,c.fwTep,c.srcBd,c.src.pcTag)(stack),
      transit:()=>({read:{"outer-ip":["dst"]}}),
      decap:()=>({stack:inner(stack)}),
      "egress-lookup":()=>({read:{eth:["dst"]}}),
      "to-firewall":()=>({stack:addTag(stack,c.inIf.vlan)}),
      firewall:()=>s.drop?{read:{ip:["src","dst"],l4:["ports","type"]}}:
        {stack:[eth(c.fw.mac,c.dst.mac),tag(c.outIf.vlan),...noTag(stack).slice(1)],read:{ip:["dst"]}},
      "ingress-2":()=>({stack:noTag(stack),read:{}}),
      "lookup-2":()=>({read:{eth:["dst"]}}),
      "encap-2":()=>leg(c.fwTep,c.dstTep,c.dstBd,c.dst.pcTag)(stack),
      "transit-2":()=>({read:{"outer-ip":["dst"]}}),
      "decap-2":()=>({stack:inner(stack)}),
      "egress-lookup-2":()=>({read:{eth:["dst"]}}),
      "destination-epg":()=>({stack:addTag(stack,c.dst.vlan)}),
    })[s.id]?.());
  }
  // Zones reach only other zones behind the same firewall; ARP for the firewall gateway is not modelled.
  function zoneUnsupported(cfg,index,flow,source,destination,stopText) {
    const plan=placement(cfg,[source.leaf,destination.leaf]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((leaf)=>[leaf.id,leafNode(leaf,plan)]));
    for (const sp of cfg.spines) nodes[sp.id]={type:"Spine",label:sp.name,xyz:layout[sp.id]};
    nodes.web={type:"Endpoint",label:source.name,port:source.port+" · VLAN "+source.vlan,xyz:[layout[source.leaf][0]-(source.leaf===destination.leaf?1.5:0),0,3.5]};
    nodes.app={type:"Endpoint",label:destination.name,port:destination.port+" · VLAN "+destination.vlan,xyz:[layout[destination.leaf][0]+(source.leaf===destination.leaf?1.5:0),0,3.5]};
    const steps=[{id:"ingress",label:"Access",title:"Classify the frame",at:source.leaf,
      detail:source.name+" arrives on "+source.port+" VLAN "+source.vlan+" in EPG "+source.epg.name+" ("+source.bd.name+").",facts:[["EPG",source.epg.name],["BD",source.bd.name]]},
      {id:"stop",label:"Not modelled",title:stopText,at:source.leaf,detail:stopText,facts:[["BD",source.bd.name+(source.bd.unicastRouting===false?" · L2 only":"")]]}];
    for (const st of steps) st.check={on:nodes[source.leaf].label,cmd:"show endpoint mac "+source.mac,why:"",approx:false};
    const protocol=flow.protocol??"TCP", srcPort=flow.srcPort??EPHEMERAL, dstPort=flow.dstPort;
    const arp=flow.traffic==="arp";
    const packet=Xray.walk(steps,arp?[eth(source.mac,BCAST),tag(source.vlan),arpL([["op","request"],["target",destination.ip]])]:
      [eth(source.mac,source.bd.unicastRouting===false?"gateway MAC":"BD gateway MAC",["dst"]),tag(source.vlan),ipL(source.ip,destination.ip),l4(protocol,srcPort,dstPort)],()=>({}));
    return {nodes,links:[...cfg.links,["web",source.leaf],["app",destination.leaf]],steps,source,destination,host:destination.name,protocol,dstPort,srcPort,
      spine:undefined,unavailableSpine:flow.unavailableSpine,outcome:"unsupported",local:true,learned:true,traffic:arp?"arp":"unicast",flooded:false,stopText,packet};
  }
  // Scene hints for a firewall walk (core: step.leg, run.legs, step.badge): the leg a step belongs to (before or after
  // the firewall) and the firewall's verdict as a badge on its step.
  // A firewall stands beside the outermost open leaf on its leaf's side, clear of every chassis (x), a little forward (z);
  // what lies behind it (the internet) sits in front of it. Scene hints: a slim ember chassis, a cloud.
  const besideFabric=(cfg,plan,leafId)=>{
    const side=plan.xyz[leafId][0]>=0?1:-1;
    const outer=Math.max(...cfg.leaves.filter((l)=>!plan.compact.has(l.id)&&(plan.xyz[l.id][0]>=0?1:-1)===side).map((l)=>side*plan.xyz[l.id][0]));
    return side*(outer+6.0);
  };
  const fwNode=(fw,x,extra={})=>({type:"Firewall",label:fw.name,pipeline:true,size:"slim",accent:"ember",standby:["Rules","Session"],xyz:[x,0,1.2],...extra});
  function fwBadge(d) {
    if (d.reason==="session") return {text:"✓ session hit",tone:"permit"};
    if (d.reason==="rule") return {text:(d.permits?"✓ seq ":"✕ seq ")+d.rule.seq+" "+d.rule.name,tone:d.permits?"permit":"deny"};
    return {text:"✕ "+({default:"implicit deny","no-route":"no route","no-session":"no session"}[d.reason]??d.reason),tone:"deny"};
  }
  function markLegs(steps,turn,d) {
    let leg=1;
    for (const s of steps) { if (s.id===turn) leg=2; s.leg=leg; if (s.id==="firewall") s.badge=fwBadge(d); }
  }
  function traceZones(cfg,index,flow,source,destination) {
    const {protocol,dstPort,unavailableSpine}=flow;
    const srcPort=flow.srcPort??EPHEMERAL;
    const {fw,iface:inIf}=index.fwIfOf.get(source.epg.id), outIf=index.fwIfOf.get(destination.epg.id).iface;
    const fwLeaf=inIf.leaf, srcBd=source.bd, dstBd=destination.bd, vrf=source.vrf;
    const linked=(leaf,sp)=>cfg.links.some(([a,b])=>a===leaf&&b===sp);
    const spineFor=(a,b)=>a===b?null:cfg.spines.find(({id})=>id!==unavailableSpine&&linked(a,id)&&linked(b,id))?.id??"none";
    const leg1=spineFor(source.leaf,fwLeaf), leg2=spineFor(fwLeaf,destination.leaf);
    const plan=placement(cfg,[source.leaf,fwLeaf,destination.leaf]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((leaf)=>[leaf.id,leafNode(leaf,plan)]));
    for (const sp of cfg.spines) nodes[sp.id]={type:"Spine",label:sp.name,xyz:layout[sp.id]};
    nodes[fw.id]=fwNode(fw,besideFabric(cfg,plan,fwLeaf),{tep:inIf.port});
    const same=source.leaf===destination.leaf;
    nodes.web={type:"Endpoint",label:source.name,port:source.port+" · VLAN "+source.vlan,xyz:[layout[source.leaf][0]-(same?2.2:0),0,3.5]};
    nodes.app={type:"Endpoint",label:destination.name,port:destination.port+" · VLAN "+destination.vlan,xyz:[layout[destination.leaf][0]+(same?2.2:0),0,3.5]};
    const links=[...cfg.links,["web",source.leaf],["app",destination.leaf],[fw.id,fwLeaf,{kind:"peer",label:inIf.port+" · VLANs "+inIf.vlan+", "+outIf.vlan}]];
    const L=(id)=>nodes[id].label, tepOf=(id)=>nodes[id].tep;
    const view=(ep)=>({name:ep.name,ip:ep.ip,mac:ep.mac,port:ep.port,vlan:ep.vlan,pcTag:ep.epg.pcTag,epg:ep.epg.name,leaf:L(ep.leaf)});
    // A reply is allowed by the session only if the original connection (the other direction) was permitted.
    const opposite=()=>trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false}).outcome==="deliver";
    const d=firewallDecide(cfg,index,fw,inIf.id,{src:source.ip,dst:destination.ip,protocol,srcPort,dstPort,reply:flow.reply},opposite);
    const pol=decide(cfg,vrf,source.epg,source.epg,{protocol,dstPort,srcPort});
    const noPath=leg1==="none"||(d.permits&&leg2==="none");
    const outcome=noPath?"unreachable":d.permits?"deliver":"deny";
    const steps=[], add=(at,id,label,title,detail,facts,extra={})=>steps.push({id,label,title,at,detail,facts,...extra});
    const vnidFact=(bd)=>["L2 BD VNID",bd.vnid+" ("+bd.name+")"];
    const pcap=protocol==="ICMP"?"ICMP":protocol+" "+srcPort+" → "+dstPort;
    add(source.leaf,"ingress","Access","Use the port and VLAN to identify the sender",
      source.name+" sends "+pcap+" to "+destination.ip+" on "+source.port+", VLAN "+source.vlan+". The leaf maps the port and VLAN to EPG "+source.epg.name+".",
      [["Attachment",source.port+" · VLAN "+source.vlan],["EPG",source.epg.name]]);
    add(source.leaf,"source-epg","EPG","Give the sender a policy identity",
      "EPG "+source.epg.name+" gives the frame its pcTag ("+source.epg.pcTag+"). The leaf learns "+source.name+"’s MAC only: "+srcBd.name+" has unicast routing off, so ACI learns no IP addresses here.",
      [["EPG",source.epg.name],["pcTag",source.epg.pcTag],["Learned","MAC only (no IP)"]]);
    add(source.leaf,"source-bd","BD","Bridge it: the gateway is the firewall",
      destination.ip+" is on another subnet, so "+source.name+" sent the frame to its gateway, "+inIf.ip.split("/")[0]+", whose MAC is "+fw.name+"’s ("+fw.mac+"). "+
      srcBd.name+" is L2 only (unicast routing off): the leaf has no SVI here and does not route. It bridges toward that MAC, like any other host.",
      [["BD",srcBd.name+" · L2 only"],["Gateway",inIf.ip+" on "+fw.name],["Destination MAC",fw.mac+" ("+fw.name+")"]]);
    const fwLocal=source.leaf===fwLeaf;
    add(source.leaf,"lookup","MAC lookup","Find the firewall’s MAC",
      fwLocal?fw.name+"’s MAC is local on "+inIf.port+", VLAN "+inIf.vlan+", in "+srcBd.name+".":
        L(source.leaf)+" finds "+fw.name+"’s MAC "+fw.mac+" in "+srcBd.name+" behind "+L(fwLeaf)+"’s TEP. The same MAC is also learned in "+dstBd.name+": endpoints are kept per BD, so that is not a move. "+
        "If that remote entry has aged out, "+srcBd.name+" (unknown unicast: flood) floods the frame to its GIPo "+(srcBd.gipo??"")+" instead.",
      [["Key",srcBd.name+" · "+fw.mac],[fwLocal?"Local port":"Remote TEP",fwLocal?inIf.port+" · VLAN "+inIf.vlan:tepOf(fwLeaf)]]);
    add(source.leaf,"policy","Policy","ACI does not stop it",
      pol.text+" Even with enforcement on it would pass: "+source.name+" and "+fw.name+"’s "+inIf.id+" interface are in the same EPG. In this design the firewall is the only policy between zones.",
      [["VRF",vrf.name+(vrf.enforced===false?" · unenforced":"")],["Zoning rule",pol.zoning],["Action","PERMIT"]]);
    if (leg1==="none") {
      add(source.leaf,"stop","No path","No spine reaches both leaves","No spine links "+L(source.leaf)+" and "+L(fwLeaf)+".",[["Leaves",L(source.leaf)+", "+L(fwLeaf)]]);
    } else {
      if (!fwLocal) {
        add(source.leaf,"encap","Encap","Wrap the frame in VXLAN for the firewall’s leaf",
          "Bridged traffic carries the BD VNID ("+srcBd.vnid+"), not a VRF VNID, and the source pcTag ("+source.epg.pcTag+"). The outer destination is "+L(fwLeaf)+"’s TEP.",
          [["Outer source TEP",tepOf(source.leaf)],["Outer destination TEP",tepOf(fwLeaf)],vnidFact(srcBd),["Source pcTag (iVXLAN)",source.epg.pcTag],["Policy applied","Yes, at "+L(source.leaf)+" (VRF permit)"]]);
        add(leg1,"transit","Spine","Cross the fabric to "+L(fwLeaf),"The spine forwards on the outer TEP only.",[["Spine",L(leg1)],["Outer destination TEP",tepOf(fwLeaf)]]);
        add(fwLeaf,"decap","Decap","Unwrap at "+L(fwLeaf),L(fwLeaf)+" reads BD VNID "+srcBd.vnid+" and learns "+source.name+"’s MAC as remote.",[vnidFact(srcBd),["Learns",source.mac+" → "+L(source.leaf)]]);
        add(fwLeaf,"egress-lookup","MAC lookup","Find the firewall port",fw.name+"’s MAC is local on "+inIf.port+" in "+srcBd.name+" (VLAN "+inIf.vlan+").",[["Key",srcBd.name+" · "+fw.mac],["Port",inIf.port+" · VLAN "+inIf.vlan]]);
      }
      add(fwLeaf,"to-firewall","To FW","Send it to the firewall",
        L(fwLeaf)+" sends the frame out of "+inIf.port+" tagged with VLAN "+inIf.vlan+", the encap of EPG "+source.epg.name+" on the firewall trunk. It reaches "+fw.name+"’s "+inIf.id+" sub-interface ("+inIf.zone+").",
        [["Port",inIf.port],["802.1Q tag",inIf.vlan],["Firewall interface",inIf.id+" · zone "+inIf.zone]]);
      const fwText=d.reason==="session"?d.text:
        (d.permits?fw.name+" routes "+destination.ip+": it is on its connected interface "+outIf.id+" ("+outIf.ip+", zone "+outIf.zone+"). ":"")+d.text;
      add(fw.id,"firewall","Firewall",d.permits?"Route and permit":"Dropped by the firewall",
        fwText+(d.permits?" It rewrites the frame: source MAC "+fw.mac+", destination "+destination.name+"’s MAC from its ARP table, out of "+outIf.id+" with VLAN "+outIf.vlan+
          ". It is a routed hop: ASA/FTD do not decrement the TTL by default, PAN-OS and FortiGate do. The ACI legs are bridged and leave the TTL alone.":""),
        [["In",inIf.id+" · zone "+inIf.zone+" · VLAN "+inIf.vlan],["Out",outIf.id+" · zone "+outIf.zone+" · VLAN "+outIf.vlan],
          ["Decision",d.reason==="session"?"Session hit (rules not checked)":d.rule?"Rule "+d.rule.seq+" · "+d.rule.name+" · "+d.rule.action:d.reason==="no-session"?"No session (non-SYN)":"Interzone default deny"],
          ["Session",d.permits?(d.reason==="session"?"Existing":"Created"):"None"]],d.permits?{hop:true}:{drop:true,hop:true});
      if (d.permits) {
        const dstLocal=destination.leaf===fwLeaf;
        add(fwLeaf,"ingress-2","FW port","Classify the frame from the firewall",
          L(fwLeaf)+" receives the frame on "+outIf.port+", VLAN "+outIf.vlan+", and maps it to EPG "+destination.epg.name+" in "+dstBd.name+". For the fabric it is a new frame from a host: the firewall.",
          [["Attachment",outIf.port+" · VLAN "+outIf.vlan],["EPG",destination.epg.name],["pcTag",destination.epg.pcTag]],{hop:true});
        add(fwLeaf,"lookup-2","MAC lookup","Find "+destination.name,
          dstLocal?destination.name+" is local on "+destination.port+".":L(fwLeaf)+" finds "+destination.name+"’s MAC in "+dstBd.name+" behind "+L(destination.leaf)+"’s TEP.",
          [["Key",dstBd.name+" · "+destination.mac],[dstLocal?"Local port":"Remote TEP",dstLocal?destination.port:tepOf(destination.leaf)]]);
        add(fwLeaf,"policy-2","Policy","ACI does not stop it",
          "The firewall interface and "+destination.name+" share EPG "+destination.epg.name+", and "+vrf.name+" is unenforced: permitted.",[["Zoning rule",pol.zoning],["Action","PERMIT"]]);
        if (leg2==="none") add(fwLeaf,"stop","No path","No spine reaches both leaves","No spine links "+L(fwLeaf)+" and "+L(destination.leaf)+".",[["Leaves",L(fwLeaf)+", "+L(destination.leaf)]]);
        else {
          if (!dstLocal) {
            add(fwLeaf,"encap-2","Encap","Wrap it again, in the destination BD",
              "Second fabric crossing: BD VNID "+dstBd.vnid+" and the pcTag of EPG "+destination.epg.name+" ("+destination.epg.pcTag+"), toward "+L(destination.leaf)+"’s TEP.",
              [["Outer source TEP",tepOf(fwLeaf)],["Outer destination TEP",tepOf(destination.leaf)],vnidFact(dstBd),["Source pcTag (iVXLAN)",destination.epg.pcTag],["Policy applied","Yes, at "+L(fwLeaf)+" (VRF permit)"]]);
            add(leg2,"transit-2","Spine","Cross the fabric again","This leg hashes its own spine; the twin draws the first one.",[["Spine",L(leg2)]],{via:leg2});
            add(destination.leaf,"decap-2","Decap","Unwrap at "+L(destination.leaf),L(destination.leaf)+" reads BD VNID "+dstBd.vnid+" and learns "+fw.name+"’s MAC as remote in "+dstBd.name+".",[vnidFact(dstBd),["Learns",fw.mac+" → "+L(fwLeaf)]]);
            add(destination.leaf,"egress-lookup-2","MAC lookup","Find the receiving port",destination.name+"’s MAC is local on "+destination.port+".",[["Port",destination.port+" · VLAN "+destination.vlan]]);
          }
          add(destination.leaf,"destination-epg","EPG / BD","Pick the host’s port and VLAN","EPG "+destination.epg.name+" uses VLAN "+destination.vlan+" on "+destination.port+".",
            [["EPG",destination.epg.name],["BD",dstBd.name],["Port",destination.port]]);
          add(destination.leaf,"deliver","Deliver","Deliver the frame to "+destination.name,
            "The frame leaves on VLAN "+destination.vlan+" with "+fw.name+"’s MAC as the source: for "+destination.name+" the firewall is the gateway it came through.",
            [["Egress port",destination.port],["802.1Q tag",destination.vlan],["Source MAC",fw.mac+" ("+fw.name+")"]]);
        }
      }
    }
    const ctx={nodes,tenant:cfg.tenant,vrf,fw,inIf,outIf,src:view(source),dst:view(destination),srcBd,dstBd,protocol,srcPort,dstPort,
      fwIf:{leafName:L(fwLeaf)},dstLeafName:L(destination.leaf),reason:d.reason,fwLocal,dstLocal:destination.leaf===fwLeaf,fwTep:tepOf(fwLeaf),dstTep:tepOf(destination.leaf)};
    for (const st of steps) st.check=zoneCheck(st,ctx);
    markLegs(steps,"ingress-2",d);
    const packet=zonePackets(steps,{src:view(source),dst:view(destination),fw,inIf,outIf,srcBd,dstBd,protocol,srcPort,dstPort,
      srcTep:tepOf(source.leaf),fwTep:tepOf(fwLeaf),dstTep:tepOf(destination.leaf)});
    return {nodes,links,steps,source,destination,host:destination.name,protocol,dstPort,srcPort,spine:leg1&&leg1!=="none"?leg1:undefined,unavailableSpine,
      outcome,local:false,learned:true,traffic:"unicast",flooded:false,packet,stopText:noPath?"No fabric path":undefined,
      legs:[{label:"Leg 1 · "+srcBd.name+" → "+fw.name},{label:"Leg 2 · "+fw.name+" → "+dstBd.name}]};
  }

  // A load balancer one-arm (BIG-IP style). Each leg is an ordinary routed trace on a copy of the config in which the
  // address the leg targets (the VIP, or the self IP for replies) is a host behind the BIG-IP's port: the fabric learns
  // the VIP and the self IP there with the BIG-IP's MAC. Leg 1 ends at the BIG-IP (to-adc), the adc step decides
  // (adcDecide), leg 2 starts at its port (ingress-2 … deliver). Destination "vs:<id>": a client to the VIP.
  // Source "vs:<id>" with reply:true: the pool member's reply to that connection.
  const LB_NOTE=" The twin draws one translated packet, the way a FastL4 virtual server forwards it. A Standard virtual server is a full proxy: it completes the client's handshake, then opens its own server-side connection with its own SYN and sequence numbers. The virtual server type is not modelled.";
  const nodesLabel=(cfg,leafId)=>cfg.leaves.find((l)=>l.id===leafId)?.name??leafId;
  function traceVip(cfg,index,flow) {
    const isReply=String(flow.source).startsWith("vs:");
    const vs=index.virtualServers?.get(String(isReply?flow.source:flow.destination).slice(3));
    if (!vs) throw new Error("Unknown virtual server.");
    const adc=index.adcs.get(vs.adc), pool=index.pools.get(vs.pool);
    const clientId=isReply?flow.destination:flow.source, client=index.endpoints.get(clientId);
    const vipEnd=(text)=>{
      const lb=index.bds.get(index.epgs.get(adc.epg).bd);
      const ep=client?{...client,epg:index.epgs.get(client.epg),bd:index.bds.get(index.epgs.get(client.epg).bd)}:
        {name:"VIP "+vs.vip,ip:vs.vip,mac:adc.mac,port:adc.port,vlan:adc.vlan,leaf:adc.leaf,epg:index.epgs.get(adc.epg),bd:lb};
      return zoneUnsupported(cfg,index,flow,ep,{name:"VIP "+vs.vip+":"+vs.port,ip:vs.vip,port:adc.port,vlan:adc.vlan,leaf:adc.leaf,epg:index.epgs.get(adc.epg),bd:lb},text);
    };
    if (!client) return vipEnd("A virtual server talks to endpoints: trace a client to the VIP, or the server's reply to a client.");
    if (flow.traffic==="arp") return vipEnd("ARP for a VIP is answered by the BIG-IP: not modelled. Trace IP unicast to the VIP.");
    const srcPort=flow.srcPort??EPHEMERAL;
    // The connection's client port: on a reply it is the destination port.
    const clientPort=isReply?flow.dstPort:srcPort;
    const fwd=adcDecide(cfg,index,adc,vs,{...flow,srcPort:clientPort,reply:false});
    const d=isReply?adcDecide(cfg,index,adc,vs,{...flow,reply:true}):fwd;
    const member=fwd.member, selfIp=adc.selfIp.split("/")[0];
    if (isReply&&!member) return vipEnd("Every pool member is down: there is no connection to reply on.");
    // A leg's copy of the config keeps only the endpoints it uses, plus the address it targets as a host on the BIG-IP port.
    const HOST="adcLegHost";
    const shadow=(ip,keep)=>{
      const c=structuredClone(cfg); delete c.adcs; delete c.virtualServers; delete c.pools;
      c.endpoints=c.endpoints.filter((e)=>keep.includes(e.id));
      c.endpoints.push({id:HOST,name:adc.name,epg:adc.epg,leaf:adc.leaf,ip,mac:adc.mac,port:adc.port,vlan:adc.vlan});
      return {c,ix:Config.validate(c)};
    };
    const sub=(which,f)=>{ const {c,ix}=which; return trace(c,ix,{...f,unavailableSpine:flow.unavailableSpine,learned:flow.learned}); };
    const memberId=member?.endpoint;
    const viaVip=()=>shadow(vs.vip,[clientId]), viaSelf=()=>shadow(selfIp,[memberId]);
    const noSnat=!d.snat;
    let leg1, leg2=null;
    if (!isReply) {
      leg1=sub(viaVip(),{source:clientId,destination:HOST,protocol:vs.protocol,srcPort,dstPort:vs.port});
      if (leg1.outcome==="deliver"&&member) leg2=sub(viaSelf(),{source:HOST,destination:member.endpoint,protocol:vs.protocol,srcPort,dstPort:member.port});
    } else if (noSnat) {
      // No SNAT: the server answers the client's own address, through its ACI gateway. The BIG-IP never sees it.
      return vipBypass(cfg,index,flow,vs,adc,member,client);
    } else {
      leg1=sub(viaSelf(),{source:member.endpoint,destination:HOST,protocol:vs.protocol,srcPort:member.port,dstPort:clientPort});
      if (leg1.outcome==="deliver") leg2=sub(viaVip(),{source:HOST,destination:clientId,protocol:vs.protocol,srcPort:vs.port,dstPort:clientPort});
    }
    const steps=leg1.steps.map((s)=>({...s,leg:1}));
    const last=steps.at(-1);
    let outcome=leg1.outcome;
    if (leg1.outcome==="deliver") {
      Object.assign(last,{id:"to-adc",label:"To "+adc.name.split("-")[0],title:"Send it to "+adc.name,
        detail:last.detail.replace(/ The host receives[^.]*\./,"")+" "+(isReply?selfIp+" (the SNAT address) is "+adc.name+"’s self IP":vs.vip+" is a VIP on "+adc.name)+
          ": the fabric learned it on "+adc.port+" with "+adc.name+"’s MAC "+adc.mac+". For ACI it is just an endpoint in EPG "+index.epgs.get(adc.epg).name+"."});
      const ok=isReply||Boolean(member);
      const badge=isReply?{text:"✓ conn · un-SNAT",tone:"permit"}:!member?{text:"✕ no pool member",tone:"deny"}:
        {text:"→ "+index.endpoints.get(member.endpoint).name+(d.snat?" · SNAT "+d.snat:" · no SNAT"),tone:"rewrite"};
      const memberEp=member&&index.endpoints.get(member.endpoint);
      steps.push({id:"adc",label:"BIG-IP",title:isReply?"Translate the reply back":ok?"Pick a member and translate":"No member to send it to",at:adc.id,leg:1,hop:true,badge,
        detail:(isReply?d.text+" Source "+index.endpoints.get(member.endpoint).ip+":"+member.port+" → "+vs.vip+":"+vs.port+" (un-DNAT), destination "+selfIp+" → "+client.ip+" (un-SNAT, "+client.name+")."
          :fwd.text+(member?" Destination "+vs.vip+":"+vs.port+" → "+memberEp.ip+":"+member.port+" (DNAT)"+(d.snat?", source "+client.ip+" → "+d.snat+" (SNAT); the source port is kept when possible (source-port preserve, the default: it changes on a collision, or on multi-TMM platforms to bring the reply back to the same TMM).":"."):""))+
          (ok?" Out of "+adc.port+" on VLAN "+adc.vlan+" to "+index.bds.get(index.epgs.get(adc.epg).bd).name+"’s gateway, its default route.":"")+LB_NOTE,
        facts:[["Virtual server",vs.name+" · "+vs.vip+":"+vs.port],["Pool",pool.name+" · "+(pool.method??"round-robin")+" · monitor "+(pool.monitor??"none")],
          ["Decision",{pick:"Round robin",conn:"Connection hit",["down-skip"]:"Member down, next member",["no-member"]:"No member available"}[d.reason]],
          ...(member&&!isReply?[["Member",memberEp.name+" · "+memberEp.ip+":"+member.port]]:[]),["SNAT",d.snat?"automap → "+d.snat:"none"]],
        ...(ok?{}:{drop:true}),
        check:{on:adc.name,cmd:!ok||d.reason==="down-skip"?"tmsh show ltm pool "+pool.name+" members":
          "tmsh show sys connection cs-client-addr "+client.ip+" cs-server-addr "+vs.vip+(isReply?" ss-server-addr "+index.endpoints.get(member.endpoint).ip:""),
          why:ok&&d.reason!=="down-skip"?"The connection table: client side "+client.ip+" → "+vs.vip+":"+vs.port+", server side "+(d.snat??client.ip)+" → the member. tmsh list ltm virtual "+vs.name+" pool source-address-translation shows the pool and SNAT.":
            "Availability per member and the monitor that marked it down.",approx:false},
        packet:(leg2?.packet??last.packet)});
      if (!ok) outcome="deny";
      else if (leg2) {
        const rename={transit:"transit-2"};
        for (const s of leg2.steps) {
          const id=s.id==="deliver"||s.id==="stop"?s.id:(rename[s.id]??s.id+"-2");
          steps.push({...s,id,leg:2,...(s.id==="ingress"?{hop:true}:{}),...(s.id==="transit"?{via:leg2.spine}:{})});
        }
        outcome=leg2.outcome;
        // A second-leg drop is marked where it happens (else the core would mark leg 1's permit).
        if (outcome!=="deliver") steps.at(-1).drop=true;
        if (noSnat&&!isReply) {
          const lbName=index.bds.get(index.epgs.get(adc.epg).bd).name;
          // Without SNAT the second leg carries the client's own address: rewrite leg 2's text, facts, commands and stacks.
          const swap=(v)=>typeof v==="string"?v.split(selfIp).join(client.ip):v;
          for (const s of steps.filter((x)=>x.leg===2)) {
            s.detail=swap(s.detail); s.title=swap(s.title);
            s.facts=s.facts.map(([k,v])=>[k,swap(v)]);
            if (s.check) s.check={...s.check,cmd:swap(s.check.cmd),why:swap(s.check.why)};
          }
          const ing=steps.find((s)=>s.id==="ingress-2");
          ing.facts=[...ing.facts,["IP learning","Not learned on "+nodesLabel(cfg,adc.leaf)+": "+client.ip+" is outside "+lbName+" (Limit IP learning to subnet)"]];
          ing.detail+=" Limit IP learning to subnet keeps "+nodesLabel(cfg,adc.leaf)+" from learning "+client.ip+" locally, but the remote leaf still learns it behind "+nodesLabel(cfg,adc.leaf)+" from this traffic, which conflicts with its real location: one more reason to SNAT.";
          for (const s of [steps.find((x)=>x.id==="adc"),...steps.filter((x)=>x.leg===2)])
            for (const l of s.packet??[]) if (l.id==="ip") l.fields=l.fields.map(([k,v])=>[k,k==="src"&&v===selfIp?client.ip:v]);
        }
      }
    }
    const srcLeaf=client.leaf, far=member?index.endpoints.get(member.endpoint):null;
    const leaves=[isReply?far.leaf:srcLeaf,adc.leaf,...(far?[isReply?srcLeaf:far.leaf]:[])];
    const plan=placement(cfg,leaves), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((leaf)=>[leaf.id,leafNode(leaf,plan)]));
    for (const sp of cfg.spines) nodes[sp.id]={type:"Spine",label:sp.name,xyz:layout[sp.id]};
    nodes[adc.id]={type:"LoadBalancer",label:adc.name,pipeline:true,size:"slim",accent:"steel",standby:["Pool","SNAT"],xyz:[besideFabric(cfg,plan,adc.leaf),0,1.2]};
    const from=isReply?far:client, to=isReply?client:far??client, same=from.leaf===to.leaf;
    nodes.web={type:"Endpoint",label:from.name,port:from.port+" · VLAN "+from.vlan,xyz:[layout[from.leaf][0]-(same?2.2:0),0,3.5]};
    nodes.app={type:"Endpoint",label:to.name,port:to.port+" · VLAN "+to.vlan,xyz:[layout[to.leaf][0]+(same?2.2:0),0,3.5]};
    const links=[...cfg.links,["web",from.leaf],["app",to.leaf],[adc.id,adc.leaf,{kind:"peer",label:adc.port+" · VLAN "+adc.vlan}]];
    for (const s of steps) if (s.check&&!s.check.on) s.check.on=nodes[s.at]?.label??s.at;
    return {nodes,links,steps,source:leg1.source,destination:leg2?.destination??leg1.destination,host:to.name,protocol:vs.protocol,dstPort:isReply?clientPort:vs.port,srcPort,
      spine:leg1.spine,unavailableSpine:flow.unavailableSpine,outcome,local:false,learned:true,traffic:"unicast",flooded:false,packet:leg1.packet,
      legs:[{label:"Leg 1 · "+from.name+" → "+(isReply?adc.name:"VIP "+vs.vip)},{label:"Leg 2 · "+adc.name+" → "+to.name}]};
  }
  // No SNAT, the server's reply: an ordinary routed trace to the client that bypasses the BIG-IP. If ACI permits it,
  // the client gets a SYN-ACK from an address it never contacted and resets it.
  function vipBypass(cfg,index,flow,vs,adc,member,client) {
    const memberEp=index.endpoints.get(member.endpoint);
    const run=trace(cfg,index,{source:member.endpoint,destination:client.id,protocol:vs.protocol,srcPort:member.port,dstPort:flow.dstPort,unavailableSpine:flow.unavailableSpine,learned:flow.learned});
    run.steps.forEach((s)=>{ s.leg=1; });
    run.legs=[{label:"Reply · bypasses "+adc.name,color:"#f0b48c"}];
    const first=run.steps[0];
    first.detail+=" SNAT is off on "+vs.name+": "+memberEp.name+" saw "+client.ip+" as the source, so it answers "+client.ip+" through its own gateway ("+index.bds.get(index.epgs.get(memberEp.epg).bd).name+"), not through "+adc.name+".";
    if (run.outcome==="deliver") {
      const last=run.steps.at(-1);
      run.steps.push({id:"client-reset",label:"RST",title:client.name+" resets it",at:"app",leg:1,drop:true,
        detail:"With a Standard virtual server, "+adc.name+" completed "+client.name+"’s handshake to "+vs.vip+":"+vs.port+" itself, then opened its own connection to "+memberEp.name+" from "+client.ip+". "+
          memberEp.name+"’s SYN-ACK goes to its gateway and reaches "+client.name+" from "+memberEp.ip+":"+member.port+". No socket matches it, so the client's TCP stack normally answers with a RST (a host firewall may drop it silently instead). "+
          adc.name+" never sees a SYN-ACK: it retransmits its SYN and finally resets the client side, so the client sees the VIP accept the connection and then reset it. (On FastL4 the client's own SYN reaches the server and the client never gets an answer from the VIP.) "+
          "Fix: SNAT on the virtual server, make "+adc.name+" the servers' gateway (two-arm), or use PBR.",
        facts:[["Expected from",vs.vip+":"+vs.port],["Received from",memberEp.ip+":"+member.port],["Result","TCP RST"]],
        check:{on:client.name,cmd:"tcpdump -ni any 'host "+memberEp.ip+" and tcp[tcpflags] & (tcp-syn|tcp-rst) != 0'",why:"On the client: the SYN-ACK from the member's real address and the reset it causes.",approx:true},
        packet:last.packet});
      run.outcome="deny";
      run.deliverText=undefined;
    }
    return run;
  }

  function trace(cfg, index, flow) {
    if (String(flow.source).startsWith("vs:")||String(flow.destination).startsWith("vs:")) return traceVip(cfg,index,flow);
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
    // Network-centric zones (L2-only BDs): between subnets the firewall is the gateway.
    const l2=(b)=>b.unicastRouting===false;
    if ((l2(source.bd)||l2(destination.bd))&&!bridged) {
      if (arp) return zoneUnsupported(cfg,index,flow,source,destination,
        "ARP for the firewall gateway is flooded in the BD and answered by the firewall: not modelled yet.");
      const a=index.fwIfOf.get(source.epg.id), b=index.fwIfOf.get(destination.epg.id);
      if (a&&b&&a.fw===b.fw&&sameVrf) return traceZones(cfg,index,flow,source,destination);
      return zoneUnsupported(cfg,index,flow,source,destination,
        "Zones reach other networks only through the firewall's routes, which are not modelled (VRF sandwich).");
    }
    const gatewayAddress=(bd.gateway??index.fwIfOf?.get(source.epg.id)?.iface.ip??"").split("/")[0];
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
        [["BD",bd.name],["Gateway",bd.gateway??gatewayAddress+" (firewall)"],["VRF",source.vrf.name]]);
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
    if (bd.unicastRouting===false) return zoneUnsupported(cfg,index,flow,endpoint,
      {id:"ext",name:"External "+externalIp,ip:externalIp,mac:"",port:"—",vlan:"—",leaf:ep.leaf,epg:{name:"outside"},bd:{name:"outside"}},
      "Zones reach other networks only through the firewall's routes, which are not modelled (VRF sandwich).");
    const outs=(cfg.l3outs??[]).filter((o)=>o.vrf===vrf.id);
    const route=inbound?null:routeExternal(cfg,vrf.id,externalIp);
    const match=classifyExternal(cfg,vrf.id,externalIp,inbound?"source":"destination");
    // Inbound: the L3Out the flow names, else the one whose external EPG classifies the source, else the VRF's first.
    const l3out=inbound?outs.find((o)=>o.id===flow.l3out)??outs.find((o)=>o.id===match?.ext.l3out)??outs[0]:route?.out;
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
    const aciOutcome=!outs.length?"unsupported":!inbound&&!route?"unreachable":
      inbound?(noPath?"unreachable":!permits?"deny":"deliver"):(!permits?"deny":noPath?"unreachable":"deliver");
    // A perimeter firewall that is this L3Out's peer: its inside interface faces the fabric, outside the internet.
    const fwEdge=l3out?[...(index.firewalls?.values()??[])].find((f)=>f.interfaces.some((i)=>i.l3out===l3out.id)):null;
    const fwIn=fwEdge?.interfaces.find((i)=>i.l3out===l3out.id), fwOut=fwEdge?.interfaces.find((i)=>!i.epg&&!i.l3out);
    const opposite=()=>trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false}).outcome==="deliver";
    const fwd=fwEdge&&fwOut&&(inbound||aciOutcome==="deliver")?firewallDecide(cfg,index,fwEdge,inbound?fwOut.id:fwIn.id,
      {src:inbound?externalIp:ep.ip,dst:inbound?ep.ip:externalIp,protocol,srcPort,dstPort,reply:flow.reply},opposite):null;
    const outcome=fwd&&!fwd.permits?"deny":aciOutcome;
    // A reply to an outbound connection that was PAT'd arrives at the PAT address and port; the firewall un-translates it.
    const unpat=inbound&&flow.reply&&fwd?.reason==="session"&&fwOut?.pat?{ip:fwOut.ip.split("/")[0],port:protocol==="ICMP"?null:String(20000+dstPort%10000)}:null;

    const plan=placement(cfg,[compute,border]), layout=plan.xyz;
    const nodes=Object.fromEntries(cfg.leaves.map((leaf)=>[leaf.id,leafNode(leaf,plan)]));
    for(const s of cfg.spines) nodes[s.id]={type:"Spine",label:s.name,xyz:layout[s.id]};
    const routerLabel=fwEdge?(match?.ext.name??"Outside"):l3out?"Router "+l3out.peer:"External network";
    const routerLeaf=border??compute;
    const endpointXyz=[layout[compute][0]-(local?1.5:0)*(inbound?-1:1),0,3.5];
    const fwX=fwEdge?besideFabric(cfg,plan,routerLeaf):0;
    if (fwEdge) nodes[fwEdge.id]=fwNode(fwEdge,fwX);
    const routerXyz=fwEdge?[fwX,0,4.9]:[layout[routerLeaf][0]+(local?1.5:0)*(inbound?-1:1),0,3.5];
    nodes.web=inbound?{type:"Endpoint",label:routerLabel+" · "+externalIp,xyz:routerXyz}:{type:"Endpoint",label:ep.name,xyz:endpointXyz};
    nodes.app=inbound?{type:"Endpoint",label:ep.name,xyz:endpointXyz}:{type:"Endpoint",label:routerLabel,xyz:routerXyz};
    if (fwEdge) nodes[inbound?"web":"app"].shape="cloud";
    const epPort=ep.port+" · VLAN "+ep.vlan, routerPort=l3out?l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:" · routed"):null;
    nodes.web.port=inbound?routerPort:epPort;
    nodes.app.port=inbound?epPort:routerPort;
    const outerNode=fwEdge?fwEdge.id:routerLeaf;
    const links=[...cfg.links,["web",inbound?outerNode:compute],["app",inbound?compute:outerNode],
      ...(fwEdge?[[fwEdge.id,routerLeaf,{kind:"peer",label:l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:"")}]]:[])];
    if (fwEdge) { if (inbound) nodes.web.port=fwOut.id+" · "+fwOut.ip; else nodes.app.port=fwOut.id+" · "+fwOut.ip; }
    const label=(id)=>nodes[id].label;
    const steps=[];
    const add=(at,id,stepLabel,title,detail,facts,extra={})=>steps.push({id,label:stepLabel,title,at,detail,facts,...extra});
    const host=inbound?ep.name:routerLabel+" → "+externalIp;
    const view=(e)=>e.id==="ext"?{name:e.name,ip:e.ip,pcTag:e.epg.pcTag,epg:e.epg.name}:
      {name:e.name,ip:e.ip,mac:e.mac,port:e.port,vlan:e.vlan,pcTag:e.epg.pcTag,epg:e.epg.name,leaf:nodes[e.leaf].label};
    // Legs before and after FW-Edge, its verdict badge, and the PAT rewrite as a badge on the way out.
    const result=(extra)=>{
      if (fwd&&steps.some((s)=>s.id==="firewall")) {
        markLegs(steps,inbound?"from-firewall":"deliver",fwd);
        const out=steps.find((s)=>s.id==="deliver"&&s.at===fwEdge.id);
        if (out&&fwd.nat) out.badge={text:"PAT → "+fwd.nat.src+(fwd.nat.srcPort?":"+fwd.nat.srcPort:""),tone:"rewrite"};
        extra={...extra,legs:inbound?[{label:"Outside · "+fwEdge.name},{label:"Inside · fabric"}]:[{label:"Inside · fabric → "+fwEdge.name},{label:"Outside · internet"}]};
      }
      return result0(extra);
    };
    const result0=(extra)=>(withChecks(steps,{nodes,tenant:cfg.tenant,vrf,bd,src:view(source),dst:view(destination),bridged:false,arp:false,flooded:false,
      learned,local,gipo:null,outcome,permits,zoning:decision.zoning,ext:{ip:externalIp,inbound,l3out:l3out??{},routed:!!route},fwEdge,fwIn,fwOut,fwd,protocol,srcPort,dstPort}),{nodes,links,steps,source,destination,host,protocol,dstPort,srcPort,spine,unavailableSpine,outcome,local,learned,
      traffic:"unicast",flooded:false,external:{inbound,ip:externalIp,l3out:l3out?.id,match:match?.ext.id??null,pcTag:match?.pcTag??null},
      packet:externalPackets(steps,{inbound,local,ep,l3out,externalIp,protocol,srcPort,dstPort,vnid:vrf.vnid,sclass:source.epg.pcTag??"none",
        proxied:inbound&&!learned,fromTep:nodes[inbound?border:compute]?.tep,toTep:nodes[inbound?compute:border]?.tep,fwEdge,fwd,unpat,arrival:flow.arrival}),...extra});
    // The perimeter firewall's step: route, rules (or session), session, PAT on the way out.
    const fwStep=()=>{
      const nat=fwd.nat?" Interface PAT: the source becomes "+fwd.nat.src+(fwd.nat.srcPort?" with a new source port ("+fwd.nat.srcPort+", chosen by the firewall)":"")+
        ", the outside interface's address, so the reply comes back to the firewall, which translates it back from its session.":"";
      add(fwEdge.id,"firewall","Firewall",fwd.permits?(inbound?"Permit inbound":"Permit and translate"):"Dropped by the firewall",
        (fwd.permits&&fwd.reason!=="session"?fwEdge.name+" routes "+(inbound?ep.ip+" through "+fwIn.id+" (the fabric's subnets, learned from "+l3out.name+")":externalIp+" through "+fwOut.id+" (its default route)")+". ":"")+
        fwd.text+nat+(unpat?" The session's translation (xlate) maps "+unpat.ip+(unpat.port?":"+unpat.port:"")+" back to "+ep.ip+(unpat.port?":"+dstPort:"")+": the firewall un-translates the destination before routing it inside.":"")+
        (fwd.permits?" It is a routed hop: ASA/FTD do not decrement the TTL by default, PAN-OS and FortiGate do.":"")+
        (!fwd.permits&&inbound?" It never reaches the fabric.":inbound?" The ACI contract is checked later, on the compute leaf: both must allow it.":" The ACI contract already allowed it on the compute leaf: both must allow it."),
        [["In",(inbound?fwOut:fwIn).id+" · zone "+(inbound?fwOut:fwIn).zone],["Out",(fwd.outIf??{id:"—",zone:"—"}).id+" · zone "+(fwd.outIf??{zone:"—"}).zone],
         ["Decision",fwd.reason==="session"?"Session hit (rules not checked)":fwd.rule?"Rule "+fwd.rule.seq+" · "+fwd.rule.name+" · "+fwd.rule.action:fwd.reason==="no-session"?"No session (non-SYN)":fwd.reason==="no-route"?"No route":"Interzone default deny"],
         ["NAT",unpat?"un-PAT "+unpat.ip+(unpat.port?":"+unpat.port:"")+" → "+ep.ip+(unpat.port?":"+dstPort:""):fwd.nat?"PAT "+(inbound?"":ep.ip+":"+srcPort+" → ")+fwd.nat.src+(fwd.nat.srcPort?":"+fwd.nat.srcPort:""):"None"],
         ["Session",fwd.permits?(fwd.reason==="session"?"Existing":"Created"):"None"]],fwd.permits?{hop:!inbound}:{drop:true,hop:!inbound});
    };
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
      if (aciOutcome==="unreachable") return stop(compute,"No path to the border leaf","Policy allows this packet, but with the configured links and spine availability no spine reaches both "+label(compute)+" and "+label(border)+".",
        [["Compute leaf",label(compute)],["Border leaf",label(border)]],"No fabric path");
      if (aciOutcome!=="deliver") return result();
      if (!local) fabric(compute,border,nodes[border].tep,false);
    } else {
      if (fwEdge) {
        add(fwEdge.id,"ingress","Outside","Arrive on "+fwEdge.name+"’s outside interface",
          "A packet from "+externalIp+" to "+(unpat?unpat.ip+(unpat.port?":"+unpat.port:"")+" (the PAT address of the original connection)":ep.ip)+" ("+protocol+(protocol==="ICMP"?"":" "+srcPort+" → "+(unpat?.port??dstPort))+") reaches "+fwEdge.name+" on "+fwOut.id+" ("+fwOut.ip+"). "+
          "Inbound traffic meets the perimeter firewall before the fabric."+(unpat?"":" Only the partner range is reachable: it is routed, with no NAT."),
          [["Interface",fwOut.id+" · zone "+fwOut.zone],["Source",externalIp]]);
        fwStep();
        if (!fwd.permits) return result();
      }
      // A BD this L3Out advertises (l3out.advertise) is why the peer routes the destination here.
      const advertised=(l3out.advertise??[]).includes(bd.id);
      add(border,fwEdge?"from-firewall":"ingress",fwEdge?"From FW":"L3Out",fwEdge?"Receive from "+fwEdge.name:"Receive from the external router",
        l3out.peer+" routes a packet from "+externalIp+" to "+label(border)+" over "+l3out.name+". It arrives on "+l3out.port+
        (l3out.vlan?" tagged with VLAN "+l3out.vlan+", the border leaf’s routed sub-interface (encap vlan-"+l3out.vlan+") "+l3out.ip+".":", the border leaf’s routed interface "+l3out.ip+".")+
        (advertised?" The peer has a route for "+ep.ip+" because "+label(border)+" advertises "+bd.name+"’s subnet "+prefixText(bd.gateway)+" to it over "+l3out.protocol+
          ": the subnet is Advertised Externally and "+bd.name+" is associated with "+l3out.name+" (an export route map that matches the subnet works too).":""),
        [["Interface",l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:"")],["Peer",l3out.peer+" · "+l3out.protocol],["L3Out",l3out.name],
         ...(advertised?[["Advertised",prefixText(bd.gateway)+" ("+bd.name+")"]]:[])],fwEdge?{hop:true}:{});
      classifyStep(border,"source-epg");
      add(border,"lookup","VRF lookup","Find the destination endpoint",
        label(border)+" looks up "+ep.ip+" in "+vrf.name+". "+(local?ep.name+" is attached to this leaf.":
          learned?ep.name+" is a known endpoint behind "+label(compute)+", so the border leaf sends the packet straight there (if remote EP learning on border leaves is disabled, it uses the spine proxy).":
          "The border leaf has not learned "+ep.name+" (fabrics with the “Disable Remote EP Learning” setting do not learn remote endpoints on border leaves), so it routes to the spine proxy.")+
        (local?"":" It does not apply policy: the destination’s leaf will."),
        [["Key",vrf.name+" · "+ep.ip],[local?"Local leaf":"Remote TEP",local?label(compute):learned?nodes[compute].tep:"Unknown → spine proxy"]]);
      if (local) policyStep(compute);
      if (aciOutcome==="unreachable") return stop(border,"No path to the compute leaf","No spine reaches both "+label(border)+" and "+label(compute)+" with the configured links and spine availability.",
        [["Border leaf",label(border)],["Compute leaf",label(compute)]],"No fabric path");
      if (!local) {
        fabric(border,compute,nodes[compute].tep,!learned);
        add(compute,"egress-lookup","VRF lookup","Find the receiving host",
          label(compute)+" finds "+ep.name+" in its endpoint table, with its pcTag, which it needs for the policy check.",
          [["Lookup key",ep.ip],["Destination BD",bd.name],["Destination pcTag",epg.pcTag]]);
        policyStep(compute);
      }
      if (aciOutcome!=="deliver") return result();
    }

    if (!inbound) {
      add(border,"egress-lookup","L3Out","Route out of "+l3out.name,
        label(border)+" looks up "+externalIp+" in "+vrf.name+" and uses its own route "+route.prefix.text+" toward "+l3out.peer+" on "+l3out.port+(l3out.vlan?" VLAN "+l3out.vlan:"")+".",
        [["Next hop",l3out.peer],["Interface",l3out.port+(l3out.vlan?" · VLAN "+l3out.vlan:"")],["Protocol",l3out.protocol],["Route",route.prefix.text]]);
      if (fwEdge) {
        add(border,"to-firewall","To FW","Send it to "+fwEdge.name,
          label(border)+" resolves the next hop "+l3out.peer+" to "+fwEdge.name+"’s MAC ("+fwEdge.mac+") and sends the packet out of "+l3out.port+(l3out.vlan?" tagged with VLAN "+l3out.vlan:"")+
          ", from its L3Out interface MAC. The L3Out peer is the firewall’s inside interface.",
          [["Egress interface",l3out.port],["802.1Q tag",l3out.vlan??"None (routed port)"],["Next hop",l3out.peer+" · "+fwEdge.name+" "+fwIn.id],["Destination MAC",fwEdge.mac]]);
        fwStep();
        if (!fwd.permits) return result();
        add(fwEdge.id,"deliver","Deliver","Send it to the internet",
          fwEdge.name+" sends the translated packet out of "+fwOut.id+" toward "+externalIp+". The reply will come back to "+(fwd.nat?.src??fwOut.ip.split("/")[0])+" and match the session.",
          [["Egress interface",fwOut.id+" · zone "+fwOut.zone],["Source after NAT",(fwd.nat?.src??ep.ip)+(fwd.nat?.srcPort?":"+fwd.nat.srcPort:"")]]);
        return result({deliverText:"Sent to "+externalIp+" via "+fwEdge.name});
      }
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

  return {trace,classifyExternal,routeExternal,firewallDecide,adcDecide,prefixText};
})();

if(typeof module!=="undefined") module.exports=AciLab;
