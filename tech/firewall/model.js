"use strict";
// Firewall forwarding model: the Cisco ASA 9.x order of operations (FTD runs the same Lina data path).
// trace() is a pure function returning a Packet Walk run; each phase is a step, as packet-tracer reports it.
//
// New connection (slow path): ingress → conn (lookup misses) → un-nat (destination translation; NAT divert can pick the
// egress interface) → route (when NAT divert did not decide) → policy (the ingress interface's ACL, on real addresses,
// or the security-level defaults) → inspect → nat (source translation, sections 1 → 2 → 3) → flow → egress → deliver.
// Existing connection (fast path): ingress → conn (hit) → nat (the connection's translations, reversed) → egress → deliver.
// A TCP packet that is not a SYN and finds no connection is dropped ("TCP packet without SYN").
const FirewallLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const standby=["Conn","Un-NAT","Route","ACL","NAT","Flow"];
  const PORTS={21:"ftp",22:"ssh",23:"telnet",25:"smtp",53:"domain",80:"www",110:"pop3",143:"imap4",443:"https",445:"445",3389:"3389"};
  const portName=(p)=>PORTS[p]??String(p);
  // Ports the default global_policy (class inspection_default) inspects.
  const INSPECTED={"TCP:21":"ftp","UDP:53":"dns preset_dns_map","TCP:25":"esmtp","TCP:554":"rtsp","TCP:5060":"sip","UDP:5060":"sip","UDP:69":"tftp",
    "TCP:1521":"sqlnet","TCP:2000":"skinny","UDP:137":"netbios","UDP:138":"netbios","TCP:514":"rsh","TCP:1720":"h323 h225","UDP:1719":"h323 ras","TCP:111":"sunrpc","UDP:111":"sunrpc"};
  const maskOf=(len)=>ipString(len===0?0:(2**32-2**(32-len)));
  const addrOf=(cidr)=>cidr.split("/")[0];

  // ---- Addresses: an object ID, "any", an address or a prefix → a prefix ----
  function prefixOf(cfg,ref) {
    if (ref==="any") return parsePrefix("0.0.0.0/0");
    const o=cfg.objects.find((x)=>x.id===ref), v=o?o.value:ref;
    return parsePrefix(/\//.test(v)?v:v+"/32");
  }
  const covers=(p,ip)=>p!==null&&ipNumber(ip)!==null&&inPrefix(p,ipNumber(ip));
  // Static translation keeps the host part: 10.1.1.10 in 10.1.1.0/24 → the same offset in the mapped block.
  const shift=(ip,from,to)=>ipString(to.network+(ipNumber(ip)-from.network));
  const ifMatch=(spec,id)=>spec==="any"||spec===id;
  // ASA syntax for an address reference.
  function aclAddr(cfg,ref) {
    if (ref==="any") return "any";
    if (cfg.objects.some((o)=>o.id===ref)) return "object "+ref;
    if (/\//.test(ref)) { const p=parsePrefix(ref); return p.length===32?"host "+addrOf(ref):addrOf(ref)+" "+maskOf(p.length); }
    return "host "+ref;
  }
  const objText=(cfg,ref)=>{const o=cfg.objects.find((x)=>x.id===ref);return o?ref+" ("+o.type+" "+o.value+")":ref;};
  const aceText=(cfg,acl,e)=>"access-list "+acl.id+" extended "+e.action+" "+e.protocol+" "+aclAddr(cfg,e.src)+" "+aclAddr(cfg,e.dst)+(e.port?" eq "+portName(e.port):"");

  // ---- NAT: the rule table in the order the ASA evaluates it ----
  // Section 1 (manual) in config order, section 2 (auto NAT) static before dynamic, then longest prefix, lowest address, name;
  // section 3 (manual after-auto) in config order. line = the line number show nat prints inside each section.
  function natTable(cfg) {
    const s2=cfg.nat.filter((r)=>r.section===2).map((r)=>({r,p:prefixOf(cfg,r.object)})).sort((a,b)=>
      (a.r.type==="static"?0:1)-(b.r.type==="static"?0:1)||b.p.length-a.p.length||a.p.network-b.p.network||a.r.object.localeCompare(b.r.object)).map(({r})=>r);
    return [1,2,3].flatMap((sec)=>(sec===2?s2:cfg.nat.filter((r)=>r.section===sec)).map((r,i)=>({...r,line:i+1})));
  }
  function natCli(cfg,r) {
    if (r.section===2) return "object network "+r.object+" / nat ("+r.realIf+","+r.mappedIf+") "+r.type+" "+(r.mapped==="interface"?"interface":r.mapped);
    const s=r.source, d=r.destination;
    return "nat ("+r.realIf+","+r.mappedIf+")"+(r.section===3?" after-auto":"")+" source "+s.type+" "+s.real+" "+s.mapped+
      (d?" destination static "+d.mapped+" "+d.real:"")+(r.noProxyArp?" no-proxy-arp":"")+(r.routeLookup?" route-lookup":"");
  }
  const sectionName=(r)=>({1:"Section 1 (manual NAT)",2:"Section 2 (auto NAT)",3:"Section 3 (manual after-auto)"})[r.section]+" line "+r.line;
  const identity=(r)=>r.section!==2&&r.source.type==="static"&&r.source.real===r.source.mapped&&(!r.destination||r.destination.real===r.destination.mapped);

  // UN-NAT: the first rule that translates the destination of a new packet arriving on inIf.
  // Static auto NAT works in reverse (arriving on the mapped interface, to the mapped address); twice NAT in both directions.
  function unNat(cfg,table,inIf,src,dst) {
    for (const r of table) {
      if (r.section===2) {
        if (r.type!=="static") continue;
        const real=prefixOf(cfg,r.object), mapped=prefixOf(cfg,r.mapped);
        if (ifMatch(r.mappedIf,inIf)&&covers(mapped,dst)) return {rule:r,dir:"reverse",to:shift(dst,mapped,real),divert:r.realIf};
        continue;
      }
      const s=r.source, d=r.destination, rs=prefixOf(cfg,s.real), ms=prefixOf(cfg,s.mapped);
      const md=d&&prefixOf(cfg,d.mapped), rd=d&&prefixOf(cfg,d.real);
      if (d&&ifMatch(r.realIf,inIf)&&covers(rs,src)&&covers(md,dst)) return {rule:r,dir:"forward",to:shift(dst,md,rd),divert:r.mappedIf,srcTo:s.type==="static"?shift(src,rs,ms):null};
      if (s.type==="static"&&ifMatch(r.mappedIf,inIf)&&covers(ms,dst)&&(!d||covers(rd,src))) return {rule:r,dir:"reverse",to:shift(dst,ms,rs),divert:r.realIf,srcTo:d?shift(src,rd,md):src};
    }
    return null;
  }
  // NAT: the first rule that translates the source, given the ingress and egress interfaces and the real destination.
  function srcNat(cfg,table,inIf,outIf,src,dst,un) {
    // A twice NAT rule that matched at UN-NAT also translates the source (the same rule, one lookup).
    if (un&&un.rule.section!==2) return {rule:un.rule,to:un.srcTo??src,pat:false,sameRule:true};
    for (const r of table) {
      if (r.section===2) {
        const obj=prefixOf(cfg,r.object);
        if (!(ifMatch(r.realIf,inIf)&&ifMatch(r.mappedIf,outIf)&&covers(obj,src))) continue;
        if (r.type==="static") return {rule:r,to:shift(src,obj,prefixOf(cfg,r.mapped)),pat:false};
        const pool=r.mapped==="interface"?addrOf(cfg.interfaces.find((i)=>i.id===outIf).ip):ipString(prefixOf(cfg,r.mapped).network);
        return {rule:r,to:pool,pat:true,toInterface:r.mapped==="interface"};
      }
      const s=r.source, d=r.destination, rs=prefixOf(cfg,s.real);
      if (!(ifMatch(r.realIf,inIf)&&ifMatch(r.mappedIf,outIf)&&covers(rs,src)&&(!d||covers(prefixOf(cfg,d.real),dst)))) continue;
      if (s.type==="static") return {rule:r,to:shift(src,rs,prefixOf(cfg,s.mapped)),pat:false};
      const pool=s.mapped==="interface"?addrOf(cfg.interfaces.find((i)=>i.id===outIf).ip):ipString(prefixOf(cfg,s.mapped).network);
      return {rule:r,to:pool,pat:true,toInterface:s.mapped==="interface"};
    }
    return null;
  }
  // The address a host on viewIf uses to reach ip: its mapped address when a static rule publishes it on that interface.
  function seenFrom(cfg,table,viewIf,ip) {
    for (const r of table) {
      if (r.section===2) {
        if (r.type!=="static"||r.realIf===viewIf||!ifMatch(r.mappedIf,viewIf)) continue;
        const real=prefixOf(cfg,r.object);
        if (covers(real,ip)) return shift(ip,real,prefixOf(cfg,r.mapped));
      } else if (r.source.type==="static"&&r.realIf!==viewIf&&ifMatch(r.mappedIf,viewIf)&&!r.destination) {
        const rs=prefixOf(cfg,r.source.real);
        if (covers(rs,ip)) return shift(ip,rs,prefixOf(cfg,r.source.mapped));
      }
    }
    return ip;
  }

  // ---- Routing: connected subnets of up interfaces and static routes; longest prefix ----
  function routeLookup(cfg,ip,down) {
    let best=null;
    for (const i of cfg.interfaces) {
      if (i.id===down) continue;
      const p=parsePrefix(i.ip), net={...p,ip:p.network};
      if (covers(net,ip)&&(!best||p.length>best.length)) best={iface:i.id,length:p.length,network:p.network,connected:true,nextHop:null,text:ipString(p.network)+"/"+p.length};
    }
    for (const r of cfg.routes) {
      if (r.interface===down) continue;
      const p=parsePrefix(r.prefix);
      if (covers(p,ip)&&(!best||p.length>best.length)) best={iface:r.interface,length:p.length,network:p.network,connected:false,nextHop:r.nextHop,text:r.prefix};
    }
    return best;
  }
  const routeLine=(cfg,rt)=>rt.connected?"C        "+ipString(rt.network)+" "+maskOf(rt.length)+" is directly connected, "+rt.iface:
    (rt.length===0?"S*       0.0.0.0 0.0.0.0":"S        "+ipString(rt.network)+" "+maskOf(rt.length))+" [1/0] via "+rt.nextHop+", "+rt.iface;

  // ---- ACCESS-LIST: the inbound ACL of the ingress interface (real addresses), else the security-level defaults ----
  function decide(cfg,inIf,outIf,flow,src,dst) {
    const mistaken=flow.mistakenAcl&&cfg.mistakenAcl?.interface===inIf.id?cfg.mistakenAcl:null;
    const group=mistaken??cfg.accessGroups.find((g)=>g.interface===inIf.id);
    // An ACL does not lift the same-security rule: equal levels need same-security-traffic permit inter-interface.
    if (inIf.level===outIf.level&&!cfg.sameSecurityPermit) return {permits:false,levels:true,reason:"same-security",withAcl:group?.acl};
    if (group) {
      const acl=cfg.accessLists.find((a)=>a.id===group.acl);
      const proto=flow.protocol.toLowerCase();
      const i=acl.entries.findIndex((e)=>(e.protocol==="ip"||e.protocol===proto)&&covers(prefixOf(cfg,e.src),src)&&covers(prefixOf(cfg,e.dst),dst)&&
        (e.port===undefined||proto!=="icmp"&&e.port===flow.dstPort));
      if (i<0) return {permits:false,acl,mistaken:Boolean(mistaken),implicit:true,reason:"implicit-deny"};
      const e=acl.entries[i];
      return {permits:e.action==="permit",acl,mistaken:Boolean(mistaken),entry:e,line:i+1,reason:e.action};
    }
    if (inIf.level>outIf.level) return {permits:true,levels:true,reason:"higher-to-lower"};
    if (inIf.level===outIf.level) return {permits:Boolean(cfg.sameSecurityPermit),levels:true,reason:"same-security"};
    return {permits:false,levels:true,reason:"lower-to-higher"};
  }

  const badgeOf=(d)=>d.entry?{text:(d.permits?"✓ ":"✕ ")+d.acl.id+" line "+d.line,tone:d.permits?"permit":"deny"}:
    d.reason==="implicit-deny"?{text:"✕ implicit deny ("+d.acl.id+")",tone:"deny"}:
    {text:(d.permits?"✓ implicit permit":"✕ implicit deny")+(d.reason==="same-security"?" (same level)":""),tone:d.permits?"permit":"deny"};

  // ---- One command per step: the packet-tracer that reproduces the walk, then the phase output and related show commands ----
  function checkFor(s,c) {
    const ck=(cmd,why,approx=true)=>({on:c.fw,cmd,why,approx});
    const n=c.phase[s.id], P=(type,rest)=>"Phase: "+(n??"n")+" Type: "+type+" "+rest;
    const res=(action,extra="")=>"Result: input-interface: "+c.inIf.id+" … output-interface: "+(c.outIf?.id??"N/A")+" … Action: "+action+extra;
    switch (s.id) {
      case "ingress":
        if (c.inDown) return ck("show interface ip brief",c.inIf.hw+" … down down: nothing is received on "+c.inIf.id+".",false);
        return ck(c.pt,"Run it on "+c.fw+": packet-tracer injects a simulated packet on "+c.inIf.id+" (security-level "+c.inIf.level+") without real traffic. "+
          "Each Phase in its output is a step of this walk, and the last lines read "+res(c.outcome==="deliver"?"allow":"drop",c.dropReason?" Drop-reason: "+c.dropReason:"")+
          ". Phase numbers and the phases in between (CAPTURE, IP-OPTIONS, NAT per-session, QOS) vary by release.",!c.conn&&c.outcome==="deliver"?false:true);
      case "conn":
        if (c.conn) return ck("show conn address "+c.pkt.src,"packet-tracer: "+P("FLOW-LOOKUP","Result: ALLOW · Additional Information: Found flow with id <n>, using existing flow")+
          ". show conn: "+c.connLine+", flags "+c.connFlags+" (up, inbound and outbound data"+(c.connFlags==="UIOB"?", B: initial SYN from outside":"")+").");
        if (c.noSyn) return ck("show conn address "+c.pkt.src,"No connection matches "+c.pkt.src+":"+c.pkt.sport+" → "+c.pkt.dst+":"+c.pkt.dport+". packet-tracer always simulates a new packet (a SYN for TCP), so it does not reproduce this drop: capture it with capture asp type asp-drop tcp-not-syn.");
        return ck("show conn address "+c.pkt.src,"No entry for this 5-tuple, so the packet goes to the slow path (session setup). packet-tracer shows no FLOW-LOOKUP phase for a new connection.");
      case "un-nat":
        if (!c.un) return ck("show nat detail","No rule untranslates "+c.pkt.dst+" arriving on "+c.inIf.id+": packet-tracer has no UN-NAT phase and the destination stays "+c.pkt.dst+".");
        return ck("show nat detail","packet-tracer: "+P("UN-NAT","Subtype: static Result: ALLOW · Config: "+natCli(c.cfg,c.un.rule)+" · Additional Information: "+
          (c.un.rule.routeLookup?"":"NAT divert to egress interface "+c.un.divert+" · ")+"Untranslate "+c.pkt.dst+"/"+c.pkt.dport+" to "+c.un.to+"/"+c.pkt.dport)+
          ". In show nat detail, "+sectionName(c.un.rule)+" shows untranslate_hits going up.");
      case "route":
        if (!c.route) return ck("show route "+c.realDst,c.outDown?"No usable route: "+c.outDown+" is down, so its routes are gone. show asp drop counts no-route (No route to host).":
          "% Network not in table. show asp drop counts no-route (No route to host).",false);
        if (c.diverted) return ck("show nat divert-table","The egress interface comes from NAT divert, not the routing table: show route "+c.pkt.dst+" would give "+(c.mappedRoute?routeLine(c.cfg,c.mappedRoute):"no route")+
          ". The divert table lists the entry for "+c.un.rule.mappedIf+" → "+c.un.divert+". The route lookup on "+c.outIf.id+" then only finds the next hop: "+routeLine(c.cfg,c.route)+".");
        return ck("show route "+c.realDst,routeLine(c.cfg,c.route)+". packet-tracer: "+P("ROUTE-LOOKUP","Subtype: Resolve Egress Interface Result: ALLOW · found next-hop "+(c.route.nextHop??c.realDst)+" using egress ifc "+c.outIf.id)+".");
      case "policy": {
        const d=c.decision;
        if (d.levels) return ck("show running-config access-group",(d.reason==="same-security"?"":"No access-group on "+c.inIf.id+": ")+(d.reason==="higher-to-lower"?"from a higher to a lower security level ("+c.inIf.level+" → "+c.outIf.level+") the implicit permit applies.":
          d.reason==="same-security"?"both interfaces have level "+c.inIf.level+": same-security-traffic permit inter-interface is "+(d.permits?"set":"not set")+".":
          "from a lower to a higher security level ("+c.inIf.level+" → "+c.outIf.level+") traffic needs an ACL.")+" packet-tracer: "+P("ACCESS-LIST","Subtype: Result: "+(d.permits?"ALLOW":"DROP")+" · Config: Implicit Rule")+
          (d.permits?".":". The last lines read Action: drop Drop-reason: (acl-drop) Flow is denied by configured rule."));
        const line=d.entry?aceText(c.cfg,d.acl,d.entry):"";
        if (d.entry) return ck("show access-list "+d.acl.id,"access-list "+d.acl.id+" line "+d.line+" extended "+line.replace(/^access-list \S+ extended /,"")+" (hitcnt=<n>) goes up. packet-tracer: "+
          P("ACCESS-LIST","Subtype: log Result: "+(d.permits?"ALLOW":"DROP")+" · Config: access-group "+d.acl.id+" in interface "+c.inIf.id+" / "+line)+".");
        return ck("show access-list "+d.acl.id,"No entry of "+d.acl.id+" matches the real addresses "+c.pkt.src+" → "+c.realDst+", and no hit counter moves. packet-tracer: "+P("ACCESS-LIST","Subtype: Result: DROP · Config: Implicit Rule")+
          ". Action: drop Drop-reason: (acl-drop) Flow is denied by configured rule. Syslog %ASA-4-106023: Deny tcp src "+c.inIf.id+":"+c.pkt.src+"/"+c.pkt.sport+" dst "+c.outIf.id+":"+c.realDst+"/"+c.pkt.dport+" by access-group \""+d.acl.id+"\".");
      }
      case "inspect": return ck("show service-policy global",c.inspected?"inspect "+c.inspected+" in class inspection_default of global_policy matches "+c.protocol+"/"+c.pkt.dport+": that engine follows the application.":
        "global_policy: no inspection engine for "+c.protocol+(c.protocol==="ICMP"?"":"/"+c.pkt.dport)+" (class-default)"+(c.protocol==="ICMP"?"; icmp is not inspected by default":"")+". The connection gets the default settings: TCP normalizer, timeout conn 1:00:00."+
        " packet-tracer may show no INSPECT phase for it; recent releases show "+P("CONN-SETTINGS","Result: ALLOW · Config: class-map class-default")+".");
      case "nat":
        if (c.conn) return ck("show xlate",c.xlateLine+" The fast path reuses this translation, reversed: no NAT rule lookup.");
        if (!c.nat) return ck(c.un?"show nat detail":"show xlate local "+c.pkt.src,"No rule translates "+c.pkt.src+" from "+c.inIf.id+" to "+c.outIf.id+(c.un?". packet-tracer: "+P("NAT","Subtype: rpf-check Result: ALLOW · Config: "+natCli(c.cfg,c.un.rule))+" (the rule that untranslated the destination, checked for the reverse direction): its hit counters in show nat detail move.":
          ": no xlate, the source stays real."));
        return ck("show xlate local "+c.pkt.src,c.xlateLine+" packet-tracer: "+P("NAT","Subtype: Result: ALLOW · Config: "+natCli(c.cfg,c.nat.rule)+" · Additional Information: "+(c.nat.pat?"Dynamic":"Static")+" translate "+
          c.pkt.src+"/"+c.pkt.sport+" to "+c.nat.to+"/"+c.mappedPort)+". show nat detail: translate_hits goes up on "+sectionName(c.nat.rule)+".");
      case "flow": return ck("show conn address "+c.pkt.src,"packet-tracer: "+P("FLOW-CREATION","Result: ALLOW · Additional Information: New flow created with id <n>, packet dispatched to next module")+
        ". show conn then lists "+c.connLine+(c.protocol==="TCP"?", embryonic until the three-way handshake completes.":"."));
      case "egress": return ck("show arp | include "+c.nextHop,c.outIf.id+" "+c.nextHop+" "+(c.nextHopMac??"<its MAC>")+": the ARP entry the frame is built from."+(c.diverted?" packet-tracer (9.x) ends with "+P("ROUTE-LOOKUP","Subtype: Resolve Egress Interface Result: ALLOW · found next-hop "+c.nextHop+" using egress ifc "+c.outIf.id)+".":""));
      case "deliver": return ck("show interface "+c.outIf.id+" | include packets output","The packets output counter of "+c.outIf.hw+" goes up as the frame leaves toward "+c.dstLabel+".",false);
      case "stop":
        if (c.inDown) return ck("show interface "+c.inIf.id,"Interface "+c.inIf.hw+" \""+c.inIf.id+"\", is down, line protocol is down.",false);
        if (c.noSyn) return ck("show asp drop","First TCP packet not SYN (tcp-not-syn) goes up. Syslog %ASA-6-106015: Deny TCP (no connection) from "+c.pkt.src+"/"+c.pkt.sport+" to "+c.pkt.dst+"/"+c.pkt.dport+" flags ACK on interface "+c.inIf.id+".");
        if (c.noHost) return ck("show arp | include "+c.realDst,"No entry: the ARP request for "+c.realDst+" on "+c.outIf.id+" gets no reply, so the packet is dropped.");
        return ck("show asp drop","No route to host (no-route) goes up. packet-tracer: Action: drop Drop-reason: (no-route) No route to host.");
      default: return null;
    }
  }

  // ---- Packet x-ray: Ethernet, IP, L4 ----
  function packetsFor(steps,c) {
    const orig="Original packet";
    const l4=(sport,dport,approx)=>c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",sport+" → "+dport]],...(approx?{approx:["ports"]}:{})};
    const eth=(src,dst,srcDesc,dstDesc)=>({id:"eth",name:"Ethernet",group:orig,fields:[["src",src],["dst",dst]],
      ...(srcDesc||dstDesc?{desc:[...(srcDesc?["src"]:[]),...(dstDesc?["dst"]:[])]}:{})});
    const ip=(src,dst)=>({id:"ip",name:"IP",group:orig,fields:[["src",src],["dst",dst]]});
    const p=c.pkt;
    const arrival=[eth(c.arrivalMac.v,c.inIf.mac??c.inIf.id+" MAC",c.arrivalMac.desc,!c.inIf.mac),ip(p.src,p.dst),l4(p.sport,p.dport)];
    let cur={src:p.src,dst:p.dst,sport:p.sport,dport:p.dport,pat:false};
    const rebuild=(stack,patched)=>{cur={...cur,...patched};return stack.map((l)=>l.id==="ip"?ip(cur.src,cur.dst):l.id==="l4"?l4(cur.sport,cur.dport,cur.pat):l);};
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:{eth:["dst"]}}),
      conn:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      "un-nat":()=>c.un&&c.un.to!==p.dst?{stack:rebuild(stack,{dst:c.un.to}),read:{ip:["dst"]}}:{read:{ip:["dst"]}},
      route:()=>({read:{ip:["dst"]}}),
      policy:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      inspect:()=>({read:{l4:["ports","type"]}}),
      nat:()=>c.conn?{stack:rebuild(stack,c.reverse),read:{ip:["src","dst"]}}:
        c.nat&&(c.nat.to!==p.src||c.nat.pat)?{stack:rebuild(stack,{src:c.nat.to,sport:c.mappedPort,pat:c.nat.pat}),read:{ip:["src"]}}:{read:{ip:["src"]}},
      egress:()=>({stack:stack.map((l)=>l.id==="eth"?eth(c.outIf.mac??c.outIf.id+" MAC",c.nextHopMac??c.nextHop+" MAC",!c.outIf.mac,!c.nextHopMac):l)}),
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    const protocol=flow.protocol??"TCP", fw=cfg.name, down=flow.unavailableSpine;
    const dstPort=protocol==="ICMP"?0:flow.dstPort??443, srcPort=protocol==="ICMP"?0:flow.srcPort??51000;
    const table=natTable(cfg);
    const ifOf=(id)=>cfg.interfaces.find((i)=>i.id===id);
    const hostAt=(id)=>{
      if (id!=="ext") return index.hosts.get(id);
      const ip=flow.externalIp, rt=routeLookup(cfg,ip);
      if (!rt) throw new Error("No route on "+fw+" covers "+ip+".");
      return {id:"ext",name:"Host "+ip,ip,interface:rt.iface};
    };
    const src=hostAt(flow.source), dstHost=hostAt(flow.destination);
    const inIf=ifOf(src.interface);
    const remote=(h)=>!covers(index.subnets.get(h.interface),h.ip);
    const ifLabel=(i)=>i.id+" · "+addrOf(i.ip)+" · level "+i.level;
    const proto=protocol.toLowerCase();
    const replying=Boolean(flow.reply||flow.asymmetric);

    // A reply looks for the connection its forward direction created: trace that direction (never for an asymmetric path).
    let conn=null;
    if (replying&&!flow.asymmetric) {
      const fwd=trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false,asymmetric:false});
      if (fwd.outcome==="deliver") conn=fwd.conn;
    }
    // The packet as it arrives: a reply in a connection goes to the address the peer saw (the translated source).
    const pkt=conn?{src:src.ip,sport:srcPort,dst:conn.mappedSrc,dport:conn.mappedSport}:
      {src:src.ip,sport:srcPort,dst:seenFrom(cfg,table,inIf.id,dstHost.ip),dport:dstPort};
    if (conn&&conn.outIf!==inIf.id) conn=null;
    const noSyn=replying&&!conn&&protocol==="TCP";
    const pt="packet-tracer input "+inIf.id+" "+proto+" "+pkt.src+" "+(protocol==="ICMP"?"8 0":pkt.sport)+" "+pkt.dst+(protocol==="ICMP"?"":" "+pkt.dport)+" detailed";

    // ---- Decisions ----
    const inDown=inIf.id===down;
    const un=!conn&&!noSyn&&!inDown?unNat(cfg,table,inIf.id,pkt.src,pkt.dst):null;
    const realDst=conn?conn.realSrc:un?un.to:pkt.dst;
    // NAT divert decides the egress interface, unless the rule says route-lookup (identity NAT) or names any.
    const divertIf=un&&!un.rule.routeLookup&&un.divert!=="any"?un.divert:null;
    let route=null, outIf=null, outDown=null;
    if (conn) { outIf=ifOf(conn.inIf); route=routeLookup(cfg,realDst,down); }
    else if (!noSyn&&!inDown) {
      route=routeLookup(cfg,realDst,down);
      if (divertIf) {
        outIf=ifOf(divertIf);
        // After divert, the next hop is looked up on that interface only.
        if (divertIf===down) { route=null; outDown=divertIf; }
        else if (!route||route.iface!==divertIf) route=covers(index.subnets.get(divertIf),realDst)?{...routeLookup(cfg,addrOf(outIf.ip)),nextHop:null,connected:true}:
          cfg.routes.filter((r)=>r.interface===divertIf&&covers(parsePrefix(r.prefix),realDst)).map((r)=>({iface:r.interface,length:parsePrefix(r.prefix).length,network:parsePrefix(r.prefix).network,connected:false,nextHop:r.nextHop,text:r.prefix})).sort((a,b)=>b.length-a.length)[0]??null;
      } else {
        outIf=route?ifOf(route.iface):null;
        if (!route&&routeLookup(cfg,realDst)) outDown=routeLookup(cfg,realDst).iface;
      }
    }
    const mappedRoute=divertIf?routeLookup(cfg,pkt.dst):null;
    const decision=!conn&&!noSyn&&!inDown&&route?decide(cfg,inIf,outIf,flow,pkt.src,realDst):null;
    const nat=decision?.permits?srcNat(cfg,table,inIf.id,outIf.id,pkt.src,realDst,un):null;
    // PAT keeps the real source port when it is free (it is, in a one-flow model); else it picks one in the same range.
    const mappedSrc=nat?nat.to:pkt.src, mappedPort=pkt.sport;
    const nextHop=route?(route.nextHop??realDst):null;
    // The host that really sits at the real destination on the egress interface (or a remote host behind the next hop).
    const onLink=outIf&&covers(index.subnets.get(outIf.id),realDst);
    const reached=outIf&&(onLink?cfg.hosts.find((h)=>h.ip===realDst&&h.interface===outIf.id)??(dstHost.ip===realDst&&dstHost.interface===outIf.id?dstHost:null):
      cfg.hosts.find((h)=>h.ip===realDst)??(dstHost.ip===realDst?dstHost:{name:"Host "+realDst,ip:realDst}));
    const noHost=Boolean(outIf)&&!reached;
    const nextHopMac=onLink?reached?.mac:null;
    const dstLabel=reached?reached.name+(onLink?"":" via "+nextHop):realDst+" (no host)";
    const inspected=INSPECTED[protocol+":"+pkt.dport];

    // ---- Nodes and links: the ASA in the middle, each interface a side (highest security level left, lowest right) ----
    const order=[...cfg.interfaces].sort((a,b)=>b.level-a.level||cfg.interfaces.indexOf(a)-cfg.interfaces.indexOf(b));
    const slot=(id)=>{const i=order.findIndex((x)=>x.id===id), t=order.length===1?.5:i/(order.length-1), a=Math.PI*(1-t);return [Math.cos(a)*6.2,0,1.0+Math.sin(a)*3.4];};
    const appIf=outIf??ifOf(dstHost.interface);
    const ws=slot(inIf.id), as=slot(appIf.id), same=inIf.id===appIf.id;
    const nodes={
      asa1:{type:"Firewall",label:fw,tag:cfg.platform??"ASA 9.x",pipeline:true,accent:"ember",standby,xyz:[0,0,0]},
      web:{type:"Endpoint",label:src.name+" · "+src.ip,port:ifLabel(inIf),xyz:[ws[0]-(same?1.4:0),0,ws[2]],...(remote(src)?{shape:"cloud"}:{})},
      app:{type:"Endpoint",label:reached?reached.name+" · "+reached.ip:dstHost.name,port:ifLabel(appIf),xyz:[as[0]+(same?1.4:0),0,as[2]],
        ...((reached?!onLink:remote(dstHost))?{shape:"cloud"}:{})},
    };
    const links=[["web","asa1"],["app","asa1"]];

    // ---- Steps ----
    const steps=[];
    const add=(id,label,title,detail,facts,extra={})=>steps.push({id,label,title,at:"asa1",detail,facts,...extra});
    const hp=(ip,port)=>protocol==="ICMP"?ip:ip+":"+port;
    const tuple=(s,sp,d,dp)=>protocol==="ICMP"?s+" → "+d+" (echo request)":s+":"+sp+" → "+d+":"+dp;
    const arrivalMac=remote(src)?{v:(routeLookup(cfg,src.ip)?.nextHop??"router")+" MAC",desc:true}:src.mac?{v:src.mac,desc:false}:{v:src.name+" MAC",desc:true};
    const phase={}; let ph=0;
    const finish=(outcome,extra={})=>{
      const legs=[{label:"Ingress "+inIf.id+" · security-level "+inIf.level},...(outIf?[{label:"Egress "+outIf.id+" · security-level "+outIf.level}]:[])];
      const turn=steps.findIndex((s)=>["inspect","nat"].includes(s.id));
      steps.forEach((s,i)=>{s.leg=turn>=0&&i>=turn?2:1;});
      const multi=steps.some((s)=>s.leg===2);
      // show conn: the lower-security side first, real addresses.
      const sides=(conn?[[ifOf(conn.outIf),hp(pkt.src,pkt.sport)],[ifOf(conn.inIf),hp(conn.realSrc,conn.realSport)]]:
        [[inIf,hp(pkt.src,pkt.sport)],[outIf,hp(realDst,pkt.dport)]]).filter(([i])=>i).sort((a,b)=>a[0].level-b[0].level);
      const connLine=protocol+" "+sides.map(([i,a])=>i.id+" "+a).join(" ")+", idle 0:00:00";
      const objVal=(id)=>cfg.objects.find((o)=>o.id===id)?.value??id;
      // The xlate a static un-NAT rule builds (the published server), for the reply's fast path.
      const unXlate=un&&un.to!==pkt.dst?"NAT from "+un.rule.realIf+":"+(un.rule.section===2?objVal(un.rule.object):objVal(un.rule.source.real))+" to "+un.rule.mappedIf+":"+
        (un.rule.section===2?objVal(un.rule.mapped):objVal(un.rule.source.mapped))+" flags s idle 0:00:00 timeout 0:00:00.":"";
      const ctx={cfg,fw,pt,inIf,outIf,pkt,un,route,diverted:Boolean(divertIf),mappedRoute,decision,nat,mappedPort,realDst,nextHop,nextHopMac,dstLabel,conn,noSyn,noHost,inDown,outDown,
        protocol,inspected,phase,outcome,connLine,connFlags:conn&&ifOf(conn.inIf).level<ifOf(conn.outIf).level?"UIOB":"UIO",dropReason:extra.dropReason,
        xlateLine:conn?conn.xlateLine:nat?nat.pat?protocol+" PAT from "+inIf.id+":"+pkt.src+"/"+pkt.sport+" to "+outIf.id+":"+nat.to+"/"+mappedPort+" flags ri idle 0:00:00 timeout 0:00:30.":
          "NAT from "+nat.rule.realIf+":"+(nat.rule.section===2?cfg.objects.find((o)=>o.id===nat.rule.object).value:cfg.objects.find((o)=>o.id===nat.rule.source.real).value)+" to "+nat.rule.mappedIf+":"+(nat.rule.section===2?nat.to:cfg.objects.find((o)=>o.id===nat.rule.source.mapped).value)+" flags s"+(identity(nat.rule)?"IT":"")+" idle 0:00:00 timeout 0:00:00"+(nat.rule.section!==2&&nat.rule.destination?" and NAT from "+nat.rule.mappedIf+":"+cfg.objects.find((o)=>o.id===nat.rule.destination.real).value+" to "+nat.rule.realIf+":"+cfg.objects.find((o)=>o.id===nat.rule.destination.mapped).value+" flags s"+(identity(nat.rule)?"IT":"")+" idle 0:00:00 timeout 0:00:00":"")+".":"",
        reverse:conn?{src:conn.mappedDst,sport:conn.realDport,dst:conn.realSrc,dport:conn.realSport,pat:false}:null,arrivalMac};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      // What a reply in this connection needs: the forward direction's interfaces, real and mapped addresses and ports.
      const connOut=outcome==="deliver"&&!conn?{inIf:inIf.id,outIf:outIf.id,realSrc:pkt.src,realSport:pkt.sport,mappedSrc,mappedSport:mappedPort,mappedDst:pkt.dst,realDst,realDport:pkt.dport,
        xlateLine:ctx.xlateLine||unXlate||"No xlate for this connection (no translation)."}:undefined;
      return {nodes,links,steps,outcome,packet,legs:multi?legs:undefined,protocol,dstPort,srcPort,source:src,destination:dstHost,host:dstLabel,
        unavailableSpine:down,local:false,conn:connOut,...extra};
    };
    const stepFacts=[["Interface",inIf.id+" ("+inIf.hw+")"],["Security level",String(inIf.level)],["Packet",tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)]];
    add("ingress","Ingress","Arrive on "+inIf.id+" (security-level "+inIf.level+")",
      src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(remote(src)?" through the router at "+(routeLookup(cfg,src.ip)?.nextHop??"the next hop"):"")+". It enters "+fw+" on "+inIf.hw+", nameif "+inIf.id+
      ", security-level "+inIf.level+". The interface names the ingress zone: its access-group, its security level and the NAT rules written for it all key on this name."+
      (pkt.dst!==dstHost.ip&&!conn?" It is addressed to "+pkt.dst+", the address that publishes "+dstHost.name+" on "+inIf.id+" (its real address is "+dstHost.ip+").":""),stepFacts);
    if (inDown) {
      add("stop","Down","Interface "+inIf.id+" is down","Interface "+inIf.id+" is down, so the packet never enters "+fw+".",[["Interface",inIf.id+" · down"]],{drop:true});
      return finish("unreachable",{stopText:inIf.id+" is down"});
    }
    // Connection lookup.
    if (conn) {
      phase.conn=++ph;
      add("conn","Conn hit","Existing connection: fast path",
        "The packet matches a connection in the table: the one "+(index.hosts.get(flow.destination)?.name??"the peer")+"'s packet created on "+conn.inIf+". "+fw+" forwards it on the fast path: no NAT rule lookup, no route decision for a new flow and no ACL. "+
        "That is the stateful part of the firewall: a reply needs no ACL entry on "+inIf.id+".",
        [["Connection",protocol+" "+conn.inIf+" "+conn.realSrc+":"+conn.realSport+" ↔ "+conn.outIf+" "+pkt.src+":"+pkt.sport],["Lookup","Hit → fast path"],["ACL","Not checked (state)"]],{badge:{text:"✓ conn hit",tone:"permit"}});
      const dstRev=conn.mappedSrc!==conn.realSrc||conn.mappedSport!==conn.realSport, srcRev=conn.mappedDst!==conn.realDst;
      phase.nat=++ph;
      add("nat","Xlate","Reverse the connection's translation",
        dstRev||srcRev?"The connection carries its translation (xlate), and in this direction it is undone"+
          (dstRev?": the destination "+hp(pkt.dst,pkt.dport)+" goes back to the real "+hp(conn.realSrc,conn.realSport)+" (un-NAT)":"")+
          (srcRev?(dstRev?", and":":")+" the source "+pkt.src+" becomes the published "+conn.mappedDst+", the address the peer connected to":"")+". No NAT rule is looked up: the xlate decides.":
          "The connection has no translation: the addresses stay as they are.",
        [["Destination",dstRev?hp(pkt.dst,pkt.dport)+" → "+hp(conn.realSrc,conn.realSport):hp(pkt.dst,pkt.dport)+" (unchanged)"],["Source",pkt.src+(srcRev?" → "+conn.mappedDst:" (unchanged)")]],
        dstRev?{badge:{text:"un-NAT → "+conn.realSrc,tone:"rewrite"}}:srcRev?{badge:{text:"NAT → "+conn.mappedDst,tone:"rewrite"}}:{});
      phase.egress=++ph;
      add("egress","Egress","Out of "+outIf.id+" to "+nextHop,
        "The connection names the egress interface, "+outIf.id+". "+fw+" uses its ARP entry for "+nextHop+" and rewrites the Ethernet header: source "+(outIf.mac??"its "+outIf.id+" MAC")+".",
        [["Interface",outIf.id+" ("+outIf.hw+")"],["Next hop",nextHop+(route?.connected?" (connected)":"")]]);
      add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outIf.hw+" toward "+dstLabel+".",[["Host",dstLabel]]);
      return finish("deliver");
    }
    phase.conn=undefined;
    add("conn","Conn","Connection lookup: "+(noSyn?"miss, and not a SYN":"miss, new connection"),
      noSyn?"No connection matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+(flow.asymmetric?"The forward packets took another path (asymmetric routing), so "+fw+" never saw the SYN and holds no connection. ":
        "No permitted connection in the other direction created one. ")+"A TCP packet that is not a SYN and has no connection is dropped before any NAT or ACL check: an ACL permit would not help.":
      "No connection matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(replying&&protocol!=="TCP"?" (no connection: for "+protocol+" this packet is simply treated as a new one)":"")+
      ". The packet takes the slow path: NAT, the route, the ACL, inspection and NAT again decide whether a connection is created.",
      [["Lookup","Miss"],["TCP flags",protocol!=="TCP"?"—":noSyn?"ACK (not SYN)":"SYN"],["Path",noSyn?"Drop":"Slow path"]]);
    if (noSyn) {
      add("stop","No SYN","Dropped: TCP packet without SYN","The first packet of a TCP connection must be a SYN. This one has no connection and is not a SYN, so "+fw+" drops it (asp-drop tcp-not-syn). "+
        "Fix the path, not the ACL: make both directions cross the same firewall, or as a last resort use TCP state bypass for this traffic.",
        [["Drop reason","tcp-not-syn"],["Syslog","106015 Deny TCP (no connection)"]],{drop:true,badge:{text:"✕ no connection (no SYN)",tone:"deny"}});
      return finish("deny",{stopText:"Dropped: TCP packet without SYN",dropReason:"(tcp-not-syn) First TCP packet not SYN"});
    }
    // UN-NAT.
    phase["un-nat"]=un?++ph:undefined;
    if (un) {
      const r=un.rule;
      add("un-nat","Un-NAT","Untranslate "+pkt.dst+" → "+un.to+(un.to===pkt.dst?" (identity)":""),
        "Before any route lookup, "+fw+" checks whether a NAT rule owns the destination. "+sectionName(r)+" matches: "+natCli(cfg,r)+". "+
        (r.section===2?"It is a static object NAT seen in reverse: the packet arrived on the mapped interface "+r.mappedIf+" and is addressed to the mapped "+pkt.dst+", so the destination becomes the real "+un.to+". ":
          (un.dir==="forward"?"The packet is addressed to the rule's destination "+r.destination.mapped+", so the destination is untranslated to "+r.destination.real+(un.to===pkt.dst?" (identity: the same address)":"")+". ":
            "The packet arrived on "+r.mappedIf+" for the rule's mapped source, so it is untranslated to the real "+un.to+". "))+
        (un.rule.routeLookup?"The rule has route-lookup, so the egress interface comes from the routing table, not from the rule.":
          un.divert==="any"?"The rule's interface is any, so the routing table picks the egress interface.":"NAT divert: the egress interface is "+un.divert+", taken from the rule, before and instead of the route lookup."),
        [["Rule",sectionName(r)],["Destination",pkt.dst+" → "+un.to],["Egress",un.rule.routeLookup||un.divert==="any"?"Route lookup (route-lookup)":"NAT divert → "+un.divert]],
        {badge:{text:un.to===pkt.dst?"identity NAT":"un-NAT → "+un.to,tone:"rewrite"}});
    } else add("un-nat","Un-NAT","No destination translation",
      "No NAT rule translates "+pkt.dst+" for a packet arriving on "+inIf.id+" (static rules are checked in reverse; dynamic PAT never untranslates a new connection). The destination stays "+pkt.dst+", and the routing table will choose the egress interface.",
      [["Rule","None"],["Destination",pkt.dst+" (unchanged)"]]);
    // ROUTE-LOOKUP.
    phase.route=++ph;
    if (!route) {
      add("route","Route","No route to "+realDst,
        (outDown?"Interface "+outDown+" is down, so its connected subnet and routes are gone"+(divertIf?" (NAT divert pointed at it)":"")+". ":"")+fw+" has no route for "+realDst+": the packet is dropped (no-route) before the ACL.",
        [["Destination",realDst],["Route","None"+(outDown?" ("+outDown+" down)":"")]],{drop:true});
      return finish("unreachable",{stopText:"No route to "+realDst,dropReason:"(no-route) No route to host"});
    }
    add("route","Route",divertIf?"Egress "+outIf.id+" (from NAT divert)":"Route lookup: "+route.text+" → "+outIf.id,
      divertIf?"The egress interface is already decided by NAT divert: "+outIf.id+". "+(mappedRoute&&mappedRoute.iface!==outIf.id?"The routing table alone would send "+pkt.dst+" to "+mappedRoute.iface+" ("+mappedRoute.text+"), back where it came from: that is why un-NAT runs before routing. ":"")+
        "A route lookup on "+outIf.id+" only resolves the next hop: "+(route.connected?realDst+" is directly connected.":route.nextHop+".") :
      "The egress interface comes from the routing table, on the real destination "+realDst+(un?" (after un-NAT, route-lookup)":"")+": "+(route.connected?route.text+" is directly connected on "+outIf.id+".":route.text+" via "+route.nextHop+" on "+outIf.id+"."),
      [["Decided by",divertIf?"NAT divert":"Routing table"],["Route",route.text+(route.connected?" · connected":" · via "+route.nextHop)],["Egress",outIf.id+" (level "+outIf.level+")"]]);
    // ACCESS-LIST.
    phase.policy=++ph;
    const d=decision;
    const aclFacts=d.levels?[["access-group","None on "+inIf.id],["Levels",inIf.level+" → "+outIf.level],["Result",d.permits?"Implicit permit":"Implicit deny"]]:
      [["access-group",d.acl.id+" in interface "+inIf.id+(d.mistaken?" (the mistaken ACL)":"")],["Match",d.entry?"line "+d.line+": "+aceText(cfg,d.acl,d.entry).replace(/^access-list \S+ extended /,""):"No entry → implicit deny"],
        ["Checked against","Real addresses "+pkt.src+" → "+realDst]];
    const mappedHint=d.reason==="implicit-deny"&&un&&un.to!==pkt.dst&&d.acl.entries.some((e)=>covers(prefixOf(cfg,e.dst),pkt.dst))?
      " The ACL names "+pkt.dst+", the mapped address. Since ASA 8.3 the ACL is checked after un-NAT, against the real address "+realDst+", so an entry written for the mapped address never matches. Write it for "+realDst+" (or the object that holds it).":"";
    if (d.withAcl) { aclFacts[0]=["access-group",d.withAcl+" in interface "+inIf.id+" (not enough)"]; }
    add("policy","ACL",d.levels?"No ACL: security levels "+inIf.level+" → "+outIf.level:"ACL "+d.acl.id+(d.entry?" line "+d.line:" · implicit deny"),
      (d.withAcl?"Both interfaces have security level "+inIf.level+". Even with access-group "+d.withAcl+" on "+inIf.id+", traffic between equal levels needs same-security-traffic permit inter-interface, which is not set: denied before the ACL matters.":
        d.levels?"No access-group is applied in on "+inIf.id+", so the ASA 9.x defaults apply: traffic from a higher to a lower security level is allowed, from a lower to a higher level it is denied, and between equal levels it is denied unless same-security-traffic permit inter-interface is set. "+
        (d.reason==="higher-to-lower"?inIf.id+" ("+inIf.level+") → "+outIf.id+" ("+outIf.level+"): implicit permit.":d.reason==="same-security"?"Both are level "+inIf.level+": "+(d.permits?"permitted (same-security-traffic permit inter-interface).":"denied."):
          inIf.id+" ("+inIf.level+") → "+outIf.id+" ("+outIf.level+"): implicit deny. Apply an access-group on "+inIf.id+" to allow it."):
        "The access-group on "+inIf.id+" decides alone (once an ACL is applied, security levels no longer matter for traffic entering "+inIf.id+"). Entries are checked top down, first match wins, and the ACL ends with an implicit deny. "+
        "The addresses checked are the real ones: the destination is "+realDst+(un&&un.to!==pkt.dst?" (after un-NAT), not "+pkt.dst:"")+". "+
        (d.entry?"Line "+d.line+" matches: "+d.entry.action+".":"No entry matches: implicit deny."))+mappedHint+(d.permits?"":" The packet is dropped (acl-drop)."),
      aclFacts,{badge:badgeOf(d),...(d.permits?{}:{drop:true})});
    if (!d.permits) return finish("deny",{dropReason:"(acl-drop) Flow is denied by configured rule"});
    // Inspection.
    const addInspect=()=>{phase.inspect=++ph;
    add("inspect","Inspect",inspected?"Inspect "+inspected.split(" ")[0]:"Inspection and connection settings",
      inspected?"The default global_policy inspects "+inspected+" traffic: the engine follows the application (for example the data channels or embedded addresses) and fixes them up after NAT.":
        "The default global_policy (class inspection_default) has no engine for "+protocol+(protocol==="ICMP"?"":"/"+pkt.dport)+". The connection gets the default settings: TCP state checks and normalization, idle timeout 1:00:00 for TCP."+
        (protocol==="ICMP"?" ICMP is not inspected by default: without inspect icmp the echo reply is not tied to this flow and needs an ACL on the way back.":""),
      [["Service policy","global_policy"],["Inspection",inspected??"None for this traffic"]]);};
    // NAT (source). 9.x: NAT comes before inspection when a rule translates the source; the rpf-check alone comes after it.
    const addNat=()=>{phase.nat=++ph;
    const shadowed=nat?table.filter((r)=>r!==nat.rule&&table.indexOf(r)>table.findIndex((x)=>x.id===nat.rule.id)&&srcNat(cfg,[r],inIf.id,outIf.id,pkt.src,realDst,null)):[];
    add("nat","NAT",nat?(nat.pat?"PAT "+pkt.src+" → "+nat.to:nat.to===pkt.src?"Identity NAT: "+pkt.src+" unchanged":"Static NAT "+pkt.src+" → "+nat.to):un?"NAT rpf-check":"No source translation",
      nat?"The NAT table is searched in order: Section 1 (manual NAT), then Section 2 (auto NAT: static before dynamic, then the longest prefix), then Section 3. The first match wins. "+
        sectionName(nat.rule)+" matches: "+natCli(cfg,nat.rule)+". "+
        (nat.pat?"Dynamic PAT: the source becomes "+nat.to+(nat.toInterface?" (the "+outIf.id+" interface address)":"")+"; the ASA keeps the real source port "+pkt.sport+" when it is free, else it picks one from the same range (0–511, 512–1023, 1024–65535). Many hosts share the one address, told apart by port.":
          nat.to===pkt.src?"It is identity NAT: the source stays "+pkt.src+". "+(nat.rule.destination?"Twice NAT matches on source and destination, so only traffic to "+nat.rule.destination.real+" is exempt. ":""):"Static: the source becomes "+nat.to+". ")+
        (shadowed.length?"Later rules also match ("+shadowed.map((r)=>sectionName(r)+": "+natCli(cfg,r)).join("; ")+") but are never reached.":""):
      "No rule translates "+pkt.src+" from "+inIf.id+" to "+outIf.id+": the source stays real (since 8.3 there is no nat-control: NAT is optional)."+(un?" The rule that untranslated the destination is checked again for the reverse direction (rpf-check).":""),
      [["Rule",nat?sectionName(nat.rule):"None"],["Source",nat?hp(pkt.src,pkt.sport)+" → "+hp(nat.to,mappedPort)+(nat.pat&&protocol!=="ICMP"?" (port ≈)":""):pkt.src+" (unchanged)"],...(shadowed.length?[["Not reached",shadowed.map(sectionName).join(", ")]]:[])],
      nat&&(nat.to!==pkt.src||nat.pat)?{badge:{text:(nat.pat?"PAT → ":"NAT → ")+(nat.pat?hp(nat.to,mappedPort):nat.to),tone:"rewrite"}}:nat?{badge:{text:"identity NAT",tone:"rewrite"}}:{});};
    if (nat) { addNat(); addInspect(); } else { addInspect(); addNat(); }
    phase.flow=++ph;
    add("flow","Flow","Create the connection",
      "Every check passed, so "+fw+" creates the connection"+(nat?" and its translation (xlate)":"")+". Later packets in either direction match it in the connection lookup and take the fast path: no ACL, no NAT rule lookup.",
      [["Connection",protocol+" "+inIf.id+" "+hp(pkt.src,pkt.sport)+" → "+outIf.id+" "+hp(realDst,pkt.dport)],["Xlate",nat&&(nat.to!==pkt.src||nat.pat)?pkt.src+" ↔ "+nat.to:nat?"identity":"none"]]);
    if (noHost) {
      add("stop","No host","Unreachable: nothing answers ARP for "+realDst,"The route says "+realDst+" is directly connected on "+outIf.id+", but no host has that address: the ARP request gets no reply and the packet is dropped.",
        [["Interface",outIf.id],["Result","No ARP reply → drop"]],{drop:true});
      return finish("unreachable",{stopText:"No host at "+realDst});
    }
    phase.egress=++ph;
    add("egress","Egress","Out of "+outIf.id+" to "+nextHop,
      fw+" resolves "+nextHop+(route.connected?" (the destination itself, directly connected)":" (the route's next hop)")+" with ARP on "+outIf.id+" and rewrites the Ethernet header: source "+(outIf.mac??"its "+outIf.id+" MAC")+", destination "+(nextHopMac??nextHop+"'s MAC")+"."+
      (un&&un.rule.section!==2&&un.rule.destination&&!route.connected?" This traffic matched the VPN exemption: with a crypto map on "+outIf.id+", this is where it would be encrypted (not modelled).":""),
      [["Interface",outIf.id+" ("+outIf.hw+")"],["Next hop",nextHop+(route.connected?" (connected)":"")]]);
    add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outIf.hw+(route.connected?" to "+dstLabel+".":" to "+nextHop+", which routes it on to "+realDst+".")+
      (nat&&(nat.to!==pkt.src||nat.pat)?" The receiver sees the source "+nat.to+(nat.pat?":"+mappedPort:"")+", never "+pkt.src+".":""),[["Host",dstLabel],["Source seen",hp(mappedSrc,mappedPort)]]);
    return finish("deliver");
  }
  return {trace,natTable,unNat,srcNat,routeLookup,decide,seenFrom,checkFor};
})();

if (typeof module!=="undefined") module.exports=FirewallLab;
