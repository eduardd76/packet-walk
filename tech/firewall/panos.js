"use strict";
// Firewall pack, Palo Alto PAN-OS dialect: the same network (interfaces, hosts, routes) with zones, NAT policy and
// security policy from cfg.panos, walked in the PAN-OS packet flow. trace() is a pure function returning a Packet Walk run.
//
// New session (slow path): ingress (interface → zone) → session lookup (miss) → forwarding lookup (route → egress zone)
// → NAT policy lookup (original packet; destination NAT: the post-NAT zone from a route lookup of the translated address)
// → security policy (pre-NAT addresses, post-NAT zone) → session setup → App-ID (the policy again, with the application)
// → NAT applied at egress → egress → deliver. Existing session (fast path): ingress → session (hit) → nat (the session's
// translation) → egress → deliver. A TCP packet that is not a SYN and finds no session is dropped.
const PanosLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Base = typeof FirewallLab!=="undefined" ? FirewallLab : require("./model.js");
  const Config = typeof FirewallConfig!=="undefined" ? FirewallConfig : require("./config.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const standby=["Session","Route","NAT policy","Security","App-ID","NAT"];
  // The applications the twin knows, their default ports (application-default), and the application a port suggests.
  const DEFAULTS={"ssl":["tcp/443"],"web-browsing":["tcp/80"],"ssh":["tcp/22"],"dns":["udp/53","tcp/53"],"ping":["icmp"]};
  const appOfPort=(protocol,port)=>protocol==="ICMP"?"ping":({"TCP:443":"ssl","TCP:80":"web-browsing","TCP:22":"ssh","UDP:53":"dns","TCP:53":"dns"})[protocol+":"+port]??(protocol==="UDP"?"unknown-udp":"unknown-tcp");
  const svcOf=(protocol,port)=>protocol==="ICMP"?"icmp":protocol.toLowerCase()+"/"+port;
  const addrOf=(cidr)=>cidr.split("/")[0];
  const covers=(p,ip)=>p!==null&&ipNumber(ip)!==null&&inPrefix(p,ipNumber(ip));

  // ---- Configuration: the panos section, checked against the shared interfaces ----
  function validate(cfg) {
    const index=Config.validate(cfg), P=cfg.panos;
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const name=(v)=>typeof v==="string"&&/^[a-zA-Z][\w.-]{0,62}$/.test(v);
    check(P&&typeof P==="object","PAN-OS mode needs a panos section (zones, addresses, nat, security).");
    check(typeof P.name==="string"&&P.name.trim()&&P.name.length<=63,"panos.name is the firewall's name, for example PA-1.");
    check(P.interfaces&&cfg.interfaces.every((i)=>typeof P.interfaces[i.id]==="string"&&/^(ethernet\d+\/\d+(\.\d+)?|ae\d+(\.\d+)?)$/.test(P.interfaces[i.id])),
      "panos.interfaces maps every interface ID ("+cfg.interfaces.map(({id})=>id).join(", ")+") to its PAN-OS name, for example ethernet1/1.");
    check(new Set(Object.values(P.interfaces)).size===Object.keys(P.interfaces).length,"panos.interfaces: each PAN-OS interface is used once.");
    const lists={zones:[1,16],addresses:[0,200],nat:[0,100],security:[0,200]};
    for (const [key,[min,max]] of Object.entries(lists)) {
      check(Array.isArray(P[key])&&P[key].length>=min&&P[key].length<=max,"panos."+key+" needs "+min+"–"+max+" entries.");
      const seen=new Set();
      for (const item of P[key]) { check(item&&name(item.id),"Each panos."+key+" entry needs a name (a letter, then letters, digits, ., - or _)."); check(!seen.has(item.id),"Duplicate panos."+key+" name: "+item.id+"."); seen.add(item.id); }
    }
    const zoneOf=new Map();
    for (const z of P.zones) {
      check(Array.isArray(z.interfaces),"Zone "+z.id+" lists its interfaces.");
      for (const i of z.interfaces) { check(index.interfaces.has(i),"Zone "+z.id+" names interface "+i+", which does not exist."); check(!zoneOf.has(i),"Interface "+i+" is in two zones."); zoneOf.set(i,z.id); }
    }
    for (const i of cfg.interfaces) check(zoneOf.has(i.id),"Interface "+i.id+" ("+P.interfaces[i.id]+") needs a zone: an interface without a zone passes no traffic.");
    const addrs=new Map();
    for (const a of P.addresses) {
      const p=parsePrefix(/\//.test(a.value??"")?a.value:(a.value??"")+"/32");
      check(p&&p.network===p.ip,"Address "+a.id+": ip-netmask holds an address or a prefix, for example 172.16.1.10 or 10.1.1.0/24.");
      addrs.set(a.id,p);
    }
    const zones=new Set(P.zones.map(({id})=>id));
    const zoneList=(v,where)=>check(Array.isArray(v)&&v.length&&v.every((z)=>z==="any"||zones.has(z)),where+" names zones that exist (or any).");
    const addrList=(v,where)=>check(Array.isArray(v)&&v.length&&v.every((a)=>a==="any"||addrs.has(a)),where+" names address objects that exist (or any).");
    for (const r of P.nat) {
      const w="NAT rule "+r.id;
      zoneList(r.from,w+": from"); check(zones.has(r.to)||r.to==="any",w+": to is one zone (or any).");
      addrList(r.source,w+": source"); addrList(r.destination,w+": destination");
      if (r.destinationTranslation!==undefined) check(addrs.has(r.destinationTranslation)&&addrs.get(r.destinationTranslation).length===32,w+": destination translation is a host address object.");
      const s=r.sourceTranslation;
      if (s!==undefined) check(s.type==="dynamic-ip-and-port"&&index.interfaces.has(s.interface),w+": source translation is dynamic-ip-and-port on an interface that exists.");
    }
    for (const r of P.security) {
      const w="Security rule "+r.id;
      zoneList(r.from,w+": from"); zoneList(r.to,w+": to"); addrList(r.source,w+": source"); addrList(r.destination,w+": destination");
      check(Array.isArray(r.application)&&r.application.length&&r.application.every((a)=>typeof a==="string"&&/^[a-z][\w-]*$/.test(a)),w+": application lists applications (or any).");
      check(r.service==="application-default"||r.service==="any"||Array.isArray(r.service)&&r.service.every((s)=>/^(tcp|udp)\/\d{1,5}$/.test(s)),w+": service is application-default, any, or a list like tcp/443.");
      check(r.action==="allow"||r.action==="deny"||r.action==="drop",w+": action is allow, deny or drop.");
    }
    for (const [key,m] of Object.entries(P.mistakes??{})) {
      check(["postNatIp","preNatZone"].includes(key)&&P.security.some((r)=>r.id===m.rule),"panos.mistakes."+key+" names a security rule that exists.");
      if (m.destination) addrList(m.destination,"panos.mistakes."+key+": destination");
      if (m.to) zoneList(m.to,"panos.mistakes."+key+": to");
    }
    return {...index,zoneOf,addresses:addrs};
  }

  // ---- Policy ----
  const inZones=(list,z)=>list.includes("any")||list.includes(z);
  const inAddrs=(index,list,ip)=>list.includes("any")||list.some((a)=>covers(index.addresses.get(a),ip));
  function natLookup(P,index,from,to,src,dst) {
    const i=P.nat.findIndex((r)=>inZones(r.from,from)&&(r.to==="any"||r.to===to)&&inAddrs(index,r.source,src)&&inAddrs(index,r.destination,dst));
    return i<0?null:{rule:P.nat[i],line:i+1};
  }
  // app null: the first packet, before App-ID (a rule matches when its applications could use this service).
  function secLookup(rules,index,from,to,src,dst,protocol,port,app) {
    const svc=svcOf(protocol,port);
    const i=rules.findIndex((r)=>{
      if (!inZones(r.from,from)||!inZones(r.to,to)||!inAddrs(index,r.source,src)||!inAddrs(index,r.destination,dst)) return false;
      const apps=r.application.includes("any")?null:r.application;
      if (app&&apps&&!apps.includes(app)) return false;
      if (r.service==="any"||!apps&&r.service==="application-default") return true;
      if (r.service==="application-default") return (app?[app]:apps).some((a)=>(DEFAULTS[a]??[]).includes(svc));
      return r.service.includes(svc);
    });
    if (i>=0) return {rule:rules[i],name:rules[i].id,line:i+1,permits:rules[i].action==="allow"};
    return from===to?{name:"intrazone-default",permits:true,dflt:true}:{name:"interzone-default",permits:false,dflt:true};
  }
  const ruleText=(r)=>"from "+r.from.join(",")+" to "+r.to.join(",")+" source "+r.source.join(",")+" destination "+r.destination.join(",")+
    " application "+r.application.join(",")+" service "+(Array.isArray(r.service)?r.service.join(","):r.service)+" action "+r.action;
  const natText=(P,r)=>"from "+r.from.join(",")+" to "+r.to+" source "+r.source.join(",")+" destination "+r.destination.join(",")+
    (r.sourceTranslation?" · source-translation dynamic-ip-and-port interface-address interface "+P.interfaces[r.sourceTranslation.interface]:"")+
    (r.destinationTranslation?" · destination translation "+r.destinationTranslation:"")+(!r.sourceTranslation&&!r.destinationTranslation?" · no translation":"");

  // ---- One command per step ----
  function checkFor(s,c) {
    const ck=(cmd,why,approx=true)=>({on:c.fw,cmd,why,approx});
    const proto=c.protocol==="ICMP"?"1":c.protocol==="UDP"?"17":"6";
    const sp=(app)=>"test security-policy-match from "+c.inZone+" to "+c.outZone+" source "+c.pkt.src+" destination "+c.pkt.dst+" protocol "+proto+
      (c.protocol==="ICMP"?"":" destination-port "+c.pkt.dport)+(app?" application "+app:"");
    const filter="show session all filter source "+c.pkt.src+" destination "+c.pkt.dst+(c.protocol==="ICMP"?"":" destination-port "+c.pkt.dport);
    switch (s.id) {
      case "ingress":
        if (c.inDown) return ck("show interface "+c.inEth,c.inEth+" is down: link state down, nothing is received in zone "+c.inZone+".");
        return ck("show interface "+c.inEth,"Zone: "+c.inZone+", virtual router default, the address "+addrOf(c.inIf.ip)+". The zone is what every policy names: the ingress zone is fixed by the interface the packet arrives on.");
      case "session":
        if (c.sess) return ck("show session id "+c.sess.id,"Session "+c.sess.id+" (≈ the ID is illustrative), state ACTIVE, application "+c.sess.app+", rule "+c.sess.rule+", c2s flow "+c.sess.c2s+", s2c flow "+c.sess.s2c+". This packet matches the s2c flow: fast path.");
        if (c.noSyn) return ck("show counter global filter delta yes packet-filter yes","With debug dataplane packet-diag set filter match source "+c.pkt.src+" destination "+c.pkt.dst+" and the filter on: flow_tcp_non_syn_drop (Packets dropped: non-SYN TCP without session match) goes up. "+filter+" lists nothing.");
        return ck(filter,"No session matches: the packet goes to the slow path, which looks up the route, NAT policy and security policy before a session exists.",false);
      case "route":
        if (!c.route0) return ck("show routing route destination "+c.pkt.dst,"No route covers "+c.pkt.dst+(c.outDown?" ("+c.outDown+" is down)":"")+". test routing fib-lookup virtual-router default ip "+c.pkt.dst+" finds no entry; the global counter flow_fwd_l3_noroute goes up"+" (legacy routing engine; Advanced Routing (10.2+) uses show advanced-routing route destination "+c.pkt.dst+" / test advanced-routing fib-lookup logical-router default ip "+c.pkt.dst+").");
        return ck("show routing route destination "+c.pkt.dst,c.route0.text+(c.route0.connected?" connected":" via "+c.route0.nextHop)+", interface "+c.eth(c.route0.iface)+" (zone "+c.preZone+"). test routing fib-lookup virtual-router default ip "+c.pkt.dst+" gives the same answer"+" (legacy routing engine; Advanced Routing (10.2+) uses show advanced-routing route destination "+c.pkt.dst+" / test advanced-routing fib-lookup logical-router default ip "+c.pkt.dst+").");
      case "nat-lookup":
        return ck("test nat-policy-match from "+c.inZone+" to "+c.preZone+" source "+c.pkt.src+" destination "+c.pkt.dst+(c.protocol==="ICMP"?"":" destination-port "+c.pkt.dport)+" protocol "+proto,
          c.natRule?"Returns rule "+c.natRule.rule.id+": "+natText(c.P,c.natRule.rule)+". The test uses the pre-NAT zone "+c.preZone+" as to, the same as the rule.":
            "No NAT rule matches: the session is set up without translation.",false);
      case "policy":
        return ck(sp(null),c.sec.dflt?(c.sec.permits?"No rule matches; intrazone-default allows traffic inside zone "+c.inZone+".":"No rule matches from "+c.inZone+" to "+c.outZone+" with destination "+c.pkt.dst+": the answer is the interzone-default rule (deny; older releases print no match). show counter global: flow_policy_deny goes up. There is no traffic log by default: interzone-default does not log unless you override it with Log at Session End."):
          "Returns \""+c.sec.name+"; index: "+c.sec.line+"\" ("+ruleText(c.sec.rule)+"). The test takes the pre-NAT destination "+c.pkt.dst+" and the post-NAT zone "+c.outZone+", as the firewall does.",!c.sec.dflt?false:true);
      case "setup":
        return ck("debug dataplane packet-diag set filter match source "+c.pkt.src+" destination "+c.pkt.dst,"Then debug dataplane packet-diag set filter on and show counter global filter delta yes packet-filter yes: session_allocated and session_installed go up. "+
          filter+" lists session "+c.sessId+" (≈ the ID is illustrative), "+c.inZone+" → "+c.outZone+", state ACTIVE (the session is installed; the state does not wait for the handshake).");
      case "app-id":
        return ck("show session id "+c.sessId,c.appDec.permits?"application: "+c.app+", rule: "+c.appDec.name+". "+sp(c.app)+" returns the same rule.":
          "application: "+c.app+", state DISCARD, end reason policy-deny, rule "+c.appDec.name+" (the action may be reset-both, depending on the application's default deny action ≈); the session stays in DISCARD until it times out. "+sp(c.app)+" returns "+c.appDec.name+".");
      case "nat":
        if (c.sess) return ck("show session id "+c.sess.id,"c2s flow "+c.sess.c2s+", s2c flow "+c.sess.s2c+": the s2c flow already holds the reverse translation, so no NAT rule is looked up.");
        return ck("show session id "+c.sessId,c.translated?"c2s flow source "+c.pkt.src+" dst "+c.pkt.dst+"; s2c flow source "+c.realDst+" dst "+c.mappedSrc+" (port ≈): the translation, held in the session, is applied as the packet leaves.":
          "No translation: the c2s and s2c flows carry the same addresses in both directions.");
      case "egress": return ck("show arp "+c.outEth,c.nextHop+" "+(c.nextHopMac??"<its MAC>")+" on "+c.outEth+": the entry the frame is built from.");
      case "deliver": return ck("show counter interface "+c.outEth,"The transmitted packet counter of "+c.outEth+" goes up as the frame leaves toward "+c.dstLabel+".");
      case "stop":
        if (c.inDown) return ck("show interface "+c.inEth,c.inEth+": link state down.");
        if (c.noSyn) return ck("show counter global filter delta yes packet-filter yes","flow_tcp_non_syn_drop goes up: Packets dropped: non-SYN TCP without session match. The drop happens before any policy.");
        if (c.noHost) return ck("show arp "+c.outEth,"No entry for "+c.realDst+": the ARP request gets no reply and the packet is dropped.");
        return ck("show routing route destination "+c.realDst,"No route to "+c.realDst+": flow_fwd_l3_noroute goes up"+" (legacy routing engine; Advanced Routing (10.2+) uses show advanced-routing route destination "+c.realDst+" / test advanced-routing fib-lookup logical-router default ip "+c.realDst+").");
      default: return null;
    }
  }

  // ---- Packet x-ray: Ethernet, IP, L4; addresses change only where NAT is applied (egress) ----
  function packetsFor(steps,c) {
    const orig="Original packet";
    const l4=(sport,dport,approx)=>c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",sport+" → "+dport]],...(approx?{approx:["ports"]}:{})};
    const eth=(src,dst,srcDesc,dstDesc)=>({id:"eth",name:"Ethernet",group:orig,fields:[["src",src],["dst",dst]],
      ...(srcDesc||dstDesc?{desc:[...(srcDesc?["src"]:[]),...(dstDesc?["dst"]:[])]}:{})});
    const ip=(src,dst)=>({id:"ip",name:"IP",group:orig,fields:[["src",src],["dst",dst]]});
    const p=c.pkt;
    const arrival=[eth(c.arrivalMac.v,c.inIf.mac??c.inEth+" MAC",c.arrivalMac.desc,!c.inIf.mac),ip(p.src,p.dst),l4(p.sport,p.dport,Boolean(c.sess?.pat))];
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:{eth:["dst"]}}),
      session:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      route:()=>({read:{ip:["dst"]}}),
      "nat-lookup":()=>({read:{ip:["src","dst"]}}),
      policy:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      "app-id":()=>({read:{l4:["ports","type"]}}),
      nat:()=>{
        const n=c.rewrite;
        if (!n) return {read:{ip:["src","dst"]}};
        return {stack:stack.map((l)=>l.id==="ip"?ip(n.src,n.dst):l.id==="l4"?l4(n.sport,n.dport,n.approx):l),read:{ip:["src","dst"]}};
      },
      egress:()=>({stack:stack.map((l)=>l.id==="eth"?eth(c.outIf.mac??c.outEth+" MAC",c.nextHopMac??c.nextHop+" MAC",!c.outIf.mac,!c.nextHopMac):l)}),
    })[s.id]?.());
  }

  // PAN-OS prints MACs in colon form (show arp all): prose, facts, commands and the x-ray.
  function trace(cfg,index,flow) { return Core.net.colonRun(walk(cfg,index,flow)); }
  function walk(cfg,index,flow) {
    if (!index.zoneOf) index=validate(cfg);
    const P=cfg.panos, fw=P.name, protocol=flow.protocol??"TCP", down=flow.unavailableSpine;
    const dstPort=protocol==="ICMP"?0:flow.dstPort??443, srcPort=protocol==="ICMP"?0:flow.srcPort??51000;
    const ifOf=(id)=>cfg.interfaces.find((i)=>i.id===id), eth=(id)=>P.interfaces[id], zoneOf=(id)=>index.zoneOf.get(id);
    // The security rules, with a mistake the options ask for applied to its rule.
    const rules=P.security.map((r)=>{
      let out=r;
      for (const key of ["postNatIp","preNatZone"]) { const m=flow[key]&&P.mistakes?.[key]; if (m&&m.rule===r.id) out={...out,...(m.destination?{destination:m.destination}:{}),...(m.to?{to:m.to}:{})}; }
      return out;
    });
    const hostAt=(id)=>{
      if (id!=="ext") return index.hosts.get(id);
      const ip=flow.externalIp, rt=Base.routeLookup(cfg,ip);
      if (!rt) throw new Error("No route on "+fw+" covers "+ip+".");
      return {id:"ext",name:"Host "+ip,ip,interface:rt.iface};
    };
    const src=hostAt(flow.source), dstHost=hostAt(flow.destination);
    const inIf=ifOf(src.interface), inZone=zoneOf(inIf.id), inEth=eth(inIf.id);
    const remote=(h)=>!covers(index.subnets.get(h.interface),h.ip);
    const hp=(ip,port)=>protocol==="ICMP"?ip:ip+":"+port;
    const tuple=(s,sp,d,dp)=>protocol==="ICMP"?s+" → "+d+" (echo request)":s+":"+sp+" → "+d+":"+dp;
    const replying=Boolean(flow.reply||flow.asymmetric);

    // A reply looks for the session its forward direction created.
    let sess=null;
    if (replying&&!flow.asymmetric) {
      const fwd=trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false,asymmetric:false});
      if (fwd.outcome==="deliver") sess=fwd.session;
    }
    // The address a client in this zone uses: the original destination of a destination NAT rule that publishes the host.
    const publicOf=(zone,ip)=>{
      const r=P.nat.find((n)=>n.destinationTranslation&&inZones(n.from,zone)&&covers(index.addresses.get(n.destinationTranslation),ip)&&n.destination.length===1&&n.destination[0]!=="any");
      return r?addrOf(P.addresses.find((a)=>a.id===r.destination[0]).value):ip;
    };
    const pkt=sess?{src:src.ip,sport:srcPort,dst:sess.mappedSrc,dport:sess.mappedSport}:{src:src.ip,sport:srcPort,dst:publicOf(inZone,dstHost.ip),dport:dstPort};
    if (sess&&sess.outIf!==inIf.id) sess=null;
    const noSyn=replying&&!sess&&protocol==="TCP";
    const app=flow.app??appOfPort(protocol,pkt.dport);
    const inDown=inIf.id===down;

    // ---- Decisions (new session) ----
    const live=!sess&&!noSyn&&!inDown;
    const route0=live?Base.routeLookup(cfg,pkt.dst,down):null;
    const outDown=live&&!route0&&Base.routeLookup(cfg,pkt.dst)?Base.routeLookup(cfg,pkt.dst).iface:null;
    const preZone=route0?zoneOf(route0.iface):null;
    const natRule=route0?natLookup(P,index,inZone,preZone,pkt.src,pkt.dst):null;
    const dnat=natRule?.rule.destinationTranslation, snat=natRule?.rule.sourceTranslation;
    const realDst=sess?sess.realSrc:dnat?addrOf(P.addresses.find((a)=>a.id===dnat).value):pkt.dst;
    const route=sess?Base.routeLookup(cfg,realDst,down):route0&&dnat?Base.routeLookup(cfg,realDst,down):route0;
    const outIf=sess?ifOf(sess.inIf):route?ifOf(route.iface):null;
    const outZone=outIf?zoneOf(outIf.id):null, outEth=outIf?eth(outIf.id):null;
    const sec=live&&route?secLookup(rules,index,inZone,outZone,pkt.src,pkt.dst,protocol,pkt.dport,null):null;
    const appDec=sec?.permits?(sec.dflt?sec:secLookup(rules,index,inZone,outZone,pkt.src,pkt.dst,protocol,pkt.dport,app)):null;
    const mappedSrc=snat?addrOf(ifOf(snat.interface).ip):pkt.src, mappedSport=snat?1024+((pkt.sport*7+ipNumber(pkt.src))%64000):pkt.sport;
    const nextHop=route?(route.nextHop??realDst):null;
    const onLink=outIf&&covers(index.subnets.get(outIf.id),realDst);
    const reached=outIf&&(onLink?cfg.hosts.find((h)=>h.ip===realDst&&h.interface===outIf.id)??(dstHost.ip===realDst&&dstHost.interface===outIf.id?dstHost:null):
      cfg.hosts.find((h)=>h.ip===realDst)??(dstHost.ip===realDst?dstHost:{name:"Host "+realDst,ip:realDst}));
    const noHost=Boolean(outIf)&&!reached;
    const nextHopMac=onLink?reached?.mac:null;
    const dstLabel=reached?reached.name+(onLink?"":" via "+nextHop):realDst+" (no host)";
    // An illustrative session ID, stable for a flow.
    const sessId=sess?sess.id:String(1000+[pkt.src,pkt.dst].reduce((a,ip)=>a+(ipNumber(ip)%9973),pkt.sport+pkt.dport)%60000);

    // ---- Nodes: the firewall in the middle, interfaces on an arc in zone order ----
    const zoneRank=(id)=>P.zones.findIndex((z)=>z.interfaces.includes(id));
    const order=[...cfg.interfaces].sort((a,b)=>zoneRank(a.id)-zoneRank(b.id)||cfg.interfaces.indexOf(a)-cfg.interfaces.indexOf(b));
    const slot=(id)=>{const i=order.findIndex((x)=>x.id===id), t=order.length===1?.5:i/(order.length-1), a=Math.PI*(1-t);return [Math.cos(a)*6.2,0,1.0+Math.sin(a)*3.4];};
    const appIf=outIf??ifOf(dstHost.interface);
    const ws=slot(inIf.id), as=slot(appIf.id), same=inIf.id===appIf.id;
    const ifLabel=(i)=>eth(i.id)+" · "+addrOf(i.ip)+" · zone "+zoneOf(i.id);
    const nodes={
      pa1:{type:"Firewall",label:fw,tag:P.platform??"PAN-OS",pipeline:true,accent:"ember",standby,xyz:[0,0,0]},
      web:{type:"Endpoint",label:src.name+" · "+src.ip,port:ifLabel(inIf),xyz:[ws[0]-(same?1.4:0),0,ws[2]],...(remote(src)?{shape:"cloud"}:{})},
      app:{type:"Endpoint",label:reached?reached.name+" · "+reached.ip:dstHost.name,port:ifLabel(appIf),xyz:[as[0]+(same?1.4:0),0,as[2]],
        ...((reached?!onLink:remote(dstHost))?{shape:"cloud"}:{})},
    };
    const links=[["web","pa1"],["app","pa1"]];

    const steps=[];
    const add=(id,label,title,detail,facts,extra={})=>steps.push({id,label,title,at:"pa1",detail,facts,...extra});
    const arrivalMac=remote(src)?{v:(Base.routeLookup(cfg,src.ip)?.nextHop??"router")+" MAC",desc:true}:src.mac?{v:src.mac,desc:false}:{v:src.name+" MAC",desc:true};
    // The rewrite the nat step applies: forward NAT for a new session, the reverse for a reply in one.
    const rewrite=sess?(sess.mappedSrc!==sess.realSrc||sess.preNatDst!==sess.realDst?{src:sess.preNatDst,sport:pkt.sport,dst:sess.realSrc,dport:sess.realSport,approx:false}:null):
      dnat||snat?{src:mappedSrc,sport:mappedSport,dst:realDst,dport:pkt.dport,approx:Boolean(snat)}:null;
    const finish=(outcome,extra={})=>{
      const turn=steps.findIndex((s)=>s.id==="nat");
      steps.forEach((s,i)=>{s.leg=turn>=0&&i>=turn?2:1;});
      const legs=[{label:"Ingress "+inEth+" · zone "+inZone},...(outIf?[{label:"Egress "+outEth+" · zone "+outZone}]:[])];
      const ctx={P,fw,cfg,inIf,inEth,inZone,outIf,outEth,outZone,preZone,eth,pkt,route0,route,natRule,sec,appDec,app,realDst,mappedSrc,nextHop,nextHopMac,dstLabel,sess,noSyn,noHost,inDown,outDown,
        protocol,sessId,rewrite,translated:Boolean(dnat||snat),arrivalMac};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      const ruleName=appDec?.name??sec?.name;
      const session=outcome==="deliver"&&!sess?{id:sessId,inIf:inIf.id,outIf:outIf.id,realSrc:pkt.src,realSport:pkt.sport,mappedSrc,mappedSport,pat:Boolean(snat),preNatDst:pkt.dst,realDst,realDport:pkt.dport,app,rule:ruleName,
        c2s:hp(pkt.src,pkt.sport)+" → "+hp(pkt.dst,pkt.dport)+" ("+inZone+")",s2c:hp(realDst,pkt.dport)+" → "+hp(mappedSrc,mappedSport)+(snat?" ≈":"")+" ("+outZone+")"}:undefined;
      return {nodes,links,steps,outcome,packet,legs:steps.some((s)=>s.leg===2)?legs:undefined,protocol,dstPort,srcPort,source:src,destination:dstHost,host:dstLabel,
        unavailableSpine:down,local:false,session,dialect:"panos",application:app,...extra};
    };

    add("ingress","Ingress","Arrive on "+inEth+" (zone "+inZone+")",
      src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(remote(src)?" through the router at "+(Base.routeLookup(cfg,src.ip)?.nextHop??"the next hop"):"")+". It enters "+fw+" on "+inEth+
      ", a layer 3 interface in zone "+inZone+". The ingress zone comes from the interface; every NAT and security rule names it in from."+
      (pkt.dst!==dstHost.ip&&!sess?" It is addressed to "+pkt.dst+", the public address of "+dstHost.name+" (its real address is "+dstHost.ip+").":""),
      [["Interface",inEth],["Zone",inZone],["Packet",tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)]]);
    if (inDown) {
      add("stop","Down","Interface "+inEth+" is down","Interface "+inEth+" is down, so the packet never enters "+fw+".",[["Interface",inEth+" · down"]],{drop:true});
      return finish("unreachable",{stopText:inEth+" is down"});
    }
    if (sess) {
      add("session","Session hit","Existing session: fast path",
        "The packet matches session "+sess.id+" (≈), the one "+(index.hosts.get(flow.destination)?.name??"the peer")+"'s first packet set up, in its server-to-client (s2c) direction. "+fw+" forwards it on the fast path: no route decision for a new session, no NAT policy lookup and no security policy lookup. "+
        "That is the stateful part of the firewall: the reply needs no rule from "+inZone+" to "+zoneOf(sess.inIf)+".",
        [["Session",sess.id+" ≈ · "+sess.app+" · rule "+sess.rule],["Lookup","Hit (s2c) → fast path"],["Security policy","Not checked (session)"]],{badge:{text:"✓ session hit",tone:"permit"}});
      const dstRev=sess.mappedSrc!==sess.realSrc, srcRev=sess.preNatDst!==sess.realDst;
      add("nat","NAT","Apply the session's NAT (reverse)",
        dstRev||srcRev?"The session holds its translation, and the reply gets the reverse of it as it leaves"+
          (dstRev?": the destination "+hp(pkt.dst,pkt.dport)+" goes back to the real "+hp(sess.realSrc,sess.realSport):"")+
          (srcRev?(dstRev?", and":":")+" the source "+pkt.src+" becomes the public "+sess.preNatDst+", the address the client connected to":"")+". No NAT rule is looked up.":
          "The session has no translation: the addresses stay as they are.",
        [["Destination",dstRev?hp(pkt.dst,pkt.dport)+" → "+hp(sess.realSrc,sess.realSport):hp(pkt.dst,pkt.dport)+" (unchanged)"],["Source",pkt.src+(srcRev?" → "+sess.preNatDst:" (unchanged)")]],
        dstRev?{badge:{text:"NAT → "+sess.realSrc,tone:"rewrite"}}:srcRev?{badge:{text:"NAT → "+sess.preNatDst,tone:"rewrite"}}:{});
      add("egress","Egress","Out of "+outEth+" to "+nextHop,"The session names the egress interface, "+outEth+" (zone "+outZone+"). "+fw+" uses its ARP entry for "+nextHop+" and rewrites the Ethernet header.",
        [["Interface",outEth+" (zone "+outZone+")"],["Next hop",nextHop+(route?.connected?" (connected)":"")]]);
      add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outEth+" toward "+dstLabel+".",[["Host",dstLabel]]);
      return finish("deliver");
    }
    add("session","Session","Session lookup: "+(noSyn?"miss, and not a SYN":"miss, new session"),
      noSyn?"No session matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+(flow.asymmetric?"The first packets took another path (asymmetric routing), so "+fw+" never saw the SYN and holds no session. ":"No allowed session in the other direction exists. ")+
        "With the default TCP settings (reject non-SYN TCP), a TCP packet that is not a SYN cannot start a session: it is dropped before any route, NAT or security policy lookup. A rule that allows the traffic does not help.":
      "No session matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(replying&&protocol!=="TCP"?" (for "+protocol+" this packet is simply treated as a new one)":"")+
        ". The packet goes to the slow path: forwarding lookup, NAT policy and security policy decide whether a session is set up.",
      [["Lookup","Miss"],["TCP flags",protocol!=="TCP"?"—":noSyn?"ACK (not SYN)":"SYN"],["Path",noSyn?"Drop":"Slow path"]]);
    if (noSyn) {
      add("stop","No SYN","Dropped: TCP non-SYN first packet","The first packet of a TCP session must be a SYN. This one is not, and no session matches, so "+fw+" drops it (counter flow_tcp_non_syn_drop). "+
        "Fix the path so both directions cross the same firewall; disabling the non-SYN check (zone protection or the global TCP setting) is the last resort.",
        [["Counter","flow_tcp_non_syn_drop"],["Policy","Not reached"]],{drop:true,badge:{text:"✕ no session (non-SYN)",tone:"deny"}});
      return finish("deny",{stopText:"Dropped: TCP non-SYN first packet"});
    }
    // Forwarding lookup: the route to the original destination gives the egress zone the NAT policy is matched on.
    if (!route0) {
      add("route","Route","No route to "+pkt.dst,(outDown?"Interface "+eth(outDown)+" is down, so its connected subnet and routes are gone. ":"")+fw+" has no route for "+pkt.dst+" in the virtual router: the packet is dropped before NAT and security policy.",
        [["Destination",pkt.dst],["Route","None"+(outDown?" ("+eth(outDown)+" down)":"")]],{drop:true});
      return finish("unreachable",{stopText:"No route to "+pkt.dst});
    }
    add("route","Route","Forwarding lookup: "+route0.text+" → "+eth(route0.iface)+" (zone "+preZone+")",
      "The virtual router looks up the original destination "+pkt.dst+": "+(route0.connected?route0.text+" is connected on "+eth(route0.iface):route0.text+" via "+route0.nextHop+" on "+eth(route0.iface))+". "+
      "Its zone, "+preZone+", is the destination zone the NAT policy is matched on."+(dnat?" The address is a public one: the security policy will use the zone of the translated address instead.":""),
      [["Route",route0.text+(route0.connected?" · connected":" · via "+route0.nextHop)],["Egress",eth(route0.iface)],["Destination zone (pre-NAT)",preZone]]);
    // NAT policy lookup: matched now, applied at egress.
    const postNat=dnat?(route?eth(route.iface)+" (zone "+outZone+")":"no route"):null;
    add("nat-lookup","NAT policy",natRule?"NAT rule "+natRule.rule.id:"No NAT rule",
      "The NAT policy is checked on the original packet, from "+inZone+" to "+preZone+" (the zone of the route to "+pkt.dst+"), first match wins. "+
      (natRule?"Rule "+natRule.line+", "+natRule.rule.id+", matches: "+natText(P,natRule.rule)+". "+
        (dnat?"Destination NAT: "+pkt.dst+" will become "+realDst+". The rule's destination zone is "+preZone+", the pre-NAT zone, because the zone is taken before translation. "+
          "The firewall then looks up the route to "+realDst+": "+postNat+". That post-NAT zone is the one the security policy uses. ":"")+
        (snat?"Source NAT, dynamic IP and port: the source will become "+mappedSrc+", the address of "+eth(snat.interface)+". ":"")+
        (!dnat&&!snat?"It translates nothing: traffic to "+natRule.rule.destination.join(", ")+" keeps its real source, and the rules below it (such as the source NAT for the Internet) are never reached. ":"")+
        "The translation is only decided here; it is applied when the packet leaves.":"No rule matches: no translation."),
      [["Rule",natRule?natRule.rule.id+" (rule "+natRule.line+")":"None"],["Matched on",inZone+" → "+preZone+", "+pkt.src+" → "+pkt.dst],
        ...(dnat?[["Translated destination",realDst],["Post-NAT zone",outZone??"none"]]:[]),...(snat?[["Translated source",mappedSrc+" (port ≈)"]]:[])],
      dnat||snat?{badge:{text:"NAT decided",tone:"rewrite"}}:{});
    if (!route) {
      add("stop","No route","No route to "+realDst,"The translated address "+realDst+" has no route: the packet is dropped.",[["Destination",realDst]],{drop:true});
      return finish("unreachable",{stopText:"No route to "+realDst});
    }
    // Security policy: pre-NAT addresses, post-NAT zone.
    const m=sec;
    let hint="";
    if (m.dflt&&!m.permits) {
      const named=rules.find((r)=>inZones(r.from,inZone)&&inAddrs(index,r.destination,realDst)&&realDst!==pkt.dst&&!inAddrs(index,r.destination,pkt.dst));
      const wrongZone=rules.find((r)=>inZones(r.from,inZone)&&!inZones(r.to,outZone)&&inZones(r.to,preZone)&&inAddrs(index,r.destination,pkt.dst));
      if (named) hint=" Rule "+named.id+" names "+realDst+", the post-NAT address. The security policy matches the original (pre-NAT) addresses, so it must name "+pkt.dst+" (the public address) with destination zone "+outZone+".";
      else if (wrongZone) hint=" Rule "+wrongZone.id+" names destination zone "+wrongZone.to.join(",")+", the pre-NAT zone. That is right for the NAT rule, but the security policy uses the post-NAT zone: "+outZone+", where "+realDst+" is routed.";
    }
    add("policy","Security",m.dflt?m.name+(m.permits?" (allow)":" (deny)"):"Rule "+m.name+" · "+m.rule.action,
      "The security policy is checked with the pre-NAT addresses ("+pkt.src+" → "+pkt.dst+") and the post-NAT zones ("+inZone+" → "+outZone+")"+(dnat?": the destination address is still the public "+pkt.dst+", but the zone is "+outZone+", where "+realDst+" lives":"")+". Rules are checked top down, first match wins. "+
      "The application is not known yet: a rule matches when its applications could run on "+svcOf(protocol,pkt.dport)+" (service application-default means their default ports). "+
      (m.dflt?(m.permits?"No rule matches, and both zones are "+inZone+": intrazone-default allows it.":"No rule matches: interzone-default denies traffic between zones."+hint+" The packet is dropped."):
        "Rule "+m.line+", "+m.name+", matches: "+ruleText(m.rule)+"."+(m.permits?" The session may be set up; App-ID checks the application next.":" The packet is dropped.")),
      [["Rule",m.dflt?m.name:m.name+" (rule "+m.line+")"],["Zones (post-NAT)",inZone+" → "+outZone],["Addresses (pre-NAT)",pkt.src+" → "+pkt.dst],["Service",svcOf(protocol,pkt.dport)]],
      {badge:{text:(m.permits?"✓ ":"✕ ")+m.name,tone:m.permits?"permit":"deny"},...(m.permits?{}:{drop:true})});
    if (!m.permits) return finish("deny",{stopText:"Denied by "+m.name});
    add("setup","Setup","Set up the session "+sessId+" ≈",
      "Every check passed, so "+fw+" allocates a session with two flows: client to server (c2s, "+hp(pkt.src,pkt.sport)+" → "+hp(pkt.dst,pkt.dport)+") and server to client (s2c, "+hp(realDst,pkt.dport)+" → "+hp(mappedSrc,mappedSport)+"). "+
      "The s2c flow already carries the translated addresses, so the reply will match it. Later packets take the fast path.",
      [["Session",sessId+" ≈"],["c2s",hp(pkt.src,pkt.sport)+" → "+hp(pkt.dst,pkt.dport)],["s2c",hp(realDst,pkt.dport)+" → "+hp(mappedSrc,mappedSport)+(snat?" ≈":"")]]);
    const a=appDec;
    add("app-id","App-ID",a.permits?"Application "+app+": allowed":"Application "+app+": denied",
      "After the handshake, App-ID identifies the application from the payload: "+app+(flow.app&&flow.app!==appOfPort(protocol,pkt.dport)?", although the port suggests "+appOfPort(protocol,pkt.dport):"")+". The security policy is checked again with it. "+
      (m.dflt?"Intrazone-default allows any application.":
        a.permits?"Rule "+a.name+" allows "+app+(m.rule.service==="application-default"?" on its default port "+svcOf(protocol,pkt.dport):"")+": the session continues, and content inspection (the rule's security profiles) follows it.":
        "Rule "+m.name+" allows "+m.rule.application.join(", ")+", not "+app+(m.rule.service==="application-default"?(DEFAULTS[app]?" (and application-default would allow "+app+" only on "+DEFAULTS[app].join(", ")+")":""):"")+". "+
          (a.dflt?"No later rule allows it either, so "+a.name+" denies it":"Rule "+a.name+" matches instead and "+(a.rule.action==="allow"?"allows":"denies")+" it")+": the session ends (policy-deny) and the packet is dropped. The port was right; the application was not."),
      [["Application",app],["Rule",a.dflt?a.name:a.name+" (rule "+a.line+")"],["Result",a.permits?"Allow":"Deny"]],
      {badge:{text:(a.permits?"✓ ":"✕ ")+app,tone:a.permits?"permit":"deny"},...(a.permits?{}:{drop:true})});
    if (!a.permits) return finish("deny",{stopText:"Denied by App-ID: "+app+" ("+a.name+")"});
    add("nat","NAT",dnat&&snat?"Apply NAT":dnat?"Destination NAT "+pkt.dst+" → "+realDst:snat?"Source NAT "+pkt.src+" → "+mappedSrc:"No translation",
      dnat||snat?"The translation decided at the NAT policy lookup is applied now, on egress"+(dnat?": the destination "+pkt.dst+" becomes "+realDst:"")+(snat?(dnat?", and":":")+" the source "+hp(pkt.src,pkt.sport)+" becomes "+hp(mappedSrc,mappedSport)+
        " (dynamic IP and port: PAN-OS picks the translated port, shown ≈)":"")+". Until here every lookup saw the original addresses."+(snat?" DIPP does not preserve the source port (unlike PAT that keeps the real port when it is free).":""):
        "No NAT rule matched"+(natRule?" a translation ("+natRule.rule.id+" is a no-NAT rule)":"")+": the addresses stay real.",
      [["Rule",natRule?natRule.rule.id:"None"],["Source",snat?hp(pkt.src,pkt.sport)+" → "+hp(mappedSrc,mappedSport)+" ≈":pkt.src+" (unchanged)"],["Destination",dnat?pkt.dst+" → "+realDst:pkt.dst+" (unchanged)"]],
      dnat||snat?{badge:{text:"NAT → "+(dnat?realDst:mappedSrc),tone:"rewrite"}}:{});
    if (noHost) {
      add("stop","No host","Unreachable: nothing answers ARP for "+realDst,"The route says "+realDst+" is connected on "+outEth+", but no host has that address: the ARP request gets no reply and the packet is dropped.",
        [["Interface",outEth],["Result","No ARP reply → drop"]],{drop:true});
      return finish("unreachable",{stopText:"No host at "+realDst});
    }
    add("egress","Egress","Out of "+outEth+" to "+nextHop,
      fw+" resolves "+nextHop+(route.connected?" (the destination itself, connected)":" (the route's next hop)")+" with ARP on "+outEth+" and rewrites the Ethernet header: source "+(outIf.mac??"its "+outEth+" MAC")+", destination "+(nextHopMac??nextHop+"'s MAC")+".",
      [["Interface",outEth+" (zone "+outZone+")"],["Next hop",nextHop+(route.connected?" (connected)":"")]]);
    add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outEth+(route.connected?" to "+dstLabel+".":" to "+nextHop+", which routes it on to "+realDst+".")+
      (snat?" The receiver sees the source "+mappedSrc+", never "+pkt.src+".":""),[["Host",dstLabel],["Source seen",hp(mappedSrc,mappedSport)]]);
    return finish("deliver");
  }

  // ---- Use cases ----
  const schema={
    hosts:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    interfaces:[{key:"ip",label:"Address/prefix",type:"text"}],
    routes:[{key:"prefix",label:"Prefix",type:"text"},{key:"nextHop",label:"Next hop",type:"text"}]};
  const typeLabels={hosts:"Host",interfaces:"Interface",routes:"Route"};
  const packs=[
    {id:"dipp",group:"NAT",title:"Trust → Internet (source NAT, DIPP)",
      summary:"PC-1 opens a web session to the Internet. The route picks ethernet1/1, so the destination zone is untrust. NAT rule trust-dipp (dynamic IP and port on the interface) matches, security rule trust-to-internet allows ssl, and the source is translated only as the packet leaves.",
      presets:[
        {id:"dipp",label:"PC-1 → Internet host",flow:{source:"pc1",destination:"inet1"}},
        {id:"untrust-down",label:"ethernet1/1 down: no route",flow:{source:"pc1",destination:"inet1",unavailableSpine:"outside"}}],
      verify:["test nat-policy-match from trust to untrust source {hosts.pc1.ip} destination {hosts.inet1.ip} destination-port 443 protocol 6  (trust-dipp)",
        "test security-policy-match from trust to untrust source {hosts.pc1.ip} destination {hosts.inet1.ip} protocol 6 destination-port 443 application ssl  (trust-to-internet)",
        "show session all filter source {hosts.pc1.ip} destination {hosts.inet1.ip}  (the session, translated source = the ethernet1/1 address)",
        "show running nat-rule-ippool rule trust-dipp  (the DIPP pool and its ports in use; ≈ output varies by release)"]},
    {id:"dnat",group:"NAT",title:"Internet → DMZ web (destination NAT)",
      summary:"An Internet host connects to Web-1's public address 203.0.113.10. The route to it is in untrust, so NAT rule web1-dnat is written from untrust to untrust. The translated 172.16.1.10 is routed to dmz, so security rule inbound-web1 names untrust → dmz and the public destination WEB1-PUBLIC. Port 80 is web-browsing, which the rule does not allow.",
      presets:[
        {id:"dnat",label:"Internet → Web-1 (443)",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"dnat-80",label:"Internet → Web-1 (80): interzone-default",flow:{source:"inet1",destination:"web1",dstPort:80}}],
      verify:["test nat-policy-match from untrust to untrust source {hosts.inet1.ip} destination 203.0.113.10 destination-port 443 protocol 6  (web1-dnat: to is the pre-NAT zone)",
        "test security-policy-match from untrust to dmz source {hosts.inet1.ip} destination 203.0.113.10 protocol 6 destination-port 443 application ssl  (inbound-web1: pre-NAT address, post-NAT zone)",
        "show session all filter source {hosts.inet1.ip}  (c2s to 203.0.113.10, s2c from {hosts.web1.ip})"]},
    {id:"post-nat-ip",group:"Security policy",title:"Rule on the post-NAT address",
      summary:"The most common destination NAT mistake: the security rule names the server's private address 172.16.1.10. The security policy matches the original packet's addresses, so the rule never matches, and interzone-default denies the session. Name the public address, with the post-NAT zone.",
      presets:[
        {id:"pre-nat",label:"Rule names 203.0.113.10: allowed",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"post-nat",label:"Rule names 172.16.1.10: denied",flow:{source:"inet1",destination:"web1",dstPort:443,postNatIp:true}}],
      verify:["test security-policy-match from untrust to dmz source {hosts.inet1.ip} destination 203.0.113.10 protocol 6 destination-port 443  (no match with the post-NAT address in the rule)",
        "show counter global filter delta yes packet-filter yes  (flow_policy_deny, with a packet-diag filter on the client)",
        "show log traffic rule equal interzone-default  (only after overriding interzone-default to log at session end; default rules do not log)"]},
    {id:"pre-nat-zone",group:"Security policy",title:"Destination zone: post-NAT, not untrust",
      summary:"The NAT rule names to untrust (the pre-NAT zone) and that is right. The security rule must not: it uses the zone the translated address is routed to, dmz. A security rule from untrust to untrust for the public address never matches, and interzone-default denies.",
      presets:[
        {id:"dmz",label:"Rule untrust → dmz: allowed",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"untrust",label:"Rule untrust → untrust: denied",flow:{source:"inet1",destination:"web1",dstPort:443,preNatZone:true}}],
      verify:["test security-policy-match from untrust to dmz source {hosts.inet1.ip} destination 203.0.113.10 protocol 6 destination-port 443  (the zones the firewall really uses)",
        "show routing route destination {hosts.web1.ip}  (the post-NAT route: ethernet1/3, zone dmz)"]},
    {id:"vpn",group:"NAT",title:"VPN partner: no-NAT rule above DIPP",
      summary:"Traffic from trust to the VPN partner must keep its real source. NAT rule vpn-no-nat (no translation) sits above trust-dipp, and the first match wins, so the source stays 10.1.1.10. The same host to the Internet still gets DIPP. On a real PA the partner prefix is routed to a tunnel interface; this no-NAT rule is needed because that tunnel interface is in zone untrust (here it is only routed).",
      presets:[
        {id:"vpn",label:"PC-1 → VPN partner: no NAT",flow:{source:"pc1",destination:"vpn1"}},
        {id:"internet",label:"PC-1 → Internet: DIPP",flow:{source:"pc1",destination:"inet1"}}],
      verify:["test nat-policy-match from trust to untrust source {hosts.pc1.ip} destination {hosts.vpn1.ip} destination-port 443 protocol 6  (vpn-no-nat)",
        "show running nat-policy  (vpn-no-nat above trust-dipp)"]},
    {id:"app-id",group:"App-ID",title:"App-ID and application-default",
      summary:"The first packet only proves the port: rule trust-to-internet could allow ssl on 443, so the session starts. App-ID then names the application and the policy is checked again. ssl is allowed; ssh on port 443 is not in the rule (and application-default would allow ssh only on 22), so interzone-default denies it.",
      presets:[
        {id:"ssl",label:"ssl on 443: allowed",flow:{source:"pc1",destination:"inet1"}},
        {id:"ssh",label:"ssh on 443: denied at App-ID",flow:{source:"pc1",destination:"inet1",app:"ssh"}}],
      verify:["test security-policy-match from trust to untrust source {hosts.pc1.ip} destination {hosts.inet1.ip} protocol 6 destination-port 443 application ssh  (interzone-default)",
        "show session all filter application ssh  (the session is in state DISCARD, end reason policy-deny, until it times out)",
        "show counter global filter delta yes packet-filter yes  (App-ID counters; ≈ names vary by release)"]},
    {id:"state",group:"Session",title:"Replies, sessions and asymmetric return",
      summary:"A reply matches the s2c flow of the session its first packet created: fast path, no security policy, and the session's NAT reversed on egress. When the first packet took another path, there is no session: a TCP packet that is not a SYN is dropped.",
      presets:[
        {id:"reply",label:"Web-1 replies (destination NAT reversed)",flow:{source:"web1",destination:"inet1",srcPort:443,dstPort:51000,reply:true}},
        {id:"dipp-reply",label:"Internet replies to PC-1 (DIPP reversed)",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,reply:true}},
        {id:"asymmetric",label:"Asymmetric return: non-SYN, dropped",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,asymmetric:true}}],
      verify:["show session all filter source {hosts.inet1.ip}  (the session and its s2c flow)",
        "show session id <id>  (c2s and s2c flows with the translated addresses)",
        "show counter global filter delta yes packet-filter yes  (flow_tcp_non_syn_drop for the asymmetric return)"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>{
    const f=preset.flow;
    return Boolean(cfg.panos)&&f.source!==f.destination&&Boolean(find(cfg,"hosts",f.source))&&Boolean(find(cfg,"hosts",f.destination))&&
      (!f.postNatIp||Boolean(cfg.panos.mistakes?.postNatIp))&&(!f.preNatZone||Boolean(cfg.panos.mistakes?.preNatZone))&&(f.unavailableSpine===undefined||Boolean(find(cfg,"interfaces",f.unavailableSpine)));
  };
  const unavailableReason=(preset,cfg)=>!cfg.panos?"needs a panos section in the configuration":
    preset.flow.postNatIp&&!cfg.panos.mistakes?.postNatIp?"needs panos.mistakes.postNatIp (the rule to rewrite)":preset.flow.preNatZone&&!cfg.panos.mistakes?.preNatZone?"needs panos.mistakes.preNatZone (the rule to rewrite)":undefined;
  function entitiesFor(pack,cfg) {
    const hosts=new Set(), ifs=new Set();
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) { const h=find(cfg,"hosts",id); if (h) { hosts.add(h.id); ifs.add(h.interface); } }
    return [...[...hosts].map((id)=>({type:"hosts",id})),...[...ifs].map((id)=>({type:"interfaces",id})),...cfg.routes.map(({id})=>({type:"routes",id}))];
  }
  const useCases=Core.useCaseKit({schema,typeLabels,packs,available,unavailableReason,resolveFlow,entitiesFor});

  // ---- What the app shows in PAN-OS mode ----
  const ui={
    viewLabel:"FIREWALL",
    tagline:"Follow a packet through a Palo Alto firewall in the PAN-OS packet flow: session lookup, forwarding lookup, NAT policy, security policy on pre-NAT addresses and post-NAT zones, App-ID, then NAT on egress.",
    summary:(cfg)=>({title:cfg.panos.name+" · "+cfg.panos.zones.length+" zones",
      cards:cfg.interfaces.map((i)=>({title:cfg.panos.interfaces[i.id]+" · zone "+(cfg.panos.zones.find((z)=>z.interfaces.includes(i.id))?.id??"none"),info:i.ip+" · layer 3 · virtual router default"}))}),
    focusTargets:(cfg)=>[["pa1",cfg.panos.name]],
    endpoints:(cfg)=>[...cfg.hosts.map((h)=>[h.id,h.name+" · "+h.ip+" ("+(cfg.panos.zones.find((z)=>z.interfaces.includes(h.interface))?.id??h.interface)+")"]),["ext","Another address (any zone, by route)…"]],
    failable:{label:"Interface down",choices:(cfg)=>cfg.interfaces.map(({id})=>[id,cfg.panos.interfaces[id]])},
    options:[
      {key:"reply",label:"Reply in an existing session",default:false,title:"The packet answers a session the other direction set up: if that direction is allowed, the session lookup hits and the fast path forwards it."},
      {key:"asymmetric",label:"First packet took another path (asymmetric)",default:false,title:"A reply whose SYN never crossed this firewall: no session, so a TCP packet that is not a SYN is dropped."},
      {key:"postNatIp",label:"Security rule on the post-NAT address",default:false,title:"Rewrite the rule in panos.mistakes.postNatIp to name the private (translated) address."},
      {key:"preNatZone",label:"Security rule to the pre-NAT zone",default:false,title:"Rewrite the rule in panos.mistakes.preNatZone to name destination zone untrust."}],
    flowFacts:(run)=>[["Source",run.source.name],["Destination",run.host],["Session",run.steps.find((s)=>s.id==="session")?.badge?"Existing (fast path)":"New (slow path)"],["Application",run.application]],
    choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
    mapperIntro:"Replace the sample values with your own: host and interface addresses and the routes. Zones, address objects, NAT and security rules are in the panos section of the JSON. "+
      "IDs stay the same, so the traces keep working.",
    editorIntro:"Import a Packet Walk firewall JSON file or edit it below. PAN-OS mode reads the shared interfaces, routes and hosts, and the panos section: interfaces (each interface ID → ethernet1/n), zones, address objects, "+
      "NAT rules (from, to, source, destination, sourceTranslation dynamic-ip-and-port on an interface, destinationTranslation an address object; none = no NAT), security rules (from, to, source, destination, application, service, action) "+
      "and mistakes (the rule rewrites two presets apply). The same file works in both vendor modes. Valid configurations are saved in this browser.",
    notes:["The Firewall pack in Palo Alto PAN-OS mode models one firewall with layer 3 interfaces in one virtual router and one virtual system. A packet that matches no session takes the slow path: the forwarding lookup gives the egress interface and zone of the original destination; "+
      "the NAT policy is matched on the original packet (from the ingress zone to that pre-NAT zone, first match wins) and, for destination NAT, the route to the translated address gives the post-NAT zone; the security policy is matched on the original (pre-NAT) addresses and the post-NAT zones, first match wins, then intrazone-default (allow) and interzone-default (deny); neither default rule logs by default. "+
      "The session is set up with its c2s and s2c flows; App-ID identifies the application after the handshake and the security policy is checked again with it (service application-default allows an application only on its default ports); NAT is applied as the packet leaves. "+
      "A packet that matches a session takes the fast path, and a TCP packet that is not a SYN without a session is dropped (flow_tcp_non_syn_drop).",
      "Not modelled: zone protection and DoS profiles, PBF, decryption, security profiles and threat inspection, App-ID shifts beyond one identification, application overrides, multiple virtual routers or virtual systems, U-turn NAT, bidirectional static NAT, DIPP pool exhaustion, IPsec tunnels (the VPN partner is only routed), User-ID, HA, and IPv6. "+
      "Session IDs and translated ports are illustrative (≈); command output varies by release and is marked approximate where unsure."],
    links:[["PAN-OS packet flow sequence (Palo Alto Networks knowledge base)","https://knowledgebase.paloaltonetworks.com/KCSArticleDetail?id=kA10g000000ClVHCA0"],
      ["PAN-OS Administrator's Guide: NAT policy and security policy","https://docs.paloaltonetworks.com/pan-os"],
      ["RFC 3022: Traditional NAT (NAPT/PAT)","https://www.rfc-editor.org/rfc/rfc3022"]],
  };

  return {trace,validate,useCases,ui,natLookup,secLookup,checkFor};
})();

if (typeof module!=="undefined") module.exports=PanosLab;
