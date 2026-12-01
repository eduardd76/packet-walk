"use strict";
// Firewall pack, Fortinet FortiOS dialect: the same network (interfaces, hosts, routes) with ports, address objects,
// VIPs and firewall policies from cfg.fortios, walked in the order diagnose debug flow prints. trace() is a pure function.
//
// New session: ingress (port) → session lookup (miss) → VIP DNAT (before routing and policy) → route lookup on the
// translated destination, with the reverse path check → firewall policy (srcintf/dstintf, srcaddr, dstaddr = the VIP for
// DNAT'd traffic, service; first match in sequence; else implicit deny, policy 0) → session committed → source NAT
// (policy NAT or central SNAT) → egress → deliver. Existing session: ingress → session (hit) → nat (reverse) → egress → deliver.
const FortiosLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Base = typeof FirewallLab!=="undefined" ? FirewallLab : require("./model.js");
  const Config = typeof FirewallConfig!=="undefined" ? FirewallConfig : require("./config.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;
  const standby=["Session","VIP","Route","Policy","Session","NAT"];
  // Predefined services (config firewall service custom) the twin knows.
  const SERVICES={ALL:null,HTTP:["tcp/80"],HTTPS:["tcp/443"],SSH:["tcp/22"],DNS:["udp/53","tcp/53"],PING:["icmp"]};
  const svcOf=(protocol,port)=>protocol==="ICMP"?"icmp":protocol.toLowerCase()+"/"+port;
  const svcName=(protocol,port)=>Object.keys(SERVICES).find((k)=>SERVICES[k]?.includes(svcOf(protocol,port)))??svcOf(protocol,port);
  const addrOf=(cidr)=>cidr.split("/")[0];
  const covers=(p,ip)=>p!==null&&p!==undefined&&ipNumber(ip)!==null&&inPrefix(p,ipNumber(ip));
  const hex=(n)=>n.toString(16).padStart(8,"0");

  // ---- Configuration: the fortios section, checked against the shared interfaces ----
  function validate(cfg) {
    const index=Config.validate(cfg), F=cfg.fortios;
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const name=(v)=>typeof v==="string"&&/^[a-zA-Z][\w.-]{0,62}$/.test(v);
    check(F&&typeof F==="object","FortiOS mode needs a fortios section (interfaces, addresses, vips, policies).");
    check(typeof F.name==="string"&&F.name.trim()&&F.name.length<=35,"fortios.name is the FortiGate's hostname, for example FG-1.");
    check(F.interfaces&&cfg.interfaces.every((i)=>typeof F.interfaces[i.id]==="string"&&/^(port\d+|wan\d|lan\d?|internal\d*|dmz|x\d+|[a-z][\w-]{0,14})$/.test(F.interfaces[i.id])),
      "fortios.interfaces maps every interface ID ("+cfg.interfaces.map(({id})=>id).join(", ")+") to its FortiOS port, for example port1.");
    const ports=new Map(Object.entries(F.interfaces).map(([id,p])=>[p,id]));
    check(ports.size===Object.keys(F.interfaces).length,"fortios.interfaces: each port is used once.");
    const lists={addresses:[0,200],vips:[0,100],policies:[0,200],centralSnat:[0,100]};
    for (const [key,[min,max]] of Object.entries(lists)) {
      const items=F[key]??[];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"fortios."+key+" needs "+min+"–"+max+" entries.");
      const seen=new Set();
      for (const item of items) {
        check(item&&(key==="addresses"||key==="vips"?name(item.id):Number.isInteger(item.id)&&item.id>=1),key==="addresses"||key==="vips"?"Each fortios."+key+" entry needs a name (a letter, then letters, digits, ., - or _).":"Each fortios."+key+" entry needs an ID (a whole number from 1).");
        check(!seen.has(item.id),"Duplicate fortios."+key+" ID: "+item.id+"."); seen.add(item.id);
      }
    }
    const addrs=new Map([["all",parsePrefix("0.0.0.0/0")]]);
    for (const a of F.addresses) {
      check(a.id!=="all","Address all is predefined.");
      const p=parsePrefix(/\//.test(a.value??"")?a.value:(a.value??"")+"/32");
      check(p&&p.network===p.ip,"Address "+a.id+": subnet holds an address or a prefix, for example 172.16.1.10 or 10.1.1.0/24.");
      addrs.set(a.id,p);
    }
    const vips=new Map();
    for (const v of F.vips??[]) {
      check(ipNumber(v.extip)!==null,"VIP "+v.id+": extip is one IPv4 address.");
      check(ipNumber(v.mappedip)!==null,"VIP "+v.id+": mappedip is one IPv4 address (the real server).");
      check(v.extintf==="any"||ports.has(v.extintf),"VIP "+v.id+": extintf is a port in fortios.interfaces (or any).");
      check(!addrs.has(v.id),"VIP "+v.id+" has the name of an address object.");
      vips.set(v.id,v);
    }
    const intfList=(v,where)=>check(Array.isArray(v)&&v.length&&v.every((p)=>p==="any"||ports.has(p)),where+" names interfaces that exist (ports in fortios.interfaces, or any).");
    const addrList=(v,where,vipOk)=>check(Array.isArray(v)&&v.length&&v.every((a)=>addrs.has(a)||vipOk&&vips.has(a)),where+" names address objects that exist (or all)"+(vipOk?" or VIPs.":"."));
    for (const p of F.policies) {
      const w="Policy "+p.id;
      check(p.name===undefined||name(p.name),w+": name is letters, digits, ., - or _.");
      intfList(p.srcintf,w+": srcintf"); intfList(p.dstintf,w+": dstintf");
      addrList(p.srcaddr,w+": srcaddr",false); addrList(p.dstaddr,w+": dstaddr",true);
      check(Array.isArray(p.service)&&p.service.length&&p.service.every((s)=>s in SERVICES),w+": service lists predefined services ("+Object.keys(SERVICES).join(", ")+").");
      check(p.action==="accept"||p.action==="deny",w+": action is accept or deny.");
      check(p.nat===undefined||typeof p.nat==="boolean",w+": nat is true or false.");
      check(p.matchVip===undefined||typeof p.matchVip==="boolean"&&(!p.matchVip||p.action==="deny"),w+": matchVip (set match-vip enable) is only for deny policies.");
    }
    for (const r of F.centralSnat??[]) {
      const w="central-snat-map "+r.id;
      intfList(r.srcintf,w+": srcintf"); intfList(r.dstintf,w+": dstintf"); addrList(r.origAddr,w+": origAddr",false); addrList(r.dstAddr,w+": dstAddr",false);
    }
    check(F.centralNat===undefined||typeof F.centralNat==="boolean","fortios.centralNat is true or false.");
    for (const [key,m] of Object.entries(F.mistakes??{})) {
      check(["realIp","publicIp"].includes(key)&&F.policies.some((p)=>p.id===m.policy),"fortios.mistakes."+key+" names a policy that exists.");
      if (m.dstaddr) addrList(m.dstaddr,"fortios.mistakes."+key+": dstaddr",true);
    }
    return {...index,ports,fortiAddresses:addrs,vips};
  }

  // ---- Policy ----
  const inIntf=(list,port)=>list.includes("any")||list.includes(port);
  const inAddrs=(index,list,ip)=>list.some((a)=>covers(index.fortiAddresses.get(a),ip));
  const svcMatch=(list,protocol,port)=>list.some((s)=>SERVICES[s]===null||SERVICES[s].includes(svcOf(protocol,port)));
  // vip: the VIP that translated the destination (or null). Policy NAT mode: DNAT'd traffic matches a policy only through the
  // VIP in dstaddr (or a deny policy with match-vip enable); central NAT mode: the real address, a VIP in a policy is not allowed.
  function policyLookup(pols,index,inPort,outPort,src,dst,vip,central,protocol,port) {
    const dstOk=(p)=>{
      const real=p.dstaddr.filter((a)=>!index.vips.has(a));
      if (!vip||central) return inAddrs(index,real,dst);
      return p.dstaddr.includes(vip.id)||Boolean(p.matchVip)&&p.action==="deny"&&inAddrs(index,real,dst);
    };
    const i=pols.findIndex((p)=>inIntf(p.srcintf,inPort)&&inIntf(p.dstintf,outPort)&&inAddrs(index,p.srcaddr,src)&&dstOk(p)&&svcMatch(p.service,protocol,port));
    return i<0?{id:0,permits:false,implicit:true}:{id:pols[i].id,policy:pols[i],permits:pols[i].action==="accept"};
  }
  const polName=(m)=>m.implicit?"0 (implicit deny)":m.id+(m.policy.name?" ("+m.policy.name+")":"");
  const polText=(p)=>"edit "+p.id+(p.name?" · set name "+p.name:"")+" · set srcintf "+p.srcintf.join(" ")+" · set dstintf "+p.dstintf.join(" ")+" · set srcaddr "+p.srcaddr.join(" ")+
    " · set dstaddr "+p.dstaddr.join(" ")+" · set service "+p.service.join(" ")+" · set action "+p.action+(p.nat?" · set nat enable":"");

  // ---- One command per step ----
  function checkFor(s,c) {
    const ck=(cmd,why,approx=true)=>({on:c.fw,cmd,why,approx});
    const proto=c.protocol==="ICMP"?"1":c.protocol==="UDP"?"17":"6";
    const flow="diagnose debug flow filter addr "+c.pkt.src+" · diagnose debug flow show function-name enable · diagnose debug enable · diagnose debug flow trace start 10";
    const hp=(ip,port)=>c.protocol==="ICMP"?ip:ip+":"+port;
    const sessFilter="diagnose sys session filter dst "+c.pkt.dst+" · diagnose sys session list";
    switch (s.id) {
      case "ingress":
        if (c.inDown) return ck("get system interface physical "+c.inPort,c.inPort+": status down. Nothing is received, so diagnose debug flow prints nothing.");
        return ck(flow,"func=print_pkt_detail msg=\"vd-root:0 received a packet(proto="+proto+", "+hp(c.pkt.src,c.pkt.sport)+"->"+hp(c.pkt.dst,c.pkt.dport)+") tun_id=0.0.0.0 from "+c.inPort+"."+
          (c.protocol==="TCP"?" flag ["+(c.sess?"S.":c.noSyn?".":"S")+"], seq …, ack …, win …\"":"\"")+": the first line of the trace names the ingress port.");
      case "session":
        if (c.sess) return ck(flow,"func=resolve_ip_tuple_fast msg=\"Find an existing session, id-"+c.sess.id+", reply direction\". "+sessFilterOf(c.sess.realSrc)+" lists it: serial="+c.sess.id+", policy_id="+c.sess.policy+".");
        if (c.noSyn) return ck(flow,"msg=\"no session matched\": a TCP packet that is not a SYN and matches no session is dropped. "+sessFilter.replace(" · "," then ")+" shows total session 0 for this flow.");
        return ck(sessFilter,"No session for this flow yet (total session 0). diagnose debug flow then prints func=init_ip_session_common msg=\"allocate a new session-"+c.sessId+"\": the slow path starts.");
      case "dnat":
        if (c.vip) return ck("show firewall vip "+c.vip.id,"set extip "+c.vip.extip+" · set mappedip \""+c.vip.mappedip+"\" · set extintf \""+c.vip.extintf+"\". In the trace: func=get_new_addr msg=\"find DNAT: IP-"+c.vip.mappedip+", port-"+c.pkt.dport+"\", before the route lookup.");
        return ck("show firewall vip","No VIP has extip "+c.pkt.dst+" on "+c.inPort+" (or extintf any): the trace prints no find DNAT line and the destination stays "+c.pkt.dst+".");
      case "route": {
        const rt=c.route, back=c.rpf;
        const tbl=(ip,r)=>"get router info routing-table details "+ip;
        if (back&&!back.ok) return ck(tbl(c.pkt.src)+" · "+flow,"The route back to "+c.pkt.src+" leaves by "+(back.port??"no port")+", not "+c.inPort+": msg=\"reverse path check fail, drop\". Check with get router info routing-table details "+c.pkt.src+".");
        if (!rt) return ck(tbl(c.realDst),"% Network not in table: no route to "+c.realDst+(c.outDown?" ("+c.outDown+" is down)":"")+". The trace stops after the session allocation (≈ the drop message varies by release).");
        return ck(tbl(c.realDst),"Routing entry for "+rt.text+(rt.connected?", directly connected, "+c.port(rt.iface):", * "+rt.nextHop+", via "+c.port(rt.iface))+". In the trace: func=vf_ip_route_input_common msg=\"find a route: flag=00000000"+
          " gw-"+(rt.nextHop??c.realDst)+" via "+c.port(rt.iface)+"\" (flag ≈). The reverse path check passed: "+c.pkt.src+" is reached through "+c.inPort+".");
      }
      case "policy": {
        const look="diagnose firewall iprope lookup "+c.pkt.src+" "+c.pkt.sport+" "+c.pkt.dst+" "+c.pkt.dport+" "+proto+" "+c.inPort;
        // A VIP flow: the debug flow trace is the main proof (it shows the DNAT and the policy); iprope lookup is secondary.
        if (c.vip) return ck(flow,"func=get_new_addr msg=\"find DNAT: IP-"+c.realDst+", port-"+c.pkt.dport+"\" · func=fw_forward_handler msg=\""+
          (c.sec.permits?"Allowed by Policy-"+c.sec.id+":"+(c.snat&&!c.central?" SNAT":""):"Denied by forward policy check (policy "+c.sec.id+")")+"\"."+
          (c.sec.implicit?" Policy 0 is the implicit deny; it does not log unless you enable it (config log setting · set fwpolicy-implicit-log enable).":" show firewall policy "+c.sec.id+": "+polText(c.sec.policy)+".")+
          " Secondary: "+look+" (≈ output varies by release).");
        if (c.sec.implicit) return ck(look,"Matches no policy (≈ output varies by release). In the trace: func=fw_forward_handler msg=\"Denied by forward policy check (policy 0)\": the implicit deny at the end of the list. "+
          "It does not log unless you enable it (config log setting · set fwpolicy-implicit-log enable).");
        if (!c.sec.permits) return ck("show firewall policy "+c.sec.id,polText(c.sec.policy)+". In the trace: func=fw_forward_handler msg=\"Denied by forward policy check (policy "+c.sec.id+")\".",false);
        return ck("show firewall policy "+c.sec.id,polText(c.sec.policy)+". In the trace: func=fw_forward_handler msg=\"Allowed by Policy-"+c.sec.id+":"+(c.snat&&!c.central?" SNAT":"")+"\". "+look+" (≈) returns the same policy.",false);
      }
      case "setup":
        return ck(sessFilter,"session info: proto="+proto+" … policy_id="+c.sec.id+" … "+c.sessLines.join(" · ")+" · serial="+c.sessId+" (≈ the serial is illustrative). The session was allocated at the start of the slow path and is committed now that the policy accepts it.");
      case "snat":
        if (c.snat) return ck(flow,"func=__ip_session_run_tuple msg=\"SNAT "+c.pkt.src+"->"+c.mappedSrc+":"+c.mappedSport+"\" (port ≈)"+(c.vip?" after msg=\"DNAT "+c.pkt.dst+":"+c.pkt.dport+"->"+c.realDst+":"+c.pkt.dport+"\"":"")+"."+
          (c.central?" show firewall central-snat-map "+c.snat.id+" shows the rule.":""));
        if (c.vip) return ck(flow,"func=__ip_session_run_tuple msg=\"DNAT "+c.pkt.dst+":"+c.pkt.dport+"->"+c.realDst+":"+c.pkt.dport+"\" and no SNAT line: "+(c.central?"no central-snat-map rule matches.":"policy "+c.sec.id+" has nat disable."));
        return ck(flow,"No SNAT line in the trace: "+(c.central?"no central-snat-map rule matches.":"policy "+c.sec.id+" has nat disable."));
      case "nat":
        return ck(sessFilterOf(c.sess.realSrc),c.sess.lines.join(" · ")+": the reply direction of the session holds the reverse translation; no policy and no VIP lookup.");
      case "egress": return ck("get system arp",c.nextHop+" "+(c.nextHopMac??"<its MAC>")+" "+c.outPort+": the entry the frame is built from (diagnose ip arp list shows the same).");
      case "deliver": return ck("diagnose netlink interface list "+c.outPort,"The transmitted packet counter (tx_packets) of "+c.outPort+" goes up as the frame leaves toward "+c.dstLabel+".");
      case "stop":
        if (c.inDown) return ck("get system interface physical "+c.inPort,c.inPort+": status down.");
        if (c.noSyn) return ck(flow,"msg=\"no session matched\". The drop happens before any route or policy lookup. config system settings · set asymroute enable would let it through, at the cost of stateful inspection: fix the path instead; a narrower exception is set tcp-session-without-syn all on the one policy (with config system settings · set tcp-session-without-syn enable).");
        if (c.noHost) return ck("get system arp","No entry for "+c.realDst+" on "+c.outPort+": the ARP request gets no reply and the packet is dropped.");
        return ck("get router info routing-table details "+c.realDst,"% Network not in table.");
      default: return null;
    }
  }
  const sessFilterOf=(ip)=>"diagnose sys session filter src "+ip+" · diagnose sys session list";

  // ---- Packet x-ray: DNAT rewrites the destination before routing (pre), SNAT the source on the way out (post) ----
  function packetsFor(steps,c) {
    const orig="Original packet";
    const l4=(sport,dport,approx)=>c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",sport+" → "+dport]],...(approx?{approx:["ports"]}:{})};
    const eth=(src,dst,srcDesc,dstDesc)=>({id:"eth",name:"Ethernet",group:orig,fields:[["src",src],["dst",dst]],
      ...(srcDesc||dstDesc?{desc:[...(srcDesc?["src"]:[]),...(dstDesc?["dst"]:[])]}:{})});
    const ip=(src,dst)=>({id:"ip",name:"IP",group:orig,fields:[["src",src],["dst",dst]]});
    const p=c.pkt;
    const arrival=[eth(c.arrivalMac.v,c.inIf.mac??c.inPort+" MAC",c.arrivalMac.desc,!c.inIf.mac),ip(p.src,p.dst),l4(p.sport,p.dport,Boolean(c.sess?.pat))];
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:{eth:["dst"]}}),
      session:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      dnat:()=>c.vip?{stack:stack.map((l)=>l.id==="ip"?ip(p.src,c.realDst):l),read:{ip:["dst"]}}:{read:{ip:["dst"]}},
      route:()=>({read:{ip:["src","dst"]}}),
      policy:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      snat:()=>c.snat?{stack:stack.map((l)=>l.id==="ip"?ip(c.mappedSrc,c.realDst):l.id==="l4"?l4(c.mappedSport,p.dport,true):l),read:{ip:["src"]}}:{read:{ip:["src"]}},
      nat:()=>c.rewrite?{stack:stack.map((l)=>l.id==="ip"?ip(c.rewrite.src,c.rewrite.dst):l.id==="l4"?l4(c.rewrite.sport,c.rewrite.dport,false):l),read:{ip:["src","dst"]}}:{read:{ip:["src","dst"]}},
      egress:()=>({stack:stack.map((l)=>l.id==="eth"?eth(c.outIf.mac??c.outPort+" MAC",c.nextHopMac??c.nextHop+" MAC",!c.outIf.mac,!c.nextHopMac):l)}),
    })[s.id]?.());
  }

  // FortiOS prints MACs in colon form (get system arp): prose, facts, commands and the x-ray.
  function trace(cfg,index,flow) { return Core.net.colonRun(walk(cfg,index,flow)); }
  function walk(cfg,index,flow) {
    if (!index.ports) index=validate(cfg);
    const F=cfg.fortios, fw=F.name, protocol=flow.protocol??"TCP", down=flow.unavailableSpine;
    const central=flow.centralNat??Boolean(F.centralNat);
    const dstPort=protocol==="ICMP"?0:flow.dstPort??443, srcPort=protocol==="ICMP"?0:flow.srcPort??51000;
    const ifOf=(id)=>cfg.interfaces.find((i)=>i.id===id), port=(id)=>F.interfaces[id];
    // The policies, with the rewrite the real-IP option asks for.
    const pols=F.policies.map((p)=>{const m=flow.realIp&&F.mistakes?.realIp||flow.publicIp&&F.mistakes?.publicIp;return m&&m.policy===p.id?{...p,dstaddr:m.dstaddr}:p;});
    const hostAt=(id)=>{
      if (id!=="ext") return index.hosts.get(id);
      const ip=flow.externalIp, rt=Base.routeLookup(cfg,ip);
      if (!rt) throw new Error("No route on "+fw+" covers "+ip+".");
      return {id:"ext",name:"Host "+ip,ip,interface:rt.iface};
    };
    const src=hostAt(flow.source), dstHost=hostAt(flow.destination);
    // The rpf option: the first packet arrives on another interface than the one its source is reached through.
    const inIf=flow.rpf?cfg.interfaces.find((i)=>i.id!==src.interface)??ifOf(src.interface):ifOf(src.interface), inPort=port(inIf.id);
    const remote=(h)=>!covers(index.subnets.get(h.interface),h.ip);
    const hp=(ip,p)=>protocol==="ICMP"?ip:ip+":"+p;
    const tuple=(s,sp,d,dp)=>protocol==="ICMP"?s+" → "+d+" (echo request)":s+":"+sp+" → "+d+":"+dp;
    const replying=Boolean(flow.reply||flow.asymmetric);

    // A reply looks for the session its forward direction created.
    let sess=null;
    if (replying&&!flow.asymmetric) {
      const fwd=trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false,asymmetric:false,rpf:false});
      if (fwd.outcome==="deliver") sess=fwd.session;
    }
    // The address a client on this port uses for a host: the extip of a VIP that maps to it.
    const vipFor=(p,ip)=>(F.vips??[]).find((v)=>(v.extintf==="any"||v.extintf===p)&&v.mappedip===ip);
    const pkt=sess?{src:src.ip,sport:srcPort,dst:sess.mappedSrc,dport:sess.mappedSport}:{src:src.ip,sport:srcPort,dst:vipFor(inPort,dstHost.ip)?.extip??dstHost.ip,dport:dstPort};
    if (sess&&sess.outIf!==inIf.id) sess=null;
    const noSyn=replying&&!sess&&protocol==="TCP";
    const inDown=inIf.id===down;

    // ---- Decisions (new session) ----
    const live=!sess&&!noSyn&&!inDown;
    const vip=live?(F.vips??[]).find((v)=>(v.extintf==="any"||v.extintf===inPort)&&v.extip===pkt.dst)??null:null;
    const realDst=sess?sess.realSrc:vip?vip.mappedip:pkt.dst;
    const route=sess?Base.routeLookup(cfg,realDst,down):live?Base.routeLookup(cfg,realDst,down):null;
    const outDown=live&&!route&&Base.routeLookup(cfg,realDst)?port(Base.routeLookup(cfg,realDst).iface):null;
    // Reverse path check (loose, the default): some route back to the source must leave by the ingress port.
    const back=live?Base.routeLookup(cfg,pkt.src,down):null;
    const rpfOk=(()=>{
      if (!live) return true;
      const n=ipNumber(pkt.src);
      if (covers(index.subnets.get(inIf.id),pkt.src)) return true;
      return cfg.routes.some((r)=>r.interface===inIf.id&&r.interface!==down&&covers(parsePrefix(r.prefix),pkt.src))&&n!==null;
    })();
    const rpf=live&&route?{ok:rpfOk,port:back?port(back.iface):null}:null;
    const outIf=sess?ifOf(sess.inIf):route?ifOf(route.iface):null;
    const outPort=outIf?port(outIf.id):null;
    const sec=live&&route&&rpfOk?policyLookup(pols,index,inPort,outPort,pkt.src,realDst,vip,central,protocol,pkt.dport):null;
    const snatRule=sec?.permits?(central?(F.centralSnat??[]).find((r)=>inIntf(r.srcintf,inPort)&&inIntf(r.dstintf,outPort)&&inAddrs(index,r.origAddr,pkt.src)&&inAddrs(index,r.dstAddr,realDst))??null:
      sec.policy.nat?{policy:sec.id}:null):null;
    const mappedSrc=snatRule?addrOf(outIf.ip):pkt.src, mappedSport=snatRule?5117+((pkt.sport*13+ipNumber(pkt.src))%60000):pkt.sport;
    const nextHop=route?(route.nextHop??realDst):null;
    const onLink=outIf&&covers(index.subnets.get(outIf.id),realDst);
    const reached=outIf&&(onLink?cfg.hosts.find((h)=>h.ip===realDst&&h.interface===outIf.id)??(dstHost.ip===realDst&&dstHost.interface===outIf.id?dstHost:null):
      cfg.hosts.find((h)=>h.ip===realDst)??(dstHost.ip===realDst?dstHost:{name:"Host "+realDst,ip:realDst}));
    const noHost=Boolean(outIf)&&!reached;
    const nextHopMac=onLink?reached?.mac:null;
    const dstLabel=reached?reached.name+(onLink?"":" via "+nextHop):realDst+" (no host)";
    const sessId=sess?sess.id:hex(0x2f00+[pkt.src,pkt.dst].reduce((a,ip)=>a+(ipNumber(ip)%9973),pkt.sport+pkt.dport)%60000);
    // The two lines diagnose sys session list prints for the translations (policy NAT or central SNAT, and the VIP).
    const sessLines=[];
    if (vip) sessLines.push("hook=pre dir=org act=dnat "+hp(pkt.src,pkt.sport)+"->"+hp(pkt.dst,pkt.dport)+"("+hp(realDst,pkt.dport)+")",
      "hook=post dir=reply act=snat "+hp(realDst,pkt.dport)+"->"+hp(pkt.src,pkt.sport)+"("+hp(pkt.dst,pkt.dport)+")");
    if (snatRule) sessLines.push("hook=post dir=org act=snat "+hp(pkt.src,pkt.sport)+"->"+hp(realDst,pkt.dport)+"("+hp(mappedSrc,mappedSport)+")",
      "hook=pre dir=reply act=dnat "+hp(realDst,pkt.dport)+"->"+hp(mappedSrc,mappedSport)+"("+hp(pkt.src,pkt.sport)+")");
    if (!sessLines.length) sessLines.push("hook=pre dir=org act=noop "+hp(pkt.src,pkt.sport)+"->"+hp(pkt.dst,pkt.dport)+"(0.0.0.0:0)");

    // ---- Nodes: the FortiGate in the middle, ports on an arc ----
    const order=cfg.interfaces;
    const slot=(id)=>{const i=order.findIndex((x)=>x.id===id), t=order.length===1?.5:i/(order.length-1), a=Math.PI*(1-t);return [Math.cos(a)*6.2,0,1.0+Math.sin(a)*3.4];};
    const appIf=outIf??ifOf(dstHost.interface);
    const ws=slot(inIf.id), as=slot(appIf.id), same=inIf.id===appIf.id;
    const ifLabel=(i)=>port(i.id)+" · "+addrOf(i.ip);
    const nodes={
      fg1:{type:"Firewall",label:fw,tag:F.platform??"FortiOS",pipeline:true,accent:"ember",standby,xyz:[0,0,0]},
      web:{type:"Endpoint",label:src.name+" · "+src.ip,port:ifLabel(inIf),xyz:[ws[0]-(same?1.4:0),0,ws[2]],...(remote(src)?{shape:"cloud"}:{})},
      app:{type:"Endpoint",label:reached?reached.name+" · "+reached.ip:dstHost.name,port:ifLabel(appIf),xyz:[as[0]+(same?1.4:0),0,as[2]],
        ...((reached?!onLink:remote(dstHost))?{shape:"cloud"}:{})},
    };
    const links=[["web","fg1"],["app","fg1"]];

    const steps=[];
    const add=(id,label,title,detail,facts,extra={})=>steps.push({id,label,title,at:"fg1",detail,facts,...extra});
    const arrivalMac=remote(src)||flow.rpf?{v:(Base.routeLookup(cfg,src.ip)?.nextHop??"router")+" MAC",desc:true}:src.mac?{v:src.mac,desc:false}:{v:src.name+" MAC",desc:true};
    const rewrite=sess?(sess.mappedSrc!==sess.realSrc||sess.preNatDst!==sess.realDst?{src:sess.preNatDst,sport:pkt.sport,dst:sess.realSrc,dport:sess.realSport}:null):null;
    const finish=(outcome,extra={})=>{
      const turn=steps.findIndex((s)=>s.id==="snat"||s.id==="nat");
      steps.forEach((s,i)=>{s.leg=turn>=0&&i>=turn?2:1;});
      const legs=[{label:"Ingress "+inPort},...(outIf?[{label:"Egress "+outPort}]:[])];
      const ctx={F,fw,cfg,inIf,inPort,outIf,outPort,port,pkt,route,rpf,vip,sec,snat:snatRule,central,realDst,mappedSrc,mappedSport,nextHop,nextHopMac,dstLabel,sess,noSyn,noHost,inDown,outDown,
        protocol,sessId,sessLines,rewrite,arrivalMac};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      const session=outcome==="deliver"&&!sess?{id:sessId,inIf:inIf.id,outIf:outIf.id,realSrc:pkt.src,realSport:pkt.sport,mappedSrc,mappedSport,pat:Boolean(snatRule),preNatDst:pkt.dst,realDst,policy:sec.id,
        lines:sessLines}:undefined;
      return {nodes,links,steps,outcome,packet,legs:steps.some((s)=>s.leg===2)?legs:undefined,protocol,dstPort,srcPort,source:src,destination:dstHost,host:dstLabel,
        unavailableSpine:down,local:false,session,dialect:"fortios",...extra};
    };

    add("ingress","Ingress","Arrive on "+inPort,
      src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(remote(src)?" through the router at "+(Base.routeLookup(cfg,src.ip)?.nextHop??"the next hop"):"")+". It enters "+fw+" on "+inPort+
      (flow.rpf?", not on "+port(src.interface)+", the port "+src.name+" is normally reached through: the path is asymmetric":"")+". Every policy names its interfaces: "+inPort+" is the srcintf."+
      (pkt.dst!==dstHost.ip&&!sess?" It is addressed to "+pkt.dst+", the external address of a VIP for "+dstHost.name+" (its real address is "+dstHost.ip+").":""),
      [["Interface",inPort],["Packet",tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)]]);
    if (inDown) {
      add("stop","Down","Port "+inPort+" is down","Port "+inPort+" is down, so the packet never enters "+fw+".",[["Interface",inPort+" · down"]],{drop:true});
      return finish("unreachable",{stopText:inPort+" is down"});
    }
    if (sess) {
      add("session","Session hit","Existing session: reply direction",
        "The packet matches session "+sess.id+" (≈) in its reply direction: the session "+(index.hosts.get(flow.destination)?.name??"the peer")+"'s first packet created. "+fw+" forwards it without a VIP lookup, a route decision for a new session or a policy lookup. "+
        "That is the stateful part of the firewall: the reply needs no policy from "+inPort+" to "+port(sess.inIf)+".",
        [["Session",sess.id+" ≈ · policy "+sess.policy],["Lookup","Hit (reply direction)"],["Policy","Not checked (session)"]],{badge:{text:"✓ session hit",tone:"permit"}});
      const dstRev=sess.mappedSrc!==sess.realSrc, srcRev=sess.preNatDst!==sess.realDst;
      add("nat","NAT","Apply the session's NAT (reverse)",
        dstRev||srcRev?"The session holds its translation, and the reply gets the reverse of it"+
          (dstRev?": the destination "+hp(pkt.dst,pkt.dport)+" goes back to the real "+hp(sess.realSrc,sess.realSport)+" (the reverse of the source NAT)":"")+
          (srcRev?(dstRev?", and":":")+" the source "+pkt.src+" becomes the VIP address "+sess.preNatDst+", the address the client connected to":"")+".":
          "The session has no translation: the addresses stay as they are.",
        [["Destination",dstRev?hp(pkt.dst,pkt.dport)+" → "+hp(sess.realSrc,sess.realSport):hp(pkt.dst,pkt.dport)+" (unchanged)"],["Source",pkt.src+(srcRev?" → "+sess.preNatDst:" (unchanged)")]],
        dstRev?{badge:{text:"NAT → "+sess.realSrc,tone:"rewrite"}}:srcRev?{badge:{text:"NAT → "+sess.preNatDst,tone:"rewrite"}}:{});
      add("egress","Egress","Out of "+outPort+" to "+nextHop,"The session names the egress port, "+outPort+". "+fw+" uses its ARP entry for "+nextHop+" and rewrites the Ethernet header.",
        [["Interface",outPort],["Next hop",nextHop+(route?.connected?" (connected)":"")]]);
      add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outPort+" toward "+dstLabel+".",[["Host",dstLabel]]);
      return finish("deliver");
    }
    add("session","Session","Session lookup: "+(noSyn?"miss, and not a SYN":"miss, new session"),
      noSyn?"No session matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+(flow.asymmetric?"The first packets took another path (asymmetric routing), so "+fw+" never saw the SYN and holds no session. ":"No accepted session in the other direction exists. ")+
        "A TCP packet that is not a SYN cannot create a session: it is dropped (\"no session matched\") before any VIP, route or policy lookup. A policy that accepts the traffic does not help.":
      "No session matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(replying&&protocol!=="TCP"?" (for "+protocol+" this packet is simply treated as a new one)":"")+
        ". "+fw+" allocates a new session (the trace prints \"allocate a new session\" first) and takes the slow path: VIP, route and reverse path, then the firewall policy decide whether it is kept.",
      [["Lookup","Miss"],["TCP flags",protocol!=="TCP"?"—":noSyn?"ACK (not SYN)":"SYN"],["Path",noSyn?"Drop":"Slow path"]]);
    if (noSyn) {
      add("stop","No SYN","Dropped: no session matched","The first packet of a TCP session must be a SYN. This one is not, and no session matches, so "+fw+" drops it. "+
        "Fix the path so both directions cross the same FortiGate; set asymroute enable turns off this check for the whole VDOM and is the last resort; a narrower exception is set tcp-session-without-syn all on the one policy (with config system settings · set tcp-session-without-syn enable).",
        [["Trace","no session matched"],["Policy","Not reached"]],{drop:true,badge:{text:"✕ no session",tone:"deny"}});
      return finish("deny",{stopText:"Dropped: no session matched"});
    }
    add("dnat","VIP",vip?"VIP "+vip.id+": "+pkt.dst+" → "+realDst:"No VIP",
      vip?"The packet is addressed to "+pkt.dst+", the extip of VIP "+vip.id+" on "+vip.extintf+". "+fw+" translates the destination now, before the route lookup and before the policy (destination NAT, pre-routing): "+pkt.dst+" becomes "+realDst+". "+
        "Everything after this sees the real server address: the route is looked up for "+realDst+", and the policy must accept the VIP.":
        "No VIP has extip "+pkt.dst+" on "+inPort+": the destination is not translated.",
      [["VIP",vip?vip.id+" ("+vip.extip+" → "+vip.mappedip+")":"None"],["Destination",vip?pkt.dst+" → "+realDst:pkt.dst+" (unchanged)"]],
      vip?{badge:{text:"DNAT → "+realDst,tone:"rewrite"}}:{});
    if (!route) {
      add("route","Route","No route to "+realDst,(outDown?"Port "+outDown+" is down, so its connected subnet and routes are gone. ":"")+fw+" has no route for "+realDst+": the packet is dropped before the policy.",
        [["Destination",realDst],["Route","None"+(outDown?" ("+outDown+" down)":"")]],{drop:true});
      return finish("unreachable",{stopText:"No route to "+realDst});
    }
    const rpfText=pkt.src+" via "+(rpf.ok?inPort+" ✓":(rpf.port??"no port")+", not "+inPort+" ✕");
    add("route","Route",rpf.ok?"Route lookup: "+route.text+" → "+outPort:"Reverse path check fails on "+inPort,
      "The route is looked up for "+(vip?"the translated destination ":"")+realDst+": "+(route.connected?route.text+" is connected on "+outPort:route.text+" via "+route.nextHop+" on "+outPort)+". "+outPort+" is the dstintf the policy is matched on. "+
      (rpf.ok?"The reverse path check passes: a route back to "+pkt.src+" leaves by "+inPort+", the port the packet came in on.":
        "The reverse path check fails: the route back to "+pkt.src+" leaves by "+(rpf.port??"no port")+", not "+inPort+", so the packet looks spoofed or the path is asymmetric. "+
        "The check is loose by default: any route to the source through "+inPort+" (even a default route) would pass. The packet is dropped before the policy. (config system settings · set strict-src-check enable makes it strict: only the best route counts; set src-check disable on the interface turns it off there.)"),
      [["Route",route.text+(route.connected?" · connected":" via "+route.nextHop)],["Egress",outPort],["Reverse path",rpfText]],
      rpf.ok?{}:{drop:true,badge:{text:"✕ reverse path",tone:"deny"}});
    if (!rpf.ok) return finish("deny",{stopText:"Dropped: reverse path check fail"});
    // Firewall policy: first match in sequence, the VIP for DNAT'd traffic.
    const m=sec;
    let hint="";
    if (m.implicit&&vip) {
      const realNamed=pols.find((p)=>inIntf(p.srcintf,inPort)&&inIntf(p.dstintf,outPort)&&p.action==="accept"&&p.dstaddr.some((a)=>!index.vips.has(a)&&a!=="all"&&covers(index.fortiAddresses.get(a),realDst)));
      if (!central&&realNamed) hint=" Policy "+realNamed.id+" names "+realNamed.dstaddr.filter((a)=>!index.vips.has(a)).map((a)=>a+" ("+addrOf(F.addresses.find((x)=>x.id===a)?.value??a)+")").join(", ")+", the real server address. "+
        "The destination was translated by VIP "+vip.id+", and in policy NAT mode traffic a VIP translated does not match a policy on the real address: the policy must name the VIP "+vip.id+". "+
        "set match-vip enable does not fix it: it exists only for deny policies, so that a deny policy with dstaddr all also catches DNAT'd traffic.";
      else if (central) hint=" In central NAT mode a policy cannot name a VIP: FortiOS rejects the VIP in dstaddr, and set central-nat enable is refused while any policy still references one. "+
        "The VIP (central DNAT) applies on its own, and the policy must name the real address "+realDst+"; any other dstaddr leaves the flow to policy 0.";
    }
    add("policy","Policy",m.implicit?"Policy 0: implicit deny":"Policy "+m.id+" · "+m.policy.action,
      "The firewall policy is checked top down in sequence (the list order, not the ID), first match wins: srcintf "+inPort+", dstintf "+outPort+", source "+pkt.src+", destination "+
      (vip?(central?realDst+" (central NAT mode: policies name the real address)":"VIP "+vip.id+" (the packet is now "+realDst+")"):realDst)+", service "+svcName(protocol,pkt.dport)+". "+
      (m.implicit?"No policy matches: the implicit deny, policy 0, drops it."+hint:
        "Policy "+m.id+" matches: "+polText(m.policy)+"."+(m.permits?" The session is kept.":" The packet is dropped.")),
      [["Policy",polName(m)],["Interfaces",inPort+" → "+outPort],["Source",pkt.src],
        ["Destination",vip?(central?(m.policy?.dstaddr.filter((a)=>!index.vips.has(a)).join(",")||realDst)+" ("+realDst+")":(m.implicit?realDst+" (DNAT'd by "+vip.id+")":vip.id+" (DNAT'd to "+realDst+")")):realDst],
        ["Service",svcName(protocol,pkt.dport)]],
      {badge:{text:(m.permits?"✓ policy ":"✕ policy ")+m.id,tone:m.permits?"permit":"deny"},...(m.permits?{}:{drop:true})});
    if (!m.permits) return finish("deny",{stopText:"Denied by forward policy check (policy "+m.id+")"});
    add("setup","Session","Commit session "+sessId+" ≈",
      "Policy "+m.id+" accepts, so the session allocated at the start of the slow path is kept, with its original and reply directions: "+hp(pkt.src,pkt.sport)+" → "+hp(pkt.dst,pkt.dport)+
      (vip||snatRule?", translated to "+hp(mappedSrc,mappedSport)+" → "+hp(realDst,pkt.dport):"")+". The reply will match the reply direction. Later packets match the session.",
      [["Session",sessId+" ≈"],["Policy",polName(m)],["Original",hp(pkt.src,pkt.sport)+" → "+hp(pkt.dst,pkt.dport)],["Reply",hp(realDst,pkt.dport)+" → "+hp(mappedSrc,mappedSport)+(snatRule?" ≈":"")]]);
    const via=central?(snatRule?"central-snat-map "+snatRule.id:"None"):snatRule?"policy "+m.id+" (nat enable)":"None";
    add("snat","SNAT",snatRule?"Source NAT "+pkt.src+" → "+mappedSrc:"No source NAT",
      snatRule?(central?"Central NAT mode: central-snat-map rule "+snatRule.id+" matches ("+snatRule.srcintf.join(",")+" → "+snatRule.dstintf.join(",")+", "+snatRule.origAddr.join(",")+"), no IP pool: ":"Policy "+m.id+" has nat enable without an IP pool: ")+
        "the source "+hp(pkt.src,pkt.sport)+" becomes "+hp(mappedSrc,mappedSport)+", the address of "+outPort+", as the packet leaves (source NAT, post-routing). FortiOS picks the translated port (shown ≈)"+(central?"":"; set fixedport enable on the policy keeps the original source port")+".":
        (central?"Central NAT mode: no central-snat-map rule matches, so the source stays "+pkt.src+".":"Policy "+m.id+" has nat disable: the source stays "+pkt.src+".")+(vip?" The destination was already translated by the VIP.":""),
      [["Rule",via],["Source",snatRule?hp(pkt.src,pkt.sport)+" → "+hp(mappedSrc,mappedSport)+" ≈":pkt.src+" (unchanged)"],["Destination",realDst]],
      snatRule?{badge:{text:"SNAT → "+mappedSrc,tone:"rewrite"}}:{});
    if (noHost) {
      add("stop","No host","Unreachable: nothing answers ARP for "+realDst,"The route says "+realDst+" is connected on "+outPort+", but no host has that address: the ARP request gets no reply and the packet is dropped.",
        [["Interface",outPort],["Result","No ARP reply → drop"]],{drop:true});
      return finish("unreachable",{stopText:"No host at "+realDst});
    }
    add("egress","Egress","Out of "+outPort+" to "+nextHop,
      fw+" resolves "+nextHop+(route.connected?" (the destination itself, connected)":" (the route's gateway)")+" with ARP on "+outPort+" and rewrites the Ethernet header: source "+(outIf.mac??"its "+outPort+" MAC")+", destination "+(nextHopMac??nextHop+"'s MAC")+".",
      [["Interface",outPort],["Next hop",nextHop+(route.connected?" (connected)":"")]]);
    add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outPort+(route.connected?" to "+dstLabel+".":" to "+nextHop+", which routes it on to "+realDst+".")+
      (snatRule?" The receiver sees the source "+mappedSrc+", never "+pkt.src+".":""),[["Host",dstLabel],["Source seen",hp(mappedSrc,mappedSport)]]);
    return finish("deliver");
  }

  // ---- Use cases ----
  const schema={
    hosts:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    interfaces:[{key:"ip",label:"Address/prefix",type:"text"}],
    routes:[{key:"prefix",label:"Prefix",type:"text"},{key:"nextHop",label:"Next hop",type:"text"}]};
  const typeLabels={hosts:"Host",interfaces:"Interface",routes:"Route"};
  const packs=[
    {id:"policy-nat",group:"NAT",title:"Inside → Internet (policy NAT)",
      summary:"PC-1 opens a web session to the Internet. No VIP matches, the route picks port3, and policy 1 (port1 → port3, LAN-NET, HTTP and HTTPS) accepts it. The policy has nat enable without an IP pool, so the source becomes the port3 address as the packet leaves.",
      presets:[
        {id:"snat",label:"PC-1 → Internet host",flow:{source:"pc1",destination:"inet1"}},
        {id:"port3-down",label:"port3 down: no route",flow:{source:"pc1",destination:"inet1",unavailableSpine:"outside"}}],
      verify:["diagnose debug flow filter addr {hosts.inet1.ip} · diagnose debug flow trace start 10  (find a route … via port3 · Allowed by Policy-1: SNAT · SNAT {hosts.pc1.ip}->203.0.113.1:<port>)",
        "diagnose sys session filter dst {hosts.inet1.ip} · diagnose sys session list  (policy_id=1 · hook=post dir=org act=snat {hosts.pc1.ip}:51000->{hosts.inet1.ip}:443(203.0.113.1:<port>))",
        "show firewall policy 1  (set nat enable, no ippool: the outgoing interface address)",
        "get router info routing-table details {hosts.inet1.ip}  (the default route via {routes.default.nextHop}, port3)"]},
    {id:"vip",group:"NAT",title:"Internet → DMZ web (VIP)",
      summary:"An Internet host connects to 203.0.113.10, the extip of VIP WEB1-VIP on port3. FortiOS translates the destination to 172.16.1.10 first, then looks up the route (port2), then the policy: policy 2 (port3 → port2) names the VIP. Port 80 matches no policy: the implicit deny, policy 0.",
      presets:[
        {id:"vip",label:"Internet → Web-1 (443)",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"vip-80",label:"Internet → Web-1 (80): policy 0",flow:{source:"inet1",destination:"web1",dstPort:80}}],
      verify:["diagnose debug flow filter addr {hosts.inet1.ip} · diagnose debug flow trace start 10  (find DNAT: IP-{hosts.web1.ip}, port-443 · find a route: … via port2 · Allowed by Policy-2:)",
        "show firewall vip WEB1-VIP  (set extip 203.0.113.10 · set mappedip \"{hosts.web1.ip}\" · set extintf \"port3\")",
        "diagnose sys session filter dst {hosts.web1.ip} · diagnose sys session list  (hook=pre dir=org act=dnat {hosts.inet1.ip}:51000->203.0.113.10:443({hosts.web1.ip}:443))",
        "show firewall policy 2  (set dstaddr \"WEB1-VIP\" · set service \"HTTPS\")"]},
    {id:"real-ip",group:"Policy",title:"Policy on the real server address",
      summary:"The common VIP mistake: policy 2 names the address object of the real server, 172.16.1.10, instead of the VIP. In policy NAT mode, traffic a VIP translated does not match a policy on the real address, so nothing matches and policy 0 drops it. set match-vip enable is for deny policies and does not change that.",
      presets:[
        {id:"vip-named",label:"Policy names WEB1-VIP: accepted",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"real-named",label:"Policy names 172.16.1.10: policy 0",flow:{source:"inet1",destination:"web1",dstPort:443,realIp:true}}],
      verify:["diagnose debug flow filter addr {hosts.inet1.ip} · diagnose debug flow trace start 10  (find DNAT: IP-{hosts.web1.ip}, port-443 · Denied by forward policy check (policy 0))",
        "diagnose firewall iprope lookup {hosts.inet1.ip} 51000 203.0.113.10 443 6 port3  (secondary, ≈: no matching policy with the real address in dstaddr)",
        "show firewall policy 2  (set dstaddr must be \"WEB1-VIP\")"]},
    {id:"implicit",group:"Policy",title:"No policy: implicit deny (policy 0)",
      summary:"Every policy names its srcintf and dstintf. Nothing allows port2 → port1, so Web-1 cannot open a session to PC-1: the packet reaches the end of the list and policy 0, the implicit deny, drops it. The trace says so, and nothing is logged unless implicit deny logging is enabled.",
      presets:[
        {id:"dmz-inside",label:"Web-1 → PC-1 (port2 → port1): policy 0",flow:{source:"web1",destination:"pc1",dstPort:443}},
        {id:"inside-dmz",label:"PC-1 → Web-1 (port1 → port2): policy 0",flow:{source:"pc1",destination:"web1",dstPort:443}}],
      verify:["diagnose debug flow filter addr {hosts.pc1.ip} · diagnose debug flow trace start 10  (Denied by forward policy check (policy 0))",
        "show firewall policy  (no policy from port2 to port1)",
        "config log setting · set fwpolicy-implicit-log enable  (to see policy 0 drops in the traffic log)"]},
    {id:"state",group:"Session",title:"Replies, sessions and asymmetric paths",
      summary:"A reply matches the reply direction of the session its first packet created: no policy, and the session's NAT reversed. When the first packet took another path there is no session, and a TCP packet that is not a SYN is dropped (no session matched). When a first packet arrives on a port the route back to its source does not use, the reverse path check drops it.",
      presets:[
        {id:"reply",label:"Web-1 replies (VIP reversed)",flow:{source:"web1",destination:"inet1",srcPort:443,dstPort:51000,reply:true}},
        {id:"snat-reply",label:"Internet replies to PC-1 (SNAT reversed)",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,reply:true}},
        {id:"asymmetric",label:"Asymmetric return: no session matched",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,asymmetric:true}},
        {id:"rpf",label:"PC-1's SYN arrives on port2: reverse path check fail",flow:{source:"pc1",destination:"inet1",rpf:true}}],
      verify:["diagnose sys session filter src {hosts.web1.ip} · diagnose sys session list  (hook=post dir=reply act=snat {hosts.web1.ip}:443->{hosts.inet1.ip}:51000(203.0.113.10:443))",
        "diagnose debug flow trace start 10  (Find an existing session, id-<serial>, reply direction)",
        "diagnose debug flow trace start 10  (no session matched for the asymmetric return; reverse path check fail, drop for the SYN on port2)",
        "get router info routing-table details {hosts.pc1.ip}  (connected on port1: the only way back to PC-1)"]},
    {id:"central",group:"NAT",title:"Central NAT mode",
      summary:"With central NAT enabled, a policy has no nat setting: source NAT comes from the central SNAT table (rule 1: port1 → port3, LAN-NET, the outgoing interface address), and VIPs apply on their own. The policy for the web server then names its real address, 172.16.1.10: FortiOS rejects a VIP in dstaddr, and a policy on the public address 203.0.113.10 leaves the flow to policy 0.",
      presets:[
        {id:"central-snat",label:"PC-1 → Internet: central SNAT",flow:{source:"pc1",destination:"inet1",centralNat:true}},
        {id:"central-real",label:"Internet → Web-1: policy on the real address",flow:{source:"inet1",destination:"web1",dstPort:443,centralNat:true,realIp:true}},
        {id:"central-public",label:"Internet → Web-1: policy on the public address: policy 0",flow:{source:"inet1",destination:"web1",dstPort:443,centralNat:true,publicIp:true}}],
      verify:["config system settings · set central-nat enable",
        "show firewall central-snat-map  (edit 1 · set srcintf \"port1\" · set dstintf \"port3\" · set orig-addr \"LAN-NET\" · set dst-addr \"all\")",
        "diagnose debug flow trace start 10  (Allowed by Policy-1: · SNAT {hosts.pc1.ip}->203.0.113.1:<port>; ≈ the policy line varies by release)"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>{
    const f=preset.flow;
    return Boolean(cfg.fortios)&&f.source!==f.destination&&Boolean(find(cfg,"hosts",f.source))&&Boolean(find(cfg,"hosts",f.destination))&&
      (!f.realIp||Boolean(cfg.fortios.mistakes?.realIp))&&(!f.publicIp||Boolean(cfg.fortios.mistakes?.publicIp))&&(!f.centralNat||Boolean(cfg.fortios.centralSnat?.length))&&(f.unavailableSpine===undefined||Boolean(find(cfg,"interfaces",f.unavailableSpine)));
  };
  const unavailableReason=(preset,cfg)=>!cfg.fortios?"needs a fortios section in the configuration":
    preset.flow.realIp&&!cfg.fortios.mistakes?.realIp?"needs fortios.mistakes.realIp (the policy to rewrite)":preset.flow.publicIp&&!cfg.fortios.mistakes?.publicIp?"needs fortios.mistakes.publicIp (the policy to rewrite)":preset.flow.centralNat&&!cfg.fortios.centralSnat?.length?"needs fortios.centralSnat (the central SNAT table)":undefined;
  function entitiesFor(pack,cfg) {
    const hosts=new Set(), ifs=new Set();
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) { const h=find(cfg,"hosts",id); if (h) { hosts.add(h.id); ifs.add(h.interface); } }
    return [...[...hosts].map((id)=>({type:"hosts",id})),...[...ifs].map((id)=>({type:"interfaces",id})),...cfg.routes.map(({id})=>({type:"routes",id}))];
  }
  const useCases=Core.useCaseKit({schema,typeLabels,packs,available,unavailableReason,resolveFlow,entitiesFor});

  // ---- What the app shows in FortiOS mode ----
  const ui={
    viewLabel:"FIREWALL",
    tagline:"Follow a packet through a FortiGate in the order diagnose debug flow prints it: session lookup, VIP destination NAT before routing, route and reverse path check, firewall policy (the VIP, not the real address), then source NAT on the way out.",
    summary:(cfg)=>({title:cfg.fortios.name+" · "+cfg.interfaces.length+" ports · "+(cfg.fortios.centralNat?"central NAT":"policy NAT")+" mode",
      cards:cfg.interfaces.map((i)=>({title:cfg.fortios.interfaces[i.id],info:i.ip+" · "+(Core.net.colonMac(i.mac)??"")+" · VDOM root"}))}),
    focusTargets:(cfg)=>[["fg1",cfg.fortios.name]],
    endpoints:(cfg)=>[...cfg.hosts.map((h)=>[h.id,h.name+" · "+h.ip+" ("+cfg.fortios.interfaces[h.interface]+")"]),["ext","Another address (any port, by route)…"]],
    failable:{label:"Port down",choices:(cfg)=>cfg.interfaces.map(({id})=>[id,cfg.fortios.interfaces[id]])},
    options:[
      {key:"reply",label:"Reply in an existing session",default:false,title:"The packet answers a session the other direction created: if that direction was accepted, the session lookup hits and the reply is forwarded without a policy lookup."},
      {key:"asymmetric",label:"First packet took another path (asymmetric)",default:false,title:"A reply whose SYN never crossed this FortiGate: no session, so a TCP packet that is not a SYN is dropped (no session matched)."},
      {key:"rpf",label:"First packet arrives on another port",default:false,title:"The packet enters on a port the route back to its source does not use: the reverse path check drops it."},
      {key:"realIp",label:"Policy on the real server address",default:false,title:"Rewrite the policy in fortios.mistakes.realIp to name the real server address instead of the VIP."},
      {key:"centralNat",label:"Central NAT mode",default:false,title:"Source NAT from the central SNAT table instead of the policy; VIPs apply on their own and policies name real addresses."}],
    flowFacts:(run)=>[["Source",run.source.name],["Destination",run.host],["Session",run.steps.find((s)=>s.id==="session")?.badge?"Existing (reply direction)":"New (slow path)"]],
    choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
    mapperIntro:"Replace the sample values with your own: host and interface addresses and the routes. Ports, address objects, VIPs, policies and the central SNAT table are in the fortios section of the JSON. "+
      "IDs stay the same, so the traces keep working.",
    editorIntro:"Import a Packet Walk firewall JSON file or edit it below. FortiOS mode reads the shared interfaces, routes and hosts, and the fortios section: interfaces (each interface ID → its port), address objects, "+
      "VIPs (extip, mappedip, extintf), policies in sequence order (id, name, srcintf, dstintf, srcaddr, dstaddr, service, action accept or deny, nat), centralNat with centralSnat (srcintf, dstintf, origAddr, dstAddr) "+
      "and mistakes (the policy rewrite a preset applies). The same file works in every vendor mode. Valid configurations are saved in this browser.",
    notes:["The Firewall pack in Fortinet FortiOS mode models one FortiGate in NAT mode, one VDOM (root), with layer 3 ports. A packet that matches no session allocates one and takes the slow path in the order diagnose debug flow prints it: "+
      "a VIP whose extip and extintf match translates the destination first (find DNAT), then the route is looked up on the translated address and the reverse path is checked (loose: some route back to the source must leave by the ingress port), "+
      "then the firewall policy is matched top down in sequence order on srcintf, dstintf, source, destination and service; no match is the implicit deny, policy 0. "+
      "In policy NAT mode, traffic a VIP translated matches a policy whose dstaddr names the VIP, not one that names the real address; set match-vip enable lets a deny policy with dstaddr all catch it too. In central NAT mode, policies name the real address and source NAT comes from the central SNAT table. "+
      "Source NAT (nat enable without an IP pool: the outgoing interface address) is applied as the packet leaves. A packet that matches a session is forwarded in its direction with the session's NAT; a TCP packet that is not a SYN without a session is dropped (no session matched).",
      "Not modelled: IP pools, port forwarding VIPs and VIP groups, the reverse SNAT a static VIP gives the server's own outbound traffic, hairpin VIPs, security profiles, proxy-based inspection, SD-WAN rules, policy routes, zones, multiple VDOMs, IPsec tunnels (the VPN partner is only routed), "+
      "strict reverse path (strict-src-check), asymroute, HA, NP offload and IPv6. An accept policy with dstaddr all also matches VIP-translated traffic in current 7.x releases (≈); the twin's walk uses the VIP object, the usual design. "+
      "Session serials, translated ports, route flags and the iprope lookup output are illustrative (≈); command output varies by release."],
    links:[["FortiOS Administration Guide: Firewall policy, VIPs and central NAT (Fortinet Document Library)","https://docs.fortinet.com/product/fortigate"],
      ["Fortinet Community: debugging the packet flow (diagnose debug flow)","https://community.fortinet.com/"],
      ["RFC 3022: Traditional NAT (NAPT/PAT)","https://www.rfc-editor.org/rfc/rfc3022"]],
  };

  return {trace,validate,useCases,ui,policyLookup,checkFor};
})();

if (typeof module!=="undefined") module.exports=FortiosLab;
