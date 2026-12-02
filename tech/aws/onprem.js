"use strict";
// The generic on-prem edge of the AWS pack (approach C): a core router, a zone-based firewall and a CE router, with IOS XE-style
// commands. The only file that reads cfg.onprem, and it never reads the AWS objects (vpcs, tgws, vgws, subnets, instances): what it
// knows about AWS comes through the seam, as the routes AWS advertises (awsRoutes) and the packet that arrives (arrival).
//   advertise(cfg) → [{prefix, path, asPath}]                      what on-prem advertises to AWS
//   outbound(cfg, index, flow, {awsRoutes}) → {steps, exit?, session?, outcome?, stopText?, deliverText?}   ingress, fw, handoff
//   inbound(cfg, index, flow, {arrival, path, session}) → {steps, outcome, session?}                          edge-in, fw, core, deliver
//   firewall(cfg, zonePair, pkt, session) → {action, rule, why, sessionHit, name}
// A later composite pack may replace this file with a real campus or firewall walk that keeps the same step IDs at the seam.
const AwsOnprem = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Lib = typeof AwsLib!=="undefined" ? AwsLib : require("./lib.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const {x}=Lib;
  const covers=(cidr,ip)=>inPrefix(parsePrefix(cidr),ipNumber(ip));
  const net=(cidr)=>{const p=parsePrefix(cidr);return ipString(p.network)+"/"+p.length;};
  const addr=(cidr)=>cidr.split("/")[0];
  const dev=(cfg,role)=>cfg.onprem.devices.find((d)=>d.role===role);
  const pairName=(zp)=>zp.from+"-"+zp.to;

  const advertise=(cfg)=>cfg.onprem.advertise.map((a)=>({prefix:a.prefix,path:a.path,asPath:[cfg.onprem.asn]}));

  // The core's routing table: connected SVIs, the BGP routes AWS advertises (iBGP from the CE for a VIF, from the firewall for
  // a VPN, with the local preference of onprem.bgp) and static routes (the Internet default, the floating static for a static VPN).
  function rib(cfg,awsRoutes,fl) {
    const O=cfg.onprem, core=dev(cfg,"core"), out=[];
    for (const i of core.interfaces.filter((i)=>i.vlan)) out.push({prefix:net(i.ip),code:"C",ad:0,iface:i.name,exit:"local",vlan:i.vlan});
    for (const a of awsRoutes) {
      const b=O.bgp.find((g)=>a.path.startsWith(g.path+":"));
      if (b) out.push({prefix:a.prefix,code:"B",ad:200,localPref:b.localPref,via:b.via,exit:a.path,asPath:a.asPath,approx:a.approx});
    }
    for (const r of O.routes) {
      const vpn=/^vpn:(.+)$/.exec(r.exit)?.[1];
      if (!vpn||Lib.activeTunnel(cfg,null,vpn,fl)!==null) out.push({prefix:r.prefix,code:"S",ad:r.ad,via:r.via,exit:r.exit,floating:r.ad>1});
    }
    return out;
  }
  const len=(r)=>parsePrefix(r.prefix).length;
  const lookup=(cfg,awsRoutes,dst,fl)=>rib(cfg,awsRoutes,fl).filter((r)=>covers(r.prefix,dst))
    .sort((a,b)=>len(b)-len(a)||a.ad-b.ad||(b.localPref??0)-(a.localPref??0));
  const devName=(cfg,id)=>cfg.onprem.devices.find((d)=>d.id===id)?.name??id;
  const routeText=(cfg,r)=>r.code==="C"?"C "+r.prefix+" is directly connected, "+r.iface:
    r.code==="B"?"B "+r.prefix+" [200/0] via "+devName(cfg,r.via)+" (iBGP, local-pref "+r.localPref+")":
    (r.prefix==="0.0.0.0/0"?"S* ":"S ")+r.prefix+" ["+r.ad+"/0] via "+devName(cfg,r.via)+(r.floating?" (floating static)":"");

  // The firewall's egress for an exit: the interface toward the CE (zone AWS-DX), the tunnel in use (AWS-VPN), the Internet.
  function egress(cfg,exit,fl) {
    const fw=dev(cfg,"firewall"), ce=dev(cfg,"ce"), m=/^(vif|vpn):([^/]+)/.exec(exit);
    if (exit==="internet") return fw.interfaces.find((i)=>i.id===cfg.onprem.firewall.pat.interface);
    if (m?.[1]==="vif") return fw.interfaces.find((i)=>i.peer===ce.id);
    const n=Lib.activeTunnel(cfg,null,m[2],fl);
    return fw.interfaces.find((i)=>i.vpn===m[2]&&i.tunnel===n);
  }

  // Zone-based firewall: a session is bound to the zone pair that created it; a TCP segment that is not a SYN and has no
  // session in this zone pair is dropped; otherwise the zone pair's policy decides (class-default drop).
  function firewall(cfg,zonePair,pkt,session) {
    const name=pairName(zonePair), F=cfg.onprem.firewall;
    if (session) {
      const t=session.tuple, s=session.zonePair;
      const back=s.from===zonePair.to&&s.to===zonePair.from&&t.src===pkt.dst&&t.dst===pkt.src&&t.sport===pkt.dport&&t.dport===pkt.sport;
      const fwd=s.from===zonePair.from&&s.to===zonePair.to&&t.src===pkt.src&&t.dst===pkt.dst&&t.sport===pkt.sport&&t.dport===pkt.dport;
      if (back||fwd) return {action:"inspect",rule:"session "+session.name,why:"The packet matches the session that "+session.name+" created: inspected and passed.",sessionHit:true,name};
    }
    // A policy names prefixes or on-prem hosts (by ID, so a mapped host address keeps its policy).
    const hostIp=(v)=>cfg.onprem.hosts.find((h)=>h.id===v);
    const cidrOf=(v)=>hostIp(v)?hostIp(v).ip+"/32":v, nameOf=(v)=>hostIp(v)?hostIp(v).name+" ("+hostIp(v).ip+")":v;
    const inAny=(list,ip)=>!list||list.some((c)=>covers(cidrOf(c),ip));
    const policy=F.policies.find((p)=>p.from===zonePair.from&&p.to===zonePair.to&&inAny(p.match.src,pkt.src)&&inAny(p.match.dst,pkt.dst)&&
      (p.match.proto??[]).includes(pkt.proto)&&(!p.match.ports||pkt.proto==="icmp"||p.match.ports.includes(pkt.dport)));
    const where=session?" (the session is bound to "+session.name+")":"";
    if (pkt.proto==="tcp"&&pkt.flags!=="SYN"&&policy?.action!=="pass")
      return {action:"drop",rule:"no session",why:"There is no session for this flow in zone pair "+name+where+", and the segment is not a SYN ("+pkt.flags+"): the zone-based firewall drops it.",sessionHit:false,name};
    if (!policy) return {action:"drop",rule:"class-default drop",why:"No class in zone pair "+name+" matches "+pkt.proto+" from "+pkt.src+" to "+pkt.dst+(pkt.proto==="icmp"?"":":"+pkt.dport)+": class-default drops it.",sessionHit:false,name};
    const what=pkt.proto+(policy.match.ports?" "+policy.match.ports.join(","):"")+(policy.match.src?" from "+policy.match.src.map(nameOf).join(", "):"")+(policy.match.dst?" to "+policy.match.dst.map(nameOf).join(", "):"");
    return {action:policy.action,rule:policy.action+" "+what,why:"Zone pair "+name+": the class matching "+what+" says "+policy.action+(policy.action==="inspect"?": a session is created, and its return traffic is allowed in the opposite zone pair only.":"."),sessionHit:false,name};
  }

  const pktOf=(f)=>({src:f.srcIp,dst:f.dstIp,proto:f.protocol.toLowerCase(),sport:f.srcPort,dport:f.dstPort,flags:f.protocol==="TCP"?(f.reply?"SYN-ACK":"SYN"):undefined});
  const what=(f)=>f.protocol==="ICMP"?"ICMP echo "+(f.reply?"reply":"request")+" ("+f.size+" bytes"+(f.df?", DF":"")+")":f.protocol+" "+f.srcPort+" → "+f.dstPort+(f.reply?" (a reply)":"");
  const ck=(on,cmd,why,approx=false)=>({on,cmd,why,approx});

  // ---- On-prem → AWS (or the Internet, or a local subnet) ----
  function outbound(cfg,index,flow,{awsRoutes}) {
    const O=cfg.onprem, fl=Lib.faults(flow.unavailableSpine), core=dev(cfg,"core"), fw=dev(cfg,"firewall"), ce=dev(cfg,"ce");
    const host=O.hosts.find((h)=>h.id===flow.source)??O.hosts.find((h)=>h.ip===flow.srcIp);
    const svi=core.interfaces.find((i)=>i.vlan===host.vlan), up=core.interfaces.find((i)=>i.peer===fw.id), fwIn=fw.interfaces.find((i)=>i.peer===core.id);
    const f=flow, steps=[];
    let stack=[x.eth(host.mac,core.name+" "+svi.name+" MAC",["dst"]),x.ip(f),x.l4(f,1460)];
    const add=(at,id,label,title,detail,facts,check,extra={},change={})=>{ if (change.stack) stack=change.stack; steps.push({id,label,title,at,detail,facts,check,...extra,x:change}); };
    const done=(r)=>({...r,steps:Lib.stacks(steps,r.arrival??null)});
    const arrival=stack;
    const routes=lookup(cfg,awsRoutes,f.dstIp,fl), best=routes[0];
    const others=routes.slice(1).map((r)=>routeText(cfg,r)).join(" · ");
    const dnsFact=f.dns?[["DNS",f.dns.text]]:[];
    const head=f.srcName+" ("+f.srcIp+") sends "+what(f)+" to "+f.dstName+" ("+f.dstIp+")."+(f.dns?" "+f.dns.detail:"")+" "+core.name+" receives it on "+svi.name+" ("+addr(svi.ip)+", the hosts' gateway). ";
    const routeCheck=ck(core.name,"show ip route "+f.dstIp,best?"Routing entry for "+best.prefix+(best.code==="B"?", known via \"bgp "+O.asn+"\", distance 200, local preference "+best.localPref:best.code==="C"?", directly connected, "+best.iface:", static, distance "+best.ad):"% Network not in table");

    if (!best) {
      add(core.id,"ingress","Route",core.name+": route to "+f.dstIp,head+"It has no route for "+f.dstIp+".",[["Interface",svi.name],...dnsFact],routeCheck,{},{read:{ip:["dst"]}});
      add(core.id,"stop","No route","No route to "+f.dstIp,core.name+" drops the packet: nothing in its routing table covers "+f.dstIp+".",[["Destination",f.dstIp]],ck(core.name,"show ip route "+f.dstIp,"% Network not in table"));
      return done({outcome:"unreachable",stopText:"No route on "+core.name,arrival});
    }
    if (best.code==="C") {
      const target=O.hosts.find((h)=>h.ip===f.dstIp);
      const bgp=routes.find((r)=>r.code==="B");
      add(core.id,"ingress","Route",core.name+": "+best.prefix+" is connected",head+"The longest match is "+routeText(cfg,best)+(bgp?"; it beats "+routeText(cfg,bgp)+" on prefix length (and a connected route has AD 0).":".")+" The packet never leaves the data centre.",
        [["Interface",svi.name],["Route",routeText(cfg,best)],...(others?[["Other routes",others]]:[]),...dnsFact],routeCheck,{},{read:{ip:["dst"]}});
      add(core.id,"deliver","Deliver",core.name+": deliver on "+best.iface,core.name+" ARPs for "+f.dstIp+" on "+best.iface+" and delivers the packet"+(target?" to "+target.name:"")+". AWS never sees it: the VPC that uses the same addresses is unreachable from this data centre for "+best.prefix+", whatever BGP advertises.",
        [["Interface",best.iface],["Destination",f.dstIp+(target?" ("+target.name+", "+target.mac+")":"")]],ck(core.name,"show ip arp "+f.dstIp,"an ARP entry for "+f.dstIp+" on "+best.iface+" (Internet "+f.dstIp+", age, hardware address, ARPA)",true),{},
        {stack:[x.eth(core.name+" "+best.iface+" MAC",target?.mac??"the host's MAC",target?["src"]:["src","dst"]),...x.inner(stack)],read:{eth:["dst"]}});
      return done({outcome:"deliver",deliverText:"Delivered on-prem to "+(target?.name??f.dstIp)+" ("+best.iface+")",arrival});
    }
    // Routed toward the firewall. A BGP route learned from the CE has the CE as iBGP next hop, resolved recursively via FW-1
    // (the CE sits behind the firewall); one learned from the firewall (VPN) has FW-1 itself; a static route points at FW-1.
    const ceDown=ce.interfaces.find((i)=>i.peer===fw.id), viaCe=best.code==="B"&&best.via===ce.id;
    const nextHop=viaCe?ce.name+" "+addr(ceDown.ip)+" (iBGP), recursive via "+fw.name+" "+addr(fwIn.ip):fw.name+" "+addr(fwIn.ip)+(best.code==="B"?" (iBGP)":"");
    const bgpPaths=routes.filter((r)=>r.code==="B"&&r.prefix===best.prefix), kind=(r)=>r.exit.startsWith("vif:")?"Direct Connect":"VPN";
    const choice=best.code!=="B"?(best.floating?"The floating static route (AD "+best.ad+") is used only because no BGP route covers "+f.dstIp+".":""):
      bgpPaths.length>1?"Both BGP paths are iBGP (distance 200); the higher local preference wins: "+kind(best)+" (local-pref "+best.localPref+") over "+bgpPaths.filter((r)=>r!==best).map((r)=>kind(r)+" (local-pref "+r.localPref+")").join(", ")+".":
      kind(best)==="VPN"&&fl.dx.size?"Only the VPN path (local-pref "+best.localPref+") is left; the Direct Connect path was withdrawn.":"Only the "+kind(best)+" path (local-pref "+best.localPref+") offers "+best.prefix+".";
    add(core.id,"ingress","Route",core.name+": route to "+f.dstIp,head+"Best route: "+routeText(cfg,best)+"."+(others?" Also in the table: "+others+".":"")+" "+choice+
      (viaCe?" The iBGP next hop is "+ce.name+" "+addr(ceDown.ip)+", resolved recursively via "+fw.name+" "+addr(fwIn.ip)+": the packet goes to "+fw.name+" first.":" Next hop: "+fw.name+" "+addr(fwIn.ip)+"."),
      [["Interface",svi.name],["Route",routeText(cfg,best)],...(others?[["Other routes",others]]:[]),["Next hop",nextHop],...dnsFact],routeCheck,{},
      {stack:[x.eth(core.name+" "+up.name+" MAC",fw.name+" "+fwIn.name+" MAC",["src","dst"]),...x.inner(stack)],read:{ip:["dst"]}});
    const out=egress(cfg,best.exit,fl), zp={from:fwIn.zone,to:out.zone}, pkt=pktOf(f), d=firewall(cfg,zp,pkt,f.session);
    const fwCheck=d.action==="drop"?ck(fw.name,"show platform hardware qfp active feature firewall drop all","≈ a drop counter for "+(d.rule==="no session"?"a TCP segment with no session (not a SYN)":"the zone pair's class-default")+" grows; the exact counter name varies by release",true)
      :ck(fw.name,"show policy-map type inspect zone-pair "+d.name+" sessions","≈ an established session "+f.srcIp+":"+f.srcPort+" → "+f.dstIp+":"+f.dstPort+" in zone pair "+d.name,true);
    const fwFacts=[["Zone pair",d.name],["Policy",d.rule],["Session",d.sessionHit?"hit ("+f.session.name+")":d.action==="drop"?"none":d.action==="inspect"?"created ("+d.name+")":"none (pass)"]];
    if (d.action==="drop") {
      add(fw.id,"fw","Zone pair",fw.name+": "+d.name+" drops it",d.why,fwFacts,fwCheck,{drop:true,badge:{text:"✗ "+d.rule,tone:"deny"}},{read:{l4:pkt.proto==="icmp"?["type"]:["ports"]}});
      return done({outcome:"deny",arrival});
    }
    const session=d.action==="inspect"&&!d.sessionHit?{zonePair:zp,name:d.name,tuple:{src:pkt.src,dst:pkt.dst,proto:pkt.proto,sport:pkt.sport,dport:pkt.dport}}:f.session;

    if (best.exit==="internet") {
      const pub=addr(out.ip), pat=f.protocol==="ICMP"?null:"≈1024";
      add(fw.id,"fw","Zone pair",fw.name+": "+d.name+", PAT to "+pub,d.why+" NAT overload on "+out.name+" (ip nat outside) translates the source to "+pub+" (PAT): the packet leaves for the Internet through "+out.gateway+".",
        [...fwFacts,["Translation",f.srcIp+(pat?":"+f.srcPort:"")+" → "+pub+(pat?":"+pat:"")+" (PAT)"]],fwCheck,{badge:{text:"PAT → "+pub,tone:"rewrite"}},
        {stack:x.mark(x.set(f.protocol==="ICMP"?x.set(stack,"ip","src",pub):x.set(x.set(stack,"ip","src",pub),"l4","ports",pat+" → "+f.dstPort),"eth","src",fw.name+" "+out.name+" MAC").map((l)=>l.id==="eth"?{...l,fields:[["src",fw.name+" "+out.name+" MAC"],["dst","Internet gateway "+out.gateway+" MAC"]],desc:["src","dst"]}:l),"l4","ports"),read:{l4:["ports"]}});
      add(fw.id,"deliver","Internet edge","Left the hybrid scope via the Internet edge, not Direct Connect",f.dstIp+" is a public address, so "+core.name+" used its default route and "+fw.name+" sent the flow to the Internet. It never reaches Direct Connect or the VPN: "+
        (f.dns?.public?"the name resolved to the public answer, and whatever is behind it (a public load balancer) is outside this hybrid walk.":"nothing in the hybrid path covers this address."),
        [["Exit",out.name+" (zone "+out.zone+")"],["Translated source",pub]],ck(fw.name,"show ip nat translations","≈ an entry "+pub+(pat?":"+pat:"")+" ↔ "+f.srcIp+(pat?":"+f.srcPort:"")+" for "+f.dstIp,true));
      return done({outcome:"deliver",deliverText:"Left the hybrid scope via the Internet edge, not Direct Connect",session,arrival});
    }

    const vif=/^vif:(.+)$/.exec(best.exit)?.[1];
    if (vif) {
      const sub=ce.interfaces.find((i)=>i.vif===vif), ceIn=ce.interfaces.find((i)=>i.peer===fw.id);
      add(fw.id,"fw","Zone pair",fw.name+": "+d.name+" "+(d.sessionHit?"session hit":d.action),d.why+" Out of "+out.name+" (zone "+out.zone+") to "+ce.name+" "+addr(ceIn.ip)+".",fwFacts,fwCheck,
        {badge:{text:d.sessionHit?"✓ session hit":"✓ "+d.action+" "+d.name,tone:"permit"}},
        {stack:[x.eth(fw.name+" "+out.name+" MAC",ce.name+" "+ceIn.name+" MAC",["src","dst"]),...x.inner(stack)],read:{l4:pkt.proto==="icmp"?["type"]:["ports"]}});
      const size=x.length(f), ok=size<=sub.mtu||!f.df;
      const bgpWhy="BGP table entry for "+best.prefix+": best path from "+sub.neighbor+" (eBGP), AS path "+best.asPath.join(" ")+(best.approx?" ≈":"")+", next hop "+sub.neighbor+" on "+sub.name;
      if (!ok) {
        add(ce.id,"handoff","VIF "+sub.vlan,ce.name+": "+size+" bytes do not fit "+sub.name,ce.name+" would send it on "+sub.name+" (MTU "+sub.mtu+"); the packet is "+size+" bytes with DF set, so "+ce.name+" drops it and returns ICMP Fragmentation Needed to "+f.srcIp+".",
          [["Interface",sub.name+" · VLAN "+sub.vlan+" · MTU "+sub.mtu],["ICMP","Fragmentation Needed, MTU "+sub.mtu+" to "+f.srcIp]],ck(ce.name,"show interfaces "+sub.name+" | include MTU","MTU "+sub.mtu+" bytes"),
          {drop:true,badge:{text:"✗ DF set, MTU "+sub.mtu,tone:"deny"}},{read:{ip:["length","flags"]}});
        return done({outcome:"unreachable",session,arrival});
      }
      add(ce.id,"handoff","VIF "+sub.vlan,ce.name+": eBGP to AWS on VLAN "+sub.vlan,ce.name+" has "+best.prefix+" from its eBGP neighbour "+sub.neighbor+" (AS path "+best.asPath.join(" ")+(best.approx?" ≈":"")+") and sends the packet on "+sub.name+": an 802.1Q sub-interface, VLAN "+sub.vlan+", MTU "+sub.mtu+", on the Direct Connect cross-connect. "+
        "The frame carries the VLAN tag the virtual interface was created with; nothing else marks it as AWS traffic."+(best.approx?" ≈ The AS path starts with the Direct Connect gateway's ASN; whether the gateway behind it adds its own ASN is not documented.":""),
        [["Route","eBGP "+best.prefix+" via "+sub.neighbor+", AS path "+best.asPath.join(" ")+(best.approx?" ≈":"")],["Interface",sub.name+" · VLAN "+sub.vlan+" · MTU "+sub.mtu],["Local address",sub.ip]],
        ck(ce.name,"show bgp ipv4 unicast "+f.dstIp,bgpWhy),{badge:{text:"→ VIF "+sub.vlan,tone:"permit"}},
        {stack:[x.eth(ce.name+" "+sub.name+" MAC","AWS VIF MAC",["src","dst"]),x.dot1q(sub.vlan),...x.inner(stack)],read:{ip:["dst"]}});
      return done({exit:{path:"vif:"+vif,packet:stack,mtu:sub.mtu},session,arrival});
    }

    // Site-to-Site VPN: the tunnel in use (the first one up), MSS clamping on the SYN, the tunnel's IP MTU, ESP.
    const vpn=/^vpn:(.+)$/.exec(best.exit)[1], t=out, other=fw.interfaces.find((i)=>i.vpn===vpn&&i.tunnel!==t.tunnel);
    const inet=fw.interfaces.find((i)=>i.id===cfg.onprem.firewall.pat.interface), pub=addr(inet.ip);
    add(fw.id,"fw","Zone pair",fw.name+": "+d.name+" "+(d.sessionHit?"session hit":d.action),d.why+" Out of "+t.name+" (zone "+t.zone+"), the route-based tunnel to "+t.peer+".",fwFacts,fwCheck,
      {badge:{text:d.sessionHit?"✓ session hit":"✓ "+d.action+" "+d.name,tone:"permit"}},{stack:x.inner(stack),read:{l4:pkt.proto==="icmp"?["type"]:["ports"]}});
    const size=x.length(f), tFacts=[["Tunnel",t.name+" · "+t.ip+" → peer "+t.peer+(fl.tunnels.has(vpn+"/"+other.tunnel)?" ("+other.name+" is down)":"")],["IP MTU",t.mtu+" (AWS's sample configuration; 1446 is the maximum, R7)"]];
    if (size>t.mtu&&f.df) {
      add(fw.id,"handoff",t.name,fw.name+": "+size+" bytes do not fit "+t.name,t.name+" has ip mtu "+t.mtu+" (AWS's sample configuration; the Site-to-Site VPN maximum is 1446, R7). The packet is "+size+" bytes with DF set: "+fw.name+" cannot fragment it, drops it and sends ICMP Fragmentation Needed (MTU "+t.mtu+") back to "+f.srcIp+". "+
        "That is on-prem behaviour: AWS itself sends no ICMP for a VPN attachment (no PMTUD there, R5, R7).",
        [...tFacts,["ICMP","Fragmentation Needed, MTU "+t.mtu+" to "+f.srcIp]],ck(fw.name,"show interfaces "+t.name+" | include MTU","≈ Tunnel transport MTU, and ip mtu "+t.mtu+" bytes: a "+size+"-byte packet with DF cannot enter "+t.name,true),
        {drop:true,badge:{text:"✗ DF set, MTU "+t.mtu,tone:"deny"}},{read:{ip:["length","flags"]}});
      return done({outcome:"unreachable",session,arrival});
    }
    const mss=f.protocol==="TCP"?Number(x.get(stack,"l4","MSS")):null, clamp=mss!==null&&mss>t.mss;
    let inner=x.inner(stack);
    if (clamp) inner=x.mark(x.set(inner,"l4","MSS",String(t.mss)),"l4","MSS");
    const sealed=x.esp(inner,pub,t.peer,t.transform,Lib.spi(pub,t.peer)), z=Lib.espSize(t.transform,size);
    add(fw.id,"handoff",t.name,fw.name+": encrypt on "+t.name,fw.name+" is the customer gateway ("+pub+"). The route points into "+t.name+", a route-based IPsec tunnel (IKEv2, "+t.transform+") to the AWS endpoint "+t.peer+
      (fl.tunnels.has(vpn+"/"+other.tunnel)?"; "+other.name+" is down, so this is the only tunnel left":"; both tunnels are up and BGP runs over each, "+t.name+" is the one in use")+". "+
      (clamp?"ip tcp adjust-mss "+t.mss+" on the tunnel (AWS's sample configuration pairs it with ip mtu "+t.mtu+"; the maximum MSS is 1406, R7) lowers the SYN's MSS from "+mss+" to "+t.mss+", so neither end sends a segment that would not fit the tunnel. ":"")+
      "ESP in tunnel mode wraps the whole IP packet: "+size+" bytes inside, "+z.outer+" bytes on the wire (20 outer IP + 8 ESP + "+z.iv+" IV + "+z.pad+" pad + 2 + "+z.icv+" ICV), from "+pub+" to "+t.peer+".",
      [...tFacts,...(clamp?[["MSS",mss+" → "+t.mss+" (≈)"]]:[]),["ESP",t.transform+" · "+z.outer+" bytes outer"]],
      ck(fw.name,"show crypto ipsec sa peer "+t.peer,"≈ #pkts encaps grows on the SA to "+t.peer+"; local crypto endpt "+pub+", remote "+t.peer,true),
      {badge:{text:"→ Tunnel "+t.tunnel+(clamp?" · MSS "+mss+" → "+t.mss:""),tone:clamp?"rewrite":"permit"}},{stack:sealed,read:{ip:["length"]}});
    return done({exit:{path:"vpn:"+vpn+"/tunnel"+t.tunnel,packet:stack,mtu:t.mtu,...(clamp?{mss:t.mss}:{})},session,arrival});
  }

  // ---- AWS → on-prem: from the CE (Direct Connect) or the tunnel (VPN) to the host ----
  function inbound(cfg,index,flow,{arrival,path,session}) {
    const O=cfg.onprem, core=dev(cfg,"core"), fw=dev(cfg,"firewall"), ce=dev(cfg,"ce"), f=flow, steps=[];
    let stack=arrival;
    const add=(at,id,label,title,detail,facts,check,extra={},change={})=>{ if (change.stack) stack=change.stack; steps.push({id,label,title,at,detail,facts,check,...extra,x:change}); };
    const done=(r)=>({...r,steps:Lib.stacks(steps,arrival)});
    const host=O.hosts.find((h)=>h.ip===f.dstIp), fwIn=fw.interfaces.find((i)=>i.peer===core.id), up=core.interfaces.find((i)=>i.peer===fw.id);
    const [kind,rest]=path.split(":");
    let zoneIn;
    if (kind==="vif") {
      const sub=ce.interfaces.find((i)=>i.vif===rest), ceIn=ce.interfaces.find((i)=>i.peer===fw.id), fwDx=fw.interfaces.find((i)=>i.peer===ce.id);
      zoneIn=fwDx.zone;
      add(ce.id,"edge-in",sub.name,ce.name+": receive on "+sub.name,ce.name+" receives the frame on "+sub.name+" (VLAN "+sub.vlan+") from "+sub.neighbor+", removes the 802.1Q tag and routes "+f.dstIp+" toward "+fw.name+" "+addr(fwDx.ip)+" ("+O.cidr+" is behind the firewall).",
        [["Interface",sub.name+" · VLAN "+sub.vlan],["Route",O.cidr+" via "+fw.name+" "+addr(fwDx.ip)]],ck(ce.name,"show ip route "+f.dstIp,"Routing entry for "+O.cidr+": via "+addr(fwDx.ip)+", "+ceIn.name),{},
        {stack:[x.eth(ce.name+" "+ceIn.name+" MAC",fw.name+" "+fwDx.name+" MAC",["src","dst"]),...x.inner(stack)],read:{dot1q:["VLAN"]}});
    } else {
      const [vpn,tn]=rest.split("/"), t=fw.interfaces.find((i)=>i.vpn===vpn&&"tunnel"+i.tunnel===tn), inet=fw.interfaces.find((i)=>i.id===O.firewall.pat.interface);
      zoneIn=t.zone;
      let inner=x.inner(stack);
      const mss=f.protocol==="TCP"?Number(x.get(inner,"l4","MSS")):null, clamp=mss!==null&&mss>t.mss;
      if (clamp) inner=x.mark(x.set(inner,"l4","MSS",String(t.mss)),"l4","MSS");
      add(fw.id,"edge-in",t.name,fw.name+": decrypt on "+t.name,fw.name+" receives ESP from "+t.peer+" on "+inet.name+" ("+addr(inet.ip)+"), finds the SA by its SPI, decrypts it and hands the inner packet to "+t.name+" (zone "+t.zone+")."+
        (clamp?" ip tcp adjust-mss "+t.mss+" lowers the MSS from "+mss+" to "+t.mss+" (≈).":""),
        [["Tunnel",t.name+" · peer "+t.peer],["Zone",t.zone],...(clamp?[["MSS",mss+" → "+t.mss+" (≈)"]]:[])],
        ck(fw.name,"show crypto ipsec sa peer "+t.peer,"≈ #pkts decaps grows on the SA from "+t.peer,true),{},{stack:inner,read:{esp:["SPI"]}});
    }
    const zp={from:zoneIn,to:fwIn.zone}, pkt=pktOf(f), d=firewall(cfg,zp,pkt,session);
    const facts=[["Zone pair",d.name],["Policy",d.rule],["Session",d.sessionHit?"hit ("+session.name+")":d.action==="drop"?(session?"none in "+d.name+" (the session is "+session.name+")":"none"):d.action==="inspect"?"created ("+d.name+")":"none (pass)"]];
    if (d.action==="drop") {
      add(fw.id,"fw","Zone pair",fw.name+": "+d.name+" drops it",d.why+(session&&!d.sessionHit?" The request left through "+session.name+"; the reply came back in another zone, and a session is bound to the zone pair that created it: an asymmetric return.":""),facts,
        ck(fw.name,"show platform hardware qfp active feature firewall drop all","≈ a drop counter for "+(d.rule==="no session"?"a TCP segment with no session (not a SYN)":"class-default")+" grows; the exact counter name varies by release",true),
        {drop:true,badge:{text:d.rule==="no session"?"✗ no session (not a SYN)":"✗ "+d.rule,tone:"deny"}},{read:{l4:pkt.proto==="icmp"?["type"]:["ports","flags"]}});
      return done({outcome:"deny"});
    }
    add(fw.id,"fw","Zone pair",fw.name+": "+d.name+" "+(d.sessionHit?"session hit":d.action),d.why+" Out of "+fwIn.name+" (zone "+fwIn.zone+") to "+core.name+".",facts,
      ck(fw.name,"show policy-map type inspect zone-pair "+(d.sessionHit?session.name:d.name)+" sessions","≈ the session "+(d.sessionHit?session.tuple.src+":"+session.tuple.sport+" → "+session.tuple.dst+":"+session.tuple.dport:f.srcIp+":"+f.srcPort+" → "+f.dstIp+":"+f.dstPort)+", state established",true),
      {badge:{text:d.sessionHit?"✓ session hit":"✓ "+d.action+" "+d.name,tone:"permit"}},
      {stack:[x.eth(fw.name+" "+fwIn.name+" MAC",core.name+" "+up.name+" MAC",["src","dst"]),...x.inner(stack)],read:{l4:pkt.proto==="icmp"?["type"]:["ports"]}});
    const newSession=d.action==="inspect"&&!d.sessionHit?{zonePair:zp,name:d.name,tuple:{src:pkt.src,dst:pkt.dst,proto:pkt.proto,sport:pkt.sport,dport:pkt.dport}}:session;
    const svi=host&&core.interfaces.find((i)=>i.vlan===host.vlan);
    if (!svi) {
      add(core.id,"stop","No host",core.name+": no host at "+f.dstIp,core.name+" has no connected subnet with a host at "+f.dstIp+".",[["Destination",f.dstIp]],ck(core.name,"show ip route "+f.dstIp,"% Subnet not in table"));
      return done({outcome:"unreachable",session:newSession});
    }
    add(core.id,"core","Route",core.name+": "+f.dstIp+" is on "+svi.name,core.name+" routes "+f.dstIp+" to its connected "+svi.name+" ("+net(svi.ip)+") and resolves "+host.name+"'s MAC by ARP.",
      [["Route","C "+net(svi.ip)+" is directly connected, "+svi.name]],ck(core.name,"show ip route "+f.dstIp,"Routing entry for "+net(svi.ip)+": directly connected, via "+svi.name),{},
      {stack:[x.eth(core.name+" "+svi.name+" MAC",host.mac,["src"]),...x.inner(stack)],read:{ip:["dst"]}});
    add(core.id,"deliver","Deliver",core.name+": deliver to "+host.name,core.name+" sends the frame on VLAN "+host.vlan+" to "+host.name+" ("+host.mac+").",[["Host",host.name+" · "+host.ip+" · "+host.mac],["VLAN",String(host.vlan)]],
      ck(core.name,"show ip arp "+f.dstIp,"an ARP entry for "+f.dstIp+" on "+svi.name+" (Internet "+f.dstIp+", age, hardware address, ARPA)",true),{},{read:{eth:["dst"]}});
    return done({outcome:"deliver",session:newSession});
  }

  return {advertise,outbound,inbound,firewall,rib,lookup};
})();

if (typeof module!=="undefined") module.exports=AwsOnprem;
