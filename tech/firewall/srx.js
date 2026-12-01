"use strict";
// Firewall pack, Juniper SRX dialect (Junos 23.x flow mode, unified policies off): the same network (interfaces, hosts,
// routes) with logical interfaces, zones, screens, the global address book, NAT rule-sets and security policies from cfg.srx.
// trace() is a pure function.
//
// First path (no session): ingress → session lookup (miss) → screens of the ingress zone → static NAT → destination NAT
// (skipped when static NAT matched) → route lookup on the translated destination (inet.0) → zone of the egress interface
// (to-zone) → policy (zone-pair, then global, then the default policy; translated destination, original source) → reverse
// static NAT → source NAT (skipped when reverse static matched) → session installed (both wings) → egress → deliver.
// Fast path (session hit): ingress → session → screen → nat (the wing's translation) → egress → deliver.
const SrxLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Base = typeof FirewallLab!=="undefined" ? FirewallLab : require("./model.js");
  const Config = typeof FirewallConfig!=="undefined" ? FirewallConfig : require("./config.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const standby=["Session","Screen","NAT","Route","Zone","Policy","NAT","Session"];
  // Predefined applications the twin knows (junos-defaults), plus any.
  const APPS={any:null,"junos-http":["tcp/80"],"junos-https":["tcp/443"],"junos-ssh":["tcp/22"],"junos-dns-udp":["udp/53"],"junos-icmp-ping":["icmp"]};
  const appOf=(protocol,port)=>protocol==="ICMP"?"icmp":protocol.toLowerCase()+"/"+port;
  const addrOf=(cidr)=>cidr.split("/")[0];
  const prefixOf=(v)=>{const p=parsePrefix(/\//.test(v??"")?v:(v??"")+"/32");return p&&p.network===p.ip?p:null;};
  const covers=(p,ip)=>p!==null&&p!==undefined&&ipNumber(ip)!==null&&inPrefix(p,ipNumber(ip));
  // Keep the host bits: 172.16.1.10 in 172.16.1.10/32 → the same position in 203.0.113.10/32.
  const shift=(ip,from,to)=>ipString(to.network+(ipNumber(ip)-from.network));
  const SCORE={interface:3,zone:2,routingInstance:1};
  // Junos prints MACs in colon form: 5000.0001.0002 → 50:00:00:01:00:02.
  const jmac=(m)=>m&&/^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(m)?m.replace(/\./g,"").match(/../g).join(":").toLowerCase():m;
  const ctxKind=(c)=>Object.keys(c??{}).find((k)=>k in SCORE);
  const ctxText=(c,S)=>c.interface!==undefined?"interface "+S.interfaces[c.interface]:c.zone!==undefined?"zone "+c.zone:"routing-instance "+c.routingInstance;

  // ---- Configuration: the srx section, checked against the shared interfaces ----
  function validate(cfg) {
    const index=Config.validate(cfg), S=cfg.srx;
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const name=(v)=>typeof v==="string"&&/^[a-zA-Z][\w.-]{0,62}$/.test(v);
    const unique=(values,label)=>{const seen=new Set();for(const v of values){check(!seen.has(v),"Duplicate "+label+": "+v+".");seen.add(v);}};
    check(S&&typeof S==="object","SRX mode needs an srx section (interfaces, zones, addresses, nat, policies).");
    check(typeof S.name==="string"&&S.name.trim()&&S.name.length<=63,"srx.name is the SRX host-name, for example SRX-1.");
    const ifIds=new Set(cfg.interfaces.map(({id})=>id));
    check(S.interfaces&&typeof S.interfaces==="object","srx.interfaces maps every interface ID ("+[...ifIds].join(", ")+") to its logical interface, for example ge-0/0/1.0.");
    for (const id of Object.keys(S.interfaces)) check(ifIds.has(id),"srx.interfaces: interface "+id+" does not exist.");
    check(cfg.interfaces.every((i)=>typeof S.interfaces[i.id]==="string"&&/^((ge|xe|et|fe)-\d+\/\d+\/\d+|(reth|ae)\d+|irb)\.\d+$/.test(S.interfaces[i.id])),
      "srx.interfaces maps every interface ID ("+[...ifIds].join(", ")+") to its logical interface, for example ge-0/0/1.0.");
    unique(Object.values(S.interfaces),"srx logical interface");
    // Zones: each interface in exactly one zone.
    check(Array.isArray(S.zones)&&S.zones.length>=1&&S.zones.length<=32,"srx.zones needs 1–32 security zones.");
    const zoneOfIf=new Map(), zones=new Map(), screens=new Map();
    for (const s of S.screens??[]) {
      check(s&&name(s.id),"Each srx.screens entry needs a name (a letter, then letters, digits, ., - or _).");
      check(s.ipSpoofing===undefined||typeof s.ipSpoofing==="boolean","srx.screens "+s.id+": ipSpoofing is true or false.");
      check(!screens.has(s.id),"Duplicate srx.screens name: "+s.id+"."); screens.set(s.id,s);
    }
    for (const z of S.zones) {
      check(z&&name(z.id)&&z.id!=="junos-host","Each srx.zones entry needs a name (junos-host is reserved).");
      check(!zones.has(z.id),"Duplicate srx.zones name: "+z.id+"."); zones.set(z.id,z);
      check(Array.isArray(z.interfaces),"srx.zones "+z.id+": interfaces is a list of interface IDs.");
      for (const i of z.interfaces) {
        check(ifIds.has(i),"srx.zones "+z.id+": interface "+i+" does not exist.");
        check(!zoneOfIf.has(i),"srx.zones: interface "+i+" is in two zones ("+zoneOfIf.get(i)+" and "+z.id+").");
        zoneOfIf.set(i,z.id);
      }
      check(z.screen===undefined||screens.has(z.screen),"srx.zones "+z.id+": screen "+z.screen+" does not exist in srx.screens.");
      const hi=z.hostInbound??{};
      check(["services","protocols"].every((k)=>hi[k]===undefined||Array.isArray(hi[k])&&hi[k].every((v)=>/^[a-z][\w-]{0,31}$/.test(v))),"srx.zones "+z.id+": hostInbound lists system-services and protocols by name.");
    }
    for (const i of ifIds) check(zoneOfIf.has(i),"srx.zones: interface "+i+" is in no zone (an SRX drops traffic on an interface without a zone).");
    // Global address book.
    const addrs=new Map();
    for (const a of S.addresses??[]) {
      check(a&&name(a.id)&&a.id!=="any","Each srx.addresses entry needs a name (any is predefined).");
      check(!addrs.has(a.id),"Duplicate srx.addresses name: "+a.id+".");
      const p=prefixOf(a.value);
      check(p,"srx.addresses "+a.id+": the value is an address or a prefix, for example 172.16.1.10/32 or 10.1.1.0/24.");
      addrs.set(a.id,p);
    }
    const apps=new Map(Object.entries(APPS));
    for (const a of S.applications??[]) {
      check(a&&name(a.id)&&!apps.has(a.id),"srx.applications: each needs a new name (not a predefined one).");
      check(["tcp","udp","icmp"].includes(a.protocol)&&(a.protocol==="icmp"||Number.isInteger(a.port)&&a.port>=1&&a.port<=65535),"srx.applications "+a.id+": protocol tcp, udp or icmp, and a destination port for tcp and udp.");
      apps.set(a.id,[a.protocol==="icmp"?"icmp":a.protocol+"/"+a.port]);
    }
    // NAT.
    const N=S.nat??{};
    const pools=new Map();
    for (const p of N.pools??[]) {
      check(p&&name(p.id)&&!pools.has(p.id),"Each srx.nat.pools entry needs a unique name.");
      check(prefixOf(p.address),"srx.nat.pools "+p.id+": the address is an address or a prefix.");
      pools.set(p.id,{...p,prefix:prefixOf(p.address)});
    }
    const ctxOk=(c,where)=>{
      const k=ctxKind(c);
      check(c&&k&&Object.keys(c).length===1,where+" names one context: interface, zone or routingInstance.");
      if (k==="interface") check(ifIds.has(c.interface),where+": interface "+c.interface+" does not exist.");
      if (k==="zone") check(zones.has(c.zone),where+": zone "+c.zone+" does not exist.");
      if (k==="routingInstance") check(c.routingInstance==="default",where+": only the default routing instance (inet.0) is modelled.");
    };
    for (const kind of ["static","destination","source"]) {
      const sets=N[kind]??[];
      check(Array.isArray(sets)&&sets.length<=32,"srx.nat."+kind+" is a list of up to 32 rule-sets.");
      unique(sets.map((rs)=>rs.id),"srx.nat."+kind+" rule-set");
      if (kind==="source") { const ctxs=new Map(); for (const rs of sets) { const k=JSON.stringify([rs.from,rs.to]); check(!ctxs.has(k),"srx.nat.source rule-sets "+ctxs.get(k)+" and "+rs.id+" have the same from and to context (Junos refuses it at commit)."); ctxs.set(k,rs.id); } }
      unique(sets.flatMap((rs)=>(rs.rules??[]).map((r)=>r.id)),"srx.nat."+kind+" rule name");
      for (const rs of sets) {
        const w="srx.nat."+kind+" rule-set "+rs.id;
        check(name(rs.id),"Each srx.nat."+kind+" rule-set needs a name.");
        ctxOk(rs.from,w+": from");
        if (kind==="source") ctxOk(rs.to,w+": to");
        else check(rs.to===undefined,w+": a "+kind+" rule-set has from only.");
        check(Array.isArray(rs.rules)&&rs.rules.length>=1&&rs.rules.length<=64,w+" needs 1–64 rules.");
        for (const r of rs.rules) {
          const rw=w+" rule "+r.id, m=r.match??{};
          check(name(r.id),w+": each rule needs a name.");
          for (const k of ["source","destination"]) check(m[k]===undefined||prefixOf(m[k]),rw+": match "+k+" is an address or a prefix.");
          check(m.destinationPort===undefined||Number.isInteger(m.destinationPort)&&m.destinationPort>=1&&m.destinationPort<=65535,rw+": match destinationPort is 1–65535.");
          if (kind==="static") {
            check(m.destination&&prefixOf(r.then?.prefix)&&prefixOf(r.then.prefix).length===prefixOf(m.destination).length,rw+": static NAT matches a destination and translates it to a prefix of the same length (then prefix).");
          } else if (kind==="destination") {
            check(m.destination!==undefined,rw+": destination NAT matches a destination address.");
            check(pools.has(r.then?.pool),rw+": then pool names a pool in srx.nat.pools.");
          } else check(r.then==="interface"||r.then==="off"||pools.has(r.then?.pool),rw+": then is interface, off, or {pool} naming a pool in srx.nat.pools.");
        }
      }
    }
    for (const e of N.proxyArp??[]) {
      check(ifIds.has(e.interface),"srx.nat.proxyArp: interface "+e.interface+" does not exist.");
      const p=prefixOf(e.address), sub=index.subnets.get(e.interface);
      check(p&&covers(sub,ipString(p.network))&&covers(sub,ipString(p.network+p.size-1)),"srx.nat.proxyArp "+e.address+": the address must be inside the subnet of "+e.interface+".");
    }
    // Policies.
    const addrList=(v,where)=>check(Array.isArray(v)&&v.length&&v.every((a)=>a==="any"||addrs.has(a)),where+" names address-book entries that exist (or any).");
    const appList=(v,where)=>check(Array.isArray(v)&&v.length&&v.every((a)=>apps.has(a)),where+" names applications that exist ("+[...apps.keys()].join(", ")+").");
    const thenOk=(v,where)=>check(["permit","deny","reject"].includes(v),where+": then is permit, deny or reject.");
    check(Array.isArray(S.policies)&&S.policies.length<=200,"srx.policies is a list of up to 200 zone-pair policies.");
    for (const p of S.policies) {
      const w="srx.policies "+p.name;
      check(name(p.name),"Each srx.policies entry needs a name.");
      check(zones.has(p.from)&&zones.has(p.to),w+": from and to name zones that exist.");
      addrList(p.source,w+": source"); addrList(p.destination,w+": destination"); appList(p.application,w+": application"); thenOk(p.then,w);
    }
    for (const p of S.global??[]) {
      const w="srx.global "+p.name;
      check(name(p.name),"Each srx.global entry needs a name.");
      check((p.fromZone===undefined||zones.has(p.fromZone))&&(p.toZone===undefined||zones.has(p.toZone)),w+": fromZone and toZone name zones that exist.");
      addrList(p.source,w+": source"); addrList(p.destination,w+": destination"); appList(p.application,w+": application"); thenOk(p.then,w);
    }
    unique([...S.policies,...(S.global??[])].map((p)=>p.name),"srx policy name");
    check(S.defaultPolicy===undefined||S.defaultPolicy==="deny-all"||S.defaultPolicy==="permit-all","srx.defaultPolicy is deny-all or permit-all.");
    check(S.staticEnabled===undefined||typeof S.staticEnabled==="boolean","srx.staticEnabled is true or false.");
    const mk=S.mistakes??{};
    for (const key of Object.keys(mk)) check(["publicIp","noProxyArp"].includes(key),"srx.mistakes: "+key+" is not known (publicIp, noProxyArp).");
    if (mk.publicIp) { check(S.policies.some((p)=>p.name===mk.publicIp.policy),"srx.mistakes.publicIp names a policy that exists."); addrList(mk.publicIp.destination,"srx.mistakes.publicIp: destination"); }
    check(mk.noProxyArp===undefined||typeof mk.noProxyArp==="boolean","srx.mistakes.noProxyArp is true or false.");
    const srxIfs=new Map(Object.entries(S.interfaces));
    return {...index,srxIfs,zoneOf:(id)=>zoneOfIf.get(id),srxZones:zones,srxScreens:screens,addrs,apps,pools,
      srxNat:{static:N.static??[],destination:N.destination??[],source:N.source??[]},srxPolicies:S.policies,srxGlobal:S.global??[],srxDefault:S.defaultPolicy??"deny-all"};
  }

  // ---- NAT: rule-set precedence interface > zone > routing-instance (for source NAT the to context first), rules in order ----
  const inCtx=(c,ifId,zone)=>c.interface!==undefined?c.interface===ifId:c.zone!==undefined?c.zone===zone:true;
  const ruleHit=(r,ctx)=>{
    const m=r.match??{};
    return (m.source===undefined||covers(prefixOf(m.source),ctx.src))&&(m.destination===undefined||covers(prefixOf(m.destination),ctx.dst))&&
      (m.destinationPort===undefined||m.destinationPort===ctx.dport);
  };
  // kind: static | destination (ctx.fromIf/fromZone, dst, dport), source (also toIf/toZone, src), reverse-static (toIf/toZone, src).
  function natLookup(kind,index,ctx) {
    const sets=kind==="reverse-static"?index.srxNat.static.filter((rs)=>inCtx(rs.from,ctx.toIf,ctx.toZone)):
      index.srxNat[kind].filter((rs)=>inCtx(rs.from,ctx.fromIf,ctx.fromZone)&&(kind!=="source"||inCtx(rs.to,ctx.toIf,ctx.toZone)));
    const score=(rs)=>kind==="source"?SCORE[ctxKind(rs.to)]*4+SCORE[ctxKind(rs.from)]:SCORE[ctxKind(rs.from)];
    const ordered=sets.map((rs,i)=>[rs,i]).sort((a,b)=>score(b[0])-score(a[0])||a[1]-b[1]).map(([rs])=>rs);
    for (const ruleSet of ordered) for (const rule of ruleSet.rules) {
      if (kind==="reverse-static"?covers(prefixOf(rule.then.prefix),ctx.src):ruleHit(rule,ctx)) return {ruleSet,rule};
    }
    return null;
  }

  // ---- Policy: zone-pair policies in order, then global policies, then the default policy ----
  const addrMatch=(index,list,ip)=>list.some((a)=>a==="any"||covers(index.addrs.get(a),ip));
  const appMatch=(index,list,protocol,port)=>list.some((a)=>index.apps.get(a)===null||index.apps.get(a)?.includes(appOf(protocol,port)));
  function policyLookup(index,fromZone,toZone,src,dst,protocol,port,pols=index.srxPolicies) {
    const hit=(p)=>addrMatch(index,p.source,src)&&addrMatch(index,p.destination,dst)&&appMatch(index,p.application,protocol,port);
    const z=pols.find((p)=>p.from===fromZone&&p.to===toZone&&hit(p));
    if (z) return {scope:"zone",policy:z,permits:z.then==="permit",index:4+pols.indexOf(z)};
    const g=index.srxGlobal.find((p)=>(p.fromZone===undefined||p.fromZone===fromZone)&&(p.toZone===undefined||p.toZone===toZone)&&hit(p));
    if (g) return {scope:"global",policy:g,permits:g.then==="permit",index:4+pols.length+index.srxGlobal.indexOf(g)};
    return {scope:"default",permits:index.srxDefault==="permit-all",index:2};
  }
  const polName=(m)=>m.scope==="default"?"default-policy ("+(m.permits?"permit-all":"deny-all")+")":m.policy.name;
  const polText=(p,scope)=>(scope==="global"?"set security policies global policy "+p.name+" match"+(p.fromZone?" from-zone "+p.fromZone:"")+(p.toZone?" to-zone "+p.toZone:""):
    "set security policies from-zone "+p.from+" to-zone "+p.to+" policy "+p.name+" match")+
    " source-address "+fmtList(p.source)+" destination-address "+fmtList(p.destination)+" application "+fmtList(p.application)+" · then "+p.then;
  const fmtList=(l)=>l.length===1?l[0]:"[ "+l.join(" ")+" ]";

  // ---- One command per step (Junos CLI on the SRX) ----
  function checkFor(s,c) {
    const ck=(cmd,why,approx=true)=>({on:c.fw,cmd,why,approx});
    const p=c.pkt, proto=c.protocol==="ICMP"?"1":c.protocol==="UDP"?"17":"6";
    const tf="set security flow traceoptions file flow-trace · set security flow traceoptions flag basic-datapath · set security flow traceoptions packet-filter F1 source-prefix "+p.src+"/32 destination-prefix "+p.dst+"/32 · commit · show log flow-trace";
    const sp=(ip,port)=>c.protocol==="ICMP"?ip:ip+"/"+port;
    const sess=(src,dst)=>"show security flow session source-prefix "+src+"/32 destination-prefix "+dst+"/32";
    const ifl=c.ifl;
    const routeText=(rt)=>rt.connected?rt.text+" *[Direct/0] > via "+ifl(rt.iface):rt.text+" *[Static/5] > to "+rt.nextHop+" via "+ifl(rt.iface);
    const mp=(from,to)=>"show security match-policies from-zone "+from+" to-zone "+to+" source-ip "+p.src+" destination-ip "+c.realDst+" source-port "+(c.protocol==="ICMP"?1:p.sport)+
      " destination-port "+(c.protocol==="ICMP"?1:p.dport)+" protocol "+c.protocol.toLowerCase();
    switch (s.id) {
      case "ingress":
        if (c.inDown) return ck("show interfaces "+c.inIfl+" terse",c.inIfl+" is down: nothing is received, so the flow trace prints nothing.");
        if (c.noArp) return ck("show security nat proxy-arp","No entry for "+p.dst+" on "+c.inIfl+" (Interface name · Address · Status): nothing answers the upstream router's ARP request for "+p.dst+", so the packet is never sent to "+c.fw+".");
        return ck(tf,"<"+sp(p.src,p.sport)+"->"+sp(p.dst,p.dport)+";"+proto+",0x0> matched filter F1: · flow_process_pkt: in <"+c.inIfl+">, out <N/A> (≈ the lines vary by release): the trace names the ingress logical interface.");
      case "session":
        if (c.sess) return ck(sess(c.sess.client,c.sess.preNatDst),c.sess.lines.join(" · ")+": the packet matches the "+(c.sess.wing==="out"?"Out":"In")+" wing.");
        return ck(sess(p.src,p.dst),"Total sessions: 0. In the trace: no session found, start first path. in_tunnel - 0x0, from_cp_flag - 0 (≈).");
      case "screen":
        if (!c.screen) return ck("show configuration security zones security-zone "+c.inZone,"No screen statement in zone "+c.inZone+": no screen options are checked for packets entering it.",false);
        if (c.spoofDrop) return ck("show security screen statistics zone "+c.inZone,"IP spoofing goes up by one (≈ counter). The route back to "+p.src+" leaves by "+(c.back?ifl(c.back.iface):"no interface")+", not "+c.inIfl+": the "+c.screen.id+" screen drops the packet (packet dropped, drop by spoofing check ≈).");
        return ck("show security screen statistics zone "+c.inZone,"Screen "+c.screen.id+" (ip spoofing) on zone "+c.inZone+": the route back to "+p.src+" leaves by "+c.inIfl+", so the counter IP spoofing does not move.");
      case "static-nat":
        if (c.stat) return ck("show security nat static rule "+c.stat.rule.id,"Static NAT rule: "+c.stat.rule.id+" · Rule-set: "+c.stat.ruleSet.id+" · From "+ctxText(c.stat.ruleSet.from,c.S)+" · Destination addresses: "+addrOf(c.stat.rule.match.destination)+
          " · Host addresses: "+addrOf(c.stat.rule.then.prefix)+" · Translation hits goes up (≈). In the trace: flow_first_rule_dst_xlate … dst xlated to "+sp(c.realDst,p.dport)+" (≈).");
        return ck("show security nat static rule all",c.staticInactive?"Rule-set "+c.staticInactive.ruleSet.id+" is inactive (deactivate security nat static rule-set "+c.staticInactive.ruleSet.id+"): it is not in the committed configuration, so no static rule applies.":
          "No static NAT rule in a rule-set from "+c.inIfl+" or zone "+c.inZone+" matches destination "+p.dst+".");
      case "dnat":
        if (c.stat) return ck("show security nat destination rule all","Not consulted: static NAT already translated "+p.dst+", and static NAT takes precedence over destination NAT.");
        if (c.dnat) return ck("show security nat destination rule "+c.dnat.rule.id+" · show security nat destination pool "+c.dnat.rule.then.pool,"Destination NAT rule: "+c.dnat.rule.id+" · Rule-set: "+c.dnat.ruleSet.id+" · From "+ctxText(c.dnat.ruleSet.from,c.S)+" · Destination addresses: "+addrOf(c.dnat.rule.match.destination)+
          " · Action: "+c.dnat.rule.then.pool+" · Pool name: "+c.dnat.rule.then.pool+" · Address range "+c.realDst+" - "+c.realDst+". In the trace: flow_first_rule_dst_xlate: packet "+p.src+"->"+sp(p.dst,p.dport)+" dst xlated to "+sp(c.realDst,p.dport)+" (≈).");
        return ck("show security nat destination rule all","No destination NAT rule-set from "+c.inIfl+" or zone "+c.inZone+" has a rule for "+p.dst+": the destination stays "+p.dst+".");
      case "route":
        if (!c.route) return ck("show route "+c.realDst+" table inet.0","No route: the output is empty"+(c.outDown?" ("+ifl(c.outDown)+" is down)":"")+". In the trace: packet dropped, no route to dest (≈).");
        return ck("show route "+c.realDst+" table inet.0",routeText(c.route)+". In the trace: flow_first_routing: call flow_route_lookup(): src_ip "+p.src+", x_dst_ip "+c.realDst+", in ifp "+c.inIfl+" · routed (x_dst_ip "+c.realDst+") from "+c.inZone+" ("+c.inIfl+") to "+c.outIfl+", Next-hop: "+c.nextHop+" (≈).");
      case "zone":
        return ck("show interfaces "+c.outIfl+" extensive | match Zone","Security: Zone: "+c.outZone+". In the trace: flow_first_policy_search: policy search from zone "+c.inZone+"-> zone "+c.outZone+" (≈).",false);
      case "policy": {
        const m=c.sec;
        const out=m.scope==="default"?"Policy: default-policy-logical-system-00, action-type: "+(m.permits?"permit":"deny")+" (≈ the name and index vary by release)":
          "Policy: "+m.policy.name+", action-type: "+m.policy.then+", State: enabled, Index: "+m.index+" (≈) · "+(m.scope==="global"?"From zones: "+(m.policy.fromZone??"any")+" · To zones: "+(m.policy.toZone??"any"):"From zone: "+m.policy.from+", To zone: "+m.policy.to)+
          " · Destination addresses: "+m.policy.destination.map((a)=>a==="any"?"any":a+": "+ipString(c.addrs.get(a).network)+"/"+c.addrs.get(a).length).join(", ")+" · Application: "+m.policy.application.join(", ");
        const tr=m.permits?"packet passed, Permitted by policy "+polName(m).replace(/ .*/,"")+"("+m.index+") (≈)":"packet dropped, denied by policy · Denied by policy "+(m.scope==="default"?"default-policy-logical-system-00":m.policy.name)+"("+m.index+"), dropping pkt (≈)";
        return ck(m.scope==="global"?"show security policies global policy-name "+m.policy.name+" detail · "+mp(c.inZone,c.outZone):mp(c.inZone,c.outZone),out+". In the trace: "+tr+".");
      }
      case "reverse-static":
        if (c.rstat) return ck("show security nat static rule "+c.rstat.rule.id,"Static NAT rule "+c.rstat.rule.id+" (rule-set "+c.rstat.ruleSet.id+", from "+ctxText(c.rstat.ruleSet.from,c.S)+") also works in reverse: Host addresses "+addrOf(c.rstat.rule.then.prefix)+" leaving toward "+c.outZone+" become "+c.mappedSrc+
          ". In the trace: flow_first_src_xlate: "+sp(p.src,p.sport)+" -> "+sp(c.mappedSrc,p.sport)+" (≈).");
        return ck("show security nat static rule all",c.rstatInactive?"Rule-set "+c.rstatInactive.ruleSet.id+" is inactive: no reverse static translation.":"No static rule-set from "+c.outIfl+" or zone "+c.outZone+" has "+p.src+" among its host addresses.");
      case "snat":
        if (c.rstat) return ck("show security nat source summary","Not consulted: reverse static NAT already translated the source, and it takes precedence over source NAT.");
        if (!c.snat) return ck("show security nat source rule all","No source NAT rule-set from "+c.inZone+" to "+c.outZone+" has a rule for "+p.src+" → "+c.realDst+": the source stays "+p.src+".");
        return ck("show security nat source rule "+c.snat.rule.id,"source NAT rule: "+c.snat.rule.id+" · Rule-set: "+c.snat.ruleSet.id+" · From "+ctxText(c.snat.ruleSet.from,c.S)+" · To "+ctxText(c.snat.ruleSet.to,c.S)+" · Action: "+
          (c.snat.rule.then==="off"?"off":c.snat.rule.then==="interface"?"interface":c.snat.rule.then.pool)+" · Translation hits goes up (≈). In the trace: flow_first_src_xlate: nat_src_xlated: "+(c.snat.rule.then==="off"?"False":"True")+", nat_src_xlate_failed: False"+
          (c.snat.rule.then==="off"?"":" · "+sp(p.src,p.sport)+" -> "+sp(c.mappedSrc,c.mappedSport)+" (port ≈)")+".");
      case "setup":
        if (c.noSyn) return ck(tf,"packet dropped, first pak not syn (≈): the policy permitted, but the TCP packet is not a SYN, so no session is created. "+sess(p.src,p.dst)+" shows Total sessions: 0.");
        return ck(sess(p.src,p.dst),c.sessLines.join(" · ")+" (≈ the session ID and the policy index are illustrative). In the trace: flow_first_install_session (≈).");
      case "nat":
        return ck(sess(c.sess.client,c.sess.preNatDst),c.sess.lines.join(" · ")+": the "+(c.sess.wing==="out"?"Out":"In")+" wing already holds the translated addresses; no NAT rule and no policy is looked up.");
      case "egress": return ck("show arp no-resolve interface "+c.outIfl,(c.nextHopMac??"<MAC>")+" "+c.nextHop+" "+c.outIfl+" none: the entry the frame is built from (MAC Address · Address · Interface · Flags).");
      case "deliver": return ck("show interfaces "+c.outIfl+" statistics","Output packets of "+c.outIfl+" go up as the frame leaves toward "+c.dstLabel+".");
      case "stop":
        if (c.inDown) return ck("show interfaces "+c.inIfl+" terse",c.inIfl+" is down.");
        if (c.noArp) return ck("show security nat proxy-arp","No proxy-ARP entry for "+p.dst+" on "+c.inIfl+". set security nat proxy-arp interface "+c.inIfl+" address "+p.dst+"/32 adds it.");
        if (c.self) return ck("show configuration security zones security-zone "+c.inZone+" host-inbound-traffic",c.hostInboundCfg+": the services zone "+c.inZone+" accepts for "+c.fw+" itself (show interfaces "+c.inIfl+" extensive | match \"host-inbound\" shows the same per interface). Traffic to "+c.fw+" itself is decided by host-inbound-traffic on the zone (and any lo0.0 firewall filter), not by transit security policies.");
        if (c.noHost) return ck("show arp no-resolve interface "+c.outIfl,"No entry for "+c.realDst+": the ARP request gets no reply and the packet is dropped (≈ the trace line varies by release).");
        return ck("show route "+c.realDst+" table inet.0","No route.");
      default: return null;
    }
  }

  // ---- Packet x-ray: static or destination NAT rewrite the destination before the route, reverse static or source NAT the source after the policy ----
  function packetsFor(steps,c) {
    const orig="Original packet";
    const l4=(sport,dport,approx)=>c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",sport+" → "+dport]],...(approx?{approx:["ports"]}:{})};
    const eth=(src,dst,srcDesc,dstDesc)=>({id:"eth",name:"Ethernet",group:orig,fields:[["src",src],["dst",dst]],
      ...(srcDesc||dstDesc?{desc:[...(srcDesc?["src"]:[]),...(dstDesc?["dst"]:[])]}:{})});
    const ip=(src,dst)=>({id:"ip",name:"IP",group:orig,fields:[["src",src],["dst",dst]]});
    const p=c.pkt;
    const arrival=[eth(c.arrivalMac.v,jmac(c.inIf.mac)??c.inIfl+" MAC",c.arrivalMac.desc,!c.inIf.mac),ip(p.src,p.dst),l4(p.sport,p.dport,Boolean(c.sess?.pat))];
    const dstNat=(stack)=>c.realDst!==p.dst?{stack:stack.map((l)=>l.id==="ip"?ip(p.src,c.realDst):l),read:{ip:["dst"]}}:{read:{ip:["dst"]}};
    return Xray.walk(steps,arrival,(s,stack)=>({
      ingress:()=>({read:{eth:["dst"]}}),
      session:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      screen:()=>({read:{ip:["src"]}}),
      "static-nat":()=>c.stat?dstNat(stack):{read:{ip:["dst"]}},
      dnat:()=>c.dnat&&!c.stat?dstNat(stack):{},
      route:()=>({read:{ip:["dst"]}}),
      policy:()=>({read:{ip:["src","dst"],l4:["ports","type"]}}),
      "reverse-static":()=>c.rstat?{stack:stack.map((l)=>l.id==="ip"?ip(c.mappedSrc,c.realDst):l),read:{ip:["src"]}}:{read:{ip:["src"]}},
      snat:()=>c.snat&&c.snat.rule.then!=="off"&&!c.rstat?{stack:stack.map((l)=>l.id==="ip"?ip(c.mappedSrc,c.realDst):l.id==="l4"?l4(c.mappedSport,p.dport,true):l),read:{ip:["src"]}}:c.rstat?{}:{read:{ip:["src"]}},
      nat:()=>c.rewrite?{stack:stack.map((l)=>l.id==="ip"?ip(c.rewrite.src,c.rewrite.dst):l.id==="l4"?l4(c.rewrite.sport,c.rewrite.dport,false):l),read:{ip:["src","dst"]}}:{read:{ip:["src","dst"]}},
      egress:()=>({stack:stack.map((l)=>l.id==="eth"?eth(jmac(c.outIf.mac)??c.outIfl+" MAC",c.nextHopMac??c.nextHop+" MAC",!c.outIf.mac,!c.nextHopMac):l)}),
    })[s.id]?.());
  }

  function trace(cfg,index,flow) {
    if (!index.srxIfs) index=validate(cfg);
    const S=cfg.srx, fw=S.name, protocol=flow.protocol??"TCP", down=flow.unavailableSpine;
    const dstPort=protocol==="ICMP"?0:flow.dstPort??443, srcPort=protocol==="ICMP"?0:flow.srcPort??51000;
    const ifOf=(id)=>cfg.interfaces.find((i)=>i.id===id), ifl=(id)=>S.interfaces[id], zoneOf=index.zoneOf;
    const staticOn=flow.staticEnabled||Boolean(S.staticEnabled);
    const pk=flow.publicIp&&S.mistakes?.publicIp;
    const pols=pk?S.policies.map((p)=>p.name===pk.policy?{...p,destination:pk.destination}:p):S.policies;
    const proxyArp=flow.noProxyArp&&S.mistakes?.noProxyArp?[]:S.nat?.proxyArp??[];
    const hostAt=(id)=>{
      if (id!=="ext") return index.hosts.get(id);
      const ip=flow.externalIp, rt=Base.routeLookup(cfg,ip);
      if (!rt) throw new Error("No route on "+fw+" covers "+ip+".");
      return {id:"ext",name:"Host "+ip,ip,interface:rt.iface};
    };
    const src=hostAt(flow.source), dstHost=hostAt(flow.destination);
    // The spoof option: the source's address arrives on another interface, the one with the ip-spoofing screen if there is one.
    const screenOf=(ifId)=>index.srxScreens.get(index.srxZones.get(zoneOf(ifId))?.screen)??null;
    const spoofIf=flow.spoof?cfg.interfaces.filter((i)=>i.id!==src.interface).sort((a,b)=>Number(Boolean(screenOf(b.id)?.ipSpoofing))-Number(Boolean(screenOf(a.id)?.ipSpoofing)))[0]:null;
    const inIf=spoofIf??ifOf(src.interface), inIfl=ifl(inIf.id), inZone=zoneOf(inIf.id);
    const remote=(h)=>!covers(index.subnets.get(h.interface),h.ip);
    const sp=(ip,p)=>protocol==="ICMP"?ip:ip+"/"+p;
    const tuple=(s,sport,d,dport)=>protocol==="ICMP"?s+" → "+d+" (echo request)":s+":"+sport+" → "+d+":"+dport;
    const replying=Boolean(flow.reply||flow.asymmetric);

    // A reply looks for the session its forward direction installed.
    let sess=null;
    if (replying&&!flow.asymmetric) {
      const fwd=trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false,asymmetric:false,spoof:false});
      if (fwd.outcome==="deliver") sess={...fwd.session,wing:"out"};
    }
    // The address a client arriving on this interface uses for a host: the matched address of a static or destination rule that maps to it.
    const publicFor=(h)=>{
      if (h.interface===inIf.id) return null;
      const ctx={fromIf:inIf.id,fromZone:inZone};
      if (staticOn) for (const rs of index.srxNat.static.filter((r)=>inCtx(r.from,ctx.fromIf,ctx.fromZone))) for (const r of rs.rules) {
        const to=prefixOf(r.then.prefix); if (covers(to,h.ip)) return shift(h.ip,to,prefixOf(r.match.destination));
      }
      for (const rs of index.srxNat.destination.filter((r)=>inCtx(r.from,ctx.fromIf,ctx.fromZone))) for (const r of rs.rules) {
        const m=prefixOf(r.match.destination);
        if (m.length===32&&index.pools.get(r.then.pool).prefix.network===ipNumber(h.ip)) return ipString(m.network);
      }
      return null;
    };
    const pkt=sess?{src:src.ip,sport:srcPort,dst:sess.mappedSrc,dport:sess.mappedSport}:{src:src.ip,sport:srcPort,dst:publicFor(dstHost)??dstHost.ip,dport:dstPort};
    if (sess&&sess.outIf!==inIf.id) sess=null;
    const inDown=inIf.id===down;
    // Proxy-ARP: an address of the ingress subnet that is not the interface's own and no host's is only answered with an entry.
    const ownIp=cfg.interfaces.some((i)=>addrOf(i.ip)===pkt.dst);
    const needArp=!inDown&&covers(index.subnets.get(inIf.id),pkt.dst)&&!ownIp&&!cfg.hosts.some((h)=>h.ip===pkt.dst&&h.interface===inIf.id);
    const noArp=needArp&&!proxyArp.some((e)=>e.interface===inIf.id&&covers(prefixOf(e.address),pkt.dst));
    const screen=screenOf(inIf.id);
    const back=Base.routeLookup(cfg,pkt.src,down);
    const spoofDrop=Boolean(screen?.ipSpoofing)&&back?.iface!==inIf.id;
    const self=!sess&&ownIp;
    const noSyn=replying&&!sess&&protocol==="TCP";

    // ---- Decisions (first path) ----
    const live=!sess&&!inDown&&!noArp&&!spoofDrop&&!self;
    const nctx={fromIf:inIf.id,fromZone:inZone,src:pkt.src,dst:pkt.dst,dport:pkt.dport};
    const stat=live&&staticOn?natLookup("static",index,nctx):null;
    const staticInactive=live&&!staticOn&&index.srxNat.static.length?natLookup("static",index,nctx):null;
    const dnat=live&&!stat?natLookup("destination",index,nctx):null;
    const realDst=sess?sess.realSrc:stat?shift(pkt.dst,prefixOf(stat.rule.match.destination),prefixOf(stat.rule.then.prefix)):dnat?ipString(index.pools.get(dnat.rule.then.pool).prefix.network):pkt.dst;
    const route=sess||live?Base.routeLookup(cfg,realDst,down):null;
    const outDown=live&&!route&&Base.routeLookup(cfg,realDst)?Base.routeLookup(cfg,realDst).iface:null;
    const outIf=sess?ifOf(sess.inIf):route?ifOf(route.iface):null;
    const outIfl=outIf?ifl(outIf.id):null, outZone=outIf?zoneOf(outIf.id):null;
    const sec=live&&route?policyLookup(index,inZone,outZone,pkt.src,realDst,protocol,pkt.dport,pols):null;
    const sctx={...nctx,dst:realDst,toIf:outIf?.id,toZone:outZone};
    const rstat=sec?.permits&&staticOn?natLookup("reverse-static",index,sctx):null;
    const rstatInactive=sec?.permits&&!staticOn&&index.srxNat.static.length?natLookup("reverse-static",index,sctx):null;
    const snat=sec?.permits&&!rstat?natLookup("source",index,sctx):null;
    const pat=Boolean(snat&&snat.rule.then!=="off");
    const mappedSrc=rstat?shift(pkt.src,prefixOf(rstat.rule.then.prefix),prefixOf(rstat.rule.match.destination)):
      pat?(snat.rule.then==="interface"?addrOf(outIf.ip):ipString(index.pools.get(snat.rule.then.pool).prefix.network)):pkt.src;
    const mappedSport=pat?1024+((pkt.sport*13+ipNumber(pkt.src))%62000):pkt.sport;
    const nextHop=route?(route.nextHop??realDst):null;
    const onLink=outIf&&covers(index.subnets.get(outIf.id),realDst);
    const reached=outIf&&(onLink?cfg.hosts.find((h)=>h.ip===realDst&&h.interface===outIf.id)??(dstHost.ip===realDst&&dstHost.interface===outIf.id?dstHost:null):
      cfg.hosts.find((h)=>h.ip===realDst)??(dstHost.ip===realDst?dstHost:{name:"Host "+realDst,ip:realDst}));
    const noHost=Boolean(outIf)&&!reached;
    const nextHopMac=onLink?jmac(reached?.mac):null;
    const dstLabel=reached?reached.name+(onLink?"":" via "+nextHop):realDst+" (no host)";
    const sessId=sess?sess.id:String(20000+[pkt.src,pkt.dst].reduce((a,ip)=>a+(ipNumber(ip)%9973),pkt.sport+pkt.dport)%40000);
    const pName=sec?.scope==="default"?"default-policy-logical-system-00":sec?.policy?.name;
    // show security flow session: In = the first packet as received, Out = the reply as it will arrive (translations reversed).
    const sessLines=sec?.permits?["Session ID: "+sessId+", Policy name: "+pName+"/"+sec.index+", Timeout: "+(protocol==="TCP"?20:protocol==="UDP"?60:2)+", Valid",
      "In: "+sp(pkt.src,pkt.sport)+" --> "+sp(pkt.dst,pkt.dport)+";"+protocol.toLowerCase()+", Conn Tag: 0x0, If: "+inIfl+", Pkts: 1, Bytes: 60",
      "Out: "+sp(realDst,pkt.dport)+" --> "+sp(mappedSrc,mappedSport)+";"+protocol.toLowerCase()+", Conn Tag: 0x0, If: "+outIfl+", Pkts: 0, Bytes: 0"]:[];

    // ---- Nodes: the SRX in the middle, interfaces on an arc ----
    const order=cfg.interfaces;
    const slot=(id)=>{const i=order.findIndex((x)=>x.id===id), t=order.length===1?.5:i/(order.length-1), a=Math.PI*(1-t);return [Math.cos(a)*6.2,0,1.0+Math.sin(a)*3.4];};
    const appIf=outIf??(self?inIf:ifOf(dstHost.interface));
    const ws=slot(inIf.id), as=slot(appIf.id), same=inIf.id===appIf.id;
    const ifLabel=(i)=>ifl(i.id)+" · "+addrOf(i.ip)+" · zone "+zoneOf(i.id);
    const nodes={
      srx1:{type:"Firewall",label:fw,tag:S.platform??"Junos",pipeline:true,accent:"ember",standby,xyz:[0,0,0]},
      web:{type:"Endpoint",label:src.name+" · "+src.ip,port:ifLabel(inIf),xyz:[ws[0]-(same?1.4:0),0,ws[2]],...(remote(src)||spoofIf?{shape:"cloud"}:{})},
      app:{type:"Endpoint",label:self?fw+" · Routing Engine":reached?reached.name+" · "+reached.ip:dstHost.name,port:ifLabel(appIf),xyz:[as[0]+(same?1.4:0),0,as[2]],
        ...(!self&&(reached?!onLink:remote(dstHost))?{shape:"cloud"}:{})},
    };
    const links=[["web","srx1"],["app","srx1"]];

    const steps=[];
    const add=(id,label,title,detail,facts,extra={})=>steps.push({id,label,title,at:"srx1",detail,facts,...extra});
    const upstream=Base.routeLookup(cfg,src.ip)?.nextHop;
    const arrivalMac=remote(src)||spoofIf?{v:(spoofIf?cfg.routes.find((r)=>r.interface===inIf.id)?.nextHop??"router":upstream??"router")+" MAC",desc:true}:src.mac?{v:jmac(src.mac),desc:false}:{v:src.name+" MAC",desc:true};
    const rewrite=sess?{src:sess.preNatDst,sport:pkt.sport,dst:sess.realSrc,dport:sess.realSport}:null;
    const hostInboundCfg=(()=>{const hi=index.srxZones.get(inZone)?.hostInbound??{};return "host-inbound-traffic { "+(hi.services?.length?"system-services { "+hi.services.join("; ")+"; } ":"")+(hi.protocols?.length?"protocols { "+hi.protocols.join("; ")+"; } ":"")+"}";})();
    const hostInbound=(()=>{const hi=index.srxZones.get(inZone)?.hostInbound??{};return [...(hi.services??[]).map((s)=>"system-services "+s),...(hi.protocols??[]).map((s)=>"protocols "+s)].join(", ")||"none";})();
    const finish=(outcome,extra={})=>{
      const turn=steps.findIndex((s)=>s.id==="reverse-static"||s.id==="nat");
      steps.forEach((s,i)=>{s.leg=turn>=0&&i>=turn?2:1;});
      const legs=[{label:"Ingress "+inIfl},...(outIf?[{label:"Egress "+outIfl}]:[])];
      const ctx={S,fw,cfg,ifl,inIf,inIfl,inZone,outIf,outIfl,outZone,pkt,route,outDown,stat,staticInactive,rstatInactive,dnat,realDst,sec,rstat,snat,mappedSrc,mappedSport,nextHop,nextHopMac,
        dstLabel,sess,noSyn,noHost,inDown,noArp,self,screen,spoofDrop,back,protocol,sessLines,rewrite,arrivalMac,hostInbound,hostInboundCfg,addrs:index.addrs};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      const session=outcome==="deliver"&&!sess?{id:sessId,inIf:inIf.id,outIf:outIf.id,client:pkt.src,realSrc:pkt.src,realSport:pkt.sport,mappedSrc,mappedSport,pat,preNatDst:pkt.dst,realDst,
        policy:pName,lines:sessLines}:undefined;
      return {nodes,links,steps,outcome,packet,legs:steps.some((s)=>s.leg===2)?legs:undefined,protocol,dstPort,srcPort,source:src,destination:dstHost,host:self?fw+" · Routing Engine":dstLabel,
        unavailableSpine:down,local:false,session,dialect:"srx",...extra};
    };

    if (noArp) {
      add("ingress","Ingress","The upstream router ARPs for "+pkt.dst,
        src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+pkt.dst+" is inside the subnet of "+inIfl+" ("+inIf.ip+"), so the upstream router "+(upstream??"")+" does not route it to "+fw+": it sends an ARP request for "+pkt.dst+" on that segment. "+
        "The address belongs to no interface, so "+fw+" answers only if a proxy-ARP entry covers it. NAT rules alone do not make the SRX answer ARP.",
        [["Interface",inIfl],["ARP for",pkt.dst],["Proxy-ARP","None on "+inIfl]]);
      add("stop","No ARP","Never arrives: no proxy-ARP for "+pkt.dst,
        "No proxy-ARP entry for "+pkt.dst+" on "+inIfl+": the ARP request is not answered, so the upstream router never sends the packet. Nothing reaches the flow module; the flow trace and the session table stay empty. "+
        "Add set security nat proxy-arp interface "+inIfl+" address "+pkt.dst+"/32. Interface source NAT needs no entry: the interface address answers ARP by itself.",
        [["Interface",inIfl],["Result","No ARP reply → never sent"]],{drop:true});
      return finish("unreachable",{stopText:"No proxy-ARP for "+pkt.dst});
    }
    add("ingress","Ingress","Arrive on "+inIfl+" (zone "+inZone+")",
      src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(remote(src)||spoofIf?" through the router at "+(arrivalMac.v.replace(/ MAC$/,"")):"")+". It enters "+fw+" on "+inIfl+", in zone "+inZone+": the from-zone of every later lookup."+
      (spoofIf?" The source "+pkt.src+" belongs to "+ifl(src.interface)+" (zone "+zoneOf(src.interface)+"): this packet is spoofed.":"")+
      (pkt.dst!==dstHost.ip&&!sess?" It is addressed to "+pkt.dst+", the public address of "+dstHost.name+" (real address "+dstHost.ip+").":"")+
      " Per-packet firewall filters and policers on the interface would run here (not modelled).",
      [["Interface",inIfl],["Zone",inZone],["Packet",tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)]]);
    if (inDown) {
      add("stop","Down",inIfl+" is down",inIfl+" is down, so the packet never enters "+fw+".",[["Interface",inIfl+" · down"]],{drop:true});
      return finish("unreachable",{stopText:inIfl+" is down"});
    }
    if (sess) {
      add("session","Session hit","Existing session "+sess.id+" ≈: Out wing",
        "The packet matches the Out wing of session "+sess.id+" (≈), the one "+(index.hosts.get(flow.destination)?.name??"the peer")+"'s first packet installed (policy "+sess.policy+"). It takes the fast path: "+
        "no NAT rule lookup, no route decision for a new session and no policy lookup. That is the stateful part: the reply needs no policy from "+inZone+" to "+zoneOf(sess.inIf)+".",
        [["Session",sess.id+" ≈ · policy "+sess.policy],["Lookup","Hit (Out wing)"],["Policy","Not checked (session)"]],{badge:{text:"✓ session hit",tone:"permit"}});
    } else {
      add("session","Session","Session lookup: "+(noSyn?"miss, and not a SYN":"miss, first path"),
        noSyn?"No session matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+(flow.asymmetric?"The first packets took another path (asymmetric routing), so "+fw+" never saw the SYN and holds no session. ":"")+
          "The packet still takes the first path: screens, NAT, route, zones and the policy search run as for any first packet. The SYN check comes when the session would be created: a policy that denies decides first, and a permitted packet that is not a SYN is dropped there (\"first pak not syn\").":
          "No session matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(replying&&protocol!=="TCP"?" (for "+protocol+" this packet is simply treated as a new one)":"")+
          ". "+fw+" takes the first path: screens, static and destination NAT, route, zones, policy, reverse static and source NAT, then the session is installed. Only then do later packets take the fast path.",
        [["Lookup","Miss"],["TCP flags",protocol!=="TCP"?"—":noSyn?"ACK (not SYN)":"SYN"],["Path","First path"]]);
    }
    const scText=screen?"Zone "+inZone+" has screen "+screen.id+(screen.ipSpoofing?" with ip spoofing: "+fw+" looks up the route back to the source "+pkt.src+"; it must leave by "+inIfl+".":" (no ip spoofing option).")+" Screens run on every packet, on the first path and the fast path.":
      "Zone "+inZone+" has no screen: nothing is checked here. The SRX does no reverse path check unless rpf-check or the ip spoofing screen is configured.";
    add("screen","Screen",spoofDrop?"Dropped by the ip spoofing screen":screen?"Screen "+screen.id+": pass":"No screen on zone "+inZone,
      spoofDrop?scText+" The route back to "+pkt.src+" leaves by "+(back?ifl(back.iface):"no interface")+", not "+inIfl+": the packet is dropped before any NAT or policy lookup. Without this screen the SRX does no reverse path check unless rpf-check or the ip spoofing screen is configured, and the packet would go on.":scText,
      [["Screen",screen?screen.id:"None"],["IP spoofing",screen?.ipSpoofing?(spoofDrop?pkt.src+" via "+(back?ifl(back.iface):"none")+", not "+inIfl+" ✕":pkt.src+" via "+inIfl+" ✓"):"Not configured"]],
      spoofDrop?{drop:true,badge:{text:"✕ ip spoofing",tone:"deny"}}:{});
    if (spoofDrop) return finish("deny",{stopText:"Dropped by screen "+screen.id+" (ip spoofing)"});
    if (sess) {
      const dstRev=sess.mappedSrc!==sess.realSrc||sess.mappedSport!==sess.realSport, srcRev=sess.preNatDst!==sess.realDst;
      add("nat","NAT","Apply the session's translation (Out wing)",
        dstRev||srcRev?"The Out wing holds the reverse of the first packet's translation"+
          (dstRev?": the destination "+sp(pkt.dst,pkt.dport)+" goes back to the real "+sp(sess.realSrc,sess.realSport)+" (the reverse of the source NAT)":"")+
          (srcRev?(dstRev?", and":":")+" the source "+pkt.src+" becomes "+sess.preNatDst+", the address the client connected to":"")+".":
          "The session has no translation: the addresses stay as they are.",
        [["Destination",dstRev?sp(pkt.dst,pkt.dport)+" → "+sp(sess.realSrc,sess.realSport):sp(pkt.dst,pkt.dport)+" (unchanged)"],["Source",pkt.src+(srcRev?" → "+sess.preNatDst:" (unchanged)")]],
        dstRev?{badge:{text:"NAT → "+sess.realSrc,tone:"rewrite"}}:srcRev?{badge:{text:"NAT → "+sess.preNatDst,tone:"rewrite"}}:{});
      add("egress","Egress","Out of "+outIfl+" to "+nextHop,"The session names the egress interface, "+outIfl+". "+fw+" uses its ARP entry for "+nextHop+" and rewrites the Ethernet header.",
        [["Interface",outIfl],["Next hop",nextHop+(route?.connected?" (connected)":"")]]);
      add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outIfl+" toward "+dstLabel+".",[["Host",dstLabel]]);
      return finish("deliver");
    }
    if (self) {
      add("stop","To "+fw,"Addressed to "+fw+" itself (not modelled)",
        pkt.dst+" is an address of "+fw+": the route lookup returns a local route and the packet goes to the junos-host zone, toward the Routing Engine. "+
        "Transit security policies do not decide it: host-inbound-traffic on the ingress zone (or interface) does, here "+hostInbound+" on zone "+inZone+" (and a firewall filter on lo0.0, if any). "+
        "A service not listed there is dropped silently. Policies to the junos-host zone can narrow it further (≈). The twin explains this path but does not walk it.",
        [["Zone",inZone],["Host-inbound",hostInbound]],{drop:true});
      return finish("unsupported",{stopText:"To "+fw+" itself: decided by host-inbound-traffic (not modelled)"});
    }
    add("static-nat","Static NAT",stat?"Static NAT "+stat.rule.id+": "+pkt.dst+" → "+realDst:"Static NAT: no match",
      stat?"Static NAT is looked up first. Rule "+stat.rule.id+" (rule-set "+stat.ruleSet.id+", from "+ctxText(stat.ruleSet.from,S)+") matches destination "+pkt.dst+": it becomes "+realDst+". "+
        "Destination NAT is not consulted: static NAT takes precedence. A static rule is bidirectional: the host's own outbound traffic gets "+pkt.dst+" back by reverse static NAT.":
        (staticInactive?"Rule-set "+staticInactive.ruleSet.id+" would match "+pkt.dst+", but it is inactive in this configuration (deactivate security nat static rule-set "+staticInactive.ruleSet.id+"), so it is not in the committed configuration. ":
          "No static rule-set from "+inIfl+" or zone "+inZone+" matches "+pkt.dst+". ")+"Destination NAT is next.",
      [["Rule",stat?stat.ruleSet.id+" / "+stat.rule.id:staticInactive?"None ("+staticInactive.ruleSet.id+" inactive)":"None"],["Destination",stat?pkt.dst+" → "+realDst:pkt.dst+" (unchanged)"]],
      stat?{badge:{text:"static → "+realDst,tone:"rewrite"}}:{});
    add("dnat","DNAT",stat?"Destination NAT: skipped":dnat?"Destination NAT "+dnat.rule.id+": "+pkt.dst+" → "+realDst:"Destination NAT: no match",
      stat?"Skipped: static NAT matched, and static NAT takes precedence over destination NAT.":
      dnat?"Rule-set "+dnat.ruleSet.id+" (from "+ctxText(dnat.ruleSet.from,S)+") applies to this packet; its rules are checked in order and rule "+dnat.rule.id+" matches destination "+pkt.dst+". Pool "+dnat.rule.then.pool+" translates it to "+realDst+
        ", now, before the route lookup and before the policy. Everything after this sees "+realDst+": the route, the to-zone and the policy's destination address.":
        "No destination rule-set from "+inIfl+" or zone "+inZone+" has a rule for "+pkt.dst+": the destination is not translated.",
      [["Rule",stat?"Skipped: static NAT matched":dnat?dnat.ruleSet.id+" / "+dnat.rule.id:"None"],["Destination",stat?realDst+" (from static NAT)":dnat?pkt.dst+" → "+realDst:pkt.dst+" (unchanged)"]],
      dnat&&!stat?{badge:{text:"DNAT → "+realDst,tone:"rewrite"}}:{});
    if (!route) {
      add("route","Route","No route to "+realDst,(outDown?ifl(outDown)+" is down, so its connected subnet and routes are gone. ":"")+fw+" has no route for "+realDst+" in inet.0: the packet is dropped before the policy.",
        [["Destination",realDst],["Route","None"+(outDown?" ("+ifl(outDown)+" down)":"")]],{drop:true});
      return finish("unreachable",{stopText:"No route to "+realDst});
    }
    add("route","Route","Route lookup: "+route.text+" → "+outIfl,
      "The route is looked up in inet.0 for "+(realDst!==pkt.dst?"the translated destination ":"")+realDst+": "+(route.connected?route.text+" is directly connected on "+outIfl:route.text+" via "+route.nextHop+" on "+outIfl)+"."+
      (realDst!==pkt.dst?" The original "+pkt.dst+" would route elsewhere; it no longer matters.":"")+" No reverse path check happens here (rpf-check on the interface is not modelled).",
      [["Route",route.text+(route.connected?" · Direct":" via "+route.nextHop)],["Egress",outIfl],["Table","inet.0"]]);
    add("zone","Zone","To-zone "+outZone,
      "The egress interface "+outIfl+" is in zone "+outZone+": the to-zone. It comes from the route to "+(realDst!==pkt.dst?"the translated address":"the destination")+", not from the address the client used. The policy lookup is from zone "+inZone+" to zone "+outZone+"."+
      (inZone===outZone?" From-zone and to-zone are the same: intra-zone traffic is not permitted by default; it needs a from-zone "+inZone+" to-zone "+inZone+" policy.":""),
      [["From-zone",inZone],["To-zone",outZone],["Egress",outIfl]]);
    const m=sec;
    let hint="";
    if (m.scope==="default"&&realDst!==pkt.dst) {
      const pub=pols.find((p)=>p.from===inZone&&p.to===outZone&&p.destination.some((a)=>a!=="any"&&covers(index.addrs.get(a),pkt.dst)));
      if (pub) hint=" Policy "+pub.name+" names "+pub.destination.join(", ")+", the public address "+pkt.dst+". Destination NAT already ran, so the policy sees "+realDst+": a policy must name the translated (real) address.";
    }
    const zoneTried=pols.filter((p)=>p.from===inZone&&p.to===outZone).length;
    add("policy","Policy",m.scope==="default"?"default-policy "+(m.permits?"permit-all":"deny-all"):"Policy "+m.policy.name+" · "+m.policy.then+(m.scope==="global"?" (global)":""),
      "The policy lookup uses from-zone "+inZone+", to-zone "+outZone+", the original source "+pkt.src+" (source NAT has not run yet), the "+(realDst!==pkt.dst?"translated ":"")+"destination "+realDst+" and the application ("+protocol.toLowerCase()+(protocol==="ICMP"?"":"/"+pkt.dport)+"). "+
      "Zone-pair policies "+inZone+" → "+outZone+" are checked first, in order ("+zoneTried+" configured), then global policies, then the default policy. "+
      (m.scope==="zone"?"Policy "+m.policy.name+" matches: "+polText(m.policy,"zone")+".":m.scope==="global"?"No zone-pair policy matches; global policy "+m.policy.name+" does: "+polText(m.policy,"global")+".":
        "Nothing matches: the default policy, "+(m.permits?"permit-all":"deny-all")+", decides."+hint)+(m.permits?" The session will be installed.":m.policy?.then==="reject"?" The packet is dropped and a TCP RST (or ICMP unreachable) is sent back.":" The packet is dropped silently."),
      [["Policy",polName(m)],["Scope",m.scope==="zone"?"Zone-pair "+inZone+" → "+outZone:m.scope==="global"?"Global":"Default policy"],["Source",pkt.src+" (original)"],["Destination",realDst+(realDst!==pkt.dst?" (translated)":"")],
        ["Application",protocol==="ICMP"?"icmp":protocol.toLowerCase()+"/"+pkt.dport]],
      {badge:{text:(m.permits?"✓ ":"✕ ")+(m.scope==="default"?"default-policy":m.policy.name),tone:m.permits?"permit":"deny"},...(m.permits?{}:{drop:true})});
    if (!m.permits) return finish("deny",{stopText:m.scope==="default"?"Denied by default-policy deny-all":"Denied by policy "+m.policy.name});
    add("reverse-static","Rev static",rstat?"Reverse static NAT: "+pkt.src+" → "+mappedSrc:"Reverse static NAT: no match",
      rstat?"Static rule "+rstat.rule.id+" (rule-set "+rstat.ruleSet.id+", from "+ctxText(rstat.ruleSet.from,S)+") also works in reverse: its host address "+pkt.src+" leaves toward zone "+outZone+" as "+mappedSrc+". Reverse static NAT is checked before source NAT and takes precedence over it.":
        (rstatInactive?"Static rule-set "+rstatInactive.ruleSet.id+" covers "+pkt.src+" but is inactive in this configuration: no reverse static translation. ":"No static rule-set toward "+outIfl+" or zone "+outZone+" has "+pkt.src+" as a host address. ")+"Source NAT is next.",
      [["Rule",rstat?rstat.ruleSet.id+" / "+rstat.rule.id:rstatInactive?"None ("+rstatInactive.ruleSet.id+" inactive)":"None"],["Source",rstat?pkt.src+" → "+mappedSrc:pkt.src+" (unchanged)"]],
      rstat?{badge:{text:"static → "+mappedSrc,tone:"rewrite"}}:{});
    const snatText=snat?(snat.rule.then==="off"?"rule "+snat.rule.id+" matches with source-nat off: the source stays "+pkt.src+" and the rules after it are not checked.":
      "rule "+snat.rule.id+" matches: source-nat "+(snat.rule.then==="interface"?"interface":"pool "+snat.rule.then.pool)+", so "+sp(pkt.src,pkt.sport)+" becomes "+sp(mappedSrc,mappedSport)+(snat.rule.then==="interface"?", the address of "+outIfl:"")+", with port translation (port ≈)."):"";
    add("snat","SNAT",rstat?"Source NAT: skipped":snat?(pat?"Source NAT "+pkt.src+" → "+mappedSrc:"Source NAT off ("+snat.rule.id+")"):"Source NAT: no match",
      rstat?"Skipped: reverse static NAT already translated the source, and it takes precedence over source NAT.":
      snat?"Source rule-set "+snat.ruleSet.id+" (from "+ctxText(snat.ruleSet.from,S)+" to "+ctxText(snat.ruleSet.to,S)+") applies (precedence: interface, then zone, then routing-instance). Its rules are checked in order: "+snatText+" Source NAT runs after the policy, so the policy saw the original source.":
        "No source rule-set from "+inZone+" to "+outZone+" has a rule for "+pkt.src+": the source stays "+pkt.src+".",
      [["Rule",rstat?"Skipped: reverse static matched":snat?snat.ruleSet.id+" / "+snat.rule.id:"None"],["Source",rstat?mappedSrc+" (from reverse static)":pat?sp(pkt.src,pkt.sport)+" → "+sp(mappedSrc,mappedSport)+" ≈":pkt.src+" (unchanged)"]],
      pat&&!rstat?{badge:{text:"SNAT → "+mappedSrc,tone:"rewrite"}}:snat&&!rstat?{badge:{text:"source-nat off",tone:"permit"}}:{});
    if (noSyn) {
      add("setup","Session","Dropped: first pak not syn",
        "Policy "+pName+" permits, so "+fw+" would now create the session, but the packet is not a SYN and the TCP SYN check is on (the default): it is dropped and no session is installed (\"packet dropped, first pak not syn\", ≈). "+
        "Fix the path so both directions cross the same SRX; set security flow tcp-session no-syn-check turns the check off for every session and is the last resort.",
        [["Session","None"],["TCP flags","ACK (not SYN)"],["Policy",pName]],{drop:true,badge:{text:"✕ first pak not syn",tone:"deny"}});
      return finish("deny",{stopText:"Dropped: first packet not SYN"});
    }
    add("setup","Session","Install session "+sessId+" ≈",
      "The policy permits, so the session is installed with two wings: In "+sp(pkt.src,pkt.sport)+" → "+sp(pkt.dst,pkt.dport)+" on "+inIfl+", and Out "+sp(realDst,pkt.dport)+" → "+sp(mappedSrc,mappedSport)+" on "+outIfl+
      " (the reply as it will arrive, translations reversed). Later packets in either direction match a wing and take the fast path.",
      [["Session",sessId+" ≈"],["Policy",pName],["In wing",sp(pkt.src,pkt.sport)+" → "+sp(pkt.dst,pkt.dport)],["Out wing",sp(realDst,pkt.dport)+" → "+sp(mappedSrc,mappedSport)+(pat?" ≈":"")]]);
    if (noHost) {
      add("stop","No host","Unreachable: nothing answers ARP for "+realDst,"The route says "+realDst+" is connected on "+outIfl+", but no host has that address: the ARP request gets no reply and the packet is dropped.",
        [["Interface",outIfl],["Result","No ARP reply → drop"]],{drop:true});
      return finish("unreachable",{stopText:"No host at "+realDst});
    }
    add("egress","Egress","Out of "+outIfl+" to "+nextHop,
      fw+" resolves "+nextHop+(route.connected?" (the destination itself, connected)":" (the route's next hop)")+" with ARP on "+outIfl+" and rewrites the Ethernet header: source "+(jmac(outIf.mac)??"its "+outIfl+" MAC")+", destination "+(nextHopMac??nextHop+"'s MAC")+".",
      [["Interface",outIfl],["Next hop",nextHop+(route.connected?" (connected)":"")]]);
    add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outIfl+(route.connected?" to "+dstLabel+".":" to "+nextHop+", which routes it on to "+realDst+".")+
      (mappedSrc!==pkt.src?" The receiver sees the source "+mappedSrc+", never "+pkt.src+".":""),[["Host",dstLabel],["Source seen",sp(mappedSrc,mappedSport)]]);
    return finish("deliver");
  }

  // ---- Use cases ----
  const schema={
    hosts:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address",type:"text"}],
    interfaces:[{key:"ip",label:"Address/prefix",type:"text"}],
    routes:[{key:"prefix",label:"Prefix",type:"text"},{key:"nextHop",label:"Next hop",type:"text"}]};
  const typeLabels={hosts:"Host",interfaces:"Interface",routes:"Route"};
  const packs=[
    {id:"trust-internet",group:"NAT",title:"Trust → Internet (interface source NAT)",
      summary:"PC-1 opens a web session to the Internet. No static or destination rule matches, the route picks ge-0/0/0.0 (zone untrust), and policy trust-to-internet permits it on the original source. Only then does source rule-set trust-to-untrust translate the source to the interface address.",
      presets:[
        {id:"snat",label:"PC-1 → Internet host",flow:{source:"pc1",destination:"inet1"}},
        {id:"outside-down",label:"ge-0/0/0.0 down: no route",flow:{source:"pc1",destination:"inet1",unavailableSpine:"outside"}}],
      verify:["show security flow session source-prefix {hosts.pc1.ip}/32  (Policy name: trust-to-internet · In: {hosts.pc1.ip}/51000 --> {hosts.inet1.ip}/443 · Out: {hosts.inet1.ip}/443 --> 203.0.113.1/<port>)",
        "show security nat source rule trust-out  (From zone: trust, To zone: untrust, Action: interface, Translation hits)",
        "show security match-policies from-zone trust to-zone untrust source-ip {hosts.pc1.ip} destination-ip {hosts.inet1.ip} source-port 51000 destination-port 443 protocol tcp  (Policy: trust-to-internet, action-type: permit)",
        "show route {hosts.inet1.ip} table inet.0  (0.0.0.0/0 *[Static/5] > to {routes.default.nextHop} via ge-0/0/0.0)"]},
    {id:"dnat",group:"NAT",title:"Internet → DMZ web (destination NAT)",
      summary:"An Internet host connects to 203.0.113.10. Destination rule-set from-untrust translates it to 172.16.1.10 before the route lookup; the route to 172.16.1.10 leaves by ge-0/0/2.0, so the to-zone is dmz, and policy inbound-web1 names WEB1, the real address. Port 80 matches no policy: default-policy deny-all.",
      presets:[
        {id:"dnat",label:"Internet → Web-1 (443)",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"dnat-80",label:"Internet → Web-1 (80): default-policy",flow:{source:"inet1",destination:"web1",dstPort:80}}],
      verify:["show security nat destination rule web1-dnat  (From zone: untrust, Destination addresses: 203.0.113.10, Action: web1-pool, Translation hits)",
        "show security nat destination pool web1-pool  (Address range {hosts.web1.ip} - {hosts.web1.ip})",
        "show security match-policies from-zone untrust to-zone dmz source-ip {hosts.inet1.ip} destination-ip {hosts.web1.ip} source-port 51000 destination-port 443 protocol tcp  (Policy: inbound-web1)",
        "show log flow-trace  (flow_first_policy_search: policy search from zone untrust-> zone dmz)"]},
    {id:"public-ip",group:"Policy",title:"Policy on the public address",
      summary:"The common mistake: policy inbound-web1 names WEB1-PUBLIC (203.0.113.10). Destination NAT runs before the policy lookup, so the policy sees 172.16.1.10; nothing matches, and the default policy (deny-all) drops it.",
      presets:[
        {id:"real",label:"Policy names WEB1 (real): permitted",flow:{source:"inet1",destination:"web1",dstPort:443}},
        {id:"public",label:"Policy names WEB1-PUBLIC: default-policy",flow:{source:"inet1",destination:"web1",dstPort:443,publicIp:true}}],
      verify:["show security match-policies from-zone untrust to-zone dmz source-ip {hosts.inet1.ip} destination-ip {hosts.web1.ip} source-port 51000 destination-port 443 protocol tcp  (the translated address: with WEB1-PUBLIC in the policy, default-policy-logical-system-00 ≈)",
        "show security policies from-zone untrust to-zone dmz detail  (Destination addresses: WEB1 must be {hosts.web1.ip}/32)",
        "show log flow-trace  (Denied by policy default-policy-logical-system-00, dropping pkt ≈)"]},
    {id:"static",group:"NAT",title:"Static NAT both ways",
      summary:"With rule-set web1-static active, static NAT is looked up before destination NAT and wins: 203.0.113.10 → 172.16.1.10, destination NAT not consulted. It is bidirectional: Web-1's own outbound traffic leaves as 203.0.113.10 by reverse static NAT, which beats the dmz-to-untrust interface rule. Without it, Web-1 leaves as 203.0.113.1.",
      presets:[
        {id:"static-in",label:"Internet → Web-1: static beats destination NAT",flow:{source:"inet1",destination:"web1",dstPort:443,staticEnabled:true}},
        {id:"static-out",label:"Web-1 → Internet: reverse static (203.0.113.10)",flow:{source:"web1",destination:"inet1",dstPort:443,staticEnabled:true}},
        {id:"dmz-out",label:"Web-1 → Internet without it: interface NAT",flow:{source:"web1",destination:"inet1",dstPort:443}}],
      verify:["activate security nat static rule-set web1-static · commit",
        "show security nat static rule web1  (From zone: untrust, Destination addresses: 203.0.113.10, Host addresses: {hosts.web1.ip}, Translation hits)",
        "show security flow session source-prefix {hosts.web1.ip}/32  (Out: {hosts.inet1.ip}/443 --> 203.0.113.10/51000: reverse static, not the interface address)"]},
    {id:"vpn",group:"NAT",title:"VPN traffic: source-nat off",
      summary:"Traffic from the trust network to the VPN partner must keep its real source. Rule vpn-no-nat comes first in rule-set trust-to-untrust and says source-nat off; rules are checked in order, so the interface rule after it is never reached. The same host to the Internet still gets interface NAT.",
      presets:[
        {id:"vpn",label:"PC-1 → VPN partner: source-nat off",flow:{source:"pc1",destination:"vpn1"}},
        {id:"internet",label:"PC-1 → Internet: interface NAT",flow:{source:"pc1",destination:"inet1"}}],
      verify:["show security nat source rule vpn-no-nat  (Match: destination 192.168.50.0/24, Action: off, Translation hits)",
        "show configuration security nat source rule-set trust-to-untrust  (rule vpn-no-nat before rule trust-out; insert security nat source rule-set trust-to-untrust rule vpn-no-nat before rule trust-out)",
        "show security flow session destination-prefix {hosts.vpn1.ip}/32  (Out: {hosts.vpn1.ip}/443 --> {hosts.pc1.ip}/51000: no translation)"]},
    {id:"order",group:"Policy",title:"Policy order: zone-pair, global, default",
      summary:"No zone-pair policy exists from trust to dmz, so the global policy admin-ssh-to-dmz permits SSH from PC-1 to Web-1. HTTPS matches no zone-pair and no global policy: default-policy deny-all. Nothing permits dmz → trust: the default policy again.",
      presets:[
        {id:"global-ssh",label:"PC-1 → Web-1 (SSH): global policy",flow:{source:"pc1",destination:"web1",dstPort:22}},
        {id:"https",label:"PC-1 → Web-1 (443): default-policy",flow:{source:"pc1",destination:"web1",dstPort:443}},
        {id:"dmz-trust",label:"Web-1 → PC-1 (443): default-policy",flow:{source:"web1",destination:"pc1",dstPort:443}}],
      verify:["show security policies global  (admin-ssh-to-dmz: match from-zone trust to-zone dmz, application junos-ssh)",
        "show security match-policies from-zone trust to-zone dmz source-ip {hosts.pc1.ip} destination-ip {hosts.web1.ip} source-port 51000 destination-port 22 protocol tcp",
        "show security policies default-policy  (Default policy: deny-all)"]},
    {id:"state",group:"State",title:"Sessions, asymmetric return and spoofing",
      summary:"A reply matches the Out wing of the session its first packet installed: fast path, no policy, the translation reversed. Without a session a TCP packet that is not a SYN still takes the first path: if no policy permits it, the policy drops it; if one does, it is dropped when the session would be created (first pak not syn). PC-1's address arriving on ge-0/0/0.0 is dropped by the ip spoofing screen of zone untrust: without that screen the SRX does no reverse path check at all.",
      presets:[
        {id:"reply",label:"Web-1 replies (destination NAT reversed)",flow:{source:"web1",destination:"inet1",srcPort:443,dstPort:51000,reply:true}},
        {id:"snat-reply",label:"Internet replies to PC-1 (source NAT reversed)",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,reply:true}},
        {id:"asymmetric",label:"PC-1 → Internet, SYN took another path: first pak not syn",flow:{source:"pc1",destination:"inet1",asymmetric:true}},
        {id:"asymmetric-return",label:"Asymmetric return to PC-1: default-policy first",flow:{source:"inet1",destination:"pc1",srcPort:443,dstPort:51000,asymmetric:true}},
        {id:"spoof",label:"PC-1's address on ge-0/0/0.0: ip spoofing",flow:{source:"pc1",destination:"web1",dstPort:443,spoof:true}}],
      verify:["show security flow session source-prefix {hosts.inet1.ip}/32  (In and Out wings, Policy name)",
        "show log flow-trace  (packet dropped, first pak not syn ≈)",
        "show security screen statistics zone untrust  (IP spoofing counter)",
        "show configuration security zones security-zone untrust host-inbound-traffic  (system-services { ping; }: traffic to the SRX itself is decided here, not by policies)"]},
    {id:"proxy-arp",group:"NAT",title:"Proxy-ARP for a translated address",
      summary:"203.0.113.10 is inside the ge-0/0/0.0 subnet but belongs to no interface: the upstream router ARPs for it, and only a proxy-ARP entry makes the SRX answer. Without it the packet is never sent to the SRX. Interface source NAT needs no entry: the replies are addressed to the interface itself.",
      presets:[
        {id:"no-proxy-arp",label:"Internet → Web-1 without proxy-ARP: never arrives",flow:{source:"inet1",destination:"web1",dstPort:443,noProxyArp:true}},
        {id:"interface-nat",label:"PC-1 → Internet without proxy-ARP: unaffected",flow:{source:"pc1",destination:"inet1",noProxyArp:true}}],
      verify:["show security nat proxy-arp  (Interface name ge-0/0/0.0 · Address 203.0.113.10/32 · Status)",
        "set security nat proxy-arp interface ge-0/0/0.0 address 203.0.113.10/32",
        "show arp no-resolve interface ge-0/0/0.0  (on the upstream router: an entry for 203.0.113.10 with the SRX's MAC)"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>{
    const f=preset.flow, S=cfg.srx;
    return Boolean(S)&&f.source!==f.destination&&Boolean(find(cfg,"hosts",f.source))&&Boolean(find(cfg,"hosts",f.destination))&&
      (!f.publicIp||Boolean(S.mistakes?.publicIp))&&(!f.noProxyArp||Boolean(S.mistakes?.noProxyArp))&&(!f.staticEnabled||Boolean(S.nat?.static?.length))&&
      (f.unavailableSpine===undefined||Boolean(find(cfg,"interfaces",f.unavailableSpine)));
  };
  const unavailableReason=(preset,cfg)=>!cfg.srx?"needs an srx section in the configuration":
    preset.flow.publicIp&&!cfg.srx.mistakes?.publicIp?"needs srx.mistakes.publicIp (the policy to rewrite)":preset.flow.noProxyArp&&!cfg.srx.mistakes?.noProxyArp?"needs srx.mistakes.noProxyArp":
    preset.flow.staticEnabled&&!cfg.srx.nat?.static?.length?"needs a static rule-set in srx.nat.static":undefined;
  function entitiesFor(pack,cfg) {
    const hosts=new Set(), ifs=new Set();
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) { const h=find(cfg,"hosts",id); if (h) { hosts.add(h.id); ifs.add(h.interface); } }
    return [...[...hosts].map((id)=>({type:"hosts",id})),...[...ifs].map((id)=>({type:"interfaces",id})),...cfg.routes.map(({id})=>({type:"routes",id}))];
  }
  const useCases=Core.useCaseKit({schema,typeLabels,packs,available,unavailableReason,resolveFlow,entitiesFor});

  // ---- What the app shows in SRX mode ----
  const ui={
    viewLabel:"FIREWALL",
    tagline:"Follow a packet through a Juniper SRX in the flow-mode first-path order: screens, static NAT, destination NAT, route, zones, policy on the translated destination, reverse static and source NAT, then the session.",
    summary:(cfg)=>({title:cfg.srx.name+" · "+cfg.interfaces.length+" interfaces · flow mode",
      cards:cfg.interfaces.map((i)=>{const z=cfg.srx.zones.find((x)=>x.interfaces.includes(i.id));return {title:cfg.srx.interfaces[i.id]+" · zone "+(z?.id??"none"),info:i.ip+(z?.screen?" · screen "+z.screen:"")+" · inet.0"};})}),
    focusTargets:(cfg)=>[["srx1",cfg.srx.name]],
    endpoints:(cfg)=>[...cfg.hosts.map((h)=>[h.id,h.name+" · "+h.ip+" ("+cfg.srx.interfaces[h.interface]+")"]),["ext","Another address (any interface, by route)…"]],
    failable:{label:"Interface down",choices:(cfg)=>cfg.interfaces.map(({id})=>[id,cfg.srx.interfaces[id]])},
    options:[
      {key:"reply",label:"Reply in an existing session",default:false,title:"The packet answers a session the other direction installed: if that direction was permitted, it matches the session's Out wing and takes the fast path."},
      {key:"asymmetric",label:"First packet took another path (asymmetric)",default:false,title:"A packet whose SYN never crossed this SRX: no session. It takes the first path; if a policy permits it, it is dropped when the session would be created (first pak not syn)."},
      {key:"spoof",label:"Source address arrives on another interface",default:false,title:"The packet carries the source's address but enters on another interface: the ip spoofing screen, if the zone has one, drops it."},
      {key:"publicIp",label:"Policy on the public address",default:false,title:"Rewrite the policy in srx.mistakes.publicIp to name the public (pre-NAT) address instead of the real one."},
      {key:"staticEnabled",label:"Static NAT rule-set active",default:false,title:"Activate the static NAT rule-set: it is looked up before destination NAT and translates both ways."},
      {key:"noProxyArp",label:"Proxy-ARP removed",default:false,title:"Remove the proxy-ARP entries: nothing answers ARP for a translated address on the ingress subnet."}],
    flowFacts:(run)=>[["Source",run.source.name],["Destination",run.host],["Session",run.steps.find((s)=>s.id==="session")?.badge?.tone==="permit"?"Existing (fast path)":"New (first path)"]],
    choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
    mapperIntro:"Replace the sample values with your own: host and interface addresses and the routes. Logical interfaces, zones, screens, the address book, NAT rule-sets and policies are in the srx section of the JSON. "+
      "IDs stay the same, so the traces keep working.",
    editorIntro:"Import a Packet Walk firewall JSON file or edit it below. SRX mode reads the shared interfaces, routes and hosts, and the srx section: interfaces (each interface ID → its logical interface), zones (interfaces, screen, hostInbound), "+
      "screens (ipSpoofing), addresses (the global address book), nat (static, destination and source rule-sets with from and to contexts and ordered rules, pools, proxyArp), policies (from, to, name, source, destination, application, then), "+
      "global policies, defaultPolicy, staticEnabled and mistakes (what a preset changes). The same file works in every vendor mode. Valid configurations are saved in this browser.",
    notes:["The Firewall pack in Juniper SRX mode models one SRX in flow mode (Junos 23.x, unified policies off), the default routing instance (inet.0) and layer 3 logical interfaces in security zones. A packet that matches no session takes the first path in the documented order: "+
      "screens of the ingress zone, static NAT, destination NAT (not consulted when static NAT matched), route lookup on the translated destination, the to-zone from the egress interface, the policy lookup, reverse static NAT, source NAT (not consulted when reverse static matched), then the session is installed with an In and an Out wing. "+
      "The policy therefore sees the translated destination and the original source. Policies are checked zone-pair first (in order), then global, then the default policy (deny-all); intra-zone traffic also needs a policy. "+
      "NAT rule-sets are chosen by context, interface before zone before routing-instance (for source NAT the to context first), and rules are checked in order, first match wins; when no rule in a rule-set matches, the twin tries the next rule-set (≈, not documented). "+
      "A translated address in an interface subnet needs proxy-ARP. The SRX does no reverse path check unless rpf-check (unicast RPF on the interface, not modelled) or the ip spoofing screen is configured. A packet that matches a session's wing takes the fast path (screens, the wing's translation, no policy); a TCP packet that is not a SYN without a session is dropped.",
      "Traffic to the SRX itself (its interface addresses) is decided by host-inbound-traffic on the zone or interface (and a filter on lo0.0), not by transit policies; the twin explains it and stops there. "+
      "Not modelled: unified policies and AppFW, IDP, content security, ALGs, persistent NAT, NAT pool port ranges and overflow, NAT64 and IPv6, other routing instances, logical systems and tenants, chassis cluster, packet mode and selective packet services, services offload, IPsec (the VPN partner is only routed), "+
      "per-packet firewall filters and policers, junos-host zone policies, and screens other than ip spoofing. Flow trace lines, session IDs, policy indexes, counters and translated ports are illustrative (≈); output varies by release."],
    links:[["Juniper: Flow-Based and Packet-Based Processing User Guide for Security Devices (traffic processing on SRX Series)","https://www.juniper.net/documentation/us/en/software/junos/flow-packet-processing/index.html"],
      ["Juniper: Network Address Translation User Guide (static, destination and source NAT, rule-set precedence, proxy ARP)","https://www.juniper.net/documentation/us/en/software/junos/nat/index.html"],
      ["Juniper: Security Policies User Guide (zone-pair, global and default policies)","https://www.juniper.net/documentation/us/en/software/junos/security-policies/index.html"],
      ["RFC 3022: Traditional NAT (NAPT/PAT)","https://www.rfc-editor.org/rfc/rfc3022"]],
  };

  return {trace,validate,useCases,ui,policyLookup,natLookup,checkFor};
})();

if (typeof module!=="undefined") module.exports=SrxLab;
