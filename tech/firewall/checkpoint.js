"use strict";
// Firewall pack, Check Point dialect (Gaia R81.20 security gateway, one gateway, no cluster): the same network (interfaces,
// hosts, routes) with Gaia interface names, interface topology (Leads To) and anti-spoofing, network objects with their
// automatic NAT, ordered and inline Access Control layers, implied rules, manual NAT rules and SecureXL from cfg.checkpoint.
// trace() is a pure function.
//
// First packet (firewall path, F2F): ingress (i) → SecureXL lookup (miss) → anti-spoofing (Leads To) → connections table
// (miss) → each ordered layer (first match, inline layers, cleanup; on the original packet) → NAT rule base (first match on the
// original packet) → destination NAT (I, client side) → Gaia route on the translated destination → outbound (o) → source NAT
// (O) → offload to SecureXL → egress → deliver. Accelerated path (connection known to SecureXL): ingress → securexl (hit) → nat
// (the connection's translation) → egress → deliver. Accept template: ingress → securexl (template hit) → egress → deliver.
const CheckpointLab = (() => {
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Base = typeof FirewallLab!=="undefined" ? FirewallLab : require("./model.js");
  const Config = typeof FirewallConfig!=="undefined" ? FirewallConfig : require("./config.js");
  const {ipNumber,parsePrefix,inPrefix,ipString}=Core.net;
  const standby=["SecureXL","Spoof","Conn","Policy","Policy","NAT","DNAT","Route","Out","SNAT","Offload"];
  // Predefined services the twin knows, plus Any.
  const SERVICES={Any:null,http:["tcp/80"],https:["tcp/443"],ssh:["tcp/22"],telnet:["tcp/23"],"domain-udp":["udp/53"],"echo-request":["icmp"],FW1:["tcp/256"],CPD:["tcp/18191"]};
  const svcOf=(protocol,port)=>protocol==="ICMP"?"icmp":protocol.toLowerCase()+"/"+port;
  const addrOf=(cidr)=>cidr.split("/")[0];
  const prefixOf=(v)=>{const p=parsePrefix(/\//.test(v??"")?v:(v??"")+"/32");return p&&p.network===p.ip?p:null;};
  const covers=(p,ip)=>p!==null&&p!==undefined&&ipNumber(ip)!==null&&inPrefix(p,ipNumber(ip));
  const shift=(ip,from,to)=>ipString(to.network+(ipNumber(ip)-from.network));
  // Gaia prints MACs in colon form (arp -an): 5000.0001.0002 → 50:00:00:01:00:02.
  const cmac=Core.net.colonMac;
  const LEADS={external:"Internet (External)",specific:"Specific",["this-network"]:"This Network (Internal)"};
  const leadsText=(t)=>t.leadsTo==="specific"?"Specific: "+t.objects.join(", "):LEADS[t.leadsTo];

  // ---- Configuration: the checkpoint section, checked against the shared interfaces ----
  function validate(cfg) {
    const index=Config.validate(cfg), C=cfg.checkpoint;
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const name=(v)=>typeof v==="string"&&/^[a-zA-Z][\w.-]{0,62}$/.test(v);
    const unique=(values,label)=>{const seen=new Set();for(const v of values){check(!seen.has(v),"Duplicate "+label+": "+v+".");seen.add(v);}};
    check(C&&typeof C==="object","Check Point mode needs a checkpoint section in the configuration (interfaces, topology, objects, layers, nat).");
    check(typeof C.name==="string"&&C.name.trim()&&C.name.length<=63,"checkpoint.name is the gateway object name, for example CP-GW.");
    const ifIds=new Set(cfg.interfaces.map(({id})=>id)), ifList=[...ifIds].join(", ");
    check(C.interfaces&&typeof C.interfaces==="object","checkpoint.interfaces maps every interface ID ("+ifList+") to its Gaia name, for example eth1.");
    for (const id of Object.keys(C.interfaces)) check(ifIds.has(id),"checkpoint.interfaces: interface "+id+" does not exist.");
    check(cfg.interfaces.every((i)=>typeof C.interfaces[i.id]==="string"&&/^(eth\d+(\.\d+)?|bond\d+(\.\d+)?|Mgmt)$/.test(C.interfaces[i.id])),
      "checkpoint.interfaces maps every interface ID ("+ifList+") to its Gaia name (eth1, bond0, eth1.100 or Mgmt).");
    unique(Object.values(C.interfaces),"checkpoint Gaia interface");
    // Objects (network objects, hosts, the gateway itself) and their automatic NAT.
    check(Array.isArray(C.objects)&&C.objects.length<=500,"checkpoint.objects is a list of up to 500 objects.");
    const objects=new Map();
    for (const o of C.objects) {
      check(o&&name(o.id)&&o.id!=="Any","Each checkpoint.objects entry needs a name (Any is predefined).");
      check(!objects.has(o.id),"Duplicate checkpoint.objects name: "+o.id+".");
      check(["host","network","gateway"].includes(o.type),"checkpoint.objects "+o.id+": type is host, network or gateway.");
      let prefix=null;
      if (o.type==="host") { check(ipNumber(o.value)!==null,"checkpoint.objects "+o.id+": a host holds one address, for example 172.16.1.10."); prefix=prefixOf(o.value); }
      if (o.type==="network") { const p=parsePrefix(o.value??""); check(/\//.test(o.value??"")&&p&&p.network===p.ip,"checkpoint.objects "+o.id+": a network holds a prefix, for example 10.1.1.0/24."); prefix=p; }
      if (o.nat!==undefined) {
        check(o.type!=="gateway","checkpoint.objects "+o.id+": the gateway object has no automatic NAT.");
        check(o.nat.method==="static"||o.nat.method==="hide","checkpoint.objects "+o.id+": nat method is static or hide.");
        if (o.nat.method==="static") check(ipNumber(o.nat.address)!==null&&validOf({...o,prefix}),"checkpoint.objects "+o.id+": static NAT needs a valid address (for a network, its first address).");
        else check(o.nat.behind==="gateway"||ipNumber(o.nat.behind)!==null,"checkpoint.objects "+o.id+": hide NAT is behind gateway or one address.");
      }
      objects.set(o.id,{...o,prefix});
    }
    const objRef=(v)=>v==="Any"||objects.has(v);
    // Interface topology (Leads To) and anti-spoofing.
    check(C.topology&&typeof C.topology==="object","checkpoint.topology gives every interface its Leads To (external, specific or this-network).");
    for (const id of Object.keys(C.topology)) check(ifIds.has(id),"checkpoint.topology: interface "+id+" does not exist.");
    for (const id of ifIds) {
      const t=C.topology[id];
      check(t&&["external","specific","this-network"].includes(t.leadsTo),"checkpoint.topology "+id+": leadsTo is external, specific or this-network.");
      if (t.leadsTo==="specific") check(Array.isArray(t.objects)&&t.objects.length&&t.objects.every((v)=>objects.has(v)&&objects.get(v).type!=="gateway"),"checkpoint.topology "+id+": specific needs objects that exist (hosts or networks).");
    }
    const AS=C.antiSpoofing??{};
    for (const [id,v] of Object.entries(AS)) {
      check(ifIds.has(id),"checkpoint.antiSpoofing: interface "+id+" does not exist.");
      check(["prevent","detect","off"].includes(v),"checkpoint.antiSpoofing "+id+": prevent, detect or off.");
    }
    // Services.
    const services=new Map(Object.entries(SERVICES));
    for (const s of C.services??[]) {
      check(s&&name(s.id)&&!services.has(s.id),"checkpoint.services: each needs a new name (not a predefined one).");
      check(["tcp","udp","icmp"].includes(s.protocol)&&(s.protocol==="icmp"||Number.isInteger(s.port)&&s.port>=1&&s.port<=65535),"checkpoint.services "+s.id+": protocol tcp, udp or icmp, and a port for tcp and udp.");
      services.set(s.id,[s.protocol==="icmp"?"icmp":s.protocol+"/"+s.port]);
    }
    const svcRef=(v)=>services.has(v);
    // Access Control layers.
    check(Array.isArray(C.layers)&&C.layers.length>=1&&C.layers.length<=32,"checkpoint.layers needs 1–32 layers.");
    const layers=new Map();
    for (const l of C.layers) {
      check(l&&name(l.id),"Each checkpoint.layers entry needs a name.");
      check(!layers.has(l.id),"Duplicate checkpoint.layers name: "+l.id+".");
      check(l.type==="ordered"||l.type==="inline","checkpoint.layers "+l.id+": type is ordered or inline.");
      check(l.implicitCleanup===undefined||l.implicitCleanup==="drop"||l.implicitCleanup==="accept","checkpoint.layers "+l.id+": implicitCleanup is drop or accept.");
      layers.set(l.id,l);
    }
    const ordered=C.layers.filter((l)=>l.type==="ordered").map(({id})=>id);
    check(ordered.length>=1,"checkpoint.layers needs at least one ordered layer.");
    const usedInline=new Map();
    for (const l of C.layers) {
      check(Array.isArray(l.rules)&&l.rules.length>=1&&l.rules.length<=200,"checkpoint.layers "+l.id+" needs 1–200 rules.");
      unique(l.rules.map((r)=>r.no),"rule number in layer "+l.id);
      for (const r of l.rules) {
        const w="checkpoint.layers "+l.id+" rule "+r.no;
        check(Number.isInteger(r.no)&&r.no>=1,"checkpoint.layers "+l.id+": every rule has a number (1, 2, …).");
        check(typeof r.name==="string"&&r.name.length<=63,w+" needs a name.");
        for (const k of ["source","destination"]) check(Array.isArray(r[k])&&r[k].length&&r[k].every(objRef),w+": "+k+" names objects that exist (or Any).");
        check(Array.isArray(r.service)&&r.service.length&&r.service.every(svcRef),w+": service names services that exist ("+[...services.keys()].join(", ")+").");
        if (r.action&&typeof r.action==="object") {
          const t=layers.get(r.action.inline);
          check(t&&t.type==="inline",w+": inline layer "+r.action.inline+" does not exist.");
          check(l.type==="ordered",w+": an inline layer inside an inline layer is not modelled.");
          check(!usedInline.has(t.id),w+": inline layer "+t.id+" is already used by "+usedInline.get(t.id)+".");
          usedInline.set(t.id,l.id+" rule "+r.no);
        } else check(["accept","drop","reject"].includes(r.action),w+": action is accept, drop, reject or {inline:<layer>}.");
      }
    }
    for (const l of C.layers) if (l.type==="inline") check(usedInline.has(l.id),"checkpoint.layers "+l.id+": no rule uses this inline layer.");
    // Implied rules.
    const implied=C.implied??[];
    for (const im of implied) {
      check(im&&typeof im.name==="string"&&["first","before-last","last"].includes(im.position),"checkpoint.implied: each has a name and a position (first, before-last, last).");
      check(Array.isArray(im.services)&&im.services.every(svcRef),"checkpoint.implied "+im.name+": services that exist.");
    }
    // NAT.
    const N=C.nat??{};
    const manualOk=(list,where)=>{
      check(Array.isArray(list)&&list.length<=200,where+" is a list of up to 200 manual rules.");
      unique(list.map((r)=>r.no),where+" rule number");
      for (const r of list) {
        const w=where+" rule "+r.no, o=r.original??{}, t=r.translated??{};
        check(Number.isInteger(r.no)&&r.no>=1&&(r.position==="top"||r.position==="bottom"),w+": a number and a position (top or bottom).");
        check(objRef(o.source)&&objRef(o.destination)&&svcRef(o.service),w+": the original source, destination and service name objects and services that exist (or Any).");
        check(t.source==="original"||objects.has(t.source?.object)&&(t.source.method==="static"||t.source.method==="hide"),w+": translated source is original or {object, method static or hide}, with an object that exists.");
        check(t.destination==="original"||objects.get(t.destination?.object)?.type==="host",w+": translated destination is original or {object} naming a host that exists.");
        check(t.service===undefined||t.service==="original",w+": translated service is original (port translation is not modelled).");
      }
    };
    manualOk(N.manual??[],"checkpoint.nat.manual");
    for (const k of ["clientSide","automaticArp","mergeManualArp","bidirectional"]) check(N[k]===undefined||typeof N[k]==="boolean","checkpoint.nat."+k+" is true or false.");
    const arpOk=(e,where)=>{
      check(e&&ifIds.has(e.interface),where+": interface "+e?.interface+" does not exist.");
      check(covers(index.subnets.get(e.interface),e.address),where+" "+e.address+": the address must be inside the subnet of "+e.interface+".");
      check(ipNumber(e.real)!==null,where+" "+e.address+": real is the address whose MAC answers (the interface address).");
    };
    for (const e of C.proxyArp??[]) arpOk(e,"checkpoint.proxyArp");
    for (const [k,keys] of [["secureXL",["enabled","acceptTemplates","natTemplates"]],["stateful",["dropOutOfStateTcp"]]])
      for (const key of keys) check(C[k]?.[key]===undefined||typeof C[k][key]==="boolean","checkpoint."+k+"."+key+" is true or false.");
    const mk=C.mistakes??{};
    for (const key of Object.keys(mk)) check(["manualNat","publicInRule"].includes(key),"checkpoint.mistakes: "+key+" is not known (manualNat, publicInRule).");
    if (mk.manualNat) {
      check(objects.get(mk.manualNat.object)?.nat,"checkpoint.mistakes.manualNat names an object with automatic NAT.");
      manualOk(mk.manualNat.rules,"checkpoint.mistakes.manualNat");
      if (mk.manualNat.proxyArp) arpOk(mk.manualNat.proxyArp,"checkpoint.mistakes.manualNat.proxyArp");
    }
    if (mk.publicInRule) {
      const p=mk.publicInRule, l=layers.get(p.layer);
      check(l&&l.type==="ordered","checkpoint.mistakes.publicInRule names an ordered layer that exists.");
      check(objects.has(p.add),"checkpoint.mistakes.publicInRule: object "+p.add+" does not exist.");
      check(Array.isArray(p.rules)&&p.rules.every((n)=>Boolean(ruleAt(layers,p.layer,n))),"checkpoint.mistakes.publicInRule: rules are numbers like 3 or 3.1 in layer "+p.layer+".");
    }
    const cpIfs=new Map(Object.entries(C.interfaces));
    const cpNat={clientSide:N.clientSide!==false,automaticArp:N.automaticArp!==false,mergeManualArp:N.mergeManualArp!==false,bidirectional:N.bidirectional!==false};
    return {...index,cpIfs,objects,services,layers,ordered,implied,cpNat,natRules:autoNat(cfg,objects),topologyOf:(id)=>C.topology[id],antiSpoofingOf:(id)=>AS[id]??"prevent"};
  }
  // The valid (NAT) prefix of an object with automatic static NAT: the same size as the object.
  const validOf=(o)=>{const p=o.nat?.method==="static"&&o.prefix?parsePrefix(o.nat.address+"/"+o.prefix.length):null;return p&&p.network===p.ip?p:null;};
  // "3" → rule 3 of the layer; "3.1" → rule 1 of the inline layer rule 3 uses.
  function ruleAt(layers,layerId,ref) {
    const [a,b]=String(ref).split(".").map(Number), r=layers.get(layerId)?.rules.find((x)=>x.no===a);
    if (!r||b===undefined) return r;
    return r.action?.inline?layers.get(r.action.inline)?.rules.find((x)=>x.no===b):undefined;
  }

  // ---- The NAT rule base as SmartConsole shows it: manual top, automatic static, automatic hide, manual bottom ----
  // Automatic rules are derived from the objects (never stored): two per static object (source, then destination), two per hide
  // object (X → X = Original, then X → Any hidden); hosts before networks (≈ finer order), then the order of the objects.
  function autoNat(cfg,objects,manual=cfg.checkpoint.nat?.manual??[]) {
    const rules=[], byNo=(a,b)=>a.no-b.no;
    const kindOrder=(o)=>o.type==="host"?0:1;
    const withNat=(m)=>[...objects.values()].filter((o)=>o.nat?.method===m).map((o,i)=>[o,i]).sort((a,b)=>kindOrder(a[0])-kindOrder(b[0])||a[1]-b[1]).map(([o])=>o);
    const orig={source:"original",destination:"original",service:"original"};
    for (const r of manual.filter((x)=>x.position==="top").sort(byNo)) rules.push({kind:"manual-top",manual:r.no,original:r.original,translated:{...orig,...r.translated}});
    for (const o of withNat("static")) {
      rules.push({kind:"static",auto:o.id,side:"source",original:{source:o.id,destination:"Any",service:"Any"},translated:{...orig,source:{object:o.id,method:"static",address:o.nat.address}}});
      rules.push({kind:"static",auto:o.id,side:"destination",validDst:true,original:{source:"Any",destination:o.id,service:"Any"},translated:{...orig,destination:{object:o.id}}});
    }
    for (const o of withNat("hide")) {
      rules.push({kind:"hide",auto:o.id,side:"source",original:{source:o.id,destination:o.id,service:"Any"},translated:orig});
      rules.push({kind:"hide",auto:o.id,side:"source",original:{source:o.id,destination:"Any",service:"Any"},translated:{...orig,source:{object:o.id,method:"hide",behind:o.nat.behind}}});
    }
    for (const r of manual.filter((x)=>x.position==="bottom").sort(byNo)) rules.push({kind:"manual-bottom",manual:r.no,original:r.original,translated:{...orig,...r.translated}});
    return rules.map((r,i)=>({no:i+1,...r}));
  }
  const natKind=(r)=>r.kind==="static"?"automatic static":r.kind==="hide"?"automatic hide":"manual";
  const natName=(r)=>r.no+" ("+natKind(r)+")";

  // ---- Object matching ----
  // An object matches its own address. With original (the Access Control rule base), an object with automatic static NAT also
  // matches its valid (NAT) address (≈ the owner's ruling: rules name the real object). The gateway object matches its interfaces.
  function matchesObject(index,objId,ip,opt={}) {
    if (objId==="Any") return true;
    const o=index.objects.get(objId);
    if (!o) return false;
    if (o.type==="gateway") return [...index.interfaces.values()].some((i)=>addrOf(i.ip)===ip);
    if (opt.valid) return covers(validOf(o),ip);
    return covers(o.prefix,ip)||Boolean(opt.original&&covers(validOf(o),ip));
  }
  const svcMatch=(index,list,protocol,port)=>list.some((s)=>index.services.get(s)===null||index.services.get(s)?.includes(svcOf(protocol,port)));

  // ---- Access Control: one ordered layer (first match; an inline layer's own result is final; implied rules at their positions) ----
  // pkt = {src, dst, protocol, dport, toGateway}. Implied rules are part of the first ordered layer and only concern the gateway.
  function policyLookup(index,layerId,pkt,L=index.layers) {
    const layer=L.get(layerId), first=index.ordered[0]===layerId;
    const implied=first&&pkt.toGateway?index.implied:[], tried=[];
    const hit=(r)=>r.source.some((o)=>matchesObject(index,o,pkt.src,{original:true}))&&r.destination.some((o)=>matchesObject(index,o,pkt.dst,{original:true}))&&
      svcMatch(index,r.service,pkt.protocol,pkt.dport);
    const isCleanup=(r,l)=>l.rules[l.rules.length-1]===r&&[r.source,r.destination,r.service].every((x)=>x.length===1&&x[0]==="Any");
    const impliedAt=(pos)=>{
      for (const im of implied.filter((x)=>x.position===pos)) { const m=svcMatch(index,im.services,pkt.protocol,pkt.dport); tried.push({name:im.name,position:pos,match:m}); if (m) return im; }
      return null;
    };
    const done=(x)=>({layer:layerId,implied:null,cleanup:null,parent:null,inline:null,...x,tried});
    let im=impliedAt("first");
    if (im) return done({rule:null,path:[],action:"accept",implied:im.name});
    for (const [i,r] of layer.rules.entries()) {
      if (i===layer.rules.length-1&&(im=impliedAt("before-last"))) return done({rule:null,path:[],action:"accept",implied:im.name});
      if (!hit(r)) continue;
      if (r.action?.inline) {
        const sub=L.get(r.action.inline), s=sub.rules.find(hit);
        if (s) return done({rule:s,parent:r,inline:sub.id,path:[String(r.no),r.no+"."+s.no],action:s.action,cleanup:isCleanup(s,sub)?"explicit":null});
        return done({rule:null,parent:r,inline:sub.id,path:[String(r.no)],action:sub.implicitCleanup??"drop",cleanup:"implicit"});
      }
      return done({rule:r,path:[String(r.no)],action:r.action,cleanup:isCleanup(r,layer)?"explicit":null});
    }
    if (!layer.rules.length&&(im=impliedAt("before-last"))) return done({rule:null,path:[],action:"accept",implied:im.name});
    if ((im=impliedAt("last"))) return done({rule:null,path:[],action:"accept",implied:im.name});
    return done({rule:null,path:[],action:layer.implicitCleanup??"drop",cleanup:"implicit"});
  }
  // Every ordered layer must accept: the lookup stops at the first layer that does not.
  function policyAll(index,pkt,L=index.layers) {
    const out=[];
    for (const id of index.ordered) { const m=policyLookup(index,id,pkt,L); out.push(m); if (m.action!=="accept") break; }
    return out;
  }
  const ruleNo=(m)=>m.path.length===2?m.path[1]:m.path[0]??"";
  const ruleLabel=(m)=>m.implied?"Implied: "+m.implied:m.rule?ruleNo(m)+" "+m.rule.name:m.inline?m.path[0]+" → "+m.inline+" implicit cleanup":"Implicit cleanup";

  // ---- NAT rule base: first match on the original packet; a manual rule decides both sides; with bidirectional NAT one
  // automatic rule for the source and one for the destination may both apply ----
  function natLookup(index,pkt,rules=index.natRules) {
    const hit=(r)=>matchesObject(index,r.original.source,pkt.src)&&matchesObject(index,r.original.destination,pkt.dst,r.validDst?{valid:true}:{})&&
      svcMatch(index,[r.original.service],pkt.protocol,pkt.dport);
    const first=rules.find(hit);
    if (!first) return {};
    if (first.kind.startsWith("manual")) return {source:first,destination:first,manual:true};
    const out={[first.side]:first};
    if (index.cpNat.bidirectional) {
      const other=first.side==="source"?"destination":"source", second=rules.find((r)=>!r.kind.startsWith("manual")&&r.side===other&&hit(r));
      if (second) out[other]=second;
    }
    return out;
  }

  // ---- One command per step: Gaia expert mode or clish on the gateway, or a SmartConsole view ----
  function checkFor(s,c) {
    const gw=(cmd,why,approx=true)=>({on:c.gw,cmd,why,approx});
    const sc=(cmd,why,approx=true)=>({on:"SmartConsole",cmd,why,approx});
    const p=c.pkt, proto=c.protocol==="ICMP"?"1":c.protocol==="UDP"?"17":"6";
    const zd="fw ctl zdebug + drop | grep "+p.src;
    const ln=(eth,pt,src,dst,sport,dport)=>"[vs_0][fw_1] "+eth+":"+pt+"["+(c.protocol==="ICMP"?84:60)+"]: "+src+" -> "+dst+" ("+c.protocol+") len="+(c.protocol==="ICMP"?84:60)+" · "+
      (c.protocol==="ICMP"?"ICMP: type 8 code 0":c.protocol+": "+sport+" -> "+dport+" "+(c.conn||c.noSyn?"....A.":".S...."));
    const fwm=c.fwmon;
    const policyPath="Security Policies > Access Control > Policy";
    switch (s.id) {
      case "ingress":
        if (c.inDown) return gw("show interface "+c.inEth+" (clish)",c.inEth+" is down (state off or link down): nothing is received, so fw monitor shows nothing.");
        if (c.noArp) return gw("show arp proxy all (clish)","No entry for "+p.dst+" on "+c.inEth+": nothing answers the upstream router's ARP request for "+p.dst+", so the packet is never sent to "+c.gw+" and fw monitor shows nothing.");
        return gw(fwm,ln(c.inEth,"i",p.src,p.dst,p.sport,p.dport)+" (≈ the instance tag and the line format vary by release): point i, the packet as it arrived on "+c.inEth+", before any inspection.");
      case "securexl":
        if (c.conn) return gw("fwaccel conns | grep "+p.src,"The connection is in the SecureXL table in both directions (Source · SPort · Destination · DPort · PR · Flags, ≈ columns): this packet is accelerated, the firewall kernel does not see it. fw monitor still captures it (SecureXL-aware since R80.20).");
        if (c.tmpl) return gw("fwaccel stat · fwaccel templates | grep "+p.dst,"Accept Templates : enabled (≈ layout); a template from an earlier connection matching rule "+c.tmpl.no+" covers this packet: SecureXL creates the connection itself and tells the firewall (≈ template output).");
        return gw("fwaccel stat · fwaccel stats -s","Accelerator Status : on · Accept Templates : enabled · NAT Templates : enabled (≈ layout). fwaccel stats -s: F2Fed pkts goes up (≈): no SecureXL connection and no template for this packet, so it goes to the firewall (F2F).");
      case "antispoof":
        if (c.spoofDrop) return gw(zd,";[cpu_0];[fw4_0];fw_log_drop_ex: Packet proto="+proto+" "+p.src+":"+p.sport+" -> "+p.dst+":"+p.dport+" dropped by fw_antispoofing Reason: Address spoofing (≈ the function and reason text vary by release).");
        return sc("Gateway > Network Management > "+c.inEth+" > Topology","Leads To: "+c.leads+" · Perform Anti-Spoofing based on interface topology: "+c.asMode[0].toUpperCase()+c.asMode.slice(1)+(c.asMode==="off"?"":" · "+p.src+" is a valid source for "+c.inEth+"."),false);
      case "conn":
        return gw("fw tab -t connections -u -f | grep "+p.src,"Nothing for "+p.src+":"+p.sport+" → "+p.dst+":"+p.dport+" (≈ the formatted output varies): no connection, so this is the first packet of a new connection.");
      case "state":
        return gw(zd,";[cpu_0];[fw4_0];fw_log_drop_ex: Packet proto=6 "+p.src+":"+p.sport+" -> "+p.dst+":"+p.dport+" dropped by fw_conn_post_inspect Reason: TCP packet out of state (≈). The log says TCP packet out of state: First packet isn't SYN; tcp_flags: ACK (≈).");
      default: break;
    }
    if (/^policy(-\d+)?$/.test(s.id)) {
      const m=c.pol[s.id==="policy"?0:Number(s.id.slice(7))-1];
      const where=policyPath+" > layer "+m.layer+(m.implied?" (implied rules: Actions > Implied Rules)":m.path.length?" > rule "+ruleNo(m)+" (Hits)":" (implicit cleanup)");
      const log=(m.action==="accept"?"Accept":"Drop")+" · Layer Name: "+m.layer+" · Rule: "+(m.implied?"implied":ruleNo(m)||"implicit")+(m.rule?" · Rule Name: "+m.rule.name:"")+" (≈ log field names)";
      if (m.action==="accept") return sc(where+" · Logs & Monitor > Logs (src:"+p.src+")",log);
      return sc(where+" · Logs & Monitor > Logs (src:"+p.src+") · CP-GW: "+zd,log+". On "+c.gw+": dropped by fw_handle_first_packet Reason: Rulebase drop - rule "+(ruleNo(m)||"0")+" (≈ the kernel rule number may differ from the SmartConsole number).");
    }
    switch (s.id) {
      case "nat": {
        if (c.conn) return gw("fw tab -t connections -u -f | grep "+p.src,"The connection entry holds its translation (≈ layout): SecureXL applies it to this packet without the NAT rule base.");
        const n=c.nres, rs=[...new Set([n.source,n.destination].filter(Boolean))];
        if (!rs.length) return sc("Security Policies > Access Control > NAT","No rule matches "+p.src+" → "+p.dst+": no translation.",false);
        return sc("Security Policies > Access Control > NAT · rule "+rs.map((r)=>r.no).join(" and "),rs.map((r)=>"Rule "+natName(r)).join(", ")+" matches the original packet. Logs & Monitor shows the translation in the log (Xlate Source / Xlate Destination fields, ≈ names).");
      }
      case "dnat": return gw(fwm,ln(c.inEth,"I",p.src,c.realDst,p.sport,p.dport)+" (≈): point I, after inbound inspection"+(c.realDst!==p.dst?": the destination is already "+c.realDst+".":": no destination translation."));
      case "route":
        if (!c.route) return gw("show route destination "+c.realDst+" (clish) · ip route get "+c.realDst+" (expert)","No route"+(c.outDown?" ("+c.outDownEth+" is down)":"")+": RTNETLINK answers: Network is unreachable (≈). fw monitor shows i and I for this packet, and no o.");
        return gw("show route destination "+c.realDst+" (clish) · ip route get "+c.realDst+" (expert)",c.realDst+(c.route.connected?"":" via "+c.route.nextHop)+" dev "+c.outEth+" src "+addrOf(c.outIf.ip)+" (ip route get, ≈ layout).");
      case "outbound": return gw(fwm,ln(c.outEth,"o",p.src,c.realDst,p.sport,p.dport)+" (≈): point o, the packet on its way out of "+c.outEth+", before outbound inspection; the source is still "+p.src+".");
      case "snat": return gw(fwm+" · fw tab -t connections -u -f | grep "+p.src,ln(c.outEth,"O",c.mappedSrc,c.realDst,c.mappedSport,p.dport)+" (≈"+(c.hide?" the hide port":"")+"): point O, after outbound inspection"+(c.mappedSrc!==p.src?": the source is "+c.mappedSrc+".":": the source is unchanged."));
      case "offload": return gw("fwaccel conns | grep "+p.src,"The new connection appears in the SecureXL table in both directions (≈ columns): its later packets and the replies take the accelerated path."+(c.tmplNote?" "+c.tmplNote:""));
      case "egress": return gw("arp -an | grep "+c.nextHop,"? ("+c.nextHop+") at "+(c.nextHopMac??"<MAC>")+" [ether] on "+c.outEth+": the entry the frame is built from.");
      case "deliver":
        if (c.local) return gw("cpview","Overview > Network: the packet is for "+c.gw+" itself (≈).");
        return gw("cpview · "+fwm,"Network > Traffic counts the packet out of "+c.outEth+" (≈); fw monitor shows its O line toward "+c.dstLabel+".");
      case "stop":
        if (c.inDown) return gw("show interface "+c.inEth+" (clish)",c.inEth+" is down.");
        if (c.noArp) return gw("show arp proxy all (clish)","No proxy ARP entry for "+p.dst+" on "+c.inEth+". add arp proxy ipv4-address "+p.dst+" interface "+c.inEth+" real-ipv4-address "+addrOf(c.inIf.ip)+" (clish, ≈ syntax) adds it; with Merge manual proxy ARP configuration the policy installation uses it.");
        if (c.noHost) return gw("arp -an | grep "+c.realDst,"? ("+c.realDst+") at <incomplete> on "+c.outEth+": the ARP request gets no reply and the packet is dropped (≈).");
        return gw("show route destination "+c.realDst+" (clish)","No route.");
      default: return null;
    }
  }

  // ---- Packet x-ray: destination NAT at I (before the route), source NAT at O (after o) ----
  function packetsFor(steps,c) {
    const orig="Original packet";
    const l4=(sport,dport,approx)=>c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:orig,fields:[["type","echo request"]]}:
      {id:"l4",name:c.protocol,group:orig,fields:[["ports",sport+" → "+dport]],...(approx?{approx:["ports"]}:{})};
    const eth=(src,dst,srcDesc,dstDesc)=>({id:"eth",name:"Ethernet",group:orig,fields:[["src",src],["dst",dst]],
      ...(srcDesc||dstDesc?{desc:[...(srcDesc?["src"]:[]),...(dstDesc?["dst"]:[])]}:{})});
    const ip=(src,dst)=>({id:"ip",name:"IP",group:orig,fields:[["src",src],["dst",dst]]});
    const p=c.pkt;
    const arrival=[eth(c.arrivalMac.v,cmac(c.inIf.mac)??c.inEth+" MAC",c.arrivalMac.desc,!c.inIf.mac),ip(p.src,p.dst),l4(p.sport,p.dport,Boolean(c.conn?.hide))];
    const rd={read:{ip:["src","dst"],l4:["ports","type"]}};
    return Xray.walk(steps,arrival,(s,stack)=>{
      if (/^policy/.test(s.id)) return rd;
      return ({
        ingress:()=>({read:{eth:["dst"]}}),
        securexl:()=>rd,
        antispoof:()=>({read:{ip:["src"]}}),
        conn:()=>rd,
        nat:()=>c.rewrite?{stack:stack.map((l)=>l.id==="ip"?ip(c.rewrite.src,c.rewrite.dst):l.id==="l4"?l4(c.rewrite.sport,c.rewrite.dport,false):l),read:{ip:["src","dst"]}}:{read:{ip:["src","dst"]}},
        dnat:()=>c.realDst!==p.dst?{stack:stack.map((l)=>l.id==="ip"?ip(p.src,c.realDst):l),read:{ip:["dst"]}}:{read:{ip:["dst"]}},
        route:()=>({read:{ip:["dst"]}}),
        snat:()=>c.mappedSrc!==p.src||c.mappedSport!==p.sport?{stack:stack.map((l)=>l.id==="ip"?ip(c.mappedSrc,c.realDst):l.id==="l4"?l4(c.mappedSport,p.dport,c.hide):l),read:{ip:["src"]}}:{read:{ip:["src"]}},
        egress:()=>({stack:stack.map((l)=>l.id==="eth"?eth(cmac(c.outIf.mac)??c.outEth+" MAC",c.nextHopMac??c.nextHop+" MAC",!c.outIf.mac,!c.nextHopMac):l)}),
      })[s.id]?.();
    });
  }

  function trace(cfg,index,flow) {
    if (!index.cpIfs) index=validate(cfg);
    const C=cfg.checkpoint, gw=C.name, protocol=flow.protocol??"TCP", down=flow.unavailableSpine;
    const dstPort=protocol==="ICMP"?0:flow.dstPort??443, srcPort=protocol==="ICMP"?0:flow.srcPort??51000;
    const ifOf=(id)=>cfg.interfaces.find((i)=>i.id===id), ethOf=(id)=>C.interfaces[id];
    // What the options change: manual NAT for an object (its automatic NAT removed), a Gaia proxy ARP entry, a rule naming the public object.
    const mk=C.mistakes??{}, man=flow.manualNat&&mk.manualNat?mk.manualNat:null;
    let objects=index.objects, natRules=index.natRules, layers=index.layers, proxyArp=C.proxyArp??[];
    if (man) {
      objects=new Map([...objects].map(([id,o])=>[id,id===man.object?{...o,nat:undefined}:o]));
      natRules=autoNat(cfg,objects,[...C.nat?.manual??[],...man.rules]);
      if (flow.proxyArpAdded&&man.proxyArp) proxyArp=[...proxyArp,man.proxyArp];
    }
    const pub=flow.publicInRule&&mk.publicInRule?mk.publicInRule:null;
    if (pub) {
      layers=new Map([...layers].map(([id,l])=>[id,{...l,rules:l.rules.map((r)=>({...r}))}]));
      for (const ref of pub.rules) { const r=ruleAt(layers,pub.layer,ref); r.destination=[...r.destination,pub.add]; }
    }
    const ix={...index,objects,natRules,layers};
    const hostAt=(id)=>{
      if (id!=="ext") return index.hosts.get(id);
      const ip=flow.externalIp, rt=Base.routeLookup(cfg,ip);
      if (!rt) throw new Error("No route on "+gw+" covers "+ip+".");
      return {id:"ext",name:"Host "+ip,ip,interface:rt.iface};
    };
    const src=hostAt(flow.source), dstHost=hostAt(flow.destination);
    // Anti-spoofing from the interface topology: external accepts what no other interface leads to; specific and this-network only their own.
    const leadsTo=(ifId,ip)=>{const t=index.topologyOf(ifId);return t.leadsTo==="specific"?t.objects.some((o)=>matchesObject(ix,o,ip)):t.leadsTo==="this-network"?covers(index.subnets.get(ifId),ip):false;};
    const validFrom=(ifId,ip)=>index.topologyOf(ifId).leadsTo==="external"?!cfg.interfaces.some((i)=>i.id!==ifId&&leadsTo(i.id,ip)):leadsTo(ifId,ip);
    // The spoof option: the source's address arrives on another interface, the external one first.
    const spoofIf=flow.spoof?cfg.interfaces.filter((i)=>i.id!==src.interface).sort((a,b)=>Number(index.topologyOf(b.id).leadsTo==="external")-Number(index.topologyOf(a.id).leadsTo==="external"))[0]:null;
    const inIf=spoofIf??ifOf(src.interface), inEth=ethOf(inIf.id);
    const remote=(h)=>!covers(index.subnets.get(h.interface),h.ip);
    const sp=(ip,p)=>protocol==="ICMP"?ip:ip+":"+p;
    const tuple=(s,sport,d,dport)=>protocol==="ICMP"?s+" → "+d+" (echo request)":s+":"+sport+" → "+d+":"+dport;
    const replying=Boolean(flow.reply||flow.asymmetric);

    // A reply (or a later packet) finds the connection its first packet created, already offloaded to SecureXL.
    let conn=null;
    if (replying&&!flow.asymmetric) {
      const fwd=trace(cfg,index,{...flow,source:flow.destination,destination:flow.source,srcPort:dstPort,dstPort:srcPort,reply:false,asymmetric:false,spoof:false,template:false});
      if (fwd.outcome==="deliver") conn=fwd.connection;
    }
    // The address a client arriving on this interface uses for a host: the valid address of a static rule that maps to it, if that address is reached through this interface.
    const publicFor=(h)=>{
      if (h.interface===inIf.id) return null;
      for (const r of natRules) {
        const t=r.translated.destination;
        if (t==="original") continue;
        const real=objects.get(t.object), pubPrefix=r.kind==="static"?validOf(real):objects.get(r.original.destination)?.type==="host"?objects.get(r.original.destination).prefix:null;
        if (pubPrefix&&covers(real.prefix,h.ip)&&Base.routeLookup(cfg,ipString(pubPrefix.network))?.iface===inIf.id) return pubPrefix.length===real.prefix.length?shift(h.ip,real.prefix,pubPrefix):ipString(pubPrefix.network);
      }
      return null;
    };
    const pkt=conn?{src:src.ip,sport:srcPort,dst:conn.mappedSrc,dport:conn.mappedSport}:{src:src.ip,sport:srcPort,dst:publicFor(dstHost)??dstHost.ip,dport:dstPort};
    if (conn&&conn.outIf!==inIf.id) conn=null;
    const inDown=inIf.id===down;
    const ownIp=cfg.interfaces.some((i)=>addrOf(i.ip)===pkt.dst);
    const toGateway=!conn&&ownIp;
    // ARP for an address of the ingress subnet that is no interface's and no host's: automatic NAT is answered by the gateway itself
    // (Automatic ARP configuration), manual NAT only with a Gaia proxy ARP entry.
    const needArp=!inDown&&covers(index.subnets.get(inIf.id),pkt.dst)&&!ownIp&&!cfg.hosts.some((h)=>h.ip===pkt.dst&&h.interface===inIf.id);
    const autoArp=needArp&&index.cpNat.automaticArp&&[...objects.values()].some((o)=>covers(validOf(o),pkt.dst));
    const manualArp=needArp&&!autoArp&&proxyArp.some((e)=>e.interface===inIf.id&&e.address===pkt.dst);
    const noArp=needArp&&!autoArp&&!manualArp;
    const asMode=index.antiSpoofingOf(inIf.id), validSrc=validFrom(inIf.id,pkt.src);
    const spoofDrop=!conn&&asMode==="prevent"&&!validSrc;
    const noSyn=!conn&&replying&&protocol==="TCP"&&C.stateful?.dropOutOfStateTcp!==false;
    const pktInfo={src:pkt.src,dst:pkt.dst,protocol,dport:pkt.dport,toGateway};
    const X=C.secureXL??{};
    // Accept template: SecureXL creates a similar connection itself (≈ only rules with no inline layer and no translation here).
    let tmpl=null;
    if (flow.template&&!conn&&!inDown&&!noArp&&!spoofDrop&&!toGateway&&X.enabled!==false&&X.acceptTemplates!==false&&protocol==="TCP") {
      const tp=policyAll(ix,pktInfo), tn=natLookup(ix,pkt);
      const xl=[tn.source,tn.destination].some((r)=>r&&(r.translated.source!=="original"||r.translated.destination!=="original"));
      if (tp.every((m)=>m.action==="accept")&&tp[0].rule&&!tp[0].inline&&!xl) tmpl={no:tp[0].path[0],name:tp[0].rule.name,layer:tp[0].layer};
    }

    // ---- Decisions (firewall path) ----
    const live=!conn&&!tmpl&&!inDown&&!noArp&&!spoofDrop;
    const pol=live?policyAll(ix,pktInfo):null;
    const permit=Boolean(pol)&&pol.every((m)=>m.action==="accept");
    const nres=permit&&!toGateway&&!noSyn?natLookup(ix,pkt):{};
    const td=nres.destination?.translated.destination, ts=nres.source?.translated.source;
    const realDst=conn?conn.realSrc:td&&td!=="original"?objects.get(td.object).value:pkt.dst;
    const forward=Boolean(conn||tmpl||(permit&&!toGateway&&!noSyn));
    const route=forward?Base.routeLookup(cfg,realDst,down):null;
    const outDown=forward&&!route&&Base.routeLookup(cfg,realDst)?Base.routeLookup(cfg,realDst).iface:null;
    const outIf=conn?ifOf(conn.inIf):route?ifOf(route.iface):null;
    const outEth=outIf?ethOf(outIf.id):null;
    const hide=Boolean(ts&&ts!=="original"&&ts.method==="hide");
    const srcObj=ts&&ts!=="original"?objects.get(ts.object):null;
    const mappedSrc=(()=>{
      if (!ts||ts==="original"||!outIf) return pkt.src;
      // Manual: the translated object is the address (hide behind a host, or static to a host or a network of the same size).
      if (nres.manual) { const from=objects.get(nres.source.original.source)?.prefix; return srcObj.type==="host"?srcObj.value:srcObj.type==="network"&&from&&from.length===srcObj.prefix.length&&!hide?shift(pkt.src,from,srcObj.prefix):addrOf(outIf.ip); }
      if (hide) return ts.behind==="gateway"?addrOf(outIf.ip):ts.behind;
      return shift(pkt.src,srcObj.prefix,validOf(srcObj));
    })();
    const mappedSport=hide?10000+((pkt.sport*13+ipNumber(pkt.src))%50000):pkt.sport;
    const nextHop=route?(route.nextHop??realDst):null;
    const onLink=outIf&&covers(index.subnets.get(outIf.id),realDst);
    const reached=outIf&&(onLink?cfg.hosts.find((h)=>h.ip===realDst&&h.interface===outIf.id)??(dstHost.ip===realDst&&dstHost.interface===outIf.id?dstHost:null):
      cfg.hosts.find((h)=>h.ip===realDst)??(dstHost.ip===realDst?dstHost:{name:"Host "+realDst,ip:realDst}));
    const noHost=Boolean(outIf)&&!reached;
    const nextHopMac=onLink?cmac(reached?.mac):null;
    const dstLabel=reached?reached.name+(onLink?"":" via "+nextHop):realDst+" (no host)";
    // fw monitor filter: each form of the forward packet (original, after I, after O) and the reply to the original.
    const pn=protocol==="ICMP"?"1":protocol==="UDP"?"17":"6", dp=protocol==="ICMP"?0:pkt.dport;
    const cp=(port)=>protocol==="ICMP"?0:port;
    const forms=(conn?[[pkt.src,pkt.dst,dp],[conn.preNatDst,conn.realSrc,cp(conn.realSport)]]:[[pkt.src,pkt.dst,dp],[pkt.src,realDst,dp],[mappedSrc,realDst,dp]])
      .filter(([a,b,c],i,l)=>l.findIndex(([x,y,z])=>x===a&&y===b&&z===c)===i);
    const fwmon="fw monitor "+forms.map(([a,b,c])=>"-F \""+a+",0,"+b+","+c+","+pn+"\"").join(" ")+(conn?"":" -F \""+pkt.dst+","+dp+","+pkt.src+",0,"+pn+"\"");

    // ---- Nodes: the gateway in the middle, interfaces on an arc ----
    const order=cfg.interfaces;
    const slot=(id)=>{const i=order.findIndex((x)=>x.id===id), t=order.length===1?.5:i/(order.length-1), a=Math.PI*(1-t);return [Math.cos(a)*6.2,0,1.0+Math.sin(a)*3.4];};
    const appIf=outIf??(toGateway?inIf:ifOf(dstHost.interface));
    const ws=slot(inIf.id), as=slot(appIf.id), same=inIf.id===appIf.id;
    const ifLabel=(i)=>ethOf(i.id)+" · "+addrOf(i.ip)+" · Leads To "+leadsText(index.topologyOf(i.id));
    const nodes={
      cp1:{type:"Firewall",label:gw,tag:C.platform??"Gaia",pipeline:true,accent:"ember",standby,xyz:[0,0,0]},
      web:{type:"Endpoint",label:src.name+" · "+src.ip,port:ifLabel(inIf),xyz:[ws[0]-(same?1.4:0),0,ws[2]],...(remote(src)||spoofIf?{shape:"cloud"}:{})},
      app:{type:"Endpoint",label:toGateway?gw+" · local":reached?reached.name+" · "+reached.ip:dstHost.name,port:ifLabel(appIf),xyz:[as[0]+(same?1.4:0),0,as[2]],
        ...(!toGateway&&(reached?!onLink:remote(dstHost))?{shape:"cloud"}:{})},
    };
    const links=[["web","cp1"],["app","cp1"]];

    const steps=[];
    const add=(id,label,title,detail,facts,extra={})=>steps.push({id,label,title,at:"cp1",detail,facts,...extra});
    const upstream=Base.routeLookup(cfg,src.ip)?.nextHop;
    const arrivalMac=remote(src)||spoofIf?{v:(spoofIf?cfg.routes.find((r)=>r.interface===inIf.id)?.nextHop??"router":upstream??"router")+" MAC",desc:true}:src.mac?{v:cmac(src.mac),desc:false}:{v:src.name+" MAC",desc:true};
    const rewrite=conn?{src:conn.preNatDst,sport:pkt.sport,dst:conn.realSrc,dport:conn.realSport}:null;
    const leads=leadsText(index.topologyOf(inIf.id));
    const finish=(outcome,extra={})=>{
      const turn=steps.findIndex((s)=>s.id==="outbound"||s.id==="nat"&&conn||s.id==="egress");
      steps.forEach((s,i)=>{s.leg=turn>=0&&i>=turn?2:1;});
      const legs=[{label:"Inbound "+inEth},...(outEth?[{label:"Outbound "+outEth}]:[])];
      const ctx={C,gw,cfg,inIf,inEth,outIf,outEth,outDownEth:outDown?ethOf(outDown):null,pkt,route,outDown,realDst,pol,nres,mappedSrc,mappedSport,hide,nextHop,nextHopMac,dstLabel,conn,tmpl,noSyn,noHost,inDown,noArp,
        spoofDrop,asMode,leads,protocol,rewrite,arrivalMac,fwmon,local:toGateway,tmplNote:extra.tmplNote};
      for (const s of steps) s.check=checkFor(s,ctx);
      const packet=packetsFor(steps,ctx);
      const connection=outcome==="deliver"&&!conn&&!toGateway?{inIf:inIf.id,outIf:outIf.id,client:pkt.src,realSrc:pkt.src,realSport:pkt.sport,mappedSrc,mappedSport,hide,preNatDst:pkt.dst,realDst}:undefined;
      const {tmplNote,...rest}=extra;
      return {nodes,links,steps,outcome,packet,legs:steps.some((s)=>s.leg===2)?legs:undefined,protocol,dstPort,srcPort,source:src,destination:dstHost,host:toGateway?gw:dstLabel,
        unavailableSpine:down,local:false,connection,dialect:"checkpoint",...rest};
    };

    if (noArp) {
      add("ingress","Ingress (i)","The upstream router ARPs for "+pkt.dst,
        src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+pkt.dst+" is inside the subnet of "+inEth+" ("+inIf.ip+"), so the upstream router "+(upstream??"")+" does not route it to "+gw+": it sends an ARP request for "+pkt.dst+" on that segment. "+
        "The address belongs to no interface. Automatic NAT would be answered by the gateway itself (Automatic ARP configuration in Global Properties); manual NAT is not: it needs a proxy ARP entry in Gaia.",
        [["Interface",inEth],["ARP for",pkt.dst],["Proxy ARP","None on "+inEth]]);
      add("stop","No ARP","Never arrives: no proxy ARP for "+pkt.dst,
        "No proxy ARP entry for "+pkt.dst+" on "+inEth+": the ARP request is not answered, so the upstream router never sends the packet. Nothing reaches the gateway; fw monitor shows nothing. "+
        "Add the entry in Gaia (add arp proxy ipv4-address "+pkt.dst+" interface "+inEth+" real-ipv4-address "+addrOf(inIf.ip)+", ≈ syntax) and keep Merge manual proxy ARP configuration on, or use automatic NAT.",
        [["Interface",inEth],["Result","No ARP reply → never sent"]],{drop:true});
      return finish("unreachable",{stopText:"No proxy ARP for "+pkt.dst});
    }
    add("ingress","Ingress (i)","Arrive on "+inEth+" · fw monitor i",
      src.name+" sends "+protocol+" "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(remote(src)||spoofIf?" through the router at "+arrivalMac.v.replace(/ MAC$/,""):"")+". It enters "+gw+" on "+inEth+" (Leads To "+leads+"). "+
      "fw monitor point i (pre-inbound) shows the packet exactly as it arrived."+
      (spoofIf?" The source "+pkt.src+" belongs behind "+ethOf(src.interface)+": this packet is spoofed.":"")+
      (pkt.dst!==dstHost.ip&&!conn?" It is addressed to "+pkt.dst+", the valid (NAT) address of "+dstHost.name+" (real address "+dstHost.ip+").":"")+
      (autoArp?" The upstream router found "+gw+" by ARP: the gateway answers for "+pkt.dst+" itself, because Automatic ARP configuration is on for automatic NAT.":manualArp?" The upstream router found "+gw+" by ARP through the Gaia proxy ARP entry for "+pkt.dst+".":""),
      [["Interface",inEth],["Leads To",leads],["Packet",tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)],["fw monitor","i"],
        ...(autoArp?[["ARP","Automatic ARP configuration"]]:manualArp?[["ARP","Proxy ARP entry (Gaia)"]]:[])]);
    if (inDown) {
      add("stop","Down",inEth+" is down",inEth+" is down, so the packet never enters "+gw+".",[["Interface",inEth+" · down"]],{drop:true});
      return finish("unreachable",{stopText:inEth+" is down"});
    }
    if (conn) {
      add("securexl","SecureXL","SecureXL: connection known · accelerated",
        "SecureXL finds the connection the first packet created (the firewall offloaded it). This packet takes the accelerated path: the firewall kernel does not see it, no rule is matched and the NAT rule base is not consulted. "+
        "That is the stateful part: the reply needs no rule of its own.",
        [["SecureXL","Connection hit"],["Path","Accelerated"],["Rule base","Not consulted (connection)"]],{badge:{text:"✓ accelerated",tone:"permit"}});
      const dstRev=conn.mappedSrc!==conn.realSrc||conn.mappedSport!==conn.realSport, srcRev=conn.preNatDst!==conn.realDst;
      add("nat","NAT","SecureXL applies the connection's translation",
        dstRev||srcRev?"The connection holds the first packet's translation; for the reply it is reversed"+
          (dstRev?": the destination "+sp(pkt.dst,pkt.dport)+" goes back to the real "+sp(conn.realSrc,conn.realSport)+(conn.hide?" (the hide port ≈)":"")+"":"")+
          (srcRev?(dstRev?", and":":")+" the source "+pkt.src+" becomes "+conn.preNatDst+", the address the client connected to":"")+".":
          "The connection has no translation: the addresses stay as they are.",
        [["Destination",dstRev?sp(pkt.dst,pkt.dport)+" → "+sp(conn.realSrc,conn.realSport):sp(pkt.dst,pkt.dport)+" (unchanged)"],["Source",pkt.src+(srcRev?" → "+conn.preNatDst:" (unchanged)")]],
        dstRev?{badge:{text:"NAT → "+conn.realSrc,tone:"rewrite"}}:srcRev?{badge:{text:"NAT → "+conn.preNatDst,tone:"rewrite"}}:{});
      add("egress","Egress","Out of "+outEth+" to "+nextHop,"The connection names the egress interface, "+outEth+". "+gw+" uses its ARP entry for "+nextHop+" and builds the frame.",
        [["Interface",outEth],["Next hop",nextHop+(route?.connected?" (connected)":"")]]);
      add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outEth+" toward "+dstLabel+".",[["Host",dstLabel]]);
      return finish("deliver");
    }
    if (tmpl) {
      add("securexl","SecureXL","SecureXL: accept template hit (rule "+tmpl.no+")",
        "No connection yet, but an earlier connection matching rule "+tmpl.no+" ("+tmpl.name+", layer "+tmpl.layer+") left an accept template. SecureXL creates this connection itself from the template and notifies the firewall: "+
        "the packet does not go to the firewall path (F2F), no layer is matched again. Templates are disabled from rules SecureXL cannot template onward (≈ conditions vary by release; inline layers and NAT templates are not modelled here).",
        [["SecureXL","Template hit"],["Template","hit (rule "+tmpl.no+")"],["Path","Accept template"]],{badge:{text:"✓ template",tone:"permit"}});
      if (!route) {
        add("stop","No route","No route to "+realDst,"No route for "+realDst+" in the Gaia routing table: the packet is dropped.",[["Destination",realDst]],{drop:true});
        return finish("unreachable",{stopText:"No route to "+realDst});
      }
      add("egress","Egress","Out of "+outEth+" to "+nextHop,gw+" resolves "+nextHop+" with ARP on "+outEth+" and builds the frame: source "+(cmac(outIf.mac)??"its "+outEth+" MAC")+", destination "+(nextHopMac??nextHop+"'s MAC")+".",
        [["Interface",outEth],["Next hop",nextHop+(route.connected?" (connected)":"")]]);
      add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outEth+(route.connected?" to "+dstLabel+".":" to "+nextHop+", which routes it on to "+realDst+"."),[["Host",dstLabel]]);
      return finish("deliver");
    }
    add("securexl","SecureXL","SecureXL: no connection → firewall path (F2F)",
      "SecureXL looks the packet up first. No connection and no accept template matches"+(flow.template?" (a template applies only to a rule with no inline layer and no translation here, ≈)":"")+
      ", so SecureXL forwards it to the firewall kernel (F2F, the firewall path). Packets that need deeper inspection but no full firewall path take the medium path (PXL, Application Control and similar blades), not modelled.",
      [["SecureXL","Miss"],["Path","Firewall path (F2F)"]],{badge:{text:"F2F",tone:"rewrite"}});
    add("antispoof","Anti-spoof",spoofDrop?"Anti-spoofing: dropped":"Anti-spoofing: "+(asMode==="off"?"off":"valid source"),
      "Anti-spoofing compares the source "+pkt.src+" with the topology of "+inEth+" (Leads To "+leads+"): "+
      (index.topologyOf(inIf.id).leadsTo==="external"?"an External interface accepts any address no other interface leads to.":"only addresses behind this interface are valid.")+
      " It is not a route lookup: the interface topology decides. "+
      (spoofDrop?pkt.src+" lies behind "+ethOf(cfg.interfaces.find((i)=>i.id!==inIf.id&&leadsTo(i.id,pkt.src))?.id??src.interface)+", so with Prevent the packet is dropped before the rule base.":
        asMode==="off"?"Anti-spoofing is off on "+inEth+": nothing is checked, and the packet goes on"+(validSrc?".":" although "+pkt.src+" belongs behind another interface."):
        validSrc?pkt.src+" is valid for "+inEth+".":"Detect mode: the spoofed source is logged but not dropped."),
      [["Leads To",leads],["Anti-spoofing",asMode[0].toUpperCase()+asMode.slice(1)],["Source",pkt.src+(validSrc?" ✓":" ✕")]],
      spoofDrop?{drop:true,badge:{text:"✕ spoofed",tone:"deny"}}:{});
    if (spoofDrop) return finish("deny",{stopText:"Dropped by anti-spoofing on "+inEth});
    add("conn","Conn","Connections table: "+(noSyn?"miss, and not a SYN":"miss, new connection"),
      noSyn?"No connection matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+". "+(flow.asymmetric?"The first packets took another path (asymmetric routing), so "+gw+" never saw the SYN. ":"")+
        "The packet is still handled as a first packet: the rule base is matched first; a TCP packet that is not a SYN is dropped after it, by the connection post-inspection (TCP packet out of state, ≈ the owner's ruling).":
        "No connection matches "+tuple(pkt.src,pkt.sport,pkt.dst,pkt.dport)+(replying&&protocol!=="TCP"?" (for "+protocol+" this packet is simply treated as a new one)":"")+
        ": this is a new connection. The Access Control layers decide it, then the NAT rule base.",
      [["Lookup","Miss"],["TCP flags",protocol!=="TCP"?"—":noSyn?"ACK (not SYN)":"SYN"]]);
    // The ordered layers: one step each, first match, on the original packet.
    for (const [i,m] of pol.entries()) {
      const id=i===0?"policy":"policy-"+(i+1), ok=m.action==="accept";
      const tried=m.tried.map((t)=>t.name+" ("+(t.position==="first"?"First":t.position==="before-last"?"Before Last":"Last")+"): "+(t.match?"match":"no match"));
      const lyr=index.layers.get(m.layer);
      let hint="";
      if (!ok&&m.cleanup&&realDstHint(m)) hint=realDstHint(m);
      add(id,"Layer "+m.layer,(ok?"✓ ":"✕ ")+m.layer+": "+ruleLabel(m),
        "Ordered layer "+m.layer+" ("+(i+1)+" of "+index.ordered.length+") is matched top down on the original packet: source "+pkt.src+", destination "+pkt.dst+(pkt.dst!==dstHost.ip&&!toGateway?" (the valid address: an object with automatic static NAT matches it too, ≈)":"")+", service "+svcOf(protocol,pkt.dport)+". NAT has not run yet. "+
        (m.tried.length?"Implied rules are checked at their positions: "+tried.join("; ")+". ":"")+
        (m.implied?"The implied rule "+m.implied+" accepts it.":
          m.inline?"Rule "+m.path[0]+" ("+m.parent.name+") matches and descends into inline layer "+m.inline+": "+(m.rule?"rule "+ruleNo(m)+" ("+m.rule.name+")"+(m.cleanup?", the inline layer's cleanup rule,":"")+" matches and "+(ok?"accepts":"drops")+" it.":"no inline rule matches, so its implicit cleanup ("+m.action+") decides.")+
            " The inline layer's result is final: the parent layer's later rules are never reached.":
          m.rule?"Rule "+ruleNo(m)+" ("+m.rule.name+")"+(m.cleanup?", the cleanup rule,":"")+" matches: "+m.action+".":"No rule matches: the layer's implicit cleanup ("+(lyr.implicitCleanup??"drop")+") decides.")+
        (toGateway?" Traffic to the gateway itself is decided by this rule base (implied rules and explicit rules such as the stealth rule), not by a separate setting.":"")+
        (ok?(i+1<index.ordered.length?" The next ordered layer must also accept.":""):" A drop in any ordered layer drops the connection.")+hint,
        [["Layer",m.layer],["Rule",m.implied?"Implied: "+m.implied:m.rule?ruleNo(m)+" "+m.rule.name:m.inline?m.path[0]+" → "+m.inline+" (implicit cleanup)":"Implicit cleanup"],
          ...(m.inline?[["Path",m.path.join(" → ")]]:[]),...(tried.length?[["Implied",tried.join("; ")]]:[]),["Action",ok?"Accept":m.action==="reject"?"Reject":"Drop"]],
        {badge:{text:(ok?"✓ ":"✕ ")+(m.implied?"implied":ruleNo(m)?ruleNo(m)+" "+(m.rule?.name??"cleanup"):"cleanup"),tone:ok?"permit":"deny"},...(ok?{}:{drop:true})});
      if (!ok) return finish("deny",{stopText:"Dropped by layer "+m.layer+" "+(m.rule?"rule "+ruleNo(m)+" ("+m.rule.name+")":m.inline?"rule "+m.path[0]+" → inline "+m.inline+" implicit cleanup":"implicit cleanup")});
    }
    if (noSyn) {
      add("state","State","Dropped: TCP packet out of state ≈",
        "Every layer accepts, but the packet is a TCP packet without SYN and there is no connection: the connection post-inspection drops it as out of state (Global Properties > Stateful Inspection: Drop out of state TCP packets, on by default; ≈ the owner's ruling places this after the rule base). "+
        "No connection is created. Fix the path so both directions cross the same gateway; an exception for out-of-state packets is the last resort.",
        [["Connection","None"],["TCP flags","ACK (not SYN)"],["Rule base","Accepted"]],{drop:true,badge:{text:"✕ out of state",tone:"deny"}});
      return finish("deny",{stopText:"Dropped: TCP packet out of state"});
    }
    if (toGateway) {
      add("deliver","Local","Accepted for "+gw+" itself","The rule base accepts the packet for the gateway; it goes to the local stack.",[["Host",gw]]);
      return finish("deliver");
    }
    const nrs=[...new Set([nres.source,nres.destination].filter(Boolean))];
    const natFact=nrs.length?nrs.map(natName).join(" + "):"None";
    const xlDst=realDst!==pkt.dst, xlSrc=mappedSrc!==pkt.src;
    const natRuleText=(r)=>"rule "+r.no+" ("+natKind(r)+": "+r.original.source+" → "+(r.validDst?r.original.destination+" (Valid Address)":r.original.destination)+" · source "+
      (r.translated.source==="original"?"= Original":r.translated.source.method==="hide"?"hide behind "+(r.translated.source.behind??"gateway"):r.translated.source.object+" (static)")+
      " · destination "+(r.translated.destination==="original"?"= Original":r.translated.destination.object)+")";
    add("nat","NAT","NAT rule base: "+(nrs.length?nrs.map((r)=>"rule "+r.no).join(" + "):"no match"),
      "The NAT rule base is matched on the original packet ("+pkt.src+" → "+pkt.dst+"), top down: manual rules above the automatic ones, then automatic static rules, then automatic hide rules, then manual rules below. "+
      (nrs.length?(nres.manual?"Manual "+natRuleText(nrs[0])+" matches first and decides both source and destination.":nrs.map(natRuleText).join(", and ").replace(/^r/,"R")+" match"+(nrs.length>1?" (bidirectional NAT: one automatic rule for the source, one for the destination).":"es first."))+
        (xlDst?" The destination will be translated at I, before routing (translate destination on client side).":"")+(xlSrc?" The source will be translated at O, after routing.":"")+(!xlDst&&!xlSrc?" Nothing is translated.":""):"No rule matches: nothing is translated."),
      [["Rule",natFact],["Matched on","Original packet"]],xlDst||xlSrc?{badge:{text:"NAT rule "+nrs.map((r)=>r.no).join("+"),tone:"rewrite"}}:{});
    add("dnat","DNAT (I)",xlDst?"Destination NAT: "+pkt.dst+" → "+realDst+" · fw monitor I":"No destination NAT · fw monitor I",
      xlDst?"With translate destination on client side (the default), the destination is translated in the inbound chain: "+pkt.dst+" becomes "+realDst+" before the routing decision. fw monitor point I (post-inbound) already shows "+realDst+". "+
        "The rule base was matched on "+pkt.dst+"; the route will be looked up for "+realDst+".":
        "No destination translation for this packet. fw monitor point I (post-inbound) shows the same addresses as i.",
      [["Destination",xlDst?pkt.dst+" → "+realDst:pkt.dst+" (unchanged)"],["fw monitor","I"]],xlDst?{badge:{text:"DNAT → "+realDst,tone:"rewrite"}}:{});
    if (!route) {
      add("route","Route","No route to "+realDst,(outDown?ethOf(outDown)+" is down, so its connected subnet and routes are gone. ":"")+"Gaia has no route for "+realDst+": the packet is dropped after the inbound chain. fw monitor shows i and I for it, and no o.",
        [["Destination",realDst],["Route","None"+(outDown?" ("+ethOf(outDown)+" down)":"")]],{drop:true});
      return finish("unreachable",{stopText:"No route to "+realDst});
    }
    add("route","Route","Route (Gaia): "+route.text+" → "+outEth,
      "Gaia (Linux) routes the packet on "+(xlDst?"the translated destination ":"")+realDst+": "+(route.connected?route.text+" is directly connected on "+outEth:route.text+" via "+route.nextHop+" on "+outEth)+"."+
      (xlDst?" Destination NAT ran on the client side, so no host route to "+realDst+" is needed (no host route; with server-side translation it would be).":""),
      [["Route",route.text+(route.connected?" · connected":" via "+route.nextHop)],["Egress",outEth]]);
    add("outbound","Out (o)","Outbound chain on "+outEth+" · fw monitor o",
      "The packet enters the outbound chain of "+outEth+". fw monitor point o (pre-outbound) shows it. The connection was created on the inbound side, so outbound inspection finds it: no rule is matched again.",
      [["Interface",outEth],["Connection","Found (created inbound)"],["fw monitor","o"]]);
    add("snat","SNAT (O)",xlSrc?"Source NAT: "+pkt.src+" → "+mappedSrc+" · fw monitor O":"No source NAT · fw monitor O",
      xlSrc?(hide?"Hide NAT behind the gateway: the source becomes the address of the interface the packet leaves by, "+outEth+" ("+mappedSrc+"), with a new source port (≈). Hide NAT works one way: nobody outside can open a connection to "+pkt.src+".":
        "Static source NAT: "+pkt.src+" becomes "+mappedSrc+".")+" Source NAT is the last step of outbound inspection: fw monitor point O (post-outbound) shows "+mappedSrc+".":
        "No source translation for this packet. fw monitor point O (post-outbound) shows the source "+pkt.src+".",
      [["Source",xlSrc?sp(pkt.src,pkt.sport)+" → "+sp(mappedSrc,mappedSport)+(hide?" ≈":""):"None (no source rule)"],["fw monitor","O"]],xlSrc?{badge:{text:"SNAT → "+mappedSrc,tone:"rewrite"}}:{});
    const tmplOk=X.acceptTemplates!==false&&!pol[0].inline&&!xlDst&&!xlSrc&&protocol==="TCP";
    const tmplNote=tmplOk?"An accept template for rule "+pol[0].path[0]+" is created (≈): a similar new connection will be created by SecureXL.":"";
    add("offload","Offload","Connection offloaded to SecureXL",
      "The firewall hands the connection to SecureXL: later packets and the replies take the accelerated path and never reach the firewall kernel. "+(tmplNote||"No accept template for this connection (inline layer or translation, ≈)."),
      [["SecureXL","Connection added"],["Template",tmplOk?"Created (rule "+pol[0].path[0]+") ≈":"None"]]);
    add("egress","Egress","Out of "+outEth+" to "+nextHop,
      gw+" resolves "+nextHop+(route.connected?" (the destination itself, connected)":" (the route's next hop)")+" with ARP on "+outEth+" and builds the frame: source "+(cmac(outIf.mac)??"its "+outEth+" MAC")+", destination "+(nextHopMac??nextHop+"'s MAC")+".",
      [["Interface",outEth],["Next hop",nextHop+(route.connected?" (connected)":"")]]);
    if (noHost) {
      add("stop","No host","Unreachable: nothing answers ARP for "+realDst,"The route says "+realDst+" is connected on "+outEth+", but no host has that address: the ARP request gets no reply and the packet is dropped.",
        [["Interface",outEth],["Result","No ARP reply → drop"]],{drop:true});
      return finish("unreachable",{stopText:"No host at "+realDst,tmplNote});
    }
    add("deliver","Deliver","Deliver to "+dstLabel,"The frame leaves "+outEth+(route.connected?" to "+dstLabel+".":" to "+nextHop+", which routes it on to "+realDst+".")+
      (xlSrc?" The receiver sees the source "+mappedSrc+", never "+pkt.src+".":""),[["Host",dstLabel],["Source seen",sp(mappedSrc,mappedSport)]]);
    return finish("deliver",{tmplNote});

    // A cleanup drop of traffic to a valid address whose object lost its automatic NAT: the rule must name the public object.
    function realDstHint(m) {
      if (pkt.dst===dstHost.ip||!man) return "";
      const named=index.layers.get(index.ordered[0]).rules.find((r)=>r.destination.includes(man.object));
      return named?" Rule "+named.no+" names "+man.object+" ("+objects.get(man.object).value+"), which has no automatic NAT any more, so it matches only its real address; the rule base sees "+pkt.dst+". With manual NAT the rule must name the object of the original address, "+
        (mk.publicInRule?.add??"the public object")+".":"";
    }
  }

  return {trace,validate,autoNat,matchesObject,policyLookup,policyAll,natLookup,checkFor,ruleAt};
})();

if (typeof module!=="undefined") module.exports=CheckpointLab;
