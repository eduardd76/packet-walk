"use strict";
// Campus flavor Switching (VLAN · STP · HSRP), Cisco IOS XE on Catalyst; in HPE Aruba AOS-CX (flow.dialect "aoscx") the
// same walks with RPVST+ and VRRP words and commands (the aoscx block below). Registers itself in flavors.js.
//
// What it models:
// - VLANs and 802.1Q trunks: an access port puts an untagged frame in its VLAN; a trunk carries a VLAN when it is in the
//   allowed list and in the VLAN database of both switches, tagged unless it is the trunk's native VLAN.
// - Rapid PVST+: one spanning tree per VLAN (per connected part of that VLAN's trunks). Root = lowest bridge ID
//   (priority + VLAN ID, the extended system ID, then MAC); root port = lowest root path cost, then sender bridge ID,
//   then sender port ID, then own port ID; designated port per link = lower (root path cost, bridge ID, port ID); the
//   other end is the alternate (discarding). Frames follow the tree; MAC tables are assumed learned (steady state).
// - HSRP v2 per VLAN: virtual IP, virtual MAC 0000.0c9f.fXXX (XXX = group in hex); active = highest priority, then
//   highest SVI address. Inter-VLAN traffic is routed by the active (MAC rewrite, TTL - 1), sourced from the SVI's MAC.
// - Failures (flow.unavailableSpine): a switch or "link:<trunkId>". STP is recomputed; the convergence time compares
//   the trees before and after (RSTP alternate → root port at once; with flow.legacyStp 802.1D listening + learning
//   30 s, plus max age 20 s for an indirect change). HSRP fails over to the standby after the hold time.
const CampusSwitching = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Xray = typeof PacketXray!=="undefined" ? PacketXray : require("../../core/xray.js");
  const net=Core.net;
  const BCAST="ffff.ffff.ffff", ORIG="Original packet", DEFAULT_PRIO=32768, HOST_TTL=64;
  const standbyAcc=["Access port","STP","MAC lookup","Trunk"], standbyDist=["HSRP","Route","ARP","MAC lookup"], standbyAgg=["VRRP","Route","ARP","MAC lookup"];
  const vmacOf=(group)=>"0000.0c9f.f"+group.toString(16).padStart(3,"0");
  // AOS-CX reads the lab's HSRP groups as VRRP: VRID = group, virtual MAC 00:00:5e:00:01:XX (RFC 5798).
  const vrrpMacOf=(vrid)=>"0000.5e00.01"+vrid.toString(16).padStart(2,"0");
  const colon=net.colonMac;
  // VRRPv3 master down interval: 3 × advertisement interval + skew time ((256 − priority) × interval / 256), in seconds.
  const downInterval=(adv,prio)=>Math.round((3*adv+(256-prio)*adv/256)*100)/100;
  const ipOf=(cidr)=>String(cidr).split("/")[0];
  const portNo=(port)=>Number(/(\d+)\s*$/.exec(port)?.[1]??0);
  // Te1/1/2 → TenGigabitEthernet1/1/2, as show spanning-tree interface … detail prints it.
  const longName=(port)=>String(port).replace(/^(Hu|Fo|Twe|Tw|Te|Gi|Fa)(?=\d)/,(m)=>({Hu:"HundredGigE",Fo:"FortyGigabitEthernet",Twe:"TwentyFiveGigE",Tw:"TwoGigabitEthernet",Te:"TenGigabitEthernet",Gi:"GigabitEthernet",Fa:"FastEthernet"})[m]);

  // "10,20,30-32" (or a list of numbers) → Set of VLAN IDs; null when malformed.
  function vlanSet(value) {
    const text=Array.isArray(value)?value.join(","):typeof value==="number"?String(value):value;
    if (typeof text!=="string"||!text.trim()) return null;
    const out=new Set();
    for (const part of text.split(",")) {
      const m=/^\s*(\d{1,4})(?:\s*-\s*(\d{1,4}))?\s*$/.exec(part);
      if (!m) return null;
      const lo=Number(m[1]), hi=Number(m[2]??m[1]);
      if (lo<1||hi>4094||lo>hi) return null;
      for (let v=lo;v<=hi;v++) out.add(v);
    }
    return out;
  }
  // Set → "10,20,30-32" (as show interfaces trunk prints it).
  function vlanText(set) {
    const v=[...set].sort((a,b)=>a-b), out=[];
    for (let i=0;i<v.length;) { let j=i; while (j+1<v.length&&v[j+1]===v[j]+1) j++; out.push(j>i+1?v[i]+"-"+v[j]:j>i?v[i]+","+v[j]:String(v[i])); i=j+1; }
    return out.join(",")||"none";
  }

  // ---- Validation (cfg.switches, vlans, trunks, hosts, svis, hsrp, stp) → index.switching ----
  function validate(cfg,index) {
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const isId=(v)=>typeof v==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(v);
    const isName=(v)=>typeof v==="string"&&v.trim()&&v.length<=40;
    const isPort=(v)=>typeof v==="string"&&/^(?:[A-Za-z][\w./-]{1,31}|\d{1,2}\/\d{1,2}\/\d{1,3})$/.test(v);   // Gi1/0/5, lag10, or AOS-CX 1/1/5
    const limits={switches:16,vlans:64,trunks:64,hosts:64,svis:128,hsrp:64,stp:256};
    for (const [key,max] of Object.entries(limits)) check(Array.isArray(cfg[key])&&cfg[key].length<=max,"Campus switching: "+key+" is a list (at most "+max+").");
    const uniqueIds=(key,label)=>{const seen=new Set();for (const x of cfg[key]) {check(x&&isId(x.id),label+" IDs start with a letter (letters, digits, - and _; at most 32).");check(!seen.has(x.id),"Duplicate "+label+" ID "+x.id+".");seen.add(x.id);}};
    for (const [key,label] of [["switches","switch"],["vlans","VLAN"],["trunks","trunk"],["hosts","host"],["svis","SVI"],["hsrp","HSRP group"],["stp","STP priority"]]) uniqueIds(key,label);

    const vlans=new Map();
    for (const v of cfg.vlans) {
      check(Number.isInteger(v.vlan)&&v.vlan>=1&&v.vlan<=4094&&(v.vlan<1002||v.vlan>1005),"VLAN "+v.id+": the VLAN ID is a whole number 1–4094 (not 1002–1005).");
      check(!vlans.has(v.vlan),"VLAN "+v.vlan+" is defined twice.");
      check(isName(v.name),"VLAN "+v.vlan+" needs a name.");
      const p=net.parsePrefix(v.subnet);
      check(p&&p.length>=8&&p.length<=30&&p.ip===p.network,"VLAN "+v.vlan+": subnet "+v.subnet+" is not a network address with a /8–/30 mask.");
      for (const o of vlans.values()) check(!(net.inPrefix(p,o.p.network)||net.inPrefix(o.p,p.network)),"VLAN "+v.vlan+": subnet "+v.subnet+" overlaps VLAN "+o.vlan+" ("+o.subnet+").");
      vlans.set(v.vlan,{...v,p});
    }
    const V=(n,where)=>{check(vlans.has(n),where+": VLAN "+n+" is not defined in vlans.");return vlans.get(n);};

    const switches=new Map(), vlanSets=new Map(), macs=new Map();
    const takeMac=(mac,who)=>{check(net.isMac(mac),who+": "+mac+" is not a MAC address (aaaa.bbbb.cccc).");const k=mac.toLowerCase();check(!macs.has(k),"Duplicate MAC "+mac+": "+macs.get(k)+" and "+who+".");macs.set(k,who);};
    for (const s of cfg.switches) {
      check(isName(s.name),"Switch "+s.id+" needs a name.");
      check(s.role==="access"||s.role==="distribution","Switch "+s.name+": role is access (L2) or distribution (L3).");
      takeMac(s.mac,s.name);
      const set=vlanSet(s.vlans);
      check(set,"Switch "+s.name+": vlans is its VLAN database, e.g. \"10,20,30\".");
      for (const n of set) V(n,"Switch "+s.name);
      switches.set(s.id,s); vlanSets.set(s.id,set);
    }
    const S=(id,where)=>{check(switches.has(id),where+": "+id+" is not a switch.");return switches.get(id);};
    const ports=new Map();   // switch → Set of ports in use
    const takePort=(sw,port,who)=>{check(isPort(port),who+": "+port+" is not an interface name.");const set=ports.get(sw)??new Set();check(!set.has(port),who+": "+switches.get(sw).name+" "+port+" is used twice.");set.add(port);ports.set(sw,set);};

    const trunks=new Map(), allowed=new Map();
    for (const t of cfg.trunks) {
      const where="Trunk "+t.id;
      S(t.a,where); S(t.b,where);
      check(t.a!==t.b,where+": both ends are "+switches.get(t.a).name+".");
      takePort(t.a,t.aPort,where); takePort(t.b,t.bPort,where);
      const set=vlanSet(t.allowed);
      check(set,where+": the allowed VLAN list is VLAN IDs and ranges, e.g. \"10,20,30\" or \"1-4094\".");
      check(Number.isInteger(t.native)&&t.native>=1&&t.native<=4094,where+": native VLAN is a whole number 1–4094.");
      check(Number.isInteger(t.cost)&&t.cost>=1&&t.cost<=200000000,where+": STP port cost is a whole number 1–200000000.");
      check(![...trunks.values()].some((o)=>[o.a,o.b].sort().join()===[t.a,t.b].sort().join()),where+": "+switches.get(t.a).name+" and "+switches.get(t.b).name+" already have a trunk (EtherChannel is not modelled).");
      trunks.set(t.id,t); allowed.set(t.id,set);
    }

    const hosts=new Map(), ips=new Map();
    const takeIp=(ip,who)=>{check(!ips.has(ip),"Duplicate IP "+ip+": "+ips.get(ip)+" and "+who+".");ips.set(ip,who);};
    for (const h of cfg.hosts) {
      check(isName(h.name),"Host "+h.id+" needs a name.");
      const sw=S(h.switch,"Host "+h.name);
      check(sw.role==="access","Host "+h.name+": "+sw.name+" is not an access switch (hosts hang off access ports).");
      takePort(h.switch,h.port,"Host "+h.name);
      const v=V(h.vlan,"Host "+h.name);
      check(vlanSets.get(h.switch).has(h.vlan),"Host "+h.name+": VLAN "+h.vlan+" is not in "+sw.name+"'s VLAN database (show vlan brief), so its access port is inactive.");
      takeMac(h.mac,h.name);
      const n=net.ipNumber(h.ip);
      check(n!==null&&net.inPrefix(v.p,n)&&n!==v.p.network&&n!==v.p.network+v.p.size-1,"Host "+h.name+": "+h.ip+" is not in VLAN "+h.vlan+"'s subnet "+v.subnet+".");
      takeIp(h.ip,h.name);
      hosts.set(h.id,h);
    }

    const svis=new Map();
    for (const s of cfg.svis) {
      const sw=S(s.switch,"SVI "+s.id), where=sw.name+" interface Vlan"+s.vlan;
      check(sw.role==="distribution",where+": only distribution (L3) switches have SVIs here.");
      const v=V(s.vlan,where);
      check(vlanSets.get(s.switch).has(s.vlan),where+": VLAN "+s.vlan+" is not in "+sw.name+"'s VLAN database.");
      check(!cfg.svis.some((o)=>o!==s&&o.switch===s.switch&&o.vlan===s.vlan),where+" is defined twice.");
      const p=net.parsePrefix(s.ip);
      check(p&&p.length===v.p.length&&net.inPrefix(v.p,p.ip)&&p.ip!==p.network&&p.ip!==p.network+p.size-1,where+": "+s.ip+" is not a host address in "+v.subnet+" with the same mask.");
      takeIp(ipOf(s.ip),where);
      check(s.hsrpPriority===undefined||Number.isInteger(s.hsrpPriority)&&s.hsrpPriority>=0&&s.hsrpPriority<=255,where+": HSRP priority is 0–255.");
      check(s.preempt===undefined||typeof s.preempt==="boolean",where+": preempt is true or false.");
      svis.set(s.id,s);
    }

    const hsrpByVlan=new Map();
    for (const g of cfg.hsrp) {
      const where="HSRP group "+g.group+" on VLAN "+g.vlan;
      check(Number.isInteger(g.group)&&g.group>=0&&g.group<=4095,"HSRP "+g.id+": the group is 0–4095 (version 2).");
      const v=V(g.vlan,where);
      check(!hsrpByVlan.has(g.vlan),"VLAN "+g.vlan+" has two HSRP groups (one per VLAN is modelled).");
      check(cfg.svis.some((s)=>s.vlan===g.vlan),where+": no switch has an SVI (interface Vlan"+g.vlan+"), so no switch can run it.");
      const n=net.ipNumber(g.vip);
      check(n!==null&&net.inPrefix(v.p,n),where+": virtual IP "+g.vip+" is not in "+v.subnet+".");
      takeIp(g.vip,where);
      const hello=g.hello??3, hold=g.hold??10;
      check(Number.isInteger(hello)&&hello>=1&&hello<=254&&Number.isInteger(hold)&&hold>hello&&hold<=255,where+": timers are whole seconds, hello 1–254 and hold above hello (at most 255).");
      hsrpByVlan.set(g.vlan,g);
    }

    const prio=new Map();
    for (const p of cfg.stp) {
      const sw=S(p.switch,"STP priority "+p.id);
      V(p.vlan,"STP priority "+p.id);
      check(Number.isInteger(p.priority)&&p.priority>=0&&p.priority<=61440&&p.priority%4096===0,sw.name+" VLAN "+p.vlan+": bridge priority "+p.priority+" must be a multiple of 4096, 0–61440.");
      check(!prio.has(p.switch+"|"+p.vlan),sw.name+" VLAN "+p.vlan+": the priority is set twice.");
      prio.set(p.switch+"|"+p.vlan,p.priority);
    }
    index.switching={switches,vlans,vlanSets,trunks,allowed,hosts,svis,hsrpByVlan,prio};
  }

  // ---- Rapid PVST+ for one VLAN, with an optional failure {sw, trunk} ----
  function stp(cfg,I,vlan,fail) {
    const members=cfg.switches.filter((s)=>s.id!==fail.sw&&I.vlanSets.get(s.id).has(vlan)).map((s)=>s.id), inV=new Set(members);
    const edges=cfg.trunks.filter((t)=>t.id!==fail.trunk&&inV.has(t.a)&&inV.has(t.b)&&I.allowed.get(t.id).has(vlan));
    const prio=(id)=>(I.prio.get(id+"|"+vlan)??DEFAULT_PRIO)+vlan;
    const bid=(id)=>[prio(id),net.macNumber(I.switches.get(id).mac)];
    const cmp=(x,y)=>{for (let i=0;i<x.length;i++) if (x[i]!==y[i]) return x[i]-y[i];return 0;};
    const adj=new Map(members.map((id)=>[id,[]]));
    for (const t of edges) {
      adj.get(t.a).push({t,nb:t.b,port:t.aPort,nbPort:t.bPort});
      adj.get(t.b).push({t,nb:t.a,port:t.bPort,nbPort:t.aPort});
    }
    const comp=new Map(), rpc=new Map();
    for (const start of members) {
      if (comp.has(start)) continue;
      const part=[start], seen=new Set(part);
      for (let i=0;i<part.length;i++) for (const {nb} of adj.get(part[i])) if (!seen.has(nb)) { seen.add(nb); part.push(nb); }
      const root=part.reduce((a,b)=>cmp(bid(b),bid(a))<0?b:a);
      for (const id of part) comp.set(id,root);
      // Root path cost: Dijkstra from the root over the port costs.
      const done=new Set(); rpc.set(root,0);
      for (;;) {
        const next=part.filter((id)=>rpc.has(id)&&!done.has(id)).sort((a,b)=>rpc.get(a)-rpc.get(b))[0];
        if (next===undefined) break;
        done.add(next);
        for (const {t,nb} of adj.get(next)) if (!rpc.has(nb)||rpc.get(next)+t.cost<rpc.get(nb)) rpc.set(nb,rpc.get(next)+t.cost);
      }
    }
    const rp=new Map();
    for (const id of members) {
      if (comp.get(id)===id) continue;
      const key=(c)=>[rpc.get(c.nb)+c.t.cost,...bid(c.nb),portNo(c.nbPort),portNo(c.port)];
      const best=adj.get(id).reduce((a,b)=>cmp(key(b),key(a))<0?b:a);
      rp.set(id,{trunk:best.t.id,port:best.port,nb:best.nb,nbPort:best.nbPort,cost:rpc.get(id)});
    }
    const roles=new Map(), why=new Map();
    for (const t of edges) {
      const ka=[rpc.get(t.a),...bid(t.a),portNo(t.aPort)], kb=[rpc.get(t.b),...bid(t.b),portNo(t.bPort)];
      const [d,o]=cmp(ka,kb)<0?[t.a,t.b]:[t.b,t.a];
      roles.set(t.id,{[d]:"Desg",[o]:rp.get(o)?.trunk===t.id?"Root":"Altn"});
      const [kd,ko]=d===t.a?[ka,kb]:[kb,ka];
      why.set(t.id,kd[0]!==ko[0]?"root path cost "+kd[0]+" < "+ko[0]:kd[1]!==ko[1]||kd[2]!==ko[2]?"both advertise root path cost "+kd[0]+"; sender bridge ID "+kd[1]+" < "+ko[1]+(kd[1]===ko[1]?" (lower MAC)":""):"both advertise root path cost "+kd[0]+" and the same bridge ID; lower port ID");
    }
    return {vlan,members:inV,edges,comp,rpc,rp,roles,why,prio,bid,adj};
  }
  const up=(t,s)=>{const out=[s];while (t.rp.has(out.at(-1))) out.push(t.rp.get(out.at(-1)).nb);return out;};
  const treePath=(t,a,b)=>{const ua=up(t,a), ub=up(t,b), lca=ua.find((x)=>ub.includes(x));return [...ua.slice(0,ua.indexOf(lca)+1),...ub.slice(0,ub.indexOf(lca)).reverse()];};

  function failureOf(I,u) {
    if (!u) return {};
    if (typeof u==="string"&&u.startsWith("link:")) {
      const t=I.trunks.get(u.slice(5));
      if (!t) throw new Error(u.slice(5)+" is not a trunk in this lab.");
      return {trunk:t.id};
    }
    if (!I.switches.has(u)) throw new Error(u+" is not a switch in this lab.");
    return {sw:u};
  }

  // HSRP (or a plain SVI) for a VLAN: the gateway hosts use, and who answers for it with this failure.
  function gatewayFor(cfg,I,vlan,fail,cx) {
    const g=I.hsrpByVlan.get(vlan), all=cfg.svis.filter((s)=>s.vlan===vlan);
    if (!g) return all.length?{vip:ipOf(all[0].ip),vmac:I.switches.get(all[0].switch).mac,active:all[0].switch===fail.sw?null:all[0],plain:true}:null;
    const ranked=all.map((s)=>({s,prio:s.hsrpPriority??100,ip:net.ipNumber(ipOf(s.ip))})).sort((a,b)=>b.prio-a.prio||b.ip-a.ip);
    const alive=ranked.filter(({s})=>s.switch!==fail.sw);
    // AOS-CX (VRRP): the lab's hello is the advertisement interval (default 1 s); the hold time does not exist.
    return {g,vip:g.vip,vmac:cx?vrrpMacOf(g.group):vmacOf(g.group),active:alive[0]?.s??null,standby:alive[1]?.s??null,first:ranked[0].s,hello:g.hello??(cx?1:3),hold:g.hold??10};
  }

  // ---- Packet x-ray layers ----
  const eth=(src,dst)=>({id:"eth",name:"Ethernet",group:ORIG,fields:[["src",src],["dst",dst]]});
  const tagL=(vlan)=>({id:"dot1q",name:"802.1Q",group:ORIG,fields:[["VLAN",String(vlan)]]});
  const ipL=(src,dst,ttl)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src],["dst",dst],["TTL",String(ttl)]],approx:["TTL"]});
  const l4L=(protocol,srcPort,dstPort)=>protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:
    {id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
  const arpL=(target)=>({id:"arp",name:"ARP",group:ORIG,fields:[["op","request"],["target",target]]});
  const withTag=(stack,vlan)=>{const rest=stack.filter((l)=>l.id!=="dot1q");return vlan==null?rest:[rest[0],tagL(vlan),...rest.slice(1)];};
  const swapL=(stack,layer)=>stack.map((l)=>l.id===layer.id?layer:l);

  function trace(cfg,index,flow,att) {
    const cx=flow.dialect==="aoscx", dx=(xe,aoscx)=>cx?aoscx:xe;
    const I=index.switching, {protocol="TCP",dstPort=443}=flow, srcPort=flow.srcPort??51000, legacy=!cx&&Boolean(flow.legacyStp);
    // Words that differ by dialect (MACs in colon form on AOS-CX; CampusLab.trace also puts the x-ray in colon form).
    const M=(mac)=>cx?colon(mac):mac, T=cx?{fhrp:"VRRP",act:"master",Act:"Master",sby:"backup",Sby:"Backup",grp:"VRID",dist:"aggregation",rstp:"RPVST+",vl:(v)=>"vlan"+v,svi:(v)=>"interface vlan "+v}:
      {fhrp:"HSRP",act:"active",Act:"Active",sby:"standby",Sby:"Standby",grp:"group",dist:"distribution",rstp:"Rapid PVST+",vl:(v)=>"Vlan"+v,svi:(v)=>"SVI Vlan"+v};
    const roleName=(role)=>cx?{Root:"Root",Desg:"Designated",Altn:"Alternate"}[role]??role:role, stateName=(role)=>cx?(role==="Altn"?"Blocking":"Forwarding"):role==="Altn"?"BLK":"FWD";
    const gwFor=(v,f)=>gatewayFor(cfg,I,v,f,cx);
    const fail=failureOf(I,flow.unavailableSpine);
    const src=I.hosts.get(flow.source), dst=I.hosts.get(flow.destination);
    if (!src||!dst) throw new Error("Pick a source and a destination host.");
    const S=(id)=>I.switches.get(id), N=(id)=>S(id).name, VL=(n)=>I.vlans.get(n);
    const trunkDown=(t)=>t.id===fail.trunk||t.a===fail.sw||t.b===fail.sw;
    const trees=new Map(), bases=new Map();
    const tree=(v)=>{if (!trees.has(v)) trees.set(v,stp(cfg,I,v,fail));return trees.get(v);};
    const baseTree=(v)=>{if (!bases.has(v)) bases.set(v,stp(cfg,I,v,{}));return bases.get(v);};
    const routed=src.vlan!==dst.vlan;
    const failText=fail.trunk?"Trunk "+N(I.trunks.get(fail.trunk).a)+" "+I.trunks.get(fail.trunk).aPort+" – "+N(I.trunks.get(fail.trunk).b)+" "+I.trunks.get(fail.trunk).bPort:fail.sw?N(fail.sw)+" down":"None";
    const bidText=(t,id)=>N(id)+" · "+t.prio(id)+" · "+M(S(id).mac);
    const roleOf=(t,trunkId,sw)=>t.roles.get(trunkId)?.[sw];
    const state=stateName;
    const ck=(cmd,why,approx=false)=>({cmd,why,approx});

    // ---- Steps: each records the stack after it (packet x-ray) ----
    const steps=[], changes=new Map();
    let leg, cur;
    const add=(at,id,label,title,detail,facts,check,extra={})=>{
      const {x,...rest}=extra, prev=steps.at(-1);
      if (x?.stack) cur=x.stack;
      changes.set(id,{stack:cur,read:x?.read});
      steps.push({id,label,title,at,detail,facts,check:{on:N(at),...check},...(prev&&prev.at!==at?{hop:true}:{}),...(leg?{leg}:{}),...rest});
    };
    let count=1;
    const nextId=(base)=>base+"-"+(++count);

    // Convergence of one VLAN's tree after the failure (compared with the tree before it).
    function convergence(v) {
      if (!fail.sw&&!fail.trunk) return null;
      const b=baseTree(v), t=tree(v), changes=[];
      let direct=false, indirect=false;
      for (const id of t.members) {
        if (!b.members.has(id)) continue;
        const was=b.rp.get(id), now=t.rp.get(id);
        if (was?.trunk===now?.trunk) continue;
        changes.push(N(id)+": root port "+(was?was.port:"none (root)")+" → "+(now?now.port:"none (now the root)"));
        const lost=was&&trunkDown(I.trunks.get(was.trunk));
        if (lost||!was) direct=true; else indirect=true;
      }
      for (const tr of t.edges) {
        const before=b.roles.get(tr.id), after=t.roles.get(tr.id);
        for (const sw of [tr.a,tr.b]) if (before?.[sw]==="Altn"&&after[sw]==="Desg") { changes.push(N(sw)+" "+(sw===tr.a?tr.aPort:tr.bPort)+": alternate → designated"); indirect=true; }
      }
      if (!changes.length) return {text:"none: VLAN "+v+"'s tree did not change",seconds:0,changes};
      if (!legacy) return {seconds:.5,changes,text:"< 1 s ("+T.rstp+": "+(direct?"the alternate port becomes the root port and forwards at once":"proposal/agreement on point-to-point links")+")"};
      const seconds=indirect?50:30;
      return {seconds,changes,text:"≈ "+seconds+" s (802.1D: "+(indirect?"max age 20 s + ":"")+"listening 15 s + learning 15 s)",
        tcn:" A TCN goes to the root; for forward delay (15 s) the switches age MAC entries out after 15 s instead of 300 s."};
    }

    // The STP view from one switch for one VLAN, as a step.
    function stpStep(id,sw,v) {
      const t=tree(v), root=t.comp.get(sw), rp=t.rp.get(sw), conv=convergence(v);
      const mine=t.edges.map((tr)=>({tr,port:tr.a===sw?tr.aPort:tr.b===sw?tr.bPort:null,nb:tr.a===sw?tr.b:tr.a})).filter((p)=>p.port);
      const alts=mine.filter(({tr})=>roleOf(t,tr.id,sw)==="Altn");
      const alone=!mine.length;
      const name=VL(v).name;
      const altText=alts.length?alts.map(({port,nb})=>port+" → "+N(nb)).join(", "):"none";
      const altWhy=alts.map(({tr,port,nb})=>port+" (to "+N(nb)+"): "+N(nb)+" is designated on that link ("+t.why.get(tr.id)+"), so "+port+" is the alternate port and discards").join("; ");
      // AOS-CX configures the priority as a multiplier of 4096 (0–15): spanning-tree vlan 10 priority 6 = 24576.
      const cxPrio=(id)=>{const p=t.prio(id)-v;return I.prio.has(id+"|"+v)?"spanning-tree vlan "+v+" priority "+p/4096+" ("+p/4096+" × 4096 = "+p+")":"default priority 8 (8 × 4096 = "+p+")";};
      const changed=conv&&conv.changes.some((c)=>c.startsWith(N(sw)+":"));
      const detail=(alone?"No BPDU for VLAN "+v+" reaches "+N(sw)+": none of its trunks carries VLAN "+v+", so it is the root of its own VLAN "+v+" tree, cut off from the rest of the network.":
        root===sw?N(sw)+" is the root bridge for VLAN "+v+" ("+name+"): its bridge ID "+t.prio(sw)+" (priority "+(t.prio(sw)-v)+dx(""," = "+cxPrio(sw).replace(/ \(.*$/,"")+" × 4096,")+" + VLAN "+v+") · "+M(S(sw).mac)+" is the lowest in the VLAN. Every port of the root is designated and forwarding.":
        (legacy?"PVST+ (802.1D) runs one tree per VLAN. ":dx("Rapid PVST+ runs one tree per VLAN. ","RPVST+ (spanning-tree mode rpvst, spanning-tree vlan "+[...I.vlans.keys()].join(",")+"; the AOS-CX default is MSTP) runs one tree per VLAN. "))+"VLAN "+v+"'s root is the lowest bridge ID (priority + VLAN ID, then MAC): "+bidText(t,root)+". "+
        N(sw)+"'s root port is its lowest-cost path to the root: "+rp.port+" toward "+N(rp.nb)+", root path cost "+rp.cost+"."+(altWhy?" "+altWhy+".":" No port of "+N(sw)+" blocks in VLAN "+v+"."))+
        (conv&&conv.changes.length?" After the failure ("+failText+"): "+conv.changes.join("; ")+". Convergence "+conv.text+"."+
          (legacy?" Until then the port forwards nothing in VLAN "+v+"."+(conv.tcn??""):" The switch that changed sends BPDUs with the TC flag, and every switch flushes the MAC addresses it learned on its other non-edge ports, so the tables relearn the new path."):"");
      const facts=[["Root bridge",bidText(t,root)],["Root path cost",String(t.rpc.get(sw))],
        ["Root port",rp?rp.port+" → "+N(rp.nb)+" (cost "+rp.cost+")":"none: this switch is the root"],[dx("Alternate (BLK)","Alternate (blocking)"),altText],
        ...(cx?[["Root priority",cxPrio(root)]]:[]),...(conv?[["Convergence",conv.text]]:[])];
      const cmd=changed&&rp&&!cx?"show spanning-tree interface "+rp.port+" detail":"show spanning-tree vlan "+v;
      const why=cx?(changed&&rp?"VLAN "+v+": "+rp.port+" is now the Root port, Forwarding; the topology change count went up by one.":
          alone?"VLAN "+v+": the root bridge ID is this switch's own, and only access ports are listed: no trunk carries the VLAN.":
          root===sw?"VLAN "+v+": the root bridge ID ("+t.prio(sw)+", "+M(S(sw).mac)+") is this switch's own; every port Designated, Forwarding.":
          "VLAN "+v+": root priority "+t.prio(root)+", MAC "+M(S(root).mac)+"; "+rp.port+" Root Forwarding"+(alts.length?", "+alts.map((a)=>a.port).join(", ")+" Alternate Blocking":"")+"."):
        changed&&rp?"Port "+portNo(rp.port)+" ("+longName(rp.port)+") of VLAN"+String(v).padStart(4,"0")+" is root forwarding; the number of transitions to forwarding state went up by one (the port number ≈, it depends on the platform).":
        alone?"VLAN"+String(v).padStart(4,"0")+": \"This bridge is the root\", with only access ports in the list: no trunk carries the VLAN.":
        root===sw?"VLAN"+String(v).padStart(4,"0")+": \"This bridge is the root\"; every port Desg FWD.":
        "VLAN"+String(v).padStart(4,"0")+": Root ID priority "+t.prio(root)+", address "+S(root).mac+"; "+rp.port+" Root FWD"+(alts.length?", "+alts.map((a)=>a.port).join(", ")+" Altn BLK":"")+".";
      add(sw,id,"STP","VLAN "+v+" tree: "+(alone?"isolated":root===sw?"this switch is root":"root "+N(root)+", root port "+rp.port),detail,facts,ck(cmd,why,cx||Boolean(changed&&rp)),{x:{}});
    }

    // Send the frame hop by hop along VLAN v's tree, from path[0] to path.at(-1). opening: the source switch's own steps.
    function forward(v,path,dstMac,opening,finalPort,vmacOwner) {
      const t=tree(v), gw=gwFor(v,fail);
      for (let i=0;i<path.length;i++) {
        const sw=path[i], next=path[i+1], prev=path[i-1];
        if (!next&&finalPort===null) return;   // the gateway: its own steps follow
        const link=(a,b)=>{const via=t.rp.get(a)?.nb===b?t.rp.get(a).trunk:t.rp.get(b).trunk, tr=I.trunks.get(via);return {tr,port:tr.a===a?tr.aPort:tr.bPort,far:tr.a===a?tr.bPort:tr.aPort};};
        const out=next?link(sw,next):null, inPort=prev?link(prev,sw).far:null;
        const outText=out?out.port:finalPort;
        const role=out?roleOf(t,out.tr.id,sw):null;
        const egressTag=out&&out.tr.native!==v?v:null;
        const learnedVmac=dstMac===gw?.vmac&&!gw.plain;
        const macWhy=out?(learnedVmac?dx("learned from the HSRP hellos ","learned from the VRRP advertisements ")+vmacOwner+" sends with the virtual MAC as source":"learned from frames that came in on it"):att?.trunk&&att.as==="destination"?"learned on the trunk toward "+(att.via??att.name):"the host's access port";
        const table="VLAN "+v+" · "+M(dstMac)+" → "+outText;
        if (i===0&&opening) {
          add(sw,"lookup","MAC lookup",(dstMac===BCAST?"Broadcast":"MAC "+M(dstMac))+" → "+outText,
            N(sw)+" looks up "+M(dstMac)+(learnedVmac?dx(" (the HSRP virtual MAC of group "+gw.g.group+")"," (VRRP VRID "+gw.g.group+"'s virtual MAC)"):"")+" in VLAN "+v+"'s MAC address table: "+outText+(out?", its "+(role==="Root"?"root port":"designated port")+" toward "+N(next)+" ("+macWhy+").":", "+macWhy+"."),
            [["Destination MAC",M(dstMac)+(learnedVmac?" ("+T.fhrp+" "+T.grp+" "+gw.g.group+")":"")],["MAC table",table],...(out?[["Port role",roleName(role)+" "+state(role)]]:[])],
            dx(ck("show mac address-table address "+dstMac,"Vlan "+v+" · "+dstMac+" · DYNAMIC · "+outText+"."),
              ck("show mac-address-table address "+M(dstMac),M(dstMac)+" · VLAN "+v+" · dynamic · "+outText+".",true)),{x:{read:{eth:["dst"]}}});
          if (out) add(sw,"trunk","Trunk","Out "+out.port+(egressTag?" tagged VLAN "+v:" untagged (native VLAN)"),
            out.port+dx(" is an 802.1Q trunk to "+N(next)+" (allowed "+vlanText(I.allowed.get(out.tr.id))+", native VLAN "+out.tr.native+"). ",
              " is an 802.1Q trunk to "+N(next)+" (vlan trunk native "+out.tr.native+", vlan trunk allowed "+vlanText(I.allowed.get(out.tr.id))+"). ")+(egressTag?"VLAN "+v+" is not the native VLAN, so "+N(sw)+" inserts a 4-byte 802.1Q tag with VLAN ID "+v+": the far end reads the tag to put the frame back in VLAN "+v+".":
              "VLAN "+v+" is this trunk's native VLAN, so the frame is sent untagged; the far end must use the same native VLAN or the frame lands in the wrong VLAN."),
            [["Trunk",out.port+" → "+N(next)+" "+out.far],["Allowed",vlanText(I.allowed.get(out.tr.id))],["Native VLAN",String(out.tr.native)],["Tag",egressTag?"802.1Q VLAN "+v:"none (native)"]],
            dx(ck("show interfaces trunk",out.port+": trunking, native vlan "+out.tr.native+"; VLAN "+v+" is in \"Vlans allowed and active in management domain\" and in \"Vlans in spanning tree forwarding state and not pruned\"."),
              ck("show interface "+out.port,"VLAN Mode: native-untagged; Native VLAN: "+out.tr.native+"; Allowed VLAN List: "+vlanText(I.allowed.get(out.tr.id))+" (VLAN "+v+" included).",true)),
            {x:{stack:withTag(cur,egressTag)}});
          continue;
        }
        const id=nextId("mac");
        const isRoot=t.comp.get(sw)===sw;
        const standbyHere=learnedVmac&&S(sw).role==="distribution"&&gw.active?.switch!==sw&&cfg.svis.some((s)=>s.switch===sw&&s.vlan===v);
        const sideNote=S(sw).role==="distribution"&&out&&!isRoot?t.edges.filter((tr)=>(tr.a===sw||tr.b===sw)&&roleOf(t,tr.id,sw)==="Desg"&&roleOf(t,tr.id,tr.a===sw?tr.b:tr.a)==="Altn"&&(tr.a===sw?tr.b:tr.a)===path.at(-1))
          .map((tr)=>" "+(tr.a===sw?tr.aPort:tr.bPort)+" to "+N(tr.a===sw?tr.b:tr.a)+" is designated and forwarding on this side, but "+N(tr.a===sw?tr.b:tr.a)+"'s end is the VLAN "+v+" alternate port: nothing crosses that link in VLAN "+v+", so "+M(dstMac)+" was learned on "+out.port+".").join(""):"";
        const detail=N(sw)+" receives the frame"+(inPort?" on "+inPort:"")+" in VLAN "+v+(inPort?"":" (routed into it)")+" and looks up "+M(dstMac)+": "+outText+"."+
          (standbyHere?" "+N(sw)+" is only the "+T.fhrp+" "+T.sby+" for "+T.grp+" "+gw.g.group+": it does not own "+M(dstMac)+", so it bridges the frame on toward the "+T.act+", "+N(gw.active.switch)+". The frame crosses the "+T.dist+" interlink because VLAN "+v+"'s root and its "+T.fhrp+" "+T.act+" are different switches.":"")+
          (isRoot?" "+N(sw)+" is the root bridge for VLAN "+v+": all its ports are designated and forwarding.":"")+sideNote+
          (out?" Out "+out.port+" ("+roleName(role)+" "+state(role)+") toward "+N(next)+(egressTag?", tagged VLAN "+v:", untagged (native VLAN)")+".":att?.trunk&&att.as==="destination"?" Out trunk "+finalPort+" toward "+(att.via??att.name)+".":" Out the access port "+finalPort+".");
        const facts=[["In",(inPort??T.svi(v))+" · VLAN "+v],["MAC table",table],...(out?[["Out",out.port+" · "+roleName(role)+" "+state(role)]]:[]),
          ...(standbyHere?[[T.fhrp,T.Sby+" for "+T.grp+" "+gw.g.group+" · does not own "+M(dstMac)]]:[]),...(isRoot?[["STP","Root bridge for VLAN "+v]]:[])];
        const mySvi=standbyHere?cfg.svis.find((s)=>s.switch===sw&&s.vlan===v):null;
        const check=cx?(standbyHere?ck("show vrrp brief","vlan"+v+" · VRID "+gw.g.group+" · Backup · priority "+(mySvi.hsrpPriority??100)+" · virtual IP "+gw.vip+"; the master is "+ipOf(gw.active.ip)+".",true):
          isRoot?ck("show spanning-tree vlan "+v,"VLAN "+v+": the root bridge ID ("+t.prio(sw)+", "+M(S(sw).mac)+") is this switch's own. The MAC lookup then sends the frame out "+outText+".",true):
          ck("show mac-address-table address "+M(dstMac),M(dstMac)+" · VLAN "+v+" · dynamic · "+outText+".",true)):
          standbyHere?ck("show standby brief","Vl"+v+" "+gw.g.group+" "+(mySvi.hsrpPriority??100)+(mySvi.preempt?" P":"")+" Standby, Active "+ipOf(gw.active.ip)+", Standby local, Virtual IP "+gw.vip+"."):
          isRoot?ck("show spanning-tree root","VLAN"+String(v).padStart(4,"0")+" Root ID "+t.prio(sw)+" "+S(sw).mac+", Root Port empty: this bridge is the root. The MAC lookup then sends the frame out "+outText+"."):
          ck("show mac address-table address "+dstMac,"Vlan "+v+" · "+dstMac+" · DYNAMIC · "+outText+".");
        add(sw,id,standbyHere?T.fhrp+" "+T.sby:"MAC lookup",standbyHere?T.Sby+": bridge toward the "+T.act:"MAC "+M(dstMac)+" → "+outText,detail,facts,check,
          {x:{stack:out?withTag(cur,egressTag):cur,read:{eth:["dst"],dot1q:["VLAN"]}}});
      }
    }

    // ---- The walk ----
    const srcSw=src.switch, dstSw=dst.switch, srcVlan=VL(src.vlan), dstVlan=VL(dst.vlan);
    const gw=routed?gwFor(src.vlan,fail):null, baseGw=routed?gwFor(src.vlan,{}):null;
    const t1=tree(src.vlan);
    const target=routed?gw?.active?.switch:dstSw;
    const reach=Boolean(target)&&t1.members.has(srcSw)&&t1.comp.get(srcSw)===t1.comp.get(target);
    const dstMac0=routed?gw?.vmac:dst.mac;
    const arp=!reach||!dstMac0;
    const arrival=att?.arrival&&att.as==="source"&&!arp?att.arrival:arp?[eth(src.mac,BCAST),arpL(routed?gw?.vip??"its gateway":dst.ip)]:[eth(src.mac,dstMac0),ipL(src.ip,dst.ip,HOST_TTL),l4L(protocol,srcPort,dstPort)];
    cur=arrival;
    let outcome="deliver", stopText, convFact=null;
    const legs=routed?[{label:"VLAN "+src.vlan+" · to the gateway"},{label:"VLAN "+dst.vlan+" · routed by "+(gw?.active?N(gw.active.switch):"—")}]:undefined;
    if (routed) leg=1;
    const stop=(at,title,detail,facts,check,text,badge)=>{
      add(at,"stop","Drop",title,detail,facts,check,{drop:true,...(badge?{badge:{text:badge,tone:"deny"}}:{}),x:{}});
      outcome="unreachable"; stopText=text;
    };

    if (srcSw===fail.sw) {
      stop(srcSw,N(srcSw)+" is down",N(srcSw)+" is down: "+src.name+"'s access port has no link.",[["Failure",failText]],dx(ck("show interfaces status","On the host side: the port is notconnect."),ck("show interface brief","On the host side: the port is down.",true)),N(srcSw)+" is down","switch down");
    } else {
      add(srcSw,"ingress","Access port","Access port "+src.port+" · VLAN "+src.vlan,
        src.name+" sends the frame untagged into "+src.port+", an access port in VLAN "+src.vlan+" ("+srcVlan.name+dx(")",", vlan access "+src.vlan+")")+". "+N(srcSw)+" learns "+M(src.mac)+" on "+src.port+" in VLAN "+src.vlan+
          "; from here on the frame belongs to VLAN "+src.vlan+" and may only leave on ports that carry it."+(arp?" "+src.name+" has no ARP entry for "+(routed?"its gateway "+(gw?.vip??""):dst.ip)+" yet, so the first frame is an ARP request, a broadcast.":
          routed?" "+dst.ip+" is outside "+srcVlan.subnet+", so "+src.name+" sends it to its default gateway "+gw.vip+": the destination MAC is "+M(gw.vmac)+(gw.plain?dx(" (the SVI's MAC)"," (the "+T.vl(src.vlan)+" interface's MAC)"):", "+T.fhrp+" "+T.grp+" "+gw.g.group+"'s virtual MAC")+".":""),
        [["Port",src.port+" (access)"],["VLAN",src.vlan+" · "+srcVlan.name],["Learned",M(src.mac)+" → "+src.port]],
        dx(ck("show vlan brief","VLAN "+src.vlan+" "+srcVlan.name+" active, with "+src.port+" in its port list."),
          ck("show vlan "+src.vlan,"VLAN "+src.vlan+" "+srcVlan.name+" up, with "+src.port+" among its interfaces (access).",true)),{x:{read:{eth:["src"]}}});
      if (att?.trunk&&att.as==="source") Object.assign(steps.at(-1),trunkIn(att,src,srcSw,N(srcSw),srcVlan,routed?gw:null,dst,M,dx,ck));
      const lone=srcSw===target&&!routed;
      if (!lone) {
        stpStep("stp",srcSw,src.vlan);
        convFact=convergence(src.vlan);
      }
      if (!reach) {
        // Flood the ARP request in the VLAN: no copy reaches the switch that has the answer.
        const part=[...t1.members].filter((id)=>t1.comp.get(id)===t1.comp.get(srcSw));
        add(srcSw,"lookup","Flood","Broadcast: flood in VLAN "+src.vlan,
          "An ARP request is a broadcast: "+N(srcSw)+" floods it to every forwarding port in VLAN "+src.vlan+" except "+src.port+". "+(part.length>1?"It reaches "+part.map(N).join(", ")+", ":"No trunk of "+N(srcSw)+" forwards VLAN "+src.vlan+", ")+
            "and none of them leads to "+(routed?gw?.active?N(gw.active.switch)+", the gateway":"a gateway":dst.name)+".",
          [["Frame","ARP request (broadcast)"],["Flood to",part.length>1?part.filter((id)=>id!==srcSw).map(N).join(", "):"no trunk carries VLAN "+src.vlan]],
          dx(ck("show mac address-table vlan "+src.vlan,"Only local entries such as "+src.mac+" on "+src.port+": nothing in VLAN "+src.vlan+" was ever learned on an uplink."),
            ck("show mac-address-table vlan "+src.vlan,"Only local entries such as "+M(src.mac)+" on "+src.port+": nothing in VLAN "+src.vlan+" was ever learned on an uplink.",true)),{x:{read:{eth:["dst"]}}});
        const mine=cfg.trunks.filter((tr)=>tr.a===srcSw||tr.b===srcSw);
        const reason=(tr)=>{
          const other=tr.a===srcSw?tr.b:tr.a;
          if (trunkDown(tr)) return "down";
          if (!I.allowed.get(tr.id).has(src.vlan)) return "VLAN "+src.vlan+" not allowed (allowed "+vlanText(I.allowed.get(tr.id))+")";
          if (!I.vlanSets.get(other).has(src.vlan)) return "VLAN "+src.vlan+" not in "+N(other)+"'s VLAN database";
          return roleOf(t1,tr.id,srcSw)==="Altn"?dx("alternate (BLK)","alternate (blocking)"):"forwarding";
        };
        const facts=mine.map((tr)=>[(tr.a===srcSw?tr.aPort:tr.bPort)+" → "+N(tr.a===srcSw?tr.b:tr.a),reason(tr)]);
        const notAllowed=mine.filter((tr)=>!trunkDown(tr)&&!I.allowed.get(tr.id).has(src.vlan));
        const missing=!target?"no switch answers for "+(routed?"the gateway "+(gw?.vip??"")+dx(" (no active HSRP router or SVI)"," (no VRRP master or VLAN interface)"):dst.name):(routed?N(target)+", the gateway,":N(target))+" is not in "+src.name+"'s part of VLAN "+src.vlan;
        stop(srcSw,notAllowed.length?"VLAN "+src.vlan+" not allowed on the trunks":"No path in VLAN "+src.vlan,
          "The broadcast goes nowhere useful: "+missing+". "+facts.map(([k,v])=>k+": "+v).join("; ")+"."+(notAllowed.length?dx(" Add it on both ends: switchport trunk allowed vlan add "+src.vlan+" (never without add: that would replace the list).",
            " Add it on both ends: vlan trunk allowed "+src.vlan+" (on AOS-CX this adds the VLAN to the list; no vlan trunk allowed "+src.vlan+" removes it)."):"")+
            " "+src.name+" never learns the MAC it needs, so the packet is never sent.",
          [...facts,["Result","ARP unanswered → unreachable"]],
          cx?(notAllowed.length?ck("show interface "+(notAllowed[0].a===srcSw?notAllowed[0].aPort:notAllowed[0].bPort),"Allowed VLAN List: "+vlanText(I.allowed.get(notAllowed[0].id))+", without "+src.vlan+(notAllowed.length>1?" (the same on "+notAllowed.slice(1).map((tr)=>(tr.a===srcSw?tr.aPort:tr.bPort)).join(", ")+")":"")+".",true):
            ck("show spanning-tree vlan "+src.vlan,"No uplink toward "+(target?N(target):"the gateway")+" is Forwarding in VLAN "+src.vlan+".",true)):
          ck("show interfaces trunk",notAllowed.length?notAllowed.map((tr)=>(tr.a===srcSw?tr.aPort:tr.bPort)).join(", ")+": \"Vlans allowed on trunk\" "+vlanText(I.allowed.get(notAllowed[0].id))+", without "+src.vlan+".":"VLAN "+src.vlan+" is missing from \"Vlans in spanning tree forwarding state and not pruned\" on every uplink toward "+(target?N(target):"the gateway")+"."),
          notAllowed.length?"Dropped on "+N(srcSw)+": VLAN "+src.vlan+" is not allowed on its trunks":"Unreachable: no path in VLAN "+src.vlan,notAllowed.length?"VLAN "+src.vlan+" not allowed":"no path");
      } else {
        const path=treePath(t1,srcSw,target);
        forward(src.vlan,path,dstMac0,true,routed?null:dst.port,routed?N(gw.active.switch):null);
        if (routed) {
          const R=gw.active.switch, hsrp=!gw.plain;
          const prioOf=(s)=>s.hsrpPriority??100;
          const failover=hsrp&&baseGw.active&&baseGw.active.switch!==R;
          const down=cx&&hsrp?downInterval(gw.hello,prioOf(gw.active)):0, downText=cx?"3 × "+gw.hello+" s + skew "+Math.round((down-3*gw.hello)*100)/100+" s":"";
          if (cx) add(R,"gateway","VRRP master",(hsrp?"VRRP master for VRID "+gw.g.group:"Gateway interface vlan "+src.vlan)+": frame for the router",
            (hsrp?"The destination MAC "+M(gw.vmac)+" is VRRP VRID "+gw.g.group+"'s virtual MAC, and "+N(R)+" is the master"+
              (failover?": "+N(baseGw.active.switch)+" is down, so "+N(R)+", the backup, stopped receiving its advertisements and became master when the master down interval ran out ("+downText+" = "+down+" s; the skew time lets the highest-priority backup take over first). It now answers for "+gw.vip+" and "+M(gw.vmac)+", sends advertisements from the virtual MAC and a gratuitous ARP, so every switch relearns that MAC on the new path; hosts keep their ARP entry, because the virtual MAC did not change. When "+N(baseGw.active.switch)+" returns with priority "+prioOf(baseGw.active)+(baseGw.active.preempt?" and preempt (on by default), it takes the role back (preempt delay minimum <s> under vrrp "+gw.g.group+" address-family ipv4 lets STP and routing settle first)":" but with no preempt, "+N(R)+" stays master")+".":
                " (priority "+prioOf(gw.active)+(gw.standby?" beats "+N(gw.standby.switch)+"'s "+prioOf(gw.standby):"")+(gw.active.preempt?"; preempt lets it take the role back after a reload":"")+"), so it owns that MAC and the virtual IP "+gw.vip+".")+
              " The frame is addressed to the router: "+N(R)+" removes the Ethernet header and routes the IP packet.":
              "The destination MAC is "+N(R)+"'s own interface vlan "+src.vlan+" MAC: the frame is for the router (no first-hop redundancy on VLAN "+src.vlan+")."),
            hsrp?[["Virtual IP",gw.vip],["Virtual MAC",M(gw.vmac)+" (VRRP v3, VRID "+gw.g.group+")"],["Master",N(R)+" · priority "+prioOf(gw.active)+(gw.active.preempt?", preempt":"")],
              ["Backup",gw.standby?N(gw.standby.switch)+" · priority "+prioOf(gw.standby):"none"],["Timers","advertisement interval "+gw.hello+" s"],
              ...(failover?[["Failover","≈ "+down+" s (master down interval: "+downText+")"]]:[])]:[["Gateway",gw.vip+" on "+N(R)]],
            hsrp?ck("show vrrp detail","vlan"+src.vlan+" · VRID "+gw.g.group+" · state Master · virtual IP "+gw.vip+" · virtual MAC "+M(gw.vmac)+" · priority "+prioOf(gw.active)+" · advertisement interval "+gw.hello+" s"+(gw.standby?"":" · no backup heard")+".",true):
              ck("show interface vlan"+src.vlan,"interface vlan"+src.vlan+" up, IPv4 address "+gw.active.ip+", MAC "+M(S(R).mac)+".",true),
            {badge:{text:(hsrp?"VRRP master · VRID "+gw.g.group:"gateway"),tone:"permit"},x:{read:{eth:["dst"]}}});
          else add(R,"gateway","HSRP active",(hsrp?"HSRP active for group "+gw.g.group:"Gateway SVI Vlan"+src.vlan)+": frame for the router",
            (hsrp?"The destination MAC "+gw.vmac+" is HSRP group "+gw.g.group+"'s virtual MAC, and "+N(R)+" is the active router"+
              (failover?": "+N(baseGw.active.switch)+" is down, so "+N(R)+", the standby, stopped hearing its hellos and became active when the hold time ("+gw.hold+" s) ran out. It now answers for "+gw.vip+" and "+gw.vmac+" and sends hellos and a gratuitous ARP from the virtual MAC, so every switch relearns that MAC on the new path; hosts keep their ARP entry, because the virtual MAC did not change. When "+N(baseGw.active.switch)+" returns with priority "+prioOf(baseGw.active)+(baseGw.active.preempt?" and preempt, it takes the role back (add standby "+gw.g.group+" preempt delay minimum <s> so STP and routing settle first)":" but without preempt, "+N(R)+" stays active")+".":
                " (priority "+prioOf(gw.active)+(gw.standby?" beats "+N(gw.standby.switch)+"'s "+prioOf(gw.standby):"")+(gw.active.preempt?"; preempt lets it take the role back after a reload":"")+"), so it owns that MAC and the virtual IP "+gw.vip+".")+
              " The frame is addressed to the router: "+N(R)+" removes the Ethernet header and routes the IP packet.":
              "The destination MAC is "+N(R)+"'s own SVI MAC: the frame is for the router (no first-hop redundancy on VLAN "+src.vlan+")."),
            hsrp?[["Virtual IP",gw.vip],["Virtual MAC",gw.vmac+" (v2, group "+gw.g.group+")"],["Active",N(R)+" · priority "+prioOf(gw.active)+(gw.active.preempt?", preempt":"")],
              ["Standby",gw.standby?N(gw.standby.switch)+" · priority "+prioOf(gw.standby):"none"],["Timers","hello "+gw.hello+" s, hold "+gw.hold+" s"],
              ...(failover?[["Failover","≈ "+gw.hold+" s (hold time; hello "+gw.hello+" s)"]]:[])]:[["Gateway",gw.vip+" on "+N(R)]],
            hsrp?ck("show standby vlan "+src.vlan,"Vlan"+src.vlan+" - Group "+gw.g.group+" (version 2): State is Active; Virtual IP address is "+gw.vip+"; Active virtual MAC address is "+gw.vmac+"; Priority "+prioOf(gw.active)+"; Standby router is "+(gw.standby?ipOf(gw.standby.ip):"unknown")+".",failover):
              ck("show interfaces vlan "+src.vlan,"Vlan"+src.vlan+" is up, Internet address "+gw.active.ip+", hardware address "+S(R).mac+"."),
            {badge:{text:(hsrp?"HSRP active · grp "+gw.g.group:"gateway"),tone:"permit"},x:{read:{eth:["dst"]}}});
          leg=2;
          const outSvi=cfg.svis.find((s)=>s.switch===R&&s.vlan===dst.vlan);
          if (!outSvi) {
            stop(R,"No route to "+dst.ip,N(R)+dx(" has no SVI in VLAN "," has no interface vlan ")+dst.vlan+", so "+dstVlan.subnet+" is not a connected route here (routing protocols are the Routing flavor's walk).",
              [["Route","none for "+dst.ip]],dx(ck("show ip route connected","No C entry for "+dstVlan.subnet+"."),ck("show ip route "+dstVlan.subnet,"No connected route for "+dstVlan.subnet+".",true)),"Unreachable: "+N(R)+" has no route to "+dst.ip,"no route");
          } else {
            if (cx) add(R,"route","Route","Route "+dst.ip+": connected on vlan"+dst.vlan,
              N(R)+" looks up "+dst.ip+": "+dstVlan.subnet+" is directly connected on vlan"+dst.vlan+" (its address "+outSvi.ip+"). Every aggregation switch with an interface in the VLAN has this route; the VRRP role only decides who receives the hosts' frames.",
              [["Destination",dst.ip],["Route","connected "+dstVlan.subnet+" · vlan"+dst.vlan],["Interface","vlan"+dst.vlan+" · "+outSvi.ip]],
              ck("show ip route "+dstVlan.subnet,dstVlan.subnet+" via vlan"+dst.vlan+", connected, distance 0.",true),{x:{read:{ip:["dst"]}}});
            else add(R,"route","Route","Route "+dst.ip+": connected on Vlan"+dst.vlan,
              N(R)+" looks up "+dst.ip+": "+dstVlan.subnet+" is directly connected on interface Vlan"+dst.vlan+" (its SVI "+outSvi.ip+"). Every distribution switch with an SVI in the VLAN has this route; the HSRP role only decides who receives the hosts' frames.",
              [["Destination",dst.ip],["Route","C "+dstVlan.subnet+" · Vlan"+dst.vlan],["SVI",outSvi.ip]],
              ck("show ip route connected","C "+dstVlan.subnet+" is directly connected, Vlan"+dst.vlan+"."),{x:{read:{ip:["dst"]}}});
            const t2=tree(dst.vlan);
            const reach2=t2.members.has(R)&&t2.members.has(dstSw)&&t2.comp.get(R)===t2.comp.get(dstSw);
            if (!reach2) {
              stop(R,"ARP for "+dst.ip+" unanswered",N(R)+" sends an ARP request for "+dst.ip+" in VLAN "+dst.vlan+", but no path in VLAN "+dst.vlan+"'s tree leads from "+N(R)+" to "+N(dstSw)+": the entry stays Incomplete and the packet is dropped.",
                [["ARP",dst.ip+dx(" · Incomplete"," · unresolved")]],dx(ck("show ip arp "+dst.ip,"Internet "+dst.ip+" … Incomplete ARPA."),ck("show arp","No resolved entry for "+dst.ip+" on vlan"+dst.vlan+".",true)),"Unreachable: no path in VLAN "+dst.vlan,dx("ARP incomplete","ARP unresolved"));
            } else {
              const ttl=HOST_TTL-1;
              const out2=treePath(t2,R,dstSw)[1];
              const via=out2?(t2.rp.get(R)?.nb===out2?I.trunks.get(t2.rp.get(R).trunk):I.trunks.get(t2.rp.get(out2).trunk)):null;
              const tag2=via&&via.native!==dst.vlan?dst.vlan:null;
              add(R,"rewrite","Rewrite","ARP "+dst.ip+" → "+M(dst.mac)+"; new MACs, TTL "+ttl,
                N(R)+"'s ARP cache has "+dst.ip+" at "+M(dst.mac)+" ("+T.vl(dst.vlan)+"). It rewrites the Ethernet header: source = its own "+T.vl(dst.vlan)+" MAC "+M(S(R).mac)+dx(" (the SVI's real MAC: the virtual MAC only answers for the gateway)"," (the interface's real MAC: the virtual MAC only answers for the gateway)")+", destination = "+dst.name+"'s MAC; and it decrements the IP TTL. The frame now belongs to VLAN "+dst.vlan+".",
                [["ARP",dst.ip+" → "+M(dst.mac)],["Source MAC",M(S(R).mac)+" ("+T.vl(dst.vlan)+")"],["TTL",HOST_TTL+" → "+ttl+" (≈ host start value)"]],
                dx(ck("show ip arp "+dst.ip,"Internet "+dst.ip+" · "+dst.mac+" · ARPA · Vlan"+dst.vlan+"."),ck("show arp",dst.ip+" · "+M(dst.mac)+" · vlan"+dst.vlan+" · reachable.",true)),
                {badge:{text:"TTL "+ttl+" · VLAN "+dst.vlan,tone:"rewrite"},x:{stack:withTag(swapL(swapL(cur,eth(S(R).mac,dst.mac)),ipL(src.ip,dst.ip,ttl)),cur.some((l)=>l.id==="dot1q")||tag2?dst.vlan:null)}});
              stpStep("stp-2",R,dst.vlan);
              forward(dst.vlan,treePath(t2,R,dstSw),dst.mac,false,dst.port,null);
            }
          }
        }
        if (outcome==="deliver") {
          add(dstSw,"deliver","Deliver","Out "+dst.port+" to "+dst.name,
            N(dstSw)+(cur.some((l)=>l.id==="dot1q")?" removes the 802.1Q tag and":"")+" sends the frame out "+dst.port+", the access port in VLAN "+dst.vlan+", to "+dst.name+" ("+dst.ip+").",
            [["Port",dst.port+" (access, VLAN "+dst.vlan+")"],["Host",dst.name+" · "+M(dst.mac)]],
            dx(ck("show interfaces "+dst.port+" switchport","Administrative Mode: static access; Access Mode VLAN: "+dst.vlan+" ("+dstVlan.name+")."),
              ck("show vlan port "+dst.port,"VLAN "+dst.vlan+" "+dstVlan.name+", mode access (vlan access "+dst.vlan+").",true)),{x:{stack:withTag(cur,null)}});
          if (att?.trunk&&att.as==="destination") {
            // Out a trunk (traceFrom): the frame keeps its tag unless the VLAN is that trunk's native VLAN.
            const tag=att.trunk.native===dst.vlan?null:dst.vlan, last=steps.at(-1), before=steps.at(-2)?changes.get(steps.at(-2).id).stack:arrival;
            cur=withTag(before,tag); changes.set("deliver",{stack:cur});
            const to=att.via??dst.name;
            Object.assign(last,{label:"Trunk",title:"Out "+dst.port+(tag?" tagged VLAN "+dst.vlan:" untagged (native VLAN)")+" to "+to,
              detail:N(dstSw)+" sends the frame out "+dst.port+", an 802.1Q trunk to "+to+" (native VLAN "+att.trunk.native+"), "+(tag?"tagged VLAN "+dst.vlan:"untagged: VLAN "+dst.vlan+" is the trunk's native VLAN")+". The MAC table entry for "+M(dst.mac)+" points at this trunk.",
              facts:[["Port",dst.port+" (trunk, native VLAN "+att.trunk.native+")"],["Tag",tag?"802.1Q VLAN "+dst.vlan:"none (native)"],["Toward",dst.name+" · "+M(dst.mac)+(att.via?" (behind "+att.via+")":"")]],
              check:{on:N(dstSw),...dx(ck("show interfaces "+dst.port+" trunk",dst.port+": Mode on, Encapsulation 802.1q, Status trunking, Native vlan "+att.trunk.native+"; VLAN "+dst.vlan+" allowed and forwarding."),
                ck("show interface "+dst.port,"VLAN Mode: native-untagged; Native VLAN: "+att.trunk.native+" (VLAN "+dst.vlan+" allowed).",true))}});
          }
        }
      }
    }
    Xray.walk(steps,arrival,(s)=>changes.get(s.id));

    // ---- Scene: access switches in front, distribution behind; the walked VLANs' alternate ports dashed ----
    const used=[...new Set(steps.map((s)=>s.at))];
    const accIds=cfg.switches.filter((s)=>s.role==="access").map((s)=>s.id), distIds=cfg.switches.filter((s)=>s.role==="distribution").map((s)=>s.id);
    const plan=Core.layout.fabric(accIds,distIds,[...new Set([srcSw,dstSw,...used.filter((id)=>accIds.includes(id))])]);
    const walked=[...new Set([src.vlan,...(routed?[dst.vlan]:[])])];
    const tagOf=(id)=>{
      const parts=walked.filter((v)=>tree(v).comp.get(id)===id&&tree(v).edges.some((tr)=>tr.a===id||tr.b===id)).map((v)=>"root V"+v);
      const g=routed?gwFor(src.vlan,fail):null;
      if (g&&!g.plain&&g.active?.switch===id) parts.push(T.act+" V"+src.vlan);
      return parts.join(" · ");
    };
    const nodes={};
    for (const s of cfg.switches) {
      const down=s.id===fail.sw, compact=plan.compact.has(s.id)&&!used.includes(s.id);
      const tag=down?"":tagOf(s.id);
      nodes[s.id]={type:"Switch",label:s.name,xyz:plan.xyz[s.id],...(tag?{tag}:{}),
        ...(down?{}:compact?{compact:true}:{pipeline:true,standby:s.role==="access"?standbyAcc:cx?standbyAgg:standbyDist})};
    }
    const same=srcSw===dstSw, hostX=(sw,side)=>plan.xyz[sw][0]+(same?side*1.5:0);
    nodes.web={type:"Endpoint",label:src.name,port:src.port+" · VLAN "+src.vlan,xyz:[hostX(srcSw,-1),0,3.5]};
    nodes.app={type:"Endpoint",label:dst.name,port:dst.port+" · VLAN "+dst.vlan,xyz:[hostX(dstSw,1),0,3.5]};
    const links=[["web",srcSw],["app",dstSw]];
    for (const tr of cfg.trunks) {
      if (tr.id===fail.trunk) { links.push([tr.a,tr.b,{kind:"down",label:tr.aPort+" down"}]); continue; }
      if (tr.a===fail.sw||tr.b===fail.sw) { links.push([tr.a,tr.b,{kind:"down",label:N(fail.sw)+" down"}]); continue; }
      const alt=walked.filter((v)=>Object.values(tree(v).roles.get(tr.id)??{}).includes("Altn"));
      // The ⊘ sits by the alternate port when one end blocks for every VLAN shown.
      const ends=[...new Set(alt.flatMap((v)=>Object.entries(tree(v).roles.get(tr.id)).filter(([,r])=>r==="Altn").map(([sw])=>sw)))];
      links.push(alt.length?[tr.a,tr.b,{kind:"blocked",label:"VLAN "+alt.join(" · ")+" alternate",...(ends.length===1?{at:ends[0]}:{})}]:[tr.a,tr.b]);
    }
    const hsrpConv=routed&&gw&&!gw.plain&&baseGw.active&&gw.active&&baseGw.active.switch!==gw.active.switch?(cx?downInterval(gw.hello,gw.active.hsrpPriority??100):gw.hold):0;
    const context=[["VLAN",routed?src.vlan+" ("+srcVlan.name+") → "+dst.vlan+" ("+dstVlan.name+")":src.vlan+" ("+srcVlan.name+")"],
      ["STP root",walked.map((v)=>"V"+v+" "+(tree(v).members.has(srcSw)||tree(v).members.has(dstSw)?N(tree(v).comp.get(tree(v).members.has(srcSw)?srcSw:dstSw)):"—")).join(" · ")],
      ...(routed?[["Gateway",gw?(gw.vip+(gw.active?" · "+(gw.plain?dx("SVI on ","VLAN interface on "):T.fhrp+" "+T.act+" ")+N(gw.active.switch):dx(" · no active router"," · no master"))):"none"]]:[]),
      ["Failure",failText],...(convFact?[["STP convergence",convFact.text]]:[]),...(hsrpConv?[[T.fhrp+" failover","≈ "+hsrpConv+dx(" s (hold time)"," s (master down interval)")]]:[])];
    return {nodes,links,steps,packet:arrival,outcome,source:src.name,destination:dst.name,protocol,dstPort,srcPort,host:dst.name,
      ...(fail.sw?{unavailableSpine:fail.sw}:{}),...(stopText?{stopText}:{}),...(legs?{legs}:{}),context};
  }

  // ---- Hand-off from another flavor (Wireless): a walk from or to a pseudo-host on a switch port ----
  // traceFrom(cfg, index, flow, {switch, port, vlan, name, mac, ip, as:"source"|"destination", via?, arrival?, trunk?:{native}}):
  // the Switching walk with that device in place of a host (the WLC's uplink, a FlexConnect AP's port). arrival (as
  // source) replaces the frame the host would send; trunk: the port is an 802.1Q trunk (the frame arrives or leaves
  // tagged unless the VLAN is native); via: the device on the port when name is the end host behind it (a WLC's client).
  // Without a hand-off, trace is unchanged.
  function trunkIn(att,src,sw,name,v,gw,dst,M,dx,ck) {
    const tagged=att.trunk.native!==src.vlan;
    return {label:"Trunk port",title:"Trunk "+src.port+" · VLAN "+src.vlan+(tagged?" (tagged)":" (native)"),
      detail:name+" receives the frame from "+src.name+" on "+src.port+", an 802.1Q trunk (native VLAN "+att.trunk.native+"): "+(tagged?"the 802.1Q tag puts it in VLAN "+src.vlan:"it arrives untagged, so it belongs to the native VLAN "+src.vlan)+" ("+v.name+"). "+
        name+" learns "+M(src.mac)+" on "+src.port+" in VLAN "+src.vlan+"; from here on the frame belongs to VLAN "+src.vlan+"."+
        (gw?" "+dst.ip+" is outside "+v.subnet+", so the destination MAC is the gateway's, "+M(gw.vmac)+".":""),
      facts:[["Port",src.port+" (trunk, native VLAN "+att.trunk.native+")"],["VLAN",src.vlan+" · "+v.name+(tagged?" (802.1Q tag)":" (native, untagged)")],["Learned",M(src.mac)+" → "+src.port]],
      check:{on:name,...dx(ck("show interfaces "+src.port+" trunk",src.port+": Status trunking, Native vlan "+att.trunk.native+"; VLAN "+src.vlan+" allowed, active and in spanning tree forwarding state."),
        ck("show interface "+src.port,"VLAN Mode: native-untagged; Native VLAN: "+att.trunk.native+" (VLAN "+src.vlan+" allowed).",true))}};
  }
  function traceFrom(cfg,index,flow,attach) {
    const I=index.switching, id="@"+attach.as;
    const host={id,name:attach.name,switch:attach.switch,port:attach.port,vlan:attach.vlan,ip:attach.ip,mac:attach.mac};
    return trace(cfg,{...index,switching:{...I,hosts:new Map([...I.hosts,[id,host]])}},{...flow,unavailableSpine:undefined,[attach.as]:id},attach);
  }

  // ---- Sample: one access/distribution block ----
  const sample={
    switches:[
      {id:"dist1",name:"Dist-1",role:"distribution",mac:"70d3.7901.0001",vlans:"10,20,30"},
      {id:"dist2",name:"Dist-2",role:"distribution",mac:"70d3.7901.0002",vlans:"10,20,30"},
      {id:"acc1",name:"Acc-1",role:"access",mac:"70d3.7901.0011",vlans:"10,20,30"},
      {id:"acc2",name:"Acc-2",role:"access",mac:"70d3.7901.0012",vlans:"10,20,30"}],
    vlans:[{id:"v10",vlan:10,name:"USERS",subnet:"10.1.10.0/24"},{id:"v20",vlan:20,name:"VOICE-PRINT",subnet:"10.1.20.0/24"},{id:"v30",vlan:30,name:"LAB",subnet:"10.1.30.0/24"}],
    trunks:[
      {id:"acc1-dist1",a:"acc1",aPort:"Te1/1/1",b:"dist1",bPort:"Te1/0/1",allowed:"10,20,30",native:999,cost:2},
      {id:"acc1-dist2",a:"acc1",aPort:"Te1/1/2",b:"dist2",bPort:"Te1/0/1",allowed:"10,20,30",native:999,cost:2},
      {id:"acc2-dist1",a:"acc2",aPort:"Te1/1/1",b:"dist1",bPort:"Te1/0/2",allowed:"10,20",native:999,cost:2},
      {id:"acc2-dist2",a:"acc2",aPort:"Te1/1/2",b:"dist2",bPort:"Te1/0/2",allowed:"10,20",native:999,cost:2},
      {id:"dist1-dist2",a:"dist1",aPort:"Te1/0/24",b:"dist2",bPort:"Te1/0/24",allowed:"10,20,30",native:999,cost:2}],
    hosts:[
      {id:"pc1",name:"PC-1",switch:"acc1",port:"Gi1/0/5",vlan:10,ip:"10.1.10.11",mac:"a4c3.f001.0011"},
      {id:"pc2",name:"PC-2",switch:"acc2",port:"Gi1/0/6",vlan:10,ip:"10.1.10.12",mac:"a4c3.f001.0012"},
      {id:"prn1",name:"Printer-1",switch:"acc2",port:"Gi1/0/10",vlan:20,ip:"10.1.20.50",mac:"a4c3.f001.0021"},
      {id:"pc3",name:"PC-3",switch:"acc2",port:"Gi1/0/12",vlan:30,ip:"10.1.30.31",mac:"a4c3.f001.0031"}],
    svis:[
      {id:"dist1-v10",switch:"dist1",vlan:10,ip:"10.1.10.2/24",hsrpPriority:110,preempt:true},
      {id:"dist1-v20",switch:"dist1",vlan:20,ip:"10.1.20.2/24",hsrpPriority:110,preempt:true},
      {id:"dist1-v30",switch:"dist1",vlan:30,ip:"10.1.30.2/24",hsrpPriority:110,preempt:true},
      {id:"dist2-v10",switch:"dist2",vlan:10,ip:"10.1.10.3/24",hsrpPriority:100,preempt:true},
      {id:"dist2-v20",switch:"dist2",vlan:20,ip:"10.1.20.3/24",hsrpPriority:100,preempt:true},
      {id:"dist2-v30",switch:"dist2",vlan:30,ip:"10.1.30.3/24",hsrpPriority:100,preempt:true}],
    hsrp:[{id:"g10",vlan:10,group:10,vip:"10.1.10.1"},{id:"g20",vlan:20,group:20,vip:"10.1.20.1",hello:1,hold:3},{id:"g30",vlan:30,group:30,vip:"10.1.30.1"}],
    stp:[
      {id:"dist1-v10",switch:"dist1",vlan:10,priority:24576},{id:"dist2-v10",switch:"dist2",vlan:10,priority:28672},
      {id:"dist1-v20",switch:"dist1",vlan:20,priority:28672},{id:"dist2-v20",switch:"dist2",vlan:20,priority:24576}],
  };

  // ---- Use cases ----
  const pc1pc2={source:"pc1",destination:"pc2"};
  const packs=[
    {id:"vlan-l2",group:"VLANs and trunks",title:"Same VLAN across two access switches",
      summary:"PC-1 (Acc-1) and PC-2 (Acc-2) share VLAN 10. The frame enters untagged on an access port, crosses the 802.1Q trunks tagged VLAN 10, and follows VLAN 10's spanning tree up to the root, Dist-1, and down to Acc-2: no router involved, only MAC address tables.",
      presets:[{id:"pc1-pc2",label:"PC-1 → PC-2 (VLAN 10)",flow:pc1pc2}],
      verify:["show vlan brief  ({switches.acc1.name}: VLAN {vlans.v10.vlan} {vlans.v10.name} active on {hosts.pc1.port})",
        "show interfaces trunk  ({switches.acc1.name}: {trunks.acc1-dist1.aPort} trunking, native {trunks.acc1-dist1.native}, allowed {trunks.acc1-dist1.allowed})",
        "show mac address-table address {hosts.pc2.mac}  (on every switch on the path: the port toward {hosts.pc2.name})"]},
    {id:"vlan-allowed",group:"VLANs and trunks",title:"A VLAN missing from the trunks' allowed list",
      summary:"VLAN 30 exists on Acc-2 (PC-3's port is active) but Acc-2's uplinks allow only 10 and 20. PC-3's ARP request for its gateway is flooded in VLAN 30 and has nowhere to go: Acc-2 even believes it is VLAN 30's root bridge, because no BPDU for VLAN 30 ever reaches it.",
      presets:[{id:"pc3-pc1",label:"PC-3 → PC-1 (VLAN 30)",flow:{source:"pc3",destination:"pc1"}}],
      verify:["show interfaces trunk  ({switches.acc2.name}: Vlans allowed on trunk {trunks.acc2-dist1.allowed}: no {vlans.v30.vlan})",
        "show spanning-tree vlan {vlans.v30.vlan}  ({switches.acc2.name}: This bridge is the root, only {hosts.pc3.port} listed)",
        "arp -a on {hosts.pc3.name}  (no entry for {hsrp.g30.vip})",
        "show ip arp vlan {vlans.v30.vlan}  ({switches.dist1.name}: nothing learned from {switches.acc2.name})"]},
    {id:"stp-roles",group:"Spanning tree",title:"Per-VLAN root and the alternate uplink",
      summary:"Rapid PVST+ elects a root per VLAN from priority + VLAN ID, then MAC: Dist-1 (24576 + 10) for VLAN 10, Dist-2 for VLAN 20. Each access switch keeps the uplink toward the root and discards on the other one (alternate), so every VLAN has a loop-free tree and both uplinks are used across VLANs.",
      presets:[{id:"pc2-pc1",label:"PC-2 → PC-1 (VLAN 10)",flow:{source:"pc2",destination:"pc1"}}],
      verify:["show spanning-tree root  (any switch: VLAN0010 root {switches.dist1.mac}, VLAN0020 root {switches.dist2.mac})",
        "show spanning-tree vlan {vlans.v10.vlan}  ({switches.acc2.name}: {trunks.acc2-dist1.aPort} Root FWD, {trunks.acc2-dist2.aPort} Altn BLK)",
        "show spanning-tree vlan {vlans.v20.vlan}  ({switches.acc2.name}: the opposite: the uplink to {switches.dist2.name} is the root port)"]},
    {id:"stp-uplink",group:"Spanning tree",title:"Uplink failure: RSTP against 802.1D timers",
      summary:"Acc-1's root-port uplink to Dist-1 fails. With Rapid PVST+ the alternate port becomes the root port and forwards at once (well under a second). With legacy 802.1D timers the same port goes through listening (15 s) and learning (15 s): 30 s without traffic for a direct failure, 50 s when max age (20 s) must expire first.",
      presets:[{id:"rstp",label:"PC-1 → PC-2, Acc-1–Dist-1 down",flow:{...pc1pc2,unavailableSpine:"link:acc1-dist1"}},
        {id:"legacy",label:"PC-1 → PC-2, Acc-1–Dist-1 down, 802.1D",flow:{...pc1pc2,unavailableSpine:"link:acc1-dist1",legacyStp:true}}],
      verify:["show spanning-tree interface {trunks.acc1-dist2.aPort} detail  ({switches.acc1.name}: now the root port, one more transition to forwarding)",
        "show spanning-tree summary  ({switches.acc1.name}: Switch is in rapid-pvst mode; pvst mode with legacy 802.1D)",
        "show logging  (%LINK-3-UPDOWN and %LINEPROTO-5-UPDOWN for {trunks.acc1-dist1.aPort}; the topology change is not logged: show spanning-tree detail | include occurr|from)"]},
    {id:"stp-root-down",group:"Spanning tree",title:"The root bridge fails",
      summary:"Dist-1, root for VLAN 10, goes down. The next lowest bridge ID, Dist-2 (28672 + 10, the root secondary), becomes root; each access switch's alternate uplink becomes its root port. Same-VLAN traffic now turns at Dist-2.",
      presets:[{id:"dist1-down",label:"PC-1 → PC-2, Dist-1 down",flow:{...pc1pc2,unavailableSpine:"dist1"}}],
      verify:["show spanning-tree vlan {vlans.v10.vlan}  ({switches.dist2.name}: This bridge is the root)",
        "show spanning-tree detail | include ieee|occurr|from|is exec  (when and where the last topology change came from)"]},
    {id:"fhrp-active",group:"First-hop redundancy",title:"Inter-VLAN routing via the HSRP active",
      summary:"PC-1 (VLAN 10) sends to Printer-1 (VLAN 20) through its gateway 10.1.10.1. Dist-1 is HSRP active (priority 110) and owns the virtual MAC 0000.0c9f.f00a, so it routes: new MACs, TTL − 1. In VLAN 20 Dist-1 is not the root (Dist-2 is), so the frame goes Dist-1 → Dist-2 → Acc-2: the extra interlink hop.",
      presets:[{id:"pc1-prn1",label:"PC-1 → Printer-1",flow:{source:"pc1",destination:"prn1"}}],
      verify:["show standby brief  ({switches.dist1.name}: Vl{vlans.v10.vlan} {hsrp.g10.group} {svis.dist1-v10.hsrpPriority} P Active, virtual IP {hsrp.g10.vip})",
        "show standby vlan {vlans.v10.vlan}  (Active virtual MAC address is 0000.0c9f.f00a)",
        "show ip arp {hosts.prn1.ip}  ({switches.dist1.name}: {hosts.prn1.mac} on Vlan{vlans.v20.vlan})",
        "show ip route connected  ({vlans.v20.subnet} is directly connected, Vlan{vlans.v20.vlan})"]},
    {id:"fhrp-misaligned",group:"First-hop redundancy",title:"STP root ≠ HSRP active: the interlink detour",
      summary:"VLAN 20's root is Dist-2, but Dist-1 is its HSRP active. Printer-1's frames to the gateway climb Acc-2's root port to Dist-2, which is only standby and bridges them across the interlink to Dist-1. Align them: make the VLAN's root bridge its HSRP active (or the reverse).",
      presets:[{id:"prn1-pc1",label:"Printer-1 → PC-1",flow:{source:"prn1",destination:"pc1"}}],
      verify:["show standby brief  ({switches.dist2.name}: Vl{vlans.v20.vlan} Standby, Active = {switches.dist1.name})",
        "show spanning-tree vlan {vlans.v20.vlan}  ({switches.dist2.name}: This bridge is the root)",
        "show mac address-table address 0000.0c9f.f014  ({switches.dist2.name}: the interlink {trunks.dist1-dist2.bPort})"]},
    {id:"fhrp-failover",group:"First-hop redundancy",title:"HSRP failover when Dist-1 fails",
      summary:"Dist-1 is down. Dist-2 stops hearing its hellos and becomes active when the hold time runs out: 10 s with the default timers (group 10), 3 s with timers 1 3 (group 20). Hosts keep the same gateway MAC; the switches relearn it toward Dist-2. VLAN 10's root moves to Dist-2 too.",
      presets:[{id:"pc1-prn1-down",label:"PC-1 → Printer-1, Dist-1 down",flow:{source:"pc1",destination:"prn1",unavailableSpine:"dist1"}},
        {id:"prn1-pc1-down",label:"Printer-1 → PC-1, Dist-1 down",flow:{source:"prn1",destination:"pc1",unavailableSpine:"dist1"}}],
      verify:["show standby brief  ({switches.dist2.name}: Active for every group, Standby unknown)",
        "show standby vlan {vlans.v20.vlan}  (Hello time {hsrp.g20.hello} sec, hold time {hsrp.g20.hold} sec)",
        "show logging | include HSRP  (%HSRP-5-STATECHANGE: Vlan{vlans.v10.vlan} Grp {hsrp.g10.group} state Standby -> Active)"]},
  ];

  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",legacyStp:false,...preset.flow});
  const available=(preset,cfg)=>{
    const {source,destination,unavailableSpine:u}=preset.flow;
    if (source===destination||!find(cfg,"hosts",source)||!find(cfg,"hosts",destination)) return false;
    return !u||(u.startsWith("link:")?Boolean(find(cfg,"trunks",u.slice(5))):Boolean(find(cfg,"switches",u)));
  };
  function entitiesFor(pack,cfg) {
    const ids={hosts:new Set(),vlans:new Set(),svis:new Set(),hsrp:new Set(),stp:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg))) for (const id of [preset.flow.source,preset.flow.destination]) {
      const h=find(cfg,"hosts",id);
      if (!h) continue;
      ids.hosts.add(h.id);
      for (const [type,set] of [["vlans",ids.vlans],["svis",ids.svis],["hsrp",ids.hsrp],["stp",ids.stp]]) for (const x of cfg[type]??[]) if (x.vlan===h.vlan) set.add(x.id);
    }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),
      ...cfg.switches.map(({id})=>({type:"switches",id})),...cfg.trunks.map(({id})=>({type:"trunks",id}))];
  }
  const schema={
    hosts:[{key:"ip",label:"IP address",type:"text"},{key:"mac",label:"MAC",type:"text"},{key:"port",label:"Access port",type:"text"},{key:"vlan",label:"Access VLAN",type:"int"}],
    switches:[{key:"name",label:"Hostname",type:"text"},{key:"mac",label:"MAC (bridge ID)",type:"text"},{key:"vlans",label:"VLAN database",type:"text"}],
    trunks:[{key:"aPort",label:"Port on the first switch",type:"text"},{key:"bPort",label:"Port on the second switch",type:"text"},
      {key:"allowed",label:"Allowed VLANs",type:"text"},{key:"native",label:"Native VLAN",type:"int"},{key:"cost",label:"STP port cost",type:"int"}],
    vlans:[{key:"name",label:"Name",type:"text"},{key:"subnet",label:"Subnet",type:"text"}],
    svis:[{key:"ip",label:"SVI address/len",type:"text"},{key:"hsrpPriority",label:"HSRP priority",type:"int",optional:true}],
    hsrp:[{key:"group",label:"Group",type:"int"},{key:"vip",label:"Virtual IP",type:"text"}],
    stp:[{key:"priority",label:"Bridge priority",type:"int"}]};
  const typeLabels={hosts:"Host",switches:"Switch",trunks:"Trunk",vlans:"VLAN",svis:"SVI",hsrp:"HSRP group",stp:"STP priority"};

  const summaryIn=(cx)=>(cfg,index)=>{
    const I=index.switching, name=(id)=>I.switches.get(id)?.name??id;
    return {title:cfg.switches.length+" switches · "+cfg.vlans.length+" VLANs",
      cards:cfg.vlans.map((v)=>{
        const t=stp(cfg,I,v.vlan,{}), roots=[...new Set(t.comp.values())].filter((r)=>t.edges.some((e)=>e.a===r||e.b===r)), g=gatewayFor(cfg,I,v.vlan,{},cx);
        return {title:"VLAN "+v.vlan+" · "+v.name,info:v.subnet+" · STP root "+(roots.map(name).join(", ")||"none")+" · "+(g?(g.plain?(cx?"VLAN interface ":"SVI "):(cx?"VRRP master ":"HSRP active "))+(g.active?name(g.active.switch):"none")+" ("+g.vip+")":"no gateway")};
      })};
  };
  const summary=summaryIn(false);

  // ---- HPE Aruba AOS-CX: the same block on CX 6300 access and CX 8360 aggregation switches ----
  const aoscx={label:"Switching (VLAN · STP · VRRP)",title:"Campus switching: VLANs, spanning tree, VRRP",
    tagline:"Follow a frame through an access/aggregation block of AOS-CX switches: access port and VLAN, 802.1Q trunks, the per-VLAN spanning tree (RPVST+) that blocks one uplink, and the VRRP master that routes between VLANs.",
    summary:summaryIn(true),options:[],
    unavailable:{legacy:"AOS-CX runs MSTP (the default) or RPVST+, not 802.1D: a port falls back to 802.1D only toward a legacy neighbour, so the legacy-timer comparison is not walked on AOS-CX."},
    typeLabels:{svis:"VLAN interface",hsrp:"VRRP group",stp:"STP priority"},
    schemaLabels:{svis:{ip:"Interface address/len",hsrpPriority:"VRRP priority"},hsrp:{group:"VRID",vip:"Virtual IP"},stp:{priority:"Bridge priority (4096 × 0–15)"}},
    packs:{
      "vlan-l2":{summary:"PC-1 (Acc-1) and PC-2 (Acc-2) share VLAN 10. The frame enters untagged on an access port (vlan access 10), crosses the 802.1Q trunks tagged VLAN 10, and follows VLAN 10's spanning tree up to the root, Dist-1, and down to Acc-2: no router involved, only MAC address tables.",
        verify:["show vlan {vlans.v10.vlan}  ({switches.acc1.name}: VLAN {vlans.v10.vlan} {vlans.v10.name} up, {hosts.pc1.port} access)",
          "show interface {trunks.acc1-dist1.aPort}  ({switches.acc1.name}: VLAN Mode native-untagged, Native VLAN {trunks.acc1-dist1.native}, Allowed VLAN List {trunks.acc1-dist1.allowed})",
          "show mac-address-table address {hosts.pc2.mac}  (on every switch on the path: the port toward {hosts.pc2.name})"]},
      "vlan-allowed":{summary:"VLAN 30 exists on Acc-2 (PC-3's port is up) but Acc-2's uplinks allow only 10 and 20. PC-3's ARP request for its gateway is flooded in VLAN 30 and has nowhere to go: Acc-2 even believes it is VLAN 30's root bridge, because no BPDU for VLAN 30 ever reaches it.",
        verify:["show vlan port {trunks.acc2-dist1.aPort}  ({switches.acc2.name}: VLANs {trunks.acc2-dist1.allowed}, no {vlans.v30.vlan})",
          "show spanning-tree vlan {vlans.v30.vlan}  ({switches.acc2.name}: this switch is the root, only {hosts.pc3.port} listed)",
          "arp -a on {hosts.pc3.name}  (no entry for {hsrp.g30.vip})",
          "show arp  ({switches.dist1.name}: nothing learned from {switches.acc2.name} in VLAN {vlans.v30.vlan})"]},
      "stp-roles":{summary:"With spanning-tree mode rpvst, AOS-CX elects a root per VLAN from priority + VLAN ID, then MAC: Dist-1 (spanning-tree vlan 10 priority 6, 24576 + 10) for VLAN 10, Dist-2 for VLAN 20. Each access switch keeps the uplink toward the root and discards on the other one (alternate), so every VLAN has a loop-free tree and both uplinks are used across VLANs. (The AOS-CX default is MSTP, where every VLAN shares one tree.)",
        verify:["show spanning-tree summary root  (any switch: the root of VLAN {vlans.v10.vlan} is {switches.dist1.mac}, of VLAN {vlans.v20.vlan} {switches.dist2.mac})",
          "show spanning-tree vlan {vlans.v10.vlan}  ({switches.acc2.name}: {trunks.acc2-dist1.aPort} Root Forwarding, {trunks.acc2-dist2.aPort} Alternate Blocking)",
          "show spanning-tree vlan {vlans.v20.vlan}  ({switches.acc2.name}: the opposite: the uplink to {switches.dist2.name} is the root port)"]},
      "stp-uplink":{title:"Uplink failure: RPVST+ convergence",
        summary:"Acc-1's root-port uplink to Dist-1 fails. With RPVST+ the alternate port becomes the root port and forwards at once (well under a second). AOS-CX does not run 802.1D, so the legacy-timer comparison is a Cisco-only preset.",
        verify:["show spanning-tree vlan {vlans.v10.vlan}  ({switches.acc1.name}: {trunks.acc1-dist2.aPort} is now the Root port, Forwarding)",
          "show spanning-tree summary root  ({switches.acc1.name}: the root of VLAN {vlans.v10.vlan} is unchanged)",
          "show events -r  (the link-down event for {trunks.acc1-dist1.aPort} and the topology change)"]},
      "stp-root-down":{summary:"Dist-1, root for VLAN 10, goes down. The next lowest bridge ID, Dist-2 (spanning-tree vlan 10 priority 7, 28672 + 10), becomes root; each access switch's alternate uplink becomes its root port. Same-VLAN traffic now turns at Dist-2.",
        verify:["show spanning-tree vlan {vlans.v10.vlan}  ({switches.dist2.name}: this switch is the root)",
          "show spanning-tree detail  (the topology change count and where it came from)"]},
      "fhrp-active":{title:"Inter-VLAN routing via the VRRP master",
        summary:"PC-1 (VLAN 10) sends to Printer-1 (VLAN 20) through its gateway 10.1.10.1. Dist-1 is VRRP master (priority 110) and owns the virtual MAC 00:00:5e:00:01:0a, so it routes: new MACs, TTL − 1. In VLAN 20 Dist-1 is not the root (Dist-2 is), so the frame goes Dist-1 → Dist-2 → Acc-2: the extra interlink hop.",
        verify:["show vrrp brief  ({switches.dist1.name}: vlan{vlans.v10.vlan} VRID {hsrp.g10.group} Master, priority {svis.dist1-v10.hsrpPriority}, virtual IP {hsrp.g10.vip})",
          "show vrrp detail  (virtual MAC 00:00:5e:00:01:0a, advertisement interval)",
          "show arp  ({switches.dist1.name}: {hosts.prn1.ip} at {hosts.prn1.mac} on vlan{vlans.v20.vlan})",
          "show ip route {vlans.v20.subnet}  (connected, via vlan{vlans.v20.vlan})"]},
      "fhrp-misaligned":{title:"STP root ≠ VRRP master: the interlink detour",
        summary:"VLAN 20's root is Dist-2, but Dist-1 is its VRRP master. Printer-1's frames to the gateway climb Acc-2's root port to Dist-2, which is only backup and bridges them across the interlink to Dist-1. Align them: make the VLAN's root bridge its VRRP master (or the reverse).",
        verify:["show vrrp brief  ({switches.dist2.name}: vlan{vlans.v20.vlan} Backup, master {switches.dist1.name})",
          "show spanning-tree vlan {vlans.v20.vlan}  ({switches.dist2.name}: this switch is the root)",
          "show mac-address-table address 00:00:5e:00:01:14  ({switches.dist2.name}: the interlink {trunks.dist1-dist2.bPort})"]},
      "fhrp-failover":{title:"VRRP failover when Dist-1 fails",
        summary:"Dist-1 is down. Dist-2 stops receiving its advertisements and becomes master when the master down interval runs out: 3 × the advertisement interval + a skew time ((256 − 100) / 256 × the interval), ≈ 3.6 s with the 1 s default (both groups here). Hosts keep the same gateway MAC; the switches relearn it toward Dist-2. VLAN 10's root moves to Dist-2 too.",
        verify:["show vrrp brief  ({switches.dist2.name}: Master for every VRID)",
          "show vrrp detail  ({switches.dist2.name}: master down interval, advertisement interval)",
          "show events -r  (the VRRP state change of VRID {hsrp.g10.group} on vlan{vlans.v10.vlan} to master)"]}},
    notes:["In HPE Aruba AOS-CX mode the same block is shown with AOS-CX words and commands, as on CX 6300 access and CX 8360 aggregation switches: the access switches are L2, the aggregation switches hold the VLAN interfaces (interface vlan 10). "+
      "An access port (vlan access 10) puts the host's untagged frame in its VLAN; an 802.1Q trunk (vlan trunk native 999, vlan trunk allowed 10,20,30) carries a VLAN when it is allowed and in the VLAN table of both ends, tagged unless it is the native VLAN. On AOS-CX vlan trunk allowed adds to the list. MAC address tables and ARP entries are assumed learned (steady state); MACs are shown as xx:xx:xx:xx:xx:xx (the packet x-ray keeps the lab's values).",
      "Spanning tree: AOS-CX runs MSTP by default, where every VLAN shares one tree (the CIST) unless MST instances are configured. This lab needs a root per VLAN, so the twin walks spanning-tree mode rpvst with spanning-tree vlan 10,20,30 (RPVST+ runs only on the VLANs listed): one tree per VLAN, root = lowest bridge ID (priority + VLAN ID, then the switch MAC). The priority is configured as a multiplier of 4096 from 0 to 15: spanning-tree vlan 10 priority 6 is 24576 (the default is 8, 32768). With one MST instance the root-versus-gateway mismatch of the misaligned use case cannot exist (one root for every VLAN). "+
      "Port costs are the lab's values (short method); AOS-CX uses the 802.1t long method by default (10G = 2000 ≈). After a failure an alternate port that becomes the root port forwards at once; a port that must become designated syncs with proposal/agreement. AOS-CX falls back to 802.1D only per port toward a legacy neighbour, so the legacy-timer preset is not walked. spanning-tree port-type admin-edge and spanning-tree bpdu-guard on host ports are assumed.",
      "First-hop redundancy is VRRP (AOS-CX does not run Cisco's first-hop protocol); the lab's first-hop groups are read as VRRP groups (router vrrp enable, then under interface vlan 10: vrrp 10 address-family ipv4, version 3, address 10.1.10.1 primary, priority 110, no shutdown), version 3: VRID = the group number (1–255), virtual MAC 00:00:5e:00:01:XX (the VRID in hex), master = highest priority, then highest primary address; preempt is on by default. The master routes between its VLAN interfaces, rewriting the source MAC to its own and decrementing the TTL; a backup bridges frames for the virtual MAC on toward the master. "+
      "A failed master is replaced when the backup's master down interval runs out: 3 × the advertisement interval + skew time ((256 − priority) / 256 × the interval). The lab's hello is used as the advertisement interval (default 1 s); its hold time has no VRRP equivalent and is ignored. The VLAN interface MAC is shown as the switch MAC (simplified). "+
      "The usual Aruba design for this block is different: the two aggregation switches form a VSX pair, each access switch has one multi-chassis LAG to both, and active-gateway (the same virtual IP and MAC on both members) routes on both at once, with no blocked uplink and no VRRP. The twin walks VRRP and spanning tree here so the same lab compares with the Cisco walk; VSX in the campus is not modelled yet.",
      "Not modelled: VSX and active-gateway, MSTP instances, LACP/LAG, loop-protect, root-guard, UDLD, storm control, private VLANs, native VLAN mismatch, unknown-unicast flooding after MAC aging, routing protocols (see the Routing flavor), QoS and multicast. Commands follow AOS-CX 10.x; output differs between releases, and commands marked ≈ quote their output from memory."],
    links:[["RFC 5798: Virtual Router Redundancy Protocol (VRRP) Version 3","https://www.rfc-editor.org/rfc/rfc5798"],["HPE Aruba Networking AOS-CX documentation","https://arubanetworking.hpe.com/techdocs/AOS-CX/help_portal/Content/home.htm"]],
    editorIntro:"Switching keys: switches (role access or distribution, the latter shown as aggregation; MAC; VLAN table), vlans (ID, name, subnet), trunks (two switches and ports, allowed VLANs, native VLAN, STP cost), hosts (access switch, port, VLAN, IP, MAC), svis (aggregation switch, VLAN, interface address, VRRP priority in hsrpPriority, preempt), hsrp (one VRRP group per VLAN: VRID in group, virtual IP, optional hello as the advertisement interval) and stp (bridge priority per switch and VLAN, as a number: 24576 for priority 6). Interface names are AOS-CX (1/1/5); a lab written with another vendor's names is shown with AOS-CX names.",
    mapperIntro:"Map the sample to your block: host ports and addresses, trunk ports and allowed lists, bridge priorities and VRRP. IDs stay; the walks follow your values."};
  const flavor={id:"switching",label:"Switching (VLAN · STP · HSRP)",title:"Campus switching: VLANs, spanning tree, HSRP",
    tagline:"Follow a frame through an access/distribution block: access port and VLAN, 802.1Q trunks, the per-VLAN spanning tree that blocks one uplink, and the HSRP active that routes between VLANs.",
    sample,validate,trace,packs,schema,typeLabels,available,resolveFlow,entitiesFor,
    ports:[["trunks","aPort","a"],["trunks","bPort","b"],["hosts","port","switch"]],
    endpoints:(cfg)=>cfg.hosts.map(({id,name,vlan})=>[id,name+" (VLAN "+vlan+")"]),
    summary,focusTargets:(cfg)=>cfg.switches.map(({id,name})=>[id,name]),
    failable:{label:"Unavailable switch or trunk",choices:(cfg)=>[...cfg.switches.filter((s)=>s.role==="distribution").map(({id,name})=>[id,name]),
      ...cfg.trunks.map((t)=>{const n=(id)=>cfg.switches.find((s)=>s.id===id)?.name??id;return ["link:"+t.id,"Trunk "+n(t.a)+" "+t.aPort+" – "+n(t.b)];})]},
    options:[{key:"legacyStp",label:"Legacy 802.1D timers",default:false,
      title:"Off: Rapid PVST+ (an alternate port becomes root port at once; proposal/agreement on point-to-point links). On: 802.1D timers, listening 15 s + learning 15 s, plus max age 20 s for an indirect failure"}],
    flowFacts:(run)=>run.context??[],
    notes:["Switching models one Cisco IOS XE access/distribution block (Catalyst): access switches are L2, distribution switches hold the SVIs. "+
      "An access port puts the host's untagged frame in its VLAN; an 802.1Q trunk carries a VLAN when it is in the allowed list and in the VLAN database of both ends, tagged unless it is the trunk's native VLAN (sent untagged). MAC address tables are assumed learned (steady state), as are the routers' ARP entries; a host that cannot reach the MAC it needs is shown sending its ARP request.",
      "Spanning tree is Rapid PVST+: one tree per VLAN, computed per connected part of that VLAN's trunks. Root = lowest bridge ID (priority, a multiple of 4096, + VLAN ID as the extended system ID, then the switch MAC); root port = lowest root path cost, then the sender's bridge ID, then the sender's port ID, then its own; on each link the end with the better (root path cost, bridge ID, port ID) is designated and the other is the alternate, discarding. Port costs are as configured; the sample uses short-method values (10G = 2, 1G = 4). Many Catalyst 9000 releases default to the long method (10G = 2000): check 'Pathcost method used' in show spanning-tree summary. "+
      "After a failure the twin compares the trees: an alternate port that becomes the root port forwards at once; a port that must become designated syncs with proposal/agreement (point-to-point links); the option Legacy 802.1D timers shows listening + learning (2 × 15 s forward delay), plus max age 20 s for an indirect change. BPDU guard and PortFast on host ports are assumed and not walked.",
      "First-hop redundancy is HSRP version 2, one group per VLAN: virtual MAC 0000.0c9f.fXXX (the group in hex), active = highest priority, then highest SVI address; preempt lets a returning higher-priority router take the role back. The active routes between its connected SVIs, rewriting the source MAC to its own SVI MAC and decrementing the TTL. The SVI MAC is shown as the switch MAC (simplified; on Catalyst 9000 the SVI uses the router MAC). A failed active is replaced by the standby after the hold time (default hello 3 s, hold 10 s; ≈, the exact moment depends on the last hello).",
      "Not modelled: MST, PVST+ (802.1D) beyond the timing option, VTP and VTP pruning, EtherChannel/LACP, GLBP and VRRP, UDLD, loop guard and root guard, BPDU guard (only mentioned), storm control, private VLANs, native VLAN mismatch, unknown-unicast flooding after MAC aging, routing protocols (see the Routing flavor), QoS and multicast. Commands follow IOS XE; output differs between releases."],
    links:[["RFC 2281: Cisco Hot Standby Router Protocol (HSRP)","https://www.rfc-editor.org/rfc/rfc2281"]],
    editorIntro:"Switching keys: switches (role access or distribution, MAC, VLAN database), vlans (ID, name, subnet), trunks (two switches and ports, allowed VLANs, native VLAN, STP cost), hosts (access switch, port, VLAN, IP, MAC), svis (distribution switch, VLAN, address, HSRP priority, preempt), hsrp (one group per VLAN, virtual IP, optional hello/hold) and stp (bridge priority per switch and VLAN).",
    mapperIntro:"Map the sample to your block: host ports and addresses, trunk ports and allowed lists, bridge priorities and HSRP. IDs stay; the walks follow your values.",
    aoscx,
  };
  Flavors.add(flavor);
  return {...flavor,traceFrom,lib:{stp,vlanSet,vlanText,gatewayFor,vmacOf,vrrpMacOf,downInterval}};
})();

if (typeof module!=="undefined") module.exports=CampusSwitching;
