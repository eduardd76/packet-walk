"use strict";
// Campus vendor dialects: Cisco IOS XE (the default, the words the walks were written in) and HPE Aruba AOS-CX. The
// lab, the models and the packets are the same in every dialect; each flavor picks its words and commands by
// flow.dialect, and this file holds what they share: AOS-CX interface names, and the lab as a CX switch would name it.
//   Interface names (cxPort): Gi1/0/5 → 1/1/5 (member/slot 0/port → member/1/port), Te1/1/1 → 1/1/49 (the uplink
//   module, slot 1, follows the 48 front ports), Gi0/0/1 → 1/1/2 (a router's zero-based ports: member 1, port + 1),
//   Po10 → lag10, Vlan10 → vlan10, Loopback0 → loopback0; any other name is kept. The lab file keeps whatever names
//   were typed; only what a walk shows changes.
//   A flavor says where its lab holds interface names: ports:[[list, key, deviceKey], …], or for nested lists an
//   accessor (cfg)=>[[object, key, device], …] over the lab it is given (e.g. (cfg)=>cfg.aps.flatMap((a)=>a.radios.map((r)=>[r,"port",a.switch]))).
//   Renaming is per flavor: two names on one device that become one (Gi1/0/5 and Te1/0/5 → 1/1/5) keep the first;
//   the later one takes the next free number on that device (1/1/51). A flavor whose renamed part does not validate
//   keeps its own names, without touching the other flavors; a flavor unavailable in the dialect (its block's
//   unavailable is a string, the reason) is not renamed at all.
const CampusDialects = (() => {
  const list=[["iosxe","Cisco IOS XE","Cisco"],["aoscx","HPE Aruba AOS-CX","HPE Aruba"]];
  const PHYS="GigabitEthernet|TwoGigabitEthernet|FiveGigabitEthernet|TenGigabitEthernet|TwentyFiveGigE|FortyGigabitEthernet|HundredGigE|FastEthernet|Gi|Tw|Fi|Te|Twe|Fo|Hu|Fa";
  const IF=new RegExp("^(?:("+PHYS+")(\\d+)/(\\d+)/(\\d+)|(Port-channel|Po)(\\d+)|(Vlan|Vl)(\\d+)|(Loopback|Lo)(\\d+))$","i");
  function cxPort(name) {
    const m=typeof name==="string"?IF.exec(name):null;
    if (!m) return name;
    if (m[5]) return "lag"+m[6];
    if (m[7]) return "vlan"+m[8];
    if (m[9]) return "loopback"+m[10];
    const [mem,slot,port]=[m[2],m[3],m[4]].map(Number);
    if (mem===0) return slot===0?"1/1/"+(port+1):name;
    return slot===0?mem+"/1/"+port:slot===1?mem+"/1/"+(48+port):name;
  }
  // MACs as AOS-CX prints them: 70d3.7901.0001 → 70:d3:79:01:00:01 (in a MAC or in free text).
  const MAC=/\b([0-9a-f]{4})\.([0-9a-f]{4})\.([0-9a-f]{4})\b/gi;
  const cxMac=(text)=>typeof text==="string"?text.replace(MAC,(m,a,b,c)=>(a+b+c).toLowerCase().replace(/(..)(?=.)/g,"$1:")):text;
  // A dialect's interface names; a dialect without an entry keeps the lab's names.
  const renamers={aoscx:cxPort};

  const Flavors=()=>typeof CampusFlavors!=="undefined"?CampusFlavors:require("./flavors.js");
  // The interface-name slots one flavor declares, on a given lab: [{obj, key, device}].
  const slotsOf=(f,cfg)=>(f.ports??[]).flatMap((p)=>typeof p==="function"?(p(cfg)??[]).map(([obj,key,device])=>({obj,key,device})):
    (cfg[p[0]]??[]).map((obj)=>({obj,key:p[1],device:obj?.[p[2]]})))
    .filter(({obj,key})=>obj&&typeof obj[key]==="string");
  // Renames one flavor's interfaces in cfg (in place). Collisions on one device: the first name keeps the mapped name,
  // a later one takes the next free number with the same prefix on that device.
  function renameFlavor(f,cfg,rename) {
    const slots=slotsOf(f,cfg), plan=new Map(), claimed=new Map();
    const used=(d)=>{if (!claimed.has(d)) claimed.set(d,new Set());return claimed.get(d);};
    for (const {key,obj,device} of slots) {
      const from=obj[key], k=device+"|"+from;
      if (plan.has(k)) continue;
      const to=rename(from), mine=used(device);
      plan.set(k,mine.has(to)?null:to);
      if (!mine.has(to)) mine.add(to);
    }
    for (const {key,obj,device} of slots) {
      const k=device+"|"+obj[key];
      if (plan.get(k)===null) {
        const to=rename(obj[key]), m=/^(.*?)(\d+)$/.exec(to), mine=used(device);
        let next=to;
        if (m) {
          const same=[...mine].map((n)=>n.startsWith(m[1])?/^\d+$/.exec(n.slice(m[1].length)):null).filter(Boolean).map((x)=>Number(x[0]));
          for (let n=Math.max(Number(m[2]),...same)+1;;n++) if (!mine.has(m[1]+n)) { next=m[1]+n; break; }
        }
        mine.add(next); plan.set(k,next);
      }
    }
    const to=slots.map(({key,obj,device})=>plan.get(device+"|"+obj[key]));
    slots.forEach(({key,obj},i)=>{ obj[key]=to[i]; });
  }
  // The lab in a dialect's names: each flavor renamed and revalidated on its own; {cfg, index} or null.
  function renamedLab(dialect,cfg) {
    const rename=renamers[dialect];
    if (!rename) return null;
    const Config=typeof CampusConfig!=="undefined"?CampusConfig:require("./config.js");
    let lab=JSON.parse(JSON.stringify(cfg)), index=null;
    for (const f of Flavors().list()) {
      if (typeof f[dialect]?.unavailable==="string"||!f.ports?.length) continue;
      const trial=JSON.parse(JSON.stringify(lab));
      renameFlavor(f,trial,rename);
      try { index=Config.validate(trial); lab=trial; } catch { /* this flavor keeps its names */ }
    }
    try { return {cfg:lab,index:index??Config.validate(lab)}; } catch { return null; }
  }
  // What a walk in dialect d runs on: the lab as is (IOS XE), or with that dialect's names (once per lab and dialect).
  const cache=new WeakMap();
  function labFor(dialect,cfg,index) {
    if (!renamers[dialect]||!cfg||typeof cfg!=="object") return {cfg,index};
    if (!cache.has(cfg)) cache.set(cfg,new Map());
    const byDialect=cache.get(cfg);
    if (!byDialect.has(dialect)) byDialect.set(dialect,renamedLab(dialect,cfg)??{cfg,index});
    const lab=byDialect.get(dialect);
    return lab.cfg===cfg?{cfg,index:index??lab.index}:lab;
  }
  return {list,cxPort,cxMac,renameFlavor,labFor};
})();

if (typeof module!=="undefined") module.exports=CampusDialects;
