"use strict";
// Campus vendor dialects: Cisco IOS XE (the default, the words the walks were written in) and HPE Aruba AOS-CX. The
// lab, the models and the packets are the same in every dialect; each flavor picks its words and commands by
// flow.dialect, and this file holds what they share: AOS-CX interface names, and the lab as a CX switch would name it.
//   Interface names (cxPort): Gi1/0/5 → 1/1/5 (member/slot 0/port → member/1/port), Te1/1/1 → 1/1/49 (the uplink
//   module, slot 1, follows the 48 front ports), Gi0/0/1 → 1/1/2 (a router's zero-based ports: member 1, port + 1),
//   Po10 → lag10, Vlan10 → vlan10, Loopback0 → loopback0; any other name is kept. The lab file keeps whatever names
//   were typed; only what a walk shows changes.
//   A flavor says where its lab holds interface names: ports:[[list, key, deviceKey]] (e.g. ["hosts","port","switch"]).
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
  // The same mapping inside free text (verify lines, endpoint labels).
  const IF_TEXT=new RegExp("\\b(?:(?:"+PHYS+")\\d+/\\d+/\\d+|(?:Port-channel|Po|Vlan|Vl|Loopback|Lo)\\d+)\\b","gi");
  const cxText=(text)=>typeof text==="string"?text.replace(IF_TEXT,(m)=>cxPort(m)):text;

  // MACs as AOS-CX prints them: 70d3.7901.0001 → 70:d3:79:01:00:01 (in a MAC or in free text).
  const MAC=/\b([0-9a-f]{4})\.([0-9a-f]{4})\.([0-9a-f]{4})\b/gi;
  const cxMac=(text)=>typeof text==="string"?text.replace(MAC,(m,a,b,c)=>(a+b+c).toLowerCase().replace(/(..)(?=.)/g,"$1:")):text;

  const Flavors=()=>typeof CampusFlavors!=="undefined"?CampusFlavors:require("./flavors.js");
  const portsOf=()=>Flavors().list().flatMap((f)=>f.ports??[]);
  // The lab with AOS-CX names, or null when two names on one device would become one (Gi1/0/49 and Te1/1/1).
  function cxConfig(cfg) {
    const next=JSON.parse(JSON.stringify(cfg)), seen=new Map();
    for (const [key,field,device] of portsOf()) for (const item of next[key]??[]) {
      if (!item||typeof item[field]!=="string") continue;
      const name=cxPort(item[field]), k=item[device]+"|"+name, was=seen.get(k);
      if (was!==undefined&&was!==item[field]) return null;
      seen.set(k,item[field]); item[field]=name;
    }
    return next;
  }
  // What a walk in dialect d runs on: the lab as is (IOS XE), or with AOS-CX names (validated again, once per lab). On a
  // collision, or if the renamed lab does not validate, the walk keeps the lab's own names.
  const cache=new WeakMap();
  function labFor(dialect,cfg,index) {
    if (dialect!=="aoscx"||!cfg||typeof cfg!=="object") return {cfg,index};
    if (!cache.has(cfg)) {
      const Config=typeof CampusConfig!=="undefined"?CampusConfig:require("./config.js");
      const mapped=cxConfig(cfg);
      let lab={cfg,index};
      if (mapped) try { lab={cfg:mapped,index:Config.validate(mapped)}; } catch { /* keep the lab's names */ }
      cache.set(cfg,lab);
    }
    const lab=cache.get(cfg);
    return lab.cfg===cfg?{cfg,index:index??lab.index}:lab;
  }
  return {list,cxPort,cxText,cxMac,cxConfig,labFor};
})();

if (typeof module!=="undefined") module.exports=CampusDialects;
