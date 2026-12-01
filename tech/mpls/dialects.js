"use strict";
// MPLS vendor dialects: IOS XR (the default, the words the walks were written in) and Arista EOS. The model, the
// lab and the packets are the same in every dialect; each walk picks its words and commands by flow.dialect, and
// this file holds what they share: EOS interface and tunnel names, and the lab as an EOS router would name it.
//   Interface names: Gi0/0/0/1 → Ethernet1, Gi0/0/1/2 → Ethernet1/2 (leading zero slots dropped), Gi0/0/0/4.100 →
//   Ethernet4.100, Bundle-Ether10 → Port-Channel10; any other name is kept. Tunnels: tunnel-te1 → TE1.
//   The lab file keeps whatever names were typed; only what a walk shows changes.
const MplsDialects = (() => {
  const list=[["iosxr","Cisco IOS XR","Cisco"],["eos","Arista EOS","Arista"]];
  const PHYS="GigabitEthernet|TenGigE|TwentyFiveGigE|FortyGigE|FiftyGigE|HundredGigE|TwoHundredGigE|FourHundredGigE|Gi|Te|TF|Fo|Hu|FH";
  const IF=new RegExp("^(?:("+PHYS+")|(Bundle-Ether|BE))(\\d+(?:/\\d+)*)(\\.\\d+)?$");
  function eosInterface(name) {
    const m=typeof name==="string"?IF.exec(name):null;
    if (!m) return name;
    const sub=m[4]??"";
    if (m[2]) return "Port-Channel"+m[3]+sub;
    const parts=m[3].split("/");
    while (parts.length>1&&parts[0]==="0") parts.shift();
    return "Ethernet"+parts.join("/")+sub;
  }
  // The same mapping inside free text (verify lines, endpoint labels).
  const IF_TEXT=new RegExp("\\b(?:"+PHYS+"|Bundle-Ether|BE)\\d+(?:/\\d+)*(?:\\.\\d+)?\\b","g");
  const eosText=(text)=>typeof text==="string"?text.replace(IF_TEXT,(m)=>eosInterface(m)):text;
  const eosTunnel=(name)=>typeof name==="string"?name.replace(/^tunnel-te(\d+)$/,"TE$1"):name;

  // The lab with EOS names: sites, attachment circuits, L2 hosts and tunnels.
  function eosConfig(cfg) {
    const next=JSON.parse(JSON.stringify(cfg));
    const ac=(a)=>{ if (a&&typeof a.interface==="string") a.interface=eosInterface(a.interface); };
    for (const s of next.sites??[]) ac(s);
    for (const x of next.xconnects??[]) { ac(x.a); ac(x.b); }
    for (const bd of next.bridgeDomains??[]) for (const a of bd.acs??[]) ac(a);
    for (const h of next.l2hosts??[]) ac(h.attach);
    for (const t of next.tunnels??[]) t.name=eosTunnel(t.name);
    return next;
  }
  // What a walk in dialect d runs on: the lab as is (IOS XR), or with EOS names (validated again, once per lab). If
  // two names collapse into one on EOS (Gi0/0/0/1 and Te0/0/0/1 on one PE), the walk keeps the lab's own names.
  const cache=new WeakMap();
  function labFor(dialect,cfg,index) {
    if (dialect!=="eos") return {cfg,index};
    if (!cache.has(cfg)) {
      const Config=typeof MplsConfig!=="undefined"?MplsConfig:require("./config.js");
      const mapped=eosConfig(cfg);
      let lab={cfg,index};
      try { lab={cfg:mapped,index:Config.validate(mapped)}; } catch { /* keep the lab's names */ }
      cache.set(cfg,lab);
    }
    return cache.get(cfg);
  }
  return {list,eosInterface,eosText,eosTunnel,eosConfig,labFor};
})();

if (typeof module!=="undefined") module.exports=MplsDialects;
