"use strict";
// MPLS vendor dialects: IOS XR (the default, the words the walks were written in), Arista EOS and Juniper Junos.
// The model, the lab and the packets are the same in every dialect (one exception: Junos LDP ordered control, in
// model.js); each walk picks its words and commands by flow.dialect with picker(dialect) → dx(xr, eos, junos), and
// this file holds what they share: interface and tunnel names, and the lab as each vendor's router would name it.
//   EOS: Gi0/0/0/1 → Ethernet1, Gi0/0/1/2 → Ethernet1/2 (leading zero slots dropped), Gi0/0/0/4.100 →
//   Ethernet4.100, Bundle-Ether10 → Port-Channel10; any other name is kept. Tunnels: tunnel-te1 → TE1.
//   Junos: logical interfaces always carry a unit: Gi0/0/0/1 → ge-0/0/1.0, Gi0/0/1/2 → ge-0/1/2.0 (the last three
//   numbers: FPC/PIC/port), Gi0/0/0/4.100 → ge-0/0/4.100, TenGigE → xe-, 25G and faster → et-, Bundle-Ether10 →
//   ae10.0 (EOS names map the same way: Ethernet4.100 → ge-0/0/4.100). Tunnels are LSPs named head-to-tail
//   (tunnel-te1 from PE1 to PE2 → PE1-to-PE2; PE1-to-PE2-2 for a second one between the same two routers).
//   The lab file keeps whatever names were typed; only what a walk shows changes.
const MplsDialects = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const list=[["iosxr","Cisco IOS XR","Cisco"],["eos","Arista EOS","Arista"],["junos","Juniper Junos","Juniper"]];
  // dx(IOS XR, EOS, Junos): the text of the walk's dialect; a Junos text not written yet shows as a marker the tests catch.
  const picker=(dialect)=>dialect==="eos"?(xr,eo)=>eo:dialect==="junos"?(xr,eo,jn)=>jn===undefined?"[junos?]":jn:(xr)=>xr;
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

  // Junos: the media prefix by speed, the last three numbers as FPC/PIC/port, and a unit (.0 unless a subinterface).
  const JUNOS_IF=/^(?:(GigabitEthernet|Gi)|(TenGigE|Te)|(TwentyFiveGigE|FortyGigE|FiftyGigE|HundredGigE|TwoHundredGigE|FourHundredGigE|TF|Fo|Hu|FH)|(Ethernet)|(Bundle-Ether|BE|Port-Channel))(\d+(?:\/\d+)*)(\.\d+)?$/;
  function junosInterface(name) {
    if (typeof name!=="string") return name;
    const m=JUNOS_IF.exec(name);
    if (!m) return /^(?:ge|xe|et)-\d+\/\d+\/\d+$|^ae\d+$/.test(name)?name+".0":name;
    const unit=m[7]??".0";
    if (m[5]) return "ae"+m[6]+unit;
    const parts=m[6].split("/");
    while (parts.length<3) parts.unshift("0");
    return (m[2]?"xe":m[3]?"et":"ge")+"-"+parts.slice(-3).join("/")+unit;
  }
  const junosPhysical=(name)=>{ const j=junosInterface(name); return typeof j==="string"?j.replace(/\.\d+$/,""):j; };
  const junosText=(text)=>typeof text==="string"?text.replace(IF_TEXT,(m)=>junosInterface(m)):text;
  // Junos vocabulary in the shared step prose: inet-vpn routes in bgp.l3vpn.0 and target: communities (not VPNv4 and
  // RT), VPLS instances (not bridge domains). Commands are written per dialect; this only touches the words they share.
  const target=(list)=>list.split(", ").map((rt)=>"target:"+rt).join(", ");
  const junosWords=(text)=>typeof text!=="string"?text:text
    .replace(/\bImport RT\b/g,"Import targets").replace(/\bin VPNv4\b/g,"as an inet-vpn route").replace(/\bVPNv4 routes?\b/g,(m)=>m.replace("VPNv4","VPN")+" (inet-vpn)").replace(/\bVPNv4\b/g,"inet-vpn")
    .replace(/\bRTs? (\d+:\d+(?:, \d+:\d+)*)(?: ≠ (\d+:\d+))?/g,(m,l,r)=>target(l)+(r?" ≠ target:"+r:""))
    .replace(/\bimports only (\d+:\d+(?:, \d+:\d+)*)/g,(m,l)=>"imports only "+target(l))
    .replace(/\b[Bb]ridge domain\b/g,(m)=>m[0]==="B"?"VPLS instance":"VPLS instance");
  // A Junos run with those words in every step's prose, facts and badges (the check text is Junos already),
  // and MACs in Junos colon form everywhere, the x-ray included.
  function junosRun(run) {
    for (const s of run.steps) {
      for (const k of ["label","title","detail"]) s[k]=junosWords(s[k]);
      s.facts=s.facts.map(([k,v])=>[junosWords(k),junosWords(v)]);
      if (s.badge) s.badge={...s.badge,text:junosWords(s.badge.text)};
      if (s.check) s.check={...s.check,why:junosWords(s.check.why)};
    }
    for (const k of ["stopText","deliverText"]) if (run[k]) run[k]=junosWords(run[k]);
    return Core.net.colonRun(run);
  }
  // An LSP is named after its routers: PE1-to-PE2, then PE1-to-PE2-2, -3 … for later tunnels between the same two.
  function junosLsp(t,cfg) {
    const name=(id)=>cfg.routers.find((r)=>r.id===id)?.name??id;
    const same=(cfg.tunnels??[]).filter((o)=>o.headend===t.headend&&o.tail===t.tail), n=same.findIndex((o)=>o.id===t.id);
    return name(t.headend)+"-to-"+name(t.tail)+(n>0?"-"+(n+1):"");
  }

  // The lab with another vendor's names: sites, attachment circuits, L2 hosts and tunnels.
  function renamed(cfg,ifName,tunnelName) {
    const next=JSON.parse(JSON.stringify(cfg));
    const ac=(a)=>{ if (a&&typeof a.interface==="string") a.interface=ifName(a.interface); };
    for (const s of next.sites??[]) ac(s);
    for (const x of next.xconnects??[]) { ac(x.a); ac(x.b); }
    for (const bd of next.bridgeDomains??[]) for (const a of bd.acs??[]) ac(a);
    for (const h of next.l2hosts??[]) ac(h.attach);
    for (const t of next.tunnels??[]) t.name=tunnelName(t,cfg);
    return next;
  }
  const eosConfig=(cfg)=>renamed(cfg,eosInterface,(t)=>eosTunnel(t.name));
  const junosConfig=(cfg)=>renamed(cfg,junosInterface,junosLsp);
  // What a walk in dialect d runs on: the lab as is (IOS XR), or with EOS or Junos names (validated again, once per
  // lab and dialect). If two names collapse into one (Gi0/0/0/1 and Te0/0/0/1 on one PE on EOS), the walk keeps the
  // lab's own names.
  const mappers={eos:eosConfig,junos:junosConfig}, caches={eos:new WeakMap(),junos:new WeakMap()};
  function labFor(dialect,cfg,index) {
    const map=mappers[dialect], cache=caches[dialect];
    if (!map) return {cfg,index};
    if (!cache.has(cfg)) {
      const Config=typeof MplsConfig!=="undefined"?MplsConfig:require("./config.js");
      const mapped=map(cfg);
      let lab={cfg,index};
      try { lab={cfg:mapped,index:Config.validate(mapped)}; } catch { /* keep the lab's names */ }
      cache.set(cfg,lab);
    }
    return cache.get(cfg);
  }
  return {list,picker,eosInterface,eosText,eosTunnel,eosConfig,junosInterface,junosPhysical,junosText,junosWords,junosRun,junosLsp,junosConfig,labFor};
})();

if (typeof module!=="undefined") module.exports=MplsDialects;
