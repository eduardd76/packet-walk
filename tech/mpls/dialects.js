"use strict";
// MPLS vendor dialects: IOS XR (the default, the words the walks were written in), Arista EOS, Juniper Junos and
// Nokia SR OS. The model, the lab and the packets are the same in every dialect (one exception: LDP ordered control on
// Junos and SR OS, in model.js); each walk picks its words and commands by flow.dialect with picker(dialect) →
// dx(xr, eos, junos, sros), and
// this file holds what they share: interface and tunnel names, and the lab as each vendor's router would name it.
//   EOS: Gi0/0/0/1 → Ethernet1, Gi0/0/1/2 → Ethernet1/2 (leading zero slots dropped), Gi0/0/0/4.100 →
//   Ethernet4.100, Bundle-Ether10 → Port-Channel10; any other name is kept. Tunnels: tunnel-te1 → TE1.
//   Junos: logical interfaces always carry a unit: Gi0/0/0/1 → ge-0/0/1.0, Gi0/0/1/2 → ge-0/1/2.0 (the last three
//   numbers: FPC/PIC/port), Gi0/0/0/4.100 → ge-0/0/4.100, TenGigE → xe-, 25G and faster → et-, Bundle-Ether10 →
//   ae10.0 (EOS names map the same way: Ethernet4.100 → ge-0/0/4.100). Tunnels are LSPs named head-to-tail
//   (tunnel-te1 from PE1 to PE2 → PE1-to-PE2; PE1-to-PE2-2 for a second one between the same two routers).
//   SR OS (7750 SR, connector ports): Gi0/0/0/1 → 1/1/c1/1 (rack and slot dropped, PIC + 1 = MDA, the port is the
//   connector, breakout 1), Gi0/0/0/4.100 → SAP 1/1/c4/1:100, Bundle-Ether10 → lag-10; EOS and Junos names map the
//   same way. Port 0 has no connector c0: that name stays, and so does the whole lab. LSPs are named as on Junos.
//   The lab file keeps whatever names were typed; only what a walk shows changes.
const MplsDialects = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const list=[["iosxr","Cisco IOS XR","Cisco"],["eos","Arista EOS","Arista"],["junos","Juniper Junos","Juniper"],["sros","Nokia SR OS","Nokia"]];
  // dx(IOS XR, EOS, Junos, SR OS): the text of the walk's dialect; a Junos or SR OS text not written yet shows as a marker the tests catch.
  const picker=(dialect)=>dialect==="eos"?(xr,eo)=>eo:dialect==="junos"?(xr,eo,jn)=>jn===undefined?"[junos?]":jn:
    dialect==="sros"?(xr,eo,jn,sr)=>sr===undefined?"[sros?]":sr:(xr)=>xr;
  // LDP ordered control (Junos, SR OS): a hole in LDP leaves no label upstream at all, so the ingress PE has no LSP.
  const orderedLdp=(dialect)=>dialect==="junos"||dialect==="sros";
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

  // SR OS: a port is slot/MDA/connector/breakout; a subinterface is a SAP with its dot1q tag (port:tag); a bundle is a LAG.
  const SROS_IF=/^(?:(?:GigabitEthernet|TenGigE|TwentyFiveGigE|FortyGigE|FiftyGigE|HundredGigE|TwoHundredGigE|FourHundredGigE|Gi|Te|TF|Fo|Hu|FH|Ethernet)(\d+(?:\/\d+)*)|(?:ge|xe|et)-(\d+\/\d+\/\d+)|(?:Bundle-Ether|BE|Port-Channel|ae)(\d+))(?:\.(\d+))?$/;
  function srosParts(name) {
    const sr=typeof name==="string"?/^(\d+\/\d+\/c\d+\/\d+|lag-\d+)(:\d+)?$/.exec(name):null;
    if (sr) return {port:sr[1],tag:sr[2]??""}; // already an SR OS port or SAP
    const m=typeof name==="string"?SROS_IF.exec(name):null;
    if (!m) return null;
    const tag=m[4]&&m[4]!=="0"?":"+m[4]:"";
    if (m[3]) return {port:"lag-"+m[3],tag};
    const parts=(m[1]??m[2]).split("/").map(Number), port=parts.at(-1), pic=parts.length>1?parts.at(-2):0;
    return port===0?null:{port:"1/"+(pic+1)+"/c"+port+"/1",tag};
  }
  const srosPort=(name)=>srosParts(name)?.port??name;
  const srosSap=(name)=>{ const p=srosParts(name); return p?p.port+p.tag:name; };
  const SROS_TEXT=new RegExp("\\b(?:(?:"+PHYS+"|Ethernet|Bundle-Ether|BE|Port-Channel)\\d+(?:/\\d+)*|(?:ge|xe|et)-\\d+/\\d+/\\d+|ae\\d+)(?:\\.\\d+)?\\b","g");
  const srosText=(text)=>typeof text==="string"?text.replace(SROS_TEXT,(m)=>srosSap(m)):text;
  // SR OS vocabulary in the shared step prose: VPN-IPv4 routes and target: communities, VPLS services.
  const srosWords=(text)=>typeof text!=="string"?text:text
    .replace(/\bImport RT\b/g,"Import targets").replace(/\bVPNv4\b/g,"VPN-IPv4")
    .replace(/\bRTs? (\d+:\d+(?:, \d+:\d+)*)(?: ≠ (\d+:\d+))?/g,(m,l,r)=>target(l)+(r?" ≠ target:"+r:""))
    .replace(/\bimports only (\d+:\d+(?:, \d+:\d+)*)/g,(m,l)=>"imports only "+target(l))
    .replace(/\b[Bb]ridge domain\b/g,"VPLS service").replace(/\bloopback(s?)\b/g,(m,pl)=>pl?"system addresses":"system address").replace(/\bPW ID\b/g,"vc-id")
    .replace(/\bno LSP to (\d+\.\d+\.\d+\.\d+)/g,"SDP oper Down (no tunnel to $1, flag SdpOperDown)").replace(/\badvertises no prefix-SID\b/g,"advertises no node SID");
  // SR OS allocates dynamic labels (LDP, RSVP, service, dynamic adjacency SIDs, binding SIDs from a reserved block in
  // the dynamic range) downward from 524287: the walks' illustrative 24000 + n is shown as 524287 − n. SR labels stay.
  const srosLabels=(text)=>typeof text==="string"?text.replace(/(?<![\d.:/])24\d{3}(?!\d)/g,(m)=>String(524287-(Number(m)-24000))):text;
  const deepLabels=(v)=>typeof v==="string"?srosLabels(v):Array.isArray(v)?v.map(deepLabels):v&&typeof v==="object"?Object.fromEntries(Object.entries(v).map(([k,x])=>[k,deepLabels(x)])):v;
  // One tunnel-table row, the same in every flavor (the TunnelId is illustrative: 524288 + the far end's place in the lab).
  const srosTunnel=(cfg,far,owner,pref,nexthop,metric)=>far.loopback+"/32  Owner "+owner+"  Encap MPLS  TunnelId "+(524289+Math.max(0,cfg.routers.findIndex((r)=>r.id===far.id)))+" ≈  Pref "+pref+"  Nexthop "+nexthop+"  Metric "+metric;
  // Step titles and labels in SR OS terms: VPRN (not VRF), SAP (not AC), spoke-SDP or mesh-SDP and service label (not PW).
  const srosTitle=(text,sdp)=>typeof text!=="string"?text:text
    .replace(/\bin VRF\b/g,"in VPRN").replace(/^VRF lookup$/,"VPRN lookup").replace(/^AC\b/,"SAP").replace(/\bACs\b/g,"SAPs")
    .replace(/\bPW label\b/g,"service label").replace(/\bPW(?= and transport)/g,"service")
    .replace(/\bPW (\d+)\b/g,sdp+" (vc-id $1)").replace(/\bPWs\b/g,sdp+"s").replace(/\bPW\b/g,sdp);
  function srosRun(run) {
    const sdp=/mesh-sdp|^VPLS/i.test(String(run.service??""))?"mesh-SDP":"spoke-SDP";
    for (const s of run.steps) {
      for (const k of ["label","title","detail"]) s[k]=srosWords(s[k]);
      for (const k of ["label","title"]) s[k]=srosTitle(s[k],sdp);
      s.facts=s.facts.map(([k,v])=>[srosWords(k),srosWords(v)]);
      if (s.badge) s.badge={...s.badge,text:srosTitle(srosWords(s.badge.text),sdp)};
      if (s.check) s.check={...s.check,why:srosWords(s.check.why)};
    }
    for (const k of ["stopText","deliverText","service"]) if (run[k]) run[k]=srosTitle(srosWords(run[k]),sdp);
    for (const n of Object.values(run.nodes??{})) if (n.standby) n.standby=n.standby.map((t)=>srosTitle(t,sdp));
    return deepLabels(Core.net.colonRun(run));
  }
  // Service IDs: a VPRN takes its RD's assigned number (10.0.0.1:100 → 100); an Epipe or a VPLS 1000 + its vc-id (pwId).
  function srosServiceId(cfg,kind,id) {
    if (kind==="vprn") { const v=(cfg.vrfs??[]).find((x)=>x.id===id); return v?Number(String(v.rd).split(":").at(-1)):undefined; }
    const o=(kind==="epipe"?cfg.xconnects:cfg.bridgeDomains)?.find((x)=>x.id===id);
    return o?1000+Number(o.pwId):undefined;
  }
  // SDP IDs on one PE: the last octet of the far end's system address; a clash takes the next free number from 1.
  function srosSdpId(cfg,fromPe,farPe) {
    const far=cfg.routers.filter((r)=>r.role==="PE"&&r.id!==fromPe), ids=new Map(), used=new Set();
    for (const r of far) { const o=Number(String(r.loopback).split(".").at(-1)); if (!used.has(o)) { used.add(o); ids.set(r.id,o); } }
    for (const r of far) if (!ids.has(r.id)) { let n=1; while (used.has(n)) n++; used.add(n); ids.set(r.id,n); }
    return ids.get(farPe);
  }
  // The lab with SR OS names, and each service's ID (service) for the walks and the verify lines ({vrfs.a-pe1.service}).
  function srosConfig(cfg) {
    const next=renamed(cfg,srosSap,junosLsp);
    for (const v of next.vrfs??[]) v.service=srosServiceId(cfg,"vprn",v.id);
    for (const x of next.xconnects??[]) x.service=srosServiceId(cfg,"epipe",x.id);
    for (const b of next.bridgeDomains??[]) b.service=srosServiceId(cfg,"vpls",b.id);
    return next;
  }
  // Every site and attachment circuit needs an SR OS name (port 0 has none); otherwise the walk keeps the lab's names.
  const srosMappable=(cfg)=>[...(cfg.sites??[]),...(cfg.xconnects??[]).flatMap((x)=>[x.a,x.b]),...(cfg.bridgeDomains??[]).flatMap((b)=>b.acs??[]),
    ...(cfg.l2hosts??[]).map((h)=>h.attach)].every((a)=>!a||typeof a.interface!=="string"||srosParts(a.interface)!==null);
  // What a walk in dialect d runs on: the lab as is (IOS XR), or with EOS or Junos names (validated again, once per
  // lab and dialect). If two names collapse into one (Gi0/0/0/1 and Te0/0/0/1 on one PE on EOS), the walk keeps the
  // lab's own names.
  const mappers={eos:eosConfig,junos:junosConfig,sros:(cfg)=>{ if (!srosMappable(cfg)) throw new Error("no SR OS name"); return srosConfig(cfg); }},
    caches={eos:new WeakMap(),junos:new WeakMap(),sros:new WeakMap()};
  function labFor(dialect,cfg,index) {
    const map=mappers[dialect], cache=caches[dialect];
    if (!map) return {cfg,index};
    if (!cache.has(cfg)) {
      const Config=typeof MplsConfig!=="undefined"?MplsConfig:require("./config.js");
      let lab={cfg,index};
      try { const mapped=map(cfg); lab={cfg:mapped,index:Config.validate(mapped)}; } catch { /* keep the lab's names */ }
      cache.set(cfg,lab);
    }
    return cache.get(cfg);
  }
  return {list,picker,orderedLdp,eosInterface,eosText,eosTunnel,eosConfig,junosInterface,junosPhysical,junosText,junosWords,junosRun,junosLsp,lspName:junosLsp,junosConfig,
    srosPort,srosSap,srosText,srosWords,srosRun,srosLabels,srosTunnel,srosServiceId,srosSdpId,srosConfig,labFor};
})();

if (typeof module!=="undefined") module.exports=MplsDialects;
