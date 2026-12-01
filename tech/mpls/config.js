"use strict";
// MPLS L3VPN + Segment Routing pack: sample provider network and validation.
// The model is an IOS XR provider core: PE and P routers in one IS-IS area, SR-MPLS with a uniform SRGB (or LDP for
// comparison), and MP-BGP VPNv4 between the PEs (a full mesh or a route reflector: the reflector is not drawn).
// A VRF entry is one VRF on one PE; the same customer VRF on several PEs shares its name.
const MplsConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix}=Core.net;

  const demo = {
    version:1, name:"SP-CORE", asn:65000,
    // Segment Routing Global Block: label = base + prefix-SID index, the same on every router (uniform SRGB).
    srgb:{base:16000,size:8000},
    // Config order is the layout order (PEs left to right, Ps left to right) and breaks IGP ties.
    // P3 runs SR but no LDP (an LDP gap mid-path); PE3 has no prefix-SID and no LDP.
    routers:[
      {id:"pe1",name:"PE1",role:"PE",loopback:"10.0.0.1",sidIndex:1,ldp:true},
      {id:"p1",name:"P1",role:"P",loopback:"10.0.0.2",sidIndex:2,ldp:true},
      {id:"p2",name:"P2",role:"P",loopback:"10.0.0.3",sidIndex:3,ldp:true},
      {id:"pe2",name:"PE2",role:"PE",loopback:"10.0.0.4",sidIndex:4,ldp:true},
      {id:"p3",name:"P3",role:"P",loopback:"10.0.0.6",sidIndex:6,ldp:false},
      {id:"pe3",name:"PE3",role:"PE",loopback:"10.0.0.5",ldp:false}],
    // IS-IS links with their metric (wide metrics: 1–16777215).
    links:[
      {a:"pe1",b:"p1",metric:10},{a:"p1",b:"p2",metric:10},{a:"p2",b:"pe2",metric:10},
      {a:"p2",b:"p3",metric:10},{a:"p3",b:"pe3",metric:10},{a:"pe1",b:"p2",metric:30}],
    // One VRF on one PE. RD = <loopback>:<nn> here (one VRF may also share one RD across PEs); route targets decide import.
    // CUST-C has a deliberate typo: PE1 imports 65000:30, PE2 exports 65000:300.
    vrfs:[
      {id:"a-pe1",name:"CUST-A",pe:"pe1",rd:"10.0.0.1:100",import:["65000:100"],export:["65000:100"],labelMode:"per-prefix"},
      {id:"a-pe2",name:"CUST-A",pe:"pe2",rd:"10.0.0.4:100",import:["65000:100"],export:["65000:100"],labelMode:"per-prefix"},
      {id:"a-pe3",name:"CUST-A",pe:"pe3",rd:"10.0.0.5:100",import:["65000:100"],export:["65000:100"],labelMode:"per-prefix"},
      {id:"b-pe1",name:"CUST-B",pe:"pe1",rd:"10.0.0.1:200",import:["65000:200"],export:["65000:200"],labelMode:"per-vrf"},
      {id:"b-pe2",name:"CUST-B",pe:"pe2",rd:"10.0.0.4:200",import:["65000:200"],export:["65000:200"],labelMode:"per-vrf"},
      {id:"c-pe1",name:"CUST-C",pe:"pe1",rd:"10.0.0.1:300",import:["65000:30"],export:["65000:300"],labelMode:"per-prefix"},
      {id:"c-pe2",name:"CUST-C",pe:"pe2",rd:"10.0.0.4:300",import:["65000:300"],export:["65000:300"],labelMode:"per-prefix"}],
    // The CE-facing subnet of each site, on a PE interface in that VRF. CUST-B reuses CUST-A's prefixes.
    sites:[
      {id:"a1",name:"CUST-A site 1",vrf:"a-pe1",interface:"Gi0/0/0/1",prefix:"172.16.1.0/24"},
      {id:"a2",name:"CUST-A site 2",vrf:"a-pe2",interface:"Gi0/0/0/1",prefix:"172.16.2.0/24"},
      {id:"a3",name:"CUST-A site 3",vrf:"a-pe3",interface:"Gi0/0/0/1",prefix:"172.16.3.0/24",color:200},
      {id:"b1",name:"CUST-B site 1",vrf:"b-pe1",interface:"Gi0/0/0/2",prefix:"172.16.1.0/24"},
      {id:"b2",name:"CUST-B site 2",vrf:"b-pe2",interface:"Gi0/0/0/2",prefix:"172.16.2.0/24"},
      {id:"c1",name:"CUST-C site 1",vrf:"c-pe1",interface:"Gi0/0/0/3",prefix:"10.30.1.0/24"},
      {id:"c2",name:"CUST-C site 2",vrf:"c-pe2",interface:"Gi0/0/0/3",prefix:"10.30.2.0/24"},
      // SR-TE: a site's optional color is the BGP color extended community its PE attaches to the VPNv4 route.
      {id:"b2v",name:"CUST-B site 2 voice",vrf:"b-pe2",interface:"Gi0/0/0/4",prefix:"172.16.20.0/24",color:100}],
    hosts:[
      {id:"ha1",name:"A1",site:"a1",ip:"172.16.1.10"},
      {id:"ha2",name:"A2",site:"a2",ip:"172.16.2.10"},
      {id:"ha3",name:"A3",site:"a3",ip:"172.16.3.10"},
      {id:"hb1",name:"B1",site:"b1",ip:"172.16.1.10"},
      {id:"hb2",name:"B2",site:"b2",ip:"172.16.2.10"},
      {id:"hc1",name:"C1",site:"c1",ip:"10.30.1.10"},
      {id:"hc2",name:"C2",site:"c2",ip:"10.30.2.10"},
      {id:"hb2v",name:"B2-voice",site:"b2v",ip:"172.16.20.10"}],
    // SR-TE policies (optional): a VPN route whose site color matches a policy from its ingress PE (headend) to its
    // egress PE (endpoint) is steered into it. Segments: a router (its prefix-SID) or {adj:[a,b]} (a's adjacency SID to b).
    policies:[
      {id:"avoid-p1",name:"AVOID-P1",headend:"pe1",endpoint:"pe2",color:100,segments:[{adj:["pe1","p2"]},"pe2"]},
      {id:"pe3-adj",name:"TO-PE3",headend:"pe1",endpoint:"pe3",color:200,segments:["p3",{adj:["p3","pe3"]}]}],
    // L2VPN (the L2VPN flavor, LDP-signalled). An AC with a vlan is an l2transport subinterface (encapsulation dot1q,
    // rewrite ingress tag pop 1 symmetric); without one it is a whole port. mtu is the AC MTU signalled for the PW
    // (per side when it differs): XC-200 has a deliberate mismatch, 1500 on PE1 and 9000 on PE2.
    xconnects:[
      {id:"xc100",name:"XC-100",pwId:100,controlWord:true,mtu:1500,a:{pe:"pe1",interface:"Gi0/0/0/4.100",vlan:100},b:{pe:"pe2",interface:"Gi0/0/0/4.200",vlan:200}},
      {id:"xc200",name:"XC-200",pwId:200,controlWord:true,mtu:1500,a:{pe:"pe1",interface:"Gi0/0/0/5"},b:{pe:"pe2",interface:"Gi0/0/0/5",mtu:9000}}],
    // A VPLS bridge domain with a full mesh of PWs (VFI) between its PEs. PE3 has no prefix-SID, so its PWs have no LSP.
    bridgeDomains:[
      {id:"red",name:"VPLS-RED",group:"BG-RED",pwId:300,acs:[{pe:"pe1",interface:"Gi0/0/0/6.300",vlan:300},{pe:"pe1",interface:"Gi0/0/0/7.300",vlan:300},
        {pe:"pe2",interface:"Gi0/0/0/6.300",vlan:300},{pe:"pe3",interface:"Gi0/0/0/6.300",vlan:300}]}],
    l2hosts:[
      {id:"e1",name:"E1",mac:"0050.5600.0101",ip:"192.168.100.1",attach:{xconnect:"xc100",pe:"pe1",interface:"Gi0/0/0/4.100"}},
      {id:"e2",name:"E2",mac:"0050.5600.0102",ip:"192.168.100.2",attach:{xconnect:"xc100",pe:"pe2",interface:"Gi0/0/0/4.200"}},
      {id:"f1",name:"F1",mac:"0050.5600.0201",ip:"192.168.200.1",attach:{xconnect:"xc200",pe:"pe1",interface:"Gi0/0/0/5"}},
      {id:"f2",name:"F2",mac:"0050.5600.0202",ip:"192.168.200.2",attach:{xconnect:"xc200",pe:"pe2",interface:"Gi0/0/0/5"}},
      {id:"r1",name:"R1",mac:"0050.5600.0301",ip:"192.168.30.1",attach:{bd:"red",pe:"pe1",interface:"Gi0/0/0/6.300"}},
      {id:"r2",name:"R2",mac:"0050.5600.0302",ip:"192.168.30.2",attach:{bd:"red",pe:"pe2",interface:"Gi0/0/0/6.300"}},
      {id:"r3",name:"R3",mac:"0050.5600.0303",ip:"192.168.30.3",attach:{bd:"red",pe:"pe3",interface:"Gi0/0/0/6.300"}},
      {id:"r4",name:"R4",mac:"0050.5600.0304",ip:"192.168.30.4",attach:{bd:"red",pe:"pe1",interface:"Gi0/0/0/7.300"}}],
    // RSVP-TE flavor (tech/mpls/rsvp.js): tunnels with autoroute announce, signalled by RSVP, protected by auto-bypass FRR.
    // tunnel-te1: strict explicit path (path-option 10) with a dynamic path-option 20 for re-optimization, node protection.
    // tunnel-te2: dynamic path to PE3 (which has no prefix-SID and sits behind P3, which runs no LDP), link protection.
    tunnels:[
      {id:"te1",name:"tunnel-te1",headend:"pe1",tail:"pe2",path:["pe1","p1","p2","pe2"],dynamicFallback:true,frr:"node",autoroute:true},
      {id:"te2",name:"tunnel-te2",headend:"pe1",tail:"pe3",path:"dynamic",frr:"link",autoroute:true}]
  };

  // A route distinguisher or route target: ASN:nn (2-byte ASN with a 32-bit number, or 4-byte ASN with a 16-bit one)
  // or IPv4:nn (16-bit number).
  function community(v) {
    const m=/^([^:]+):(\d{1,10})$/.exec(typeof v==="string"?v:"");
    if (!m) return false;
    const nn=Number(m[2]);
    if (/^\d{1,10}$/.test(m[1])) { const asn=Number(m[1]); return asn<=65535?nn<=4294967295:asn<=4294967295&&nn<=65535; }
    return ipNumber(m[1])!==null&&nn<=65535;
  }

  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const unique=(values,label)=>check(new Set(values).size===values.length,"Duplicate "+label+".");
    check(cfg&&cfg.version===1&&text(cfg.name),"Use version 1 and a network name.");
    check(integer(cfg.asn,1,4294967295),"asn is the provider's BGP AS number (1–4294967295).");
    const g=cfg.srgb;
    check(g&&integer(g.base,16000,1048575)&&integer(g.size,1,1048575)&&g.base+g.size-1<=1048575,
      "srgb needs a base and a size, with base + size − 1 ≤ 1048575 (the largest MPLS label). 16 is the MPLS minimum, but IOS XR requires an SRGB base of 16000 or more.");
    const groups={routers:[2,16],links:[1,120],vrfs:[1,64],sites:[1,128],hosts:[2,200]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key];
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+(Array.isArray(items)?" (found "+items.length+").":"."));
      if (key==="links") continue;
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),"Each "+key+" entry needs an ID and a name.");
      unique(items.map(({id})=>id),key+" ID");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    for (const r of cfg.routers) {
      check(r.role==="PE"||r.role==="P",r.name+": role is PE or P.");
      check(ipNumber(r.loopback)!==null,r.name+" needs a loopback address (IPv4, advertised as a /32).");
      check(r.sidIndex===undefined||integer(r.sidIndex,0,g.size-1),r.name+": the prefix-SID index must be 0–"+(g.size-1)+" (inside the SRGB size).");
      check(r.ldp===undefined||typeof r.ldp==="boolean",r.name+": ldp is true or false.");
    }
    unique(cfg.routers.map(({loopback})=>loopback),"router loopback");
    unique(cfg.routers.filter((r)=>r.sidIndex!==undefined).map(({sidIndex})=>sidIndex),"prefix-SID index (each loopback needs its own)");
    check(cfg.routers.some((r)=>r.role==="PE"),"At least one router must be a PE.");

    index.adjacent=new Map(cfg.routers.map(({id})=>[id,[]]));
    const pairs=new Set();
    for (const l of cfg.links) {
      check(l&&index.routers.has(l.a)&&index.routers.has(l.b),"Each link joins two existing routers (a and b).");
      check(l.a!==l.b,"A link cannot join "+l.a+" to itself.");
      check(integer(l.metric,1,16777215),"Link "+l.a+"–"+l.b+": metric is 1–16777215 (IS-IS wide metrics).");
      const key=[l.a,l.b].sort().join("|");
      check(!pairs.has(key),"Two links join "+l.a+" and "+l.b+": the twin models one link per pair.");
      pairs.add(key);
      index.adjacent.get(l.a).push({to:l.b,metric:l.metric});
      index.adjacent.get(l.b).push({to:l.a,metric:l.metric});
    }

    const vrfNames=new Set();
    for (const v of cfg.vrfs) {
      const pe=index.routers.get(v.pe);
      check(pe&&pe.role==="PE","VRF "+v.id+" must be on an existing PE: P routers hold no VRFs.");
      check(/^[\w-]{1,32}$/.test(v.name),"VRF "+v.id+": the name is letters, digits, - and _.");
      check(!vrfNames.has(v.pe+"|"+v.name),"VRF "+v.name+" is defined twice on "+pe.name+".");
      vrfNames.add(v.pe+"|"+v.name);
      check(community(v.rd),"VRF "+v.id+": the RD looks like 65000:100 or 10.0.0.1:100.");
      check(Array.isArray(v.import)&&Array.isArray(v.export)&&[...v.import,...v.export].every(community),
        "VRF "+v.id+": import and export are lists of route targets such as 65000:100.");
      check(v.labelMode===undefined||v.labelMode==="per-prefix"||v.labelMode==="per-vrf","VRF "+v.id+": labelMode is per-prefix or per-vrf.");
    }
    // The same RD may be reused by one VRF (same name) on several PEs; two different VRFs may not share an RD.
    const rdOwner=new Map();
    for (const v of cfg.vrfs) {
      check(!rdOwner.has(v.rd)||rdOwner.get(v.rd)===v.name,"RD "+v.rd+" is used by VRFs "+rdOwner.get(v.rd)+" and "+v.name+": two VRFs need different RDs.");
      rdOwner.set(v.rd,v.name);
    }

    // Prefixes and host addresses must be unique inside one customer VRF (the same name on every PE); other VRFs may reuse them.
    const sitesOf=new Map();
    for (const s of cfg.sites) {
      const v=index.vrfs.get(s.vrf);
      check(v,"Site "+s.id+" needs an existing VRF.");
      check(text(s.interface),"Site "+s.id+" needs its PE interface, such as Gi0/0/0/1.");
      const p=parsePrefix(s.prefix);
      check(p&&p.network===p.ip&&p.length<=30,"Site "+s.id+": the prefix must look like 172.16.1.0/24 (at most /30).");
      const same=sitesOf.get(v.name)??[];
      for (const o of same) {
        const q=parsePrefix(o.prefix);
        check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"Sites "+s.id+" and "+o.id+" overlap in VRF "+v.name+".");
      }
      check(!cfg.sites.some((o)=>o!==s&&index.vrfs.get(o.vrf)?.pe===v.pe&&o.interface===s.interface),
        "Site "+s.id+": interface "+s.interface+" is used twice on "+index.routers.get(v.pe).name+".");
      sitesOf.set(v.name,[...same,s]);
    }
    index.sitesOf=sitesOf;
    for (const h of cfg.hosts) {
      const s=index.sites.get(h.site);
      check(s,h.name+" needs an existing site.");
      check(ipNumber(h.ip)!==null&&inPrefix(parsePrefix(s.prefix),ipNumber(h.ip)),h.name+": "+h.ip+" must be inside "+s.prefix+".");
    }
    unique(cfg.hosts.map((h)=>index.vrfs.get(index.sites.get(h.site).vrf).name+"/"+h.ip),"host address in one VRF");
    // Each flavor (SR-TE, RSVP-TE, L2VPN) checks its own optional keys and may add to the index.
    const Flavors=typeof MplsFlavors!=="undefined"?MplsFlavors:require("./flavors.js");
    for (const f of Flavors.list()) f.validate?.(cfg,index);
    return index;
  }

  return {demo,validate,community};
})();

if (typeof module!=="undefined") module.exports=MplsConfig;
