"use strict";
// AI Fabric pack: the sample GPU backend and its validation. A rail-optimized RoCEv2 fabric: two scalable units (SU1, SU2)
// of 8-GPU servers, one rail leaf per rail per SU (16 leaves), 4 spines, all 400G, eBGP with a /31 per NIC (routes derived,
// never stored), one QoS profile (DSCP 26 no-drop with PFC on priority 3 and WRED-ECN, DSCP 48 for CNPs in a strict class),
// a load-balancing mode, background flows and the congestion states the learner picks from a select.
const AiConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,ipString,isMac}=Core.net;

  const RAILS=8, SPINES=4;
  const sus=[{id:"su1",name:"SU1"},{id:"su2",name:"SU2"}];
  const leaves=sus.flatMap((su,s)=>Array.from({length:RAILS},(_,r)=>({id:su.id+"-r"+r,name:su.name+"-Rail"+r,su:su.id,rail:r,
    loopback:"10.0."+(s+1)+"."+r,asn:65000+(s+1)*100+r+1,design:{down:32,up:32,speed:400}})));
  const spines=Array.from({length:SPINES},(_,j)=>({id:"s"+(j+1),name:"Spine-"+(j+1),loopback:"10.0.0."+(j+1),asn:65000}));
  const links=leaves.flatMap((l,i)=>spines.map((sp,j)=>({leaf:l.id,spine:sp.id,leafPort:"Eth1/"+(33+j),spinePort:"Eth1/"+(i+1),speed:400})));
  // Server k (a=0 … d=3): NIC n is 172.16.<n>.<2k+1>/31, the rail leaf takes the even address. QP numbers and MACs are illustrative.
  const server=(id,k,su,port,nic)=>({id,name:"Server-"+id.toUpperCase(),su,model:"8-GPU HGX server",nvlink:true,nic,
    nics:Array.from({length:RAILS},(_,n)=>({rail:n,dev:"mlx5_"+n,netdev:"enp"+(n+1)+"s0f0",leafPort:port,ip:"172.16."+n+"."+(2*k+1),
      mac:"b8ce.f600."+(10+k).toString(16).padStart(2,"0")+"0"+n,qpBase:0x100*(k+1)+n}))});
  const cx7={model:"ConnectX-7",reorder:false};
  const demo={
    version:1,
    hardware:{switch:"N9364E-SG2",asic:"G200 51.2T",buffer:"256 MB shared",ports:"64×800G (2×400G breakout)"},
    sus,rails:RAILS,leaves,spines,links,
    servers:[server("a",0,"su1","Eth1/1",{...cx7}),server("b",1,"su1","Eth1/2",{...cx7}),server("c",2,"su2","Eth1/1",{...cx7}),
      server("d",3,"su2","Eth1/2",{model:"BlueField-3 SuperNIC",reorder:true})],
    hostQos:{trust:"dscp",roceDscp:26,ecn:"ECT(0)",pfcPriority:3,cnpDscp:48,cnpPriority:6,mtu:4096,ncclTc:106,retransmit:"go-back-N"},
    qosProfiles:[{id:"ai-lossless",name:"AI lossless",
      classes:[{id:"roce",match:{dscp:[26]},group:3,noDrop:true,pfcPriority:3,ecn:{kminKB:150,kmaxKB:3000,pmax:7,weight:0},bandwidth:60},
        {id:"cnp",match:{dscp:[48]},group:7,strict:true},
        {id:"default",group:0,bandwidth:40}],
      mtu:9216,watchdog:true}],
    leafQos:"ai-lossless",spineQos:"ai-lossless",
    // The Cisco CVD's example matches DSCP 24; the NICs mark 26. One leaf with the CVD's value is the mismatch preset.
    mistakenQos:{leaf:"su1-r5",match:{dscp:[24]}},
    loadBalancing:{mode:"ecmp",flowletUs:255,pins:[{leaf:"su1-r1",downlink:"Eth1/1",uplink:"s3"}]},
    storage:[{id:"stor1",name:"Storage-1 (NVMe/RoCE)",leaf:"su1-r0",leafPort:"Eth1/9",ip:"172.16.0.17",mac:"b8ce.f600.1a00",dscp:26,qp:0x900}],
    background:[{id:"bg1",name:"B·GPU1 → D·GPU1 (QP 0x2c1)",src:"b-g1",dst:"d-g1",srcPort:49155,qp:0x2c1},
      {id:"bg2",name:"B·GPU5 → D·GPU5 (QP 0x2c5)",src:"b-g5",dst:"d-g5",srcPort:49152,qp:0x2c5},
      {id:"bg3",name:"B·GPU5 → D·GPU5 (QP 0x2d5)",src:"b-g5",dst:"d-g5",srcPort:49154,qp:0x2d5}],
    states:[
      {id:"incast",name:"SU2-Rail5 Eth1/2 (to D·GPU5) above Kmin: incast from A and B",kind:"queue",leaf:"su2-r5",port:"Eth1/2",group:3,depthKB:600,thisPacket:"marked",senders:["bg2"]},
      {id:"ecn-below",name:"SU2-Rail5 Eth1/2 (to D·GPU5) below Kmin",kind:"queue",leaf:"su2-r5",port:"Eth1/2",group:3,depthKB:100},
      {id:"ecn-kmax",name:"SU2-Rail5 Eth1/2 (to D·GPU5) above Kmax",kind:"queue",leaf:"su2-r5",port:"Eth1/2",group:3,depthKB:3200},
      {id:"pfc-1",name:"SU2-Rail5 ingress from Spine-1 above xoff (incast to D·GPU5)",kind:"xoff",leaf:"su2-r5",from:"s1",flow:"bg3",priority:3,spread:1},
      {id:"pfc-3",name:"SU2-Rail5 ingress from Spine-1 above xoff, and the pause has spread to the senders' NICs",kind:"xoff",leaf:"su2-r5",from:"s1",flow:"bg3",priority:3,spread:3},
      {id:"hot-uplink",name:"SU1-Rail1 uplink to Spine-2 congested by elephant B·GPU1 → D·GPU1",kind:"uplink",leaf:"su1-r1",spine:"s2",flow:"bg1",spread:"server"},
      {id:"storm",name:"D·GPU5's NIC sends PAUSE without end (PFC storm)",kind:"storm",leaf:"su2-r5",port:"Eth1/2",priority:3},
      {id:"default-full",name:"SU1-Rail5 Eth1/2 class-default queue full",kind:"queue",leaf:"su1-r5",port:"Eth1/2",group:0,depthKB:"full"},
      {id:"crc",name:"Bad optic: CRC errors on SU1-Rail5 Eth1/1 (from A·mlx5_5)",kind:"crc",leaf:"su1-r5",port:"Eth1/1"},
      {id:"gap",name:"Hot uplink, and this QP was idle longer than the flowlet timer",kind:"gap",with:"hot-uplink"}]
  };
  const MODES=["ecmp","high-entropy","dlb","spray","selective-spray","pinning"];

  // The model's ECMP hash (≈: the ASIC's fields, hash and seed differ). x = src ^ dst ^ (sport << 16 | 4791) ^ 17 (UDP),
  // high-entropy mode mixes the BTH destination QP in; folded (x ^ x >>> 16) so the UDP source port reaches the low bits.
  function hash(src,dst,sport,qp) {
    const x=(ipNumber(src)^ipNumber(dst)^((sport<<16)|4791)^17^(qp??0))>>>0;
    return (x^(x>>>16))>>>0;
  }
  // The UDP source port a NIC derives per QP when the flow does not give one (≈).
  const portOf=(qp)=>49152+(qp%16384);

  function validate(cfg) {
    const check=(t,m)=>{if(!t)throw new Error(m);};
    const text=(v,max=80)=>typeof v==="string"&&v.trim().length>0&&v.length<=max;
    const int=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    const ids=new Set(), id=(v,where)=>{check(typeof v==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(v),where+": an ID is a letter then up to 31 letters, digits, - or _.");check(!ids.has(v),"Duplicate ID "+v+".");ids.add(v);};
    check(cfg&&cfg.version===1,"Use version 1.");
    for (const [key,min,max,label] of [["sus",1,8,"1–8 SUs"],["leaves",1,24,"1–24 leaves"],["spines",1,8,"1–8 spines"],["servers",2,32,"2–32 servers"],["qosProfiles",1,4,"1–4 QoS profiles"]])
      check(Array.isArray(cfg[key])&&cfg[key].length>=min&&cfg[key].length<=max,"Expected "+label+".");
    check(int(cfg.rails,1,8),"rails is 1–8.");
    const index={};
    for (const key of ["sus","leaves","spines","servers","qosProfiles"]) {
      for (const x of cfg[key]) { id(x?.id,key); check(text(x.name),key+" "+x.id+": needs a name."); }
      index[key]=new Map(cfg[key].map((x)=>[x.id,x]));
    }
    // Leaves: one per (SU, rail).
    const leafOf=new Map(), ports=new Map(cfg.leaves.map((l)=>[l.id,new Set()]).concat(cfg.spines.map((s)=>[s.id,new Set()])));
    const usePort=(dev,port,where)=>{check(text(port,16),where+": needs a port.");check(!ports.get(dev).has(port),where+": "+(dev.startsWith("s")&&index.spines.has(dev)?"spinePort":"leafPort")+" "+port+" is already used on "+(index.leaves.get(dev)??index.spines.get(dev)).name+".");ports.get(dev).add(port);};
    for (const l of cfg.leaves) {
      const w="leaves "+l.id;
      check(index.sus.has(l.su),w+": su "+l.su+" does not exist.");
      check(int(l.rail,0,cfg.rails-1),w+": rail is 0–"+(cfg.rails-1)+".");
      const k=l.su+":"+l.rail;
      check(!leafOf.has(k),"Use one leaf per SU and rail: "+index.sus.get(l.su).name+" rail "+l.rail+" has two.");
      leafOf.set(k,l);
      check(ipNumber(l.loopback)!==null,w+": loopback "+l.loopback+" is not an IPv4 address.");
      check(l.design===undefined||int(l.design.down,1,256)&&int(l.design.up,1,256)&&int(l.design.speed,10,1600),w+": design needs down, up and speed.");
    }
    index.leafOf=leafOf;
    // Links: a leaf, a spine, ports unique per device.
    index.uplinks=new Map(cfg.leaves.map((l)=>[l.id,[]]));
    check(Array.isArray(cfg.links)&&cfg.links.length>=1&&cfg.links.length<=cfg.leaves.length*cfg.spines.length,"Expected 1–"+cfg.leaves.length*cfg.spines.length+" links.");
    for (const k of cfg.links) {
      const w="links "+k.leaf+"–"+k.spine;
      check(index.leaves.has(k.leaf),w+": leaf "+k.leaf+" does not exist.");
      check(index.spines.has(k.spine),w+": spine "+k.spine+" does not exist.");
      check(!index.uplinks.get(k.leaf).some((u)=>u.spine===k.spine),w+": the link is listed twice.");
      usePort(k.leaf,k.leafPort,w); usePort(k.spine,k.spinePort,w);
      check(int(k.speed,10,1600),w+": speed is in Gb/s.");
      index.uplinks.get(k.leaf).push({spine:k.spine,port:k.leafPort,spinePort:k.spinePort,speed:k.speed});
    }
    // Servers and NICs: one NIC per rail, each on its rail's leaf in the server's SU, the odd address of a /31.
    const addr=new Map(), use=(ip,where)=>{check(!addr.has(ip),where+": "+ip+" is used twice.");addr.set(ip,where);};
    const odd=(ip,where)=>{check(ipNumber(ip)!==null,where+": ip "+ip+" is not an IPv4 address.");check(ipNumber(ip)%2===1,where+": "+ip+" must be the odd address of its /31 (the leaf takes the even one).");};
    index.nics=new Map(); index.gpus=new Map(); index.endpoints=new Map();
    for (const s of cfg.servers) {
      const w="servers "+s.id, letter=s.id.toUpperCase();
      check(index.sus.has(s.su),w+": su "+s.su+" does not exist.");
      check(s.nic&&text(s.nic.model)&&typeof s.nic.reorder==="boolean",w+": nic needs a model and reorder (true or false).");
      check(Array.isArray(s.nics)&&s.nics.length===cfg.rails&&new Set(s.nics.map((n)=>n.rail)).size===cfg.rails&&s.nics.every((n)=>int(n.rail,0,cfg.rails-1)),w+": needs "+cfg.rails+" NICs, one per rail.");
      for (const n of s.nics) {
        const wn=w+" nics rail "+n.rail, leaf=leafOf.get(s.su+":"+n.rail);
        check(leaf,wn+": "+index.sus.get(s.su).name+" has no leaf for rail "+n.rail+".");
        check(text(n.dev,16)&&text(n.netdev,16),wn+": needs dev and netdev.");
        usePort(leaf.id,n.leafPort,wn);
        odd(n.ip,wn); use(n.ip,wn);
        check(isMac(n.mac),wn+": mac "+n.mac+" must look like b8ce.f600.0a00.");
        check(int(n.qpBase,1,0xffffff),wn+": qpBase is a QP number.");
        const nicId=s.id+"-nic"+n.rail, gpuId=s.id+"-g"+n.rail;
        index.nics.set(nicId,{...n,id:nicId,server:s.id,leaf:leaf.id,reorder:s.nic.reorder,model:s.nic.model,name:letter+"·"+n.dev,qp:n.qpBase});
        const gpu={id:gpuId,name:letter+"·GPU"+n.rail,server:s.id,rail:n.rail,nic:nicId,leaf:leaf.id,ip:n.ip};
        index.gpus.set(gpuId,gpu); index.endpoints.set(gpuId,gpu);
      }
    }
    for (const st of cfg.storage??[]) {
      const w="storage "+st.id;
      id(st.id,w); check(text(st.name),w+": needs a name.");
      check(index.leaves.has(st.leaf),w+": leaf "+st.leaf+" does not exist.");
      usePort(st.leaf,st.leafPort,w); odd(st.ip,w); use(st.ip,w);
      check(isMac(st.mac),w+": mac "+st.mac+" must look like b8ce.f600.1a00.");
      check(int(st.dscp,0,63)&&int(st.qp,1,0xffffff),w+": dscp is 0–63 and qp a QP number.");
      index.endpoints.set(st.id,{...st,storage:true,rail:index.leaves.get(st.leaf).rail,nic:st.id+"-nic"});
    }
    // Host QoS: what the NICs mark.
    const h=cfg.hostQos, wq="hostQos.";
    check(h&&typeof h==="object","hostQos is missing.");
    for (const k of ["roceDscp","cnpDscp"]) check(int(h[k],0,63),wq+k+" is 0–63.");
    for (const k of ["pfcPriority","cnpPriority"]) check(int(h[k],0,7),wq+k+" is 0–7.");
    check(int(h.mtu,256,4096),wq+"mtu (the RoCE path MTU) is 256–4096.");
    const tos=(h.roceDscp<<2)|2;
    check(h.ncclTc===tos,wq+"ncclTc: ToS "+h.ncclTc+" is DSCP "+(h.ncclTc>>2)+" with ECN "+["00","01","10","11"][h.ncclTc&3]+"; DSCP "+h.roceDscp+" with ECT(0) (10) is ToS "+tos+".");
    // QoS profiles.
    for (const p of cfg.qosProfiles) {
      const w="qosProfiles "+p.id;
      check(Array.isArray(p.classes)&&p.classes.length>=2,w+": needs classes.");
      const nd=p.classes.filter((c)=>c.noDrop);
      check(nd.length===1,w+": needs exactly one no-drop class.");
      check(int(nd[0].pfcPriority,0,7),w+" "+nd[0].id+": pfcPriority is 0–7.");
      check(p.classes.filter((c)=>c.strict).length<=1,w+": at most one strict class.");
      const seen=new Map();
      for (const c of p.classes) {
        check(text(c.id,32)&&int(c.group,0,7),w+": each class needs an id and a qos-group 0–7.");
        if (c.ecn) {
          check(int(c.ecn.kminKB,1,1e6)&&int(c.ecn.kmaxKB,1,1e6),w+" "+c.id+": ecn needs kminKB and kmaxKB.");
          check(c.ecn.kminKB<c.ecn.kmaxKB,w+" "+c.id+": kminKB "+c.ecn.kminKB+" must be below kmaxKB "+c.ecn.kmaxKB+".");
          check(int(c.ecn.pmax,1,100),w+" "+c.id+": pmax is 1–100.");
        }
        for (const d of c.match?.dscp??[]) { check(int(d,0,63),w+" "+c.id+": DSCP "+d+" is not 0–63."); check(!seen.has(d),w+": DSCP "+d+" is matched by two classes ("+seen.get(d)+", "+c.id+")."); seen.set(d,c.id); }
      }
      check(p.classes.some((c)=>c.id==="default"&&!c.match),w+": needs a default class (no match).");
    }
    index.profiles=new Map(cfg.qosProfiles.map((p)=>[p.id,p]));
    for (const k of ["leafQos","spineQos"]) check(index.profiles.has(cfg[k]),k+" "+cfg[k]+" does not exist.");
    if (cfg.mistakenQos) {
      check(index.leaves.has(cfg.mistakenQos.leaf),"mistakenQos.leaf "+cfg.mistakenQos.leaf+" does not exist.");
      check(Array.isArray(cfg.mistakenQos.match?.dscp)&&cfg.mistakenQos.match.dscp.every((d)=>int(d,0,63)),"mistakenQos.match.dscp lists DSCP values.");
    }
    // The profile a switch classifies with; flow.mistakenQos swaps the no-drop class's match on one leaf.
    index.profileOf=(dev,flow)=>{
      const p=index.profiles.get(index.leaves.has(dev)?cfg.leafQos:cfg.spineQos);
      if (!flow?.mistakenQos||!cfg.mistakenQos||cfg.mistakenQos.leaf!==dev) return p;
      return {...p,mistaken:true,classes:p.classes.map((c)=>c.noDrop?{...c,match:{...cfg.mistakenQos.match}}:c)};
    };
    // Load balancing.
    const lb=cfg.loadBalancing;
    check(lb&&MODES.includes(lb.mode),"loadBalancing.mode is one of "+MODES.join(", ")+".");
    check(lb.flowletUs===undefined||int(lb.flowletUs,1,1e6),"loadBalancing.flowletUs is in microseconds.");
    const serverPorts=(leafId)=>[...index.nics.values()].filter((n)=>n.leaf===leafId).map((n)=>n.leafPort).concat((cfg.storage??[]).filter((s)=>s.leaf===leafId).map((s)=>s.leafPort));
    for (const p of lb.pins??[]) {
      const w="loadBalancing.pins "+p.leaf+" "+p.downlink, leaf=index.leaves.get(p.leaf);
      check(leaf,w+": leaf "+p.leaf+" does not exist.");
      check(serverPorts(p.leaf).includes(p.downlink),w+": "+p.downlink+" is not a server port on "+leaf.name+".");
      check(index.uplinks.get(p.leaf).some((u)=>u.spine===p.uplink),w+": "+leaf.name+" has no uplink to "+p.uplink+".");
    }
    // Background flows: GPU to GPU, the source port the elephant hashes with.
    index.background=new Map();
    for (const b of cfg.background??[]) {
      const w="background "+b.id;
      id(b.id,w);
      for (const k of ["src","dst"]) check(index.gpus.has(b[k]),w+": "+k+" "+b[k]+" is not a GPU.");
      check(int(b.srcPort,1,65535)&&int(b.qp,1,0xffffff),w+": needs srcPort and qp.");
      index.background.set(b.id,b);
    }
    // Congestion states.
    const KINDS=["queue","xoff","uplink","storm","crc","gap"];
    index.states=new Map();
    for (const st of cfg.states??[]) {
      const w="states "+st.id;
      id(st.id,w); check(text(st.name,120),w+": needs a name.");
      check(KINDS.includes(st.kind),w+": kind is one of "+KINDS.join(", ")+".");
      if (st.kind!=="gap") {
        const leaf=index.leaves.get(st.leaf);
        check(leaf,w+": leaf "+st.leaf+" does not exist.");
        if (st.port!==undefined) check(serverPorts(st.leaf).includes(st.port),w+": "+leaf.name+" has no port "+st.port+" toward a server.");
        for (const k of ["from","spine"]) if (st[k]!==undefined) check(index.uplinks.get(st.leaf).some((u)=>u.spine===st[k]),w+": "+leaf.name+" has no uplink to "+st[k]+".");
        if (st.group!==undefined) check(int(st.group,0,7),w+": group is a qos-group 0–7.");
        if (st.priority!==undefined) check(int(st.priority,0,7),w+": priority is 0–7.");
        if (st.depthKB!==undefined) check(st.depthKB==="full"||int(st.depthKB,0,1e6),w+": depthKB is a number or \"full\".");
        for (const b of st.senders??[]) check(index.background.has(b),w+": sender "+b+" does not exist.");
        if (st.kind==="uplink") {
          const b=index.background.get(st.flow);
          check(b,w+": flow "+st.flow+" does not exist.");
          const src=index.gpus.get(b.src), dst=index.gpus.get(b.dst);
          check(src.leaf===st.leaf,w+": flow "+st.flow+" does not enter "+leaf.name+".");
          const up=index.uplinks.get(st.leaf), got=up[hash(src.ip,dst.ip,b.srcPort)%up.length].spine;
          check(got===st.spine,"background "+b.id+": "+src.name+" → "+dst.name+" hashes onto "+index.spines.get(got).name+", not "+index.spines.get(st.spine).name+" (change its srcPort).");
        }
        // An xoff state names the incast flow that fills the leaf's ingress buffer from that spine: it must arrive through it.
        if (st.kind==="xoff"&&st.flow!==undefined) {
          const b=index.background.get(st.flow);
          check(b,w+": flow "+st.flow+" does not exist.");
          const src=index.gpus.get(b.src), dst=index.gpus.get(b.dst);
          check(dst.leaf===st.leaf&&src.leaf!==st.leaf,w+": flow "+st.flow+" must cross a spine into "+leaf.name+".");
          const up=index.uplinks.get(src.leaf), got=up[hash(src.ip,dst.ip,b.srcPort)%up.length].spine;
          check(got===st.from,w+": flow "+b.id+" "+src.name+" → "+dst.name+" hashes onto "+index.spines.get(got).name+", not "+index.spines.get(st.from).name+" (change its srcPort).");
        }
      }
      index.states.set(st.id,st);
    }
    for (const st of index.states.values()) if (st.kind==="gap") check(index.states.get(st.with)?.kind==="uplink","states "+st.id+": with "+st.with+" must name an uplink state.");
    // The routing table, derived: a leaf has its server /31s connected and every other leaf's /31s via each spine it
    // links to (eBGP ECMP); a spine has every leaf's /31s via that leaf.
    const subnets=(leafId)=>[...index.nics.values()].filter((n)=>n.leaf===leafId).map((n)=>({ip:n.ip,port:n.leafPort}))
      .concat((cfg.storage??[]).filter((s)=>s.leaf===leafId).map((s)=>({ip:s.ip,port:s.leafPort})));
    const p31=(ip)=>ipString(ipNumber(ip)-1)+"/31";
    index.rib=(dev)=>{
      if (index.leaves.has(dev)) {
        const up=index.uplinks.get(dev);
        return [...subnets(dev).map((s)=>({prefix:p31(s.ip),code:"C",iface:s.port})),
          ...cfg.leaves.filter((l)=>l.id!==dev).flatMap((l)=>subnets(l.id).map((s)=>({prefix:p31(s.ip),code:"B",leaf:l.id,
            via:up.filter((u)=>index.uplinks.get(l.id).some((v)=>v.spine===u.spine)).map((u)=>({spine:u.spine,port:u.port}))})))];
      }
      return cfg.links.filter((k)=>k.spine===dev).flatMap((k)=>subnets(k.leaf).map((s)=>({prefix:p31(s.ip),code:"B",via:[{leaf:k.leaf,port:k.spinePort}]})));
    };
    index.oversub=(leafId)=>{const d=index.leaves.get(leafId).design;return d?(d.down*d.speed)/(d.up*d.speed):undefined;};
    return index;
  }

  return {demo,validate,hash,portOf,MODES};
})();

if (typeof module!=="undefined") module.exports=AiConfig;
