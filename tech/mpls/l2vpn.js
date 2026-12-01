"use strict";
// MPLS L2VPN flavor (IOS XR, LDP-signalled): VPWS pseudowires (xconnects) and VPLS bridge domains over the SR core.
//
// What it models:
// - Attachment circuits (ACs): an AC with a vlan is an l2transport subinterface (encapsulation dot1q N, rewrite ingress
//   tag pop 1 symmetric): the tag is popped on the way in and the egress AC pushes its own; an AC without one is a
//   whole port (port mode), carried transparently. Every PW is PW type Ethernet (5).
// - Targeted LDP between PE loopbacks signals each PW (FEC 128: PW ID, interface MTU, control word bit). Each PE
//   allocates the label it wants to receive, so the labels differ per direction (illustrative values). The RD and
//   route targets play no part. Different MTUs → the label mapping is not used → PW down.
// - A PW needs an LSP to the remote loopback: SR, label = SRGB base + the remote PE's prefix-SID index. No SID → PW down.
// - VPWS: AC → PW with no MAC lookup. VPLS: data-plane MAC learning per bridge domain; a known MAC goes on one PW,
//   unknown unicast and broadcast are flooded to every other local AC and every remote PE whose PW is up (full mesh);
//   a frame received from a PW is never sent on another PW (split horizon).
const MplsL2vpn = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Flavors = typeof MplsFlavors!=="undefined" ? MplsFlavors : require("./flavors.js");
  const Dialects = typeof MplsDialects!=="undefined" ? MplsDialects : require("./dialects.js");
  const Lab = typeof MplsLab!=="undefined" ? MplsLab : require("./model.js");
  const {spf,sidLabel,Xray}=Lab.lib;
  const {ipNumber,isMac}=Core.net;
  const standbyPE=["AC","Push","PW label"], standbyP=["Swap"];
  const BCAST="ffff.ffff.ffff", MTU=1500, TTL=255;

  // ---- Validation (runs after the base checks; a lab without L2VPN keys passes) ----
  function validate(cfg,index) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const integer=(v,min,max)=>Number.isInteger(v)&&v>=min&&v<=max;
    for (const [key,max] of [["xconnects",64],["bridgeDomains",32],["l2hosts",200]]) {
      const items=cfg[key]??[];
      check(Array.isArray(items)&&items.length<=max,key+" is a list of at most "+max+" entries.");
      for (const item of items) check(item&&typeof item.id==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(item.id)&&text(item.name),"Each "+key+" entry needs an ID and a name.");
      check(new Set(items.map(({id})=>id)).size===items.length,"Duplicate "+key+" ID.");
      index[key]=new Map(items.map((item)=>[item.id,item]));
    }
    const peName=(id)=>index.routers.get(id)?.name??id;
    // Every interface in use on a PE: L3VPN sites and L2VPN ACs. A port-mode AC takes the whole port.
    const used=new Map();
    const claim=(pe,ifc,port,who)=>{
      const list=used.get(pe)??[];
      const clash=list.find(([o,oPort])=>o===ifc||port&&o.startsWith(ifc+".")||oPort&&ifc.startsWith(o+"."));
      check(!clash,who+": interface "+ifc+" is used twice on "+peName(pe)+(clash&&clash[0]!==ifc?" (the port and "+clash[0]+")":"")+".");
      list.push([ifc,port]);
      used.set(pe,list);
    };
    for (const s of cfg.sites) claim(index.vrfs.get(s.vrf).pe,s.interface,false,"Site "+s.id);
    const acCheck=(ac,who,where)=>{
      check(ac&&typeof ac==="object"&&index.routers.get(ac.pe)?.role==="PE",who+": "+where+" must be on an existing PE (P routers hold no L2VPN services).");
      check(text(ac.interface),who+": "+where+" needs its interface, such as Gi0/0/0/4.100.");
      check(ac.vlan===undefined||integer(ac.vlan,1,4094),who+": the VLAN of "+ac.interface+" is 1–4094.");
      check(ac.mtu===undefined||integer(ac.mtu,64,65535),who+": the MTU of "+ac.interface+" is 64–65535.");
      claim(ac.pe,ac.interface,ac.vlan===undefined,who);
    };
    const pws=new Set();
    const pwPair=(a,b,id,who)=>{
      const key=[a,b].sort().join("|")+"|"+id;
      check(!pws.has(key),who+": pw-id "+id+" between "+peName(a)+" and "+peName(b)+" is used twice.");
      pws.add(key);
    };
    const common=(svc)=>{
      check(integer(svc.pwId,1,4294967295),svc.name+": pwId is 1–4294967295.");
      check(svc.controlWord===undefined||typeof svc.controlWord==="boolean",svc.name+": controlWord is true or false.");
      check(svc.mtu===undefined||integer(svc.mtu,64,65535),svc.name+": mtu is 64–65535.");
      check(svc.group===undefined||text(svc.group)&&/^[\w-]{1,32}$/.test(svc.group),svc.name+": the bridge group is a name (letters, digits, - and _).");
    };
    for (const x of cfg.xconnects??[]) {
      common(x);
      acCheck(x.a,x.name,"side a");
      acCheck(x.b,x.name,"side b");
      check(x.a.pe!==x.b.pe,x.name+": the two sides must be on different PEs (local switching is not modelled).");
      pwPair(x.a.pe,x.b.pe,x.pwId,x.name);
    }
    for (const bd of cfg.bridgeDomains??[]) {
      common(bd);
      check(Array.isArray(bd.acs)&&bd.acs.length>=1&&bd.acs.length<=32,bd.name+" needs 1–32 attachment circuits (acs).");
      for (const ac of bd.acs) acCheck(ac,bd.name,"each attachment circuit");
      const members=membersOf(bd);
      check(members.length>=2,bd.name+" needs attachment circuits on at least two PEs: a VPLS with one PE has no pseudowire.");
      for (let i=0;i<members.length;i++) for (let j=i+1;j<members.length;j++) pwPair(members[i],members[j],bd.pwId,bd.name);
    }
    const macs=new Map();
    for (const h of cfg.l2hosts??[]) {
      check(isMac(h.mac),h.name+": the MAC looks like 0050.5600.0101 (dotted, as IOS XR prints it).");
      check(h.ip===undefined||ipNumber(h.ip)!==null,h.name+": ip is an IPv4 address (or leave it out).");
      const at=h.attach??{};
      const svc=at.xconnect!==undefined?index.xconnects.get(at.xconnect):index.bridgeDomains.get(at.bd);
      check(svc,h.name+": unknown xconnect or bridge domain "+(at.xconnect??at.bd)+".");
      const acs=at.xconnect!==undefined?[svc.a,svc.b]:svc.acs;
      check(acs.some((ac)=>ac.pe===at.pe&&ac.interface===at.interface),h.name+": no attachment circuit "+at.interface+" on "+peName(at.pe)+" in "+svc.name+".");
      const seen=macs.get(svc)??new Set(), mac=h.mac.toLowerCase();
      check(!seen.has(mac),"MAC "+h.mac+" is used twice in "+svc.name+".");
      seen.add(mac);
      macs.set(svc,seen);
    }
  }
  const membersOf=(bd)=>[...new Set(bd.acs.map(({pe})=>pe))];

  // ---- Labels ----
  // The PWs that end on a PE, in config order: its xconnects, then one per remote member of each of its bridge domains.
  function pwKeys(cfg,pe) {
    const keys=[];
    for (const x of cfg.xconnects??[]) if (x.a.pe===pe||x.b.pe===pe) keys.push("xc:"+x.id);
    for (const bd of cfg.bridgeDomains??[]) {
      const m=membersOf(bd);
      if (m.includes(pe)) for (const r of m) if (r!==pe) keys.push("bd:"+bd.id+":"+r);
    }
    return keys;
  }
  // The label a PE allocates for one of its PWs (what it expects to receive). Illustrative: every PE allocates from its
  // own dynamic range; the twin starts PE n at 24000 + 100·n so the two directions are told apart.
  function pwLabel(cfg,pe,key) {
    const pes=cfg.routers.filter((r)=>r.role==="PE");
    return 24000+100*(1+pes.findIndex(({id})=>id===pe))+pwKeys(cfg,pe).indexOf(key);
  }

  // A PW from one PE to another: targeted LDP needs the remote loopback in the IGP; the MTUs must match; forwarding
  // needs an LSP (an SR prefix-SID on the remote PE).
  function pwState(cfg,index,from,to,mtuLocal,mtuRemote,down) {
    const r=index.routers.get(to), loop=r.loopback;
    const tree=spf(cfg,index,from,down);
    if (to===down||!tree.dist.has(to)) return {up:false,code:"neighbor",short:"LDP session down",
      why:"the targeted LDP session to "+loop+" is down ("+(to===down?r.name+" is unavailable":"no IGP path to "+loop)+"), so no label mapping arrives"};
    if (mtuLocal!==mtuRemote) return {up:false,code:"mtu",short:"MTU mismatch",
      why:"MTU mismatch: the label mapping carries interface MTU "+mtuRemote+", and this side uses "+mtuLocal};
    const label=sidLabel(cfg,r), path=tree.path(to);
    if (label===null) return {up:false,code:"lsp",short:"no LSP to "+loop,
      why:"no LSP to "+loop+": "+r.name+" advertises no prefix-SID, so no transport label leads to it"};
    return {up:true,label,path,cost:tree.dist.get(to),ecmp:tree.ecmp(path)};
  }

  // Where a host attaches: its service (xconnect or bridge domain), its AC and its PE.
  function attachOf(index,h) {
    const at=h.attach;
    if (at.xconnect!==undefined) {
      const svc=index.xconnects.get(at.xconnect), mine=svc.a.pe===at.pe?svc.a:svc.b;
      return {kind:"xc",svc,ac:mine,far:mine===svc.a?svc.b:svc.a,pe:index.routers.get(at.pe)};
    }
    const svc=index.bridgeDomains.get(at.bd);
    return {kind:"bd",svc,ac:svc.acs.find((a)=>a.pe===at.pe&&a.interface===at.interface),pe:index.routers.get(at.pe)};
  }
  // How show l2vpn … detail prints a PW's state (approximate: wording varies between releases).
  const xrState=(st)=>st.up?"state is up ( established )":st.code==="lsp"?"state is down ( local ready ) (Transport LSP Down)":"state is down";
  const plural=(n,one,many)=>n+" "+(n===1?one:many);
  const acText=(ac)=>ac.interface+(ac.vlan!==undefined?" · dot1q "+ac.vlan:" · port mode");
  const mtuOf=(svc,ac)=>ac.mtu??svc.mtu??MTU;

  // ---- The scene: every router, the two hosts in front of their PEs ----
  function sceneFor(cfg,srcPe,dstPe,path,down,srcAc,dstAc,srcName,dstName) {
    const pes=cfg.routers.filter((r)=>r.role==="PE").map(({id})=>id), ps=cfg.routers.filter((r)=>r.role==="P").map(({id})=>id);
    const focus=[...new Set([srcPe,dstPe,...path])].filter((id)=>pes.includes(id));
    const plan=Core.layout.fabric(pes,ps,focus), xyz=plan.xyz, local=srcPe===dstPe;
    const nodes={};
    for (const r of cfg.routers) {
      const pe=r.role==="PE";
      nodes[r.id]={type:pe?"PE router":"P router",label:r.name,xyz:xyz[r.id],
        ...(plan.compact.has(r.id)?{compact:true}:r.id===down&&r.id!==srcPe?{}:pe?{pipeline:true,standby:standbyPE}:{pipeline:true,standby:standbyP,size:"slim"})};
    }
    nodes.web={type:"Endpoint",label:srcName,port:srcAc?acText(srcAc):"",xyz:[xyz[srcPe][0]+(local?-1.5:0),0,3.5]};
    nodes.app={type:"Endpoint",label:dstName,port:dstAc?acText(dstAc):"",xyz:[xyz[dstPe][0]+(local?1.5:0),0,3.5]};
    return {nodes,links:[["web",srcPe],["app",dstPe],...cfg.links.map(({a,b})=>[a,b])]};
  }

  // A flow the flavor cannot walk (endpoints that are not L2 hosts): one stop step, outcome unsupported.
  function notModelled(cfg,index,flow) {
    const pe=cfg.routers.find((r)=>r.role==="PE");
    const name=(id)=>index.l2hosts?.get(id)?.name??index.hosts.get(id)?.name??String(id);
    const {nodes,links}=sceneFor(cfg,pe.id,pe.id,[],undefined,null,null,name(flow.source),name(flow.destination));
    const steps=[{id:"stop",label:"No L2 AC",title:"Not an L2VPN host",at:pe.id,
      detail:"The L2VPN walk starts from a host on an attachment circuit (l2hosts). "+name(flow.source)+" or "+name(flow.destination)+" is not one: add l2hosts, xconnects or bridgeDomains to the lab, or pick the L3VPN + SR flavor.",
      facts:[["Source",name(flow.source)],["Destination",name(flow.destination)]],
      check:flow.dialect==="sros"?{on:pe.name,cmd:"show service service-using",why:"Lists every service (Epipe, VPLS, VPRN) with its service-id and customer.",approx:true}:
        flow.dialect==="junos"?{on:pe.name,cmd:"show l2circuit connections",why:"Lists every l2circuit and its interface; show vpls connections lists the VPLS instances.",approx:true}:
        flow.dialect==="eos"?{on:pe.name,cmd:"show patch panel",why:"Lists every patch: its interface connector and its LDP pseudowire.",approx:true}:
        {on:pe.name,cmd:"show l2vpn xconnect",why:"Lists every xconnect and its ACs; show l2vpn bridge-domain lists the bridge domains.",approx:true}}];
    const packet=Xray.walk(steps,[{id:"data",name:"Frame",group:"Customer frame",fields:[["note","not an L2VPN host"]]}],()=>null);
    return {nodes,links,steps,outcome:"unsupported",local:true,protocol:flow.protocol,dstPort:flow.dstPort,srcPort:flow.srcPort,
      source:{name:name(flow.source)},destination:{name:name(flow.destination)},host:name(flow.destination),service:"—",pwText:"—",transport:"—",packet,
      stopText:"Not an L2VPN host"};
  }

  // Arista EOS builds multipoint L2 services with EVPN, not LDP-signalled VPLS: a bridge-domain host gets one stop step.
  const VPLS_REASON="The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF).";
  function notOnEos(cfg,index,flow,at) {
    const name=(id)=>index.l2hosts.get(id).name, pe=at.pe;
    const {nodes,links}=sceneFor(cfg,pe.id,pe.id,[],undefined,null,null,name(flow.source),name(flow.destination));
    const steps=[{id:"stop",label:"No VPLS",title:"No LDP-signalled VPLS on EOS",at:pe.id,
      detail:VPLS_REASON+" "+at.svc.name+" is an LDP-signalled VPLS bridge domain (a VFI with a full mesh of pseudowires), which the twin walks with Cisco as the vendor; on Arista the same multipoint service is a MAC-VRF (VLAN-based EVPN instance) with BGP EVPN routes over the MPLS core. "+
        "The patch panel (LDP pseudowires) covers point-to-point services only: pick a VPWS host here.",
      facts:[["Service",at.svc.name+" · VPLS"],["On EOS","EVPN (MAC-VRF), not LDP VPLS"]],
      check:{on:pe.name,cmd:"show patch panel",why:"Lists the patches (point-to-point: an interface and an LDP pseudowire); there is no VPLS bridge domain to show.",approx:true}}];
    const packet=Xray.walk(steps,[{id:"data",name:"Frame",group:"Customer frame",fields:[["note","bridge-domain host (VPLS)"]]}],()=>null);
    return {nodes,links,steps,outcome:"unsupported",local:true,protocol:flow.protocol,dstPort:flow.dstPort,srcPort:flow.srcPort,
      source:{name:name(flow.source)},destination:{name:name(flow.destination)},host:name(flow.destination),service:at.svc.name+" · VPLS",pwText:"—",transport:"—",packet,
      stopText:"No LDP-signalled VPLS on EOS"};
  }

  // ---- The walk ----
  function trace(cfg,index,flow) {
    const {protocol="TCP",dstPort=443,unavailableSpine:down}=flow;
    const srcPort=flow.srcPort??51000, broadcast=Boolean(flow.broadcast);
    const src=index.l2hosts?.get(flow.source), dst=index.l2hosts?.get(flow.destination);
    if (!src||!dst) return notModelled(cfg,index,flow);
    const sa=attachOf(index,src), da=attachOf(index,dst), svc=sa.svc, xc=sa.kind==="xc";
    // Arista EOS, Juniper Junos and Nokia SR OS words and commands (flow.dialect); IOS XR is the default. dx(IOS XR, EOS, Junos, SR OS).
    // EOS has no LDP-signalled VPLS; Junos has (instance-type vpls), and a VPWS is a protocols l2circuit neighbor.
    // SR OS: a VPWS is an Epipe (a SAP and a spoke-SDP), a VPLS service has mesh-SDPs; an SDP is the tunnel to one far end.
    const eos=flow.dialect==="eos", junos=flow.dialect==="junos", sros=flow.dialect==="sros", dx=Dialects.picker(flow.dialect);
    if (eos&&(sa.kind==="bd"||da.kind==="bd")) return notOnEos(cfg,index,flow,sa.kind==="bd"?sa:da);
    const srcPe=sa.pe, sameSvc=sa.svc===da.svc, srcDown=srcPe.id===down;
    const srgb=cfg.srgb.base;
    const name=(id)=>index.routers.get(id).name, loop=(id)=>index.routers.get(id).loopback;
    // SR OS: the service-id (Epipe or VPLS: 1000 + the vc-id) and the SDP from one PE to another (sdp:vc-id on the binding).
    const svcId=Dialects.srosServiceId(cfg,xc?"epipe":"vpls",svc.id), sdp=(from,to)=>Dialects.srosSdpId(cfg,from,to), bind=(from,to)=>sdp(from,to)+":"+svc.pwId;

    // ---- Decide the path of the drawn copy ----
    // VPWS: the PW to the far side. VPLS: the PW to the PE that has the destination MAC (known), or the flood copy toward it.
    const memberPws=xc?[]:membersOf(svc).filter((pe)=>pe!==srcPe.id).map((pe)=>({pe,state:pwState(cfg,index,srcPe.id,pe,mtuOf(svc,{}),mtuOf(svc,{}),down)}));
    const xcState=xc&&!srcDown?pwState(cfg,index,srcPe.id,sa.far.pe,mtuOf(svc,sa.ac),mtuOf(svc,sa.far),down):null;
    const dstPw=!xc&&sameSvc?memberPws.find((m)=>m.pe===da.pe.id)??null:null;
    const toRemote=sameSvc&&!srcDown&&(xc?da.ac===sa.far&&xcState.up:da.pe.id!==srcPe.id&&dstPw.state.up);
    const st=toRemote?(xc?xcState:dstPw.state):null;
    const path=toRemote?st.path:[srcPe.id];
    const dstPeId=sameSvc?da.pe.id:srcPe.id;
    const {nodes,links}=sceneFor(cfg,srcPe.id,dstPeId,path,down,sa.ac,sameSvc?da.ac:null,src.name,dst.name);
    const remotePe=index.routers.get(dstPeId);

    // ---- Steps ----
    const steps=[];
    const add=(at,id,label,title,detail,facts,check,extra)=>steps.push({id,label,title,at,detail,facts,
      check:{on:nodes[at].label,approx:true,...check},...extra});
    const inStep=(...a)=>add(srcPe.id,...a);
    const dstMac=broadcast?BCAST:dst.mac;
    const cw=Boolean(svc.controlWord);
    const svcText=(xc?dx("xconnect ","patch ","l2circuit ","Epipe "):dx("bridge domain ","bridge domain ","VPLS instance ","VPLS "))+svc.name;
    const out={source:src,destination:dst,host:dst.name,service:(xc?dx("Xconnect ","Patch ","l2circuit ","Epipe "):"VPLS ")+svc.name+dx(" · pw-id "," · pseudowire-id ",xc?" · virtual-circuit-id ":" · vpls-id "," · service-id "+svcId+" · vc-id ")+svc.pwId,transport:"—",pwText:"—"};
    let outcome="deliver";
    const result=(extra)=>{
      const packet=packetsFor(steps,{src,dst,protocol,srcPort,dstPort,broadcast,srcAc:sa.ac,dstAc:sameSvc?da.ac:null,cw,imposed,hops});
      return {nodes,links,steps,outcome,unavailableSpine:down,local:dstPeId===srcPe.id,protocol,dstPort,srcPort,packet,...out,...extra};
    };
    const stop=(at,label,title,detail,facts,badge,check,stopText,how="unreachable")=>{
      add(at,"stop",label,title,detail,facts,check,{badge:{text:badge,tone:"deny"}});
      outcome=how;
      return result({stopText});
    };
    let imposed=[], hops=[];

    const vlan=sa.ac.vlan;
    inStep("ingress","AC","Frame in on "+sa.ac.interface,
      src.name+" sends an Ethernet frame from "+src.mac+" to "+dstMac+(broadcast?" (broadcast: an ARP request for "+(dst.ip??dst.name)+")":"")+". It arrives on "+srcPe.name+" "+sa.ac.interface+". "+
      (vlan!==undefined?dx("The subinterface is l2transport with encapsulation dot1q "+vlan+" and rewrite ingress tag pop 1 symmetric: it takes frames tagged ","The subinterface is an L2 subinterface (encapsulation vlan, client dot1q "+vlan+"): it takes frames tagged ",
          "The logical unit has encapsulation "+(xc?"vlan-ccc":"vlan-vpls")+" and vlan-id "+vlan+", with input-vlan-map pop and output-vlan-map push (without them the tag would ride the pseudowire ≈)"+
            (xc?"; vlan-ccc signals Ethernet VLAN (type 4) by default, so encapsulation-type ethernet under the l2circuit interface makes it the lab's type 5":"")+": it takes frames tagged ",
          "The SAP "+sa.ac.interface+" is on a port with encap-type dot1q: "+vlan+" is its service-delimiting tag, so it takes frames tagged ")+vlan+
          dx(" and pops the tag"," and removes the tag"," and pops the tag"," and strips the tag (vc-type ether, the default)")+", so the pseudowire carries an untagged frame and the far side may use another VLAN. ":
        dx("The whole port is l2transport (port mode): ","The whole port is the patch's connector (port mode): ","The whole port belongs to the service (encapsulation "+(xc?"ethernet-ccc":"ethernet-vpls")+", unit 0, port mode): ",
          "The SAP is the whole port with encap-type null (port mode): ")+"every frame, tagged or not, is carried as it is. ")+
      (xc?"The AC is bound to "+svcText+": no MAC learning, no MAC lookup and no IP lookup; "+srcPe.name+" never reads the customer's addresses.":
        "The AC is in "+svcText+": "+srcPe.name+" learns "+src.mac+" on this AC (data-plane MAC learning: no protocol carries MAC addresses in VPLS)."),
      [["Interface",sa.ac.interface],["Encapsulation",vlan!==undefined?"dot1q "+vlan+" · tag popped":"Port mode"],["Service",(xc?dx("Xconnect ","Patch ","l2circuit ","Epipe "):dx("Bridge domain ","Bridge domain ","VPLS instance ","VPLS "))+svc.name],["Source MAC",src.mac]],
      sros?{cmd:"show service id "+svcId+" base",
        why:(xc?"Epipe":"VPLS")+" \""+svc.name+"\" service-id "+svcId+" customer \"1\": sap "+sa.ac.interface+" ("+(vlan!==undefined?"port encap-type dot1q, tag "+vlan+" stripped on the way in":"port encap-type null: the whole port")+") Up, "+
          (xc?"spoke-sdp "+bind(srcPe.id,sa.far.pe)+" toward "+loop(sa.far.pe)+" (vc-id "+svc.pwId+")":"mesh-sdp "+membersOf(svc).filter((pe)=>pe!==srcPe.id).map((pe)=>bind(srcPe.id,pe)).join(", "))+
          ". configure service "+(xc?"epipe":"vpls")+" \""+svc.name+"\" holds the SAP and the SDP bindings."}:
      junos?{cmd:"show configuration interfaces "+(vlan!==undefined?Dialects.junosPhysical(sa.ac.interface)+" unit "+sa.ac.interface.split(".")[1]:Dialects.junosPhysical(sa.ac.interface)),
        why:(vlan!==undefined?"encapsulation "+(xc?"vlan-ccc":"vlan-vpls")+", vlan-id "+vlan+", input-vlan-map pop, output-vlan-map push, family "+(xc?"ccc":"vpls")+" (the port itself has flexible-vlan-tagging and encapsulation flexible-ethernet-services)"+(xc?"; encapsulation-type ethernet under the l2circuit interface signals type 5 (vlan-ccc alone signals Ethernet VLAN, type 4)":""):
          "encapsulation "+(xc?"ethernet-ccc":"ethernet-vpls")+" on the whole port, unit 0 family "+(xc?"ccc":"vpls"))+
          (xc?"; protocols l2circuit neighbor "+loop(sa.far.pe)+" interface "+sa.ac.interface+" virtual-circuit-id "+svc.pwId+" binds it to the pseudowire.":"; it is listed under routing-instances "+svc.name+" (instance-type vpls)."),approx:false}:
      dx({cmd:"show running-config interface "+sa.ac.interface,why:(vlan!==undefined?"interface "+sa.ac.interface+" l2transport, encapsulation dot1q "+vlan+", rewrite ingress tag pop 1 symmetric":"interface "+sa.ac.interface+" l2transport (the whole port)")+
        (xc?"; under l2vpn xconnect group … p2p "+svc.name+" it is the AC of the xconnect.":"; under l2vpn bridge group "+(svc.group??svc.name)+" bridge-domain "+svc.name+" it is an AC of the bridge domain."),approx:false},
        {cmd:"show running-config section patch panel",why:"patch "+svc.name+": connector 1 interface "+sa.ac.interface+(vlan!==undefined?" (an L2 subinterface: encapsulation vlan, client dot1q "+vlan+")":" (the whole port)")+
          ", connector 2 pseudowire ldp "+svc.name+"; the pseudowire itself (neighbor, pseudowire-id, mtu, control-word) is defined under mpls ldp, pseudowires."}));
    if (srcDown) return stop(srcPe.id,"PE down",srcPe.name+" is unavailable",srcPe.name+" is down: nothing from "+sa.ac.interface+" enters the provider network, and its PWs go down with their targeted LDP sessions.",
      [["PE",srcPe.name+" · down"]],srcPe.name+" down",{cmd:sros?"show router ldp session":junos?"show ldp neighbor":"show mpls ldp neighbor",why:"On another PE: no targeted session to "+srcPe.loopback+" any more."},srcPe.name+" is down");
    if (!sameSvc) return stop(srcPe.id,"Other svc",dst.name+" is not in "+svc.name,
      dst.name+" is in "+(da.kind==="xc"?dx("xconnect ","patch ","l2circuit ","Epipe "):dx("bridge domain ","bridge domain ","VPLS instance ","VPLS "))+da.svc.name+", "+src.name+" in "+svcText+". Each L2 service is its own broadcast domain: frames never cross from one to another (that takes a router or a bridge between them).",
      [["Source service",svc.name],["Destination service",da.svc.name]],"not in "+svc.name,
      sros?{cmd:"show service id "+svcId+" sap",why:dst.name+"'s SAP "+da.ac.interface+" is not one of service "+svcId+" ("+svc.name+")."}:
      junos?{cmd:xc?"show l2circuit connections":"show vpls connections instance "+svc.name,why:dst.name+"'s interface is not part of "+svc.name+"."}:
      dx({cmd:xc?"show l2vpn xconnect":"show l2vpn bridge-domain bd-name "+svc.name+" detail",why:dst.name+"'s AC is not listed under "+svc.name+"."},{cmd:"show patch panel",why:dst.name+"'s interface is not a connector of patch "+svc.name+"."}),dst.name+" is in another L2 service");

    // ---- Push and cross the core (shared by VPWS and VPLS) ----
    const pathText=()=>path.map(name).join(" → ");
    const k=path.length-1;
    const crossCore=(pwLbl,pwWhat)=>{
      imposed=[...(k>1?[st.label]:[]),pwLbl];
      out.transport="SR-MPLS · "+(k>1?st.label:"implicit-null");
      const top=k>1?"the SR transport label "+st.label+" on top (SRGB "+srgb+" + "+remotePe.name+"'s prefix-SID index "+remotePe.sidIndex+")":"no transport label: "+remotePe.name+" is the next hop and asked for implicit-null";
      inStep("impose","Push","Push "+(k>1?"PW and transport labels":"the PW label")+(cw?" + CW":""),
        srcPe.name+" adds "+(cw?"a 4-byte control word (first nibble 0000, so a P router that looks past the labels for an ECMP hash never mistakes the frame for an IPv4 or IPv6 packet; sequencing is off), then ":"")+
        "the PW label "+pwLbl+" (bottom of stack, S=1: "+pwWhat+"), then "+top+". "+(cw?"":svc.name+" runs without a control word"+dx(" (the IOS XR default for Ethernet PWs unless a pw-class sets it). "," (control-word is not set under its LDP pseudowire). ",
          xc?" (no-control-word under the l2circuit interface on both PEs; Junos sends one by default). ":" (no-control-word under protocols vpls ≈). ",
          " (no control-word on the "+(xc?"spoke-sdp":"mesh-sdp")+" binding: the SR OS default). "))+
        "The customer's whole Ethernet frame, MAC addresses included, is the payload: no P router reads it. IS-IS SPF gives "+pathText()+" (metric "+st.cost+")"+(st.ecmp?"; another path has the same metric and a real router would load-share (the twin draws the first)":"")+
        (down&&!path.includes(down)?", avoiding "+name(down)+", which is down":"")+".",
        [["Label stack",imposed.join(" | ")+" (top first)"],["Control word",cw?"Yes":"No"],["IGP path",pathText()+" · metric "+st.cost],["Next hop",name(path[1])]],
        sros?{cmd:"show router tunnel-table "+remotePe.loopback+"/32",why:Dialects.srosTunnel(cfg,remotePe,"isis (0)",11,name(path[1]),st.cost)+", "+(k>1?"label "+st.label:"implicit-null: no label pushed")+
          ": SDP "+sdp(srcPe.id,remotePe.id)+" (delivery-type mpls, sr-isis true, far-end "+remotePe.loopback+") rides this tunnel. The service label "+pwLbl+" goes under it: show service id "+svcId+" sdp "+bind(srcPe.id,remotePe.id)+" detail lists it as the egress label ≈."}:
        junos?{cmd:"show route table inet.3 "+remotePe.loopback+"/32",why:remotePe.loopback+"/32 *[L-ISIS/14] to "+name(path[1])+", "+(k>1?"Push "+st.label:"no label pushed (implicit-null)")+": the transport to "+remotePe.loopback+". The PW label "+pwLbl+" goes under it: "+
          (xc?"show route table mpls.0 lists "+sa.ac.interface+" (vc "+svc.pwId+") as L2CKT, Push "+pwLbl+(k>1?", Push "+st.label+"(top)":"")+" ≈.":"show vpls connections instance "+svc.name+" lists it as the outgoing label of the PW to "+remotePe.loopback+".")}:
        dx({cmd:"show cef "+remotePe.loopback+"/32",why:"via "+name(path[1])+", labels imposed {"+(k>1?st.label:"ImplNull")+"}: the transport to "+remotePe.loopback+". The PW label "+pwLbl+" goes under it (show l2vpn forwarding … detail location 0/0/CPU0 lists it as the PW's imposed label)."},
          {cmd:"show isis segment-routing tunnel",why:"Endpoint "+remotePe.loopback+"/32 via "+name(path[1])+", labels "+(k>1?"["+st.label+"]":"[ ] (implicit-null)")+": the transport to "+remotePe.loopback+". The pseudowire label "+pwLbl+" goes under it (show patch panel "+svc.name+" detail lists it as the remote label)."}),
        {badge:{text:"push "+imposed.join(" | ")+(cw?" + CW":""),tone:"rewrite"}});
      let swaps=0;
      for (let i=1;i<k;i++) {
        const pen=i===k-1, at=path[i], next=name(path[i+1]);
        hops.push({i,step:pen?"penultimate":"swap-"+(++swaps),out:pen?"pop":st.label});
        add(at,hops.at(-1).step,pen?"PHP":"Swap",pen?"Pop the transport label (PHP)":"Swap "+st.label+" (same SID, uniform SRGB)",
          name(at)+" switches on the top label "+st.label+" only: it knows nothing about pseudowires, MACs or the customer. "+
          (pen?remotePe.name+" advertised implicit-null, so "+name(at)+" pops the transport label and sends the frame with only the PW label "+pwLbl+" (Penultimate Hop Popping). The PW label stays.":
            "SR: the outgoing label equals the incoming one, because every router uses the same SRGB.")+" The label TTL is decremented.",
          [["Incoming label",String(st.label)],["Outgoing label",pen?"Pop":String(st.label)],["Next hop",next]],
          sros?{cmd:"show router isis prefix-sids",why:remotePe.loopback+"/32 with ipv4-node-sid index "+remotePe.sidIndex+" (sr-labels start "+srgb+"): label "+st.label+", "+(pen?"pop toward "+next+" (the egress asked for PHP).":"swapped to "+st.label+" toward "+next+" (IS-IS SR node SID).")+" show router mpls-labels label "+st.label+" names the owner ≈."}:
          junos?{cmd:"show route table mpls.0 label "+st.label,why:st.label+" *[L-ISIS/14] to "+next+", "+(pen?"Pop; the entry used is "+st.label+"(S=0), because the PW label follows.":"Swap "+st.label+" (IS-IS SR node segment).")}:
          dx({cmd:"show mpls forwarding labels "+st.label,why:"Local Label "+st.label+", Outgoing Label "+(pen?"Pop":st.label)+", next hop "+next+". IOS XE: show mpls forwarding-table labels "+st.label+"; Junos: show route table mpls.0 label "+st.label+"."},
            {cmd:"show mpls lfib route "+st.label,why:"In label "+st.label+": "+(pen?"pop":"swap to "+st.label)+", next hop "+next+" (IS-IS SR node segment)."}),
          {hop:true,badge:{text:pen?"pop (PHP)":"swap "+st.label+" (same SID)",tone:"rewrite"}});
      }
    };
    const deliver=(at,ac)=>{
      add(at,"deliver","Deliver","Deliver to "+dst.name,
        name(at)+" sends the frame out of "+ac.interface+(ac.vlan!==undefined?", pushing tag "+ac.vlan+dx(" (rewrite ingress tag pop 1 symmetric pushes the AC's own VLAN on the way out)"," (the subinterface pushes its own VLAN on the way out)"," (output-vlan-map push puts the unit's own VLAN back on the way out)",
          " (a dot1q SAP pushes its own tag on the way out)"):" unchanged (port mode)")+". "+
        dst.name+" ("+dst.mac+") receives the frame "+src.name+" sent, unchanged: across the core nobody read anything inside it.",
        [["Interface",ac.interface],["Encapsulation",ac.vlan!==undefined?"dot1q "+ac.vlan+" · tag pushed":"Port mode"],["Host",dst.name+" · "+dst.mac]],
        sros?{cmd:"show service id "+svcId+" sap "+ac.interface,why:"SAP "+ac.interface+" Up in "+(xc?"Epipe ":"VPLS ")+svcId+": what the service forwards to it goes out here"+(ac.vlan!==undefined?", with tag "+ac.vlan+" pushed":"")+" ≈."}:
        junos?xc?{cmd:"show l2circuit connections interface "+ac.interface,why:ac.interface+"(vc "+svc.pwId+") Up: what comes off the pseudowire goes out here."}:
          {cmd:"show vpls connections instance "+svc.name,why:"Local interface "+ac.interface+" Up in "+svc.name+": what the instance forwards to it goes out here."}:
        eos?{cmd:"show patch panel "+svc.name+" detail",why:"Connector "+ac.interface+" up in patch "+svc.name+": what comes off the pseudowire goes out here."}:
        xc?{cmd:"show l2vpn xconnect interface "+ac.interface+" detail",why:"The AC "+ac.interface+" is up and bound to "+svc.name+": what comes off the PW goes out here."}:
          {cmd:"show l2vpn bridge-domain bd-name "+svc.name+" detail",why:"List of ACs: "+ac.interface+", state up, in "+svc.name+"."});
      return result({});
    };

    // ---- VPWS ----
    if (xc) {
      const far=sa.far, farPe=index.routers.get(far.pe), s=xcState;
      const local=pwLabel(cfg,srcPe.id,"xc:"+svc.id), remote=pwLabel(cfg,far.pe,"xc:"+svc.id);
      const mtuA=mtuOf(svc,sa.ac), mtuB=mtuOf(svc,far);
      const spoke=bind(srcPe.id,far.pe), sdpId=sdp(srcPe.id,far.pe), pwName=(junos?" vc ":sros?" spoke-sdp "+sdpId+":":" pw-id ")+svc.pwId;
      out.pwText=farPe.loopback+pwName+(s.up?" · labels "+local+" in, "+remote+" out":" · down ("+s.short+")");
      const signal="Targeted LDP between the loopbacks signals it with a FEC 128 label mapping (PW ID "+svc.pwId+", PW type Ethernet, interface MTU, control word bit). Each PE allocates the label it wants to receive: "+
        srcPe.name+" advertised "+local+" for frames coming back, "+farPe.name+" advertised "+remote+(s.up?", the label "+srcPe.name+" pushes":"")+". The RD and route targets play no part: an LDP-signalled PW is configured on both ends by its neighbor address and PW ID."+
        (cw?dx(" The control word is set by a pw-class (encapsulation mpls / control-word) on both PEs; the IOS XR default for Ethernet PWs is no control word."," The control word is set with control-word under the LDP pseudowire on both PEs.",
          " The control word is on by default on Junos (no-control-word under the l2circuit interface turns it off), so both PEs signal it.",
          " The control word is configured (control-word on the spoke-sdp of both PEs): the SR OS default is no control word."):"");
      add(srcPe.id,"xconnect",dx("Xconnect","Patch","l2circuit","Epipe"),s.up?"AC → PW "+svc.pwId+" to "+farPe.name:"PW "+svc.pwId+" to "+farPe.name+" is down",
        dx("Xconnect "+svc.name+" (p2p) binds "+sa.ac.interface+" to one pseudowire: neighbor "+farPe.loopback+" pw-id "+svc.pwId+". ",
          "Patch "+svc.name+" binds "+sa.ac.interface+" (connector 1) to one LDP pseudowire (connector 2): neighbor "+farPe.loopback+", pseudowire-id "+svc.pwId+". ",
          "l2circuit "+svc.name+" binds "+sa.ac.interface+" to one pseudowire: protocols l2circuit neighbor "+farPe.loopback+" interface "+sa.ac.interface+" virtual-circuit-id "+svc.pwId+". ",
          "Epipe "+svc.name+" (service-id "+svcId+", customer 1) binds SAP "+sa.ac.interface+" to one spoke-SDP: spoke-sdp "+spoke+", where SDP "+sdpId+" is delivery-type mpls with sr-isis true and far-end ip-address "+farPe.loopback+
            " (the system address of "+farPe.name+"), and "+svc.pwId+" is the vc-id. ")+"Whatever arrives on the AC goes to the PW, whatever its destination MAC. "+signal+
        (s.up?"":s.code==="mtu"?" But the MTUs differ: "+srcPe.name+" signals "+mtuA+" and "+farPe.name+" signals "+mtuB+". A PE must not use a label mapping whose interface MTU differs from its own (RFC 4447), so neither side installs the other's label and the PW stays down. "+
          dx("Make the AC MTUs match: IOS XR signals the AC's interface MTU minus its L2 header (14 bytes, plus 4 per dot1q tag), so a port with mtu 1514 signals 1500.","Make the MTUs match: set the same mtu under the LDP pseudowire on both PEs.",
            "show l2circuit connections shows the connection as MM (mtu mismatch). Make the MTUs match (the same mtu under the l2circuit interface on both PEs), or set ignore-mtu-mismatch there to bring it up anyway.",
            "SR OS signals the service MTU minus the 14-byte Ethernet header (service-mtu 1514 signals 1500 ≈), and the spoke-SDP stays down with a flag like ServiceMTUMismatch ≈. Set the same service-mtu on both PEs (the SDP's path MTU must carry it too)."):
          " But "+s.why+": the PW stays down."),
        [["PW",farPe.loopback+pwName+" · "+(s.up?"up":"down")],["Local label",s.up?local+" ("+farPe.name+" pushes it toward "+srcPe.name+")":local+" (advertised; unused while the PW is down)"],
          ["Remote label",s.up?remote+" ("+srcPe.name+" pushes it)":s.code==="mtu"?remote+" (not used: MTU mismatch)":"None"],["MTU",mtuA+" / "+mtuB],["Control word",cw?"Enabled":"Disabled"],["Signalling","Targeted LDP · FEC 128"]],
        sros?{cmd:"show service id "+svcId+" sdp "+spoke+" detail",why:"Sdp Id "+spoke+", far end "+farPe.loopback+", Oper State "+(s.up?"Up":"Down")+
          (s.code==="mtu"?", Flags: ServiceMTUMismatch ≈ (local "+mtuA+", remote "+mtuB+")":s.code==="lsp"?", Flags: SdpOperDown ≈ (no sr-isis tunnel to "+farPe.loopback+")":s.code==="neighbor"?", Flags: no T-LDP label from the peer ≈":"")+
          "; Ingress Label "+local+", Egress Label "+(s.code==="neighbor"?"none":remote)+"; control word "+(cw?"configured (not the SR OS default)":"off (the SR OS default)")+"; VC type Ether. "+
          "show service sdp "+sdpId+" detail: delivery-type mpls, sr-isis, far-end "+farPe.loopback+"; show router ldp session "+farPe.loopback+" shows the targeted session."}:
        junos?{cmd:"show l2circuit connections neighbor "+farPe.loopback+" extensive",why:"Neighbor: "+farPe.loopback+", "+sa.ac.interface+"(vc "+svc.pwId+") rmt "+(s.up?"Up":s.code==="mtu"?"MM (mtu mismatch)":"not Up ("+s.short+")")+
          "; Incoming label: "+local+", Outgoing label: "+(s.code==="neighbor"?"none":remote)+"; Local interface: "+sa.ac.interface+", Encapsulation: ETHERNET; control word "+(cw?"Yes (the Junos default)":"No (no-control-word)")+
          "; MTU "+mtuA+" local, "+(s.code==="neighbor"?"unknown":mtuB)+" remote. show ldp neighbor lists the targeted session to "+farPe.loopback+"."}:
        dx({cmd:"show l2vpn xconnect neighbor "+farPe.loopback+" pw-id "+svc.pwId+" detail",why:"PW: neighbor "+farPe.loopback+", PW ID "+svc.pwId+", "+xrState(s)+(s.code==="lsp"?", LSP : Down":"")+
          (s.code==="mtu"?"; the detail view shows the PW down; the signalled MTUs differ ("+mtuA+" vs "+mtuB+")":"")+"; MPLS Local / Remote: label "+local+" / "+(s.code==="neighbor"?"unknown":remote)+", MTU "+mtuA+" / "+(s.code==="neighbor"?"unknown":mtuB)+
          ", control word "+(cw?"enabled / enabled":"disabled / disabled")+", PW type Ethernet. show mpls ldp neighbor "+farPe.loopback+" shows the targeted session."},
          {cmd:"show patch panel "+svc.name+" detail",why:"Connector 1 "+sa.ac.interface+" up; connector 2 LDP pseudowire "+svc.name+": neighbor "+farPe.loopback+", pseudowire-id "+svc.pwId+", status "+(s.up?"up":"down ("+s.short+")")+
            "; local label "+local+", remote label "+(s.code==="neighbor"?"none":remote)+"; MTU "+mtuA+" local, "+(s.code==="neighbor"?"none":mtuB)+" remote; control word "+(cw?"on":"off")+", Ethernet. show mpls ldp neighbor "+farPe.loopback+" shows the targeted session."}),
        {badge:{text:s.up?"PW "+svc.pwId+" up":"PW down: "+s.short,tone:s.up?"permit":"deny"}});
      if (!s.up) return stop(srcPe.id,"PW down","Dropped: PW "+svc.pwId+" is down",
        "With the PW down, "+srcPe.name+" drops every frame from "+sa.ac.interface+": it never pushes a label. "+(s.code==="mtu"?"The label mapping from "+farPe.name+" carried MTU "+mtuB+", which "+srcPe.name+" did not accept; the AC is up but the "+dx("xconnect","patch","l2circuit","Epipe")+" is down.":
          s.code==="lsp"?"The PW has a label but no LSP to ride: give "+farPe.name+"'s loopback a prefix-SID (the twin carries PWs over SR only).":"Without the targeted LDP session there is no label mapping at all."),
        [["PW","Down · "+s.short],["Result","Frame dropped at the AC"]],"PW down: "+s.short,
        sros?{cmd:"show service id "+svcId+" base",why:"SAP "+sa.ac.interface+" Up, spoke-sdp "+spoke+" Down, so the Epipe is down; here the cause is: "+(s.code==="lsp"?"the SDP is oper Down (no tunnel to its far end), flag SdpOperDown":s.short)+(s.code==="mtu"?" (set the same service-mtu on both PEs)":"")+"."}:
        junos?{cmd:"show l2circuit connections",why:sa.ac.interface+"(vc "+svc.pwId+") rmt "+(s.code==="mtu"?"MM":"not Up")+": the interface is up, the pseudowire is not; here the cause is: "+s.short+"."}:
        dx({cmd:"show l2vpn xconnect",why:svc.name+": ST DN (the AC is UP, the PW is DN). show l2vpn xconnect … detail shows the PW state; here the cause is: "+s.short+"."},
          {cmd:"show patch panel",why:svc.name+": down (the interface connector is up, the pseudowire is down). show patch panel "+svc.name+" detail shows the pseudowire state; here the cause is: "+s.short+"."}),"PW down: "+s.short);
      if (da.ac!==far) return stop(srcPe.id,"Same AC",dst.name+" is on this side of "+svc.name,
        dst.name+" is behind "+sa.ac.interface+" too. "+dx("A p2p xconnect","A patch","An l2circuit","An Epipe")+" sends everything from the AC to the PW; two hosts on the same side reach each other through their own switch, not through the PE.",
        [["Service",svc.name]],"same side of "+svc.name,sros?{cmd:"show service id "+svcId+" base",why:"One SAP and one spoke-SDP per Epipe."}:junos?{cmd:"show l2circuit connections",why:"One interface and one neighbor per l2circuit."}:dx({cmd:"show l2vpn xconnect",why:"One AC and one PW per p2p xconnect."},{cmd:"show patch panel",why:"One interface and one pseudowire per patch."}),
        dx("Same side of the xconnect","Same side of the patch","Same side of the l2circuit","Same side of the Epipe"),"unsupported");
      crossCore(remote,"the label "+farPe.name+" allocated for "+svc.name);
      add(far.pe,"pw-label","PW label","Pop PW label "+remote,
        farPe.name+" receives the PW label "+remote+(k>1?" alone (the transport label was popped by "+name(path[k-1])+")":"")+". It allocated "+remote+" for "+svcText+", so the label points straight at "+far.interface+": it pops the label"+(cw?", strips the control word":"")+
        " and forwards the frame with no MAC lookup.",
        [["PW label",remote+" (illustrative)"],["Allocated for",svc.name+" · PW from "+srcPe.name],["Result","→ AC "+far.interface]],
        sros?{cmd:"show service id "+svcId+" sdp "+bind(farPe.id,srcPe.id)+" detail",why:"Ingress Label "+remote+" on spoke-sdp "+bind(farPe.id,srcPe.id)+" (vc-id "+svc.pwId+", peer "+srcPe.loopback+": the label "+farPe.name+" advertised): pop"+(cw?", strip the control word":"")+
          ", out of SAP "+far.interface+" in Epipe "+svcId+", no MAC lookup ≈."}:
        junos?{cmd:"show route table mpls.0 label "+remote,why:remote+" *[L2CKT/7] Pop, via "+far.interface+(cw?" (Offset: 4: the control word is stripped)":"")+": the interface of l2circuit "+svc.name+", no MAC lookup ≈."}:
        dx({cmd:"show mpls forwarding labels "+remote,why:"Local Label "+remote+", Outgoing Label Pop, Prefix or ID PW("+srcPe.loopback+":"+svc.pwId+"), outgoing interface "+far.interface+"."},
          {cmd:"show mpls lfib route "+remote,why:"Pseudowire label "+remote+" (from "+srcPe.loopback+", pseudowire-id "+svc.pwId+"): pop, out of "+far.interface+" (patch "+svc.name+")."}),
        {hop:true,badge:{text:remote+" → "+far.interface,tone:"permit"}});
      return deliver(far.pe,far);
    }

    // ---- VPLS ----
    // Junos: protocols vpls in an instance-type vpls routing instance (vpls-id, neighbor, no-tunnel-services: one lsi interface per PW).
    // SR OS: vpls "NAME" service-id with a mesh-sdp per remote PE (sdp:vc-id); the mesh-SDPs form one split-horizon group.
    const bd=svc, macCmd=sros?{cmd:"show service id "+svcId+" fdb detail"}:junos?{cmd:"show vpls mac-table instance "+bd.name}:{cmd:"show l2vpn forwarding bridge-domain "+(bd.group??bd.name)+":"+bd.name+" mac-address location 0/0/CPU0"};
    const pwOf=(pe,from=srcPe.id)=>sros?"mesh-SDP to "+name(pe)+" (sdp "+bind(from,pe)+", far end "+loop(pe)+")":"PW to "+name(pe)+" ("+loop(pe)+(junos?", vpls-id ":", pw-id ")+bd.pwId+")";
    // show vpls mac-table prints MACs in colon form (00:50:56:00:01:01).
    const mt=(mac)=>junos&&/^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(mac)?mac.replace(/\./g,"").match(/../g).join(":"):mac;
    const learnedOn=(pe)=>sros?"sdp "+bind(srcPe.id,pe)+" (the mesh-SDP to "+name(pe)+")":junos?"an lsi interface (the PW to "+name(pe)+")":"pw "+loop(pe)+", "+bd.pwId;
    const local=da.pe.id===srcPe.id;
    const learnable=!broadcast&&flow.learned!==false&&(local||dstPw.state.up);
    out.pwText=dx("VFI full mesh · ","VFI full mesh · ","Full mesh of PWs · ","Mesh-SDPs · ")+memberPws.filter((m)=>m.state.up).length+" of "+memberPws.length+" PWs up";
    const lookupTitle=broadcast?"Broadcast: flood in "+bd.name:learnable?"MAC "+dst.mac+" → "+(local?da.ac.interface:"PW to "+da.pe.name):"Unknown MAC "+dst.mac+": flood";
    const missWhy=flow.learned===false?dst.mac+" is not in the table yet (aged out, or "+dst.name+" has not sent anything): unknown unicast.":
      "the only way to "+dst.name+" is the PW to "+da.pe.name+", which is down, so "+dst.mac+" was never learned (MACs are flushed when a PW goes down): unknown unicast.";
    add(srcPe.id,"mac-lookup","MAC lookup",lookupTitle,
      srcPe.name+" looks up "+dstMac+" in the MAC table of "+bd.name+". "+(broadcast?"A broadcast is flooded in the bridge domain.":learnable?
        dst.mac+" was learned "+(local?"on AC "+da.ac.interface:"on the "+pwOf(da.pe.id)+": "+da.pe.name+" forwarded a frame from "+dst.name+" earlier, and "+srcPe.name+" learned its source MAC on that PW")+".":
        missWhy),
      [["Bridge domain",bd.name],["Destination MAC",dstMac],["Result",broadcast?"Broadcast → flood":learnable?dst.mac+" → "+(local?"AC "+da.ac.interface:pwOf(da.pe.id)):"Miss → flood"]],
      {...macCmd,why:learnable?mt(dst.mac)+" in "+bd.name+", learned on "+(local?da.ac.interface:learnedOn(da.pe.id))+".":mt(dstMac)+" is not listed in "+bd.name+": "+(broadcast?"a broadcast is always flooded.":"unknown unicast is flooded.")});

    if (!learnable) {
      const acs=bd.acs.filter((a)=>a.pe===srcPe.id&&a!==sa.ac).map((a)=>a.interface);
      const up=memberPws.filter((m)=>m.state.up), dn=memberPws.filter((m)=>!m.state.up);
      out.flood={copies:{acs,pws:up.map((m)=>m.pe),down:dn.map((m)=>m.pe)}};
      const n=acs.length+up.length;
      const notSent=dn.map((m)=>name(m.pe)+": PW down ("+m.state.short+")").join("; ");
      const copies=n+" ("+plural(acs.length,"AC","ACs")+", "+plural(up.length,"PW","PWs")+")";
      const fixable=dn.filter((m)=>m.state.code==="lsp");
      const mesh="Full mesh: one copy per remote PE. "+(up.length?up.map((m)=>name(m.pe)).join(" and ")+(up.length===1?" gets one":" get one each"):"No remote PE gets one")+
        dn.map((m)=>"; "+name(m.pe)+" would get "+(dn.length===1&&memberPws.length===2?"the second":"one")+", but its PW is down ("+(m.state.code==="lsp"?"no transport LSP to "+loop(m.pe):m.state.short)+"), so it gets none").join("")+
        (fixable.length?": with a prefix-SID on "+fixable.map((m)=>name(m.pe)).join(" and ")+" this flood would be "+plural(up.length+fixable.length,"PW copy","PW copies")+(acs.length?" + "+plural(acs.length,"AC copy","AC copies"):""):"")+". ";
      add(srcPe.id,"flood","Flood","Flood: "+n+" cop"+(n===1?"y":"ies"),
        srcPe.name+" replicates the frame to every other AC of "+bd.name+" on this PE and to every remote PE of the bridge domain whose PW is up (no PE ever relays another's flood)."+dx("",""," "," ")+
        "Copies: "+copies+". "+mesh+
        (local?"The twin follows the copy to "+da.ac.interface+".":up.some((m)=>m.pe===da.pe.id)?"The twin follows the copy to "+da.pe.name+"; the others travel the same way to their own PE.":"None of them reaches "+dst.name+"."),
        [["Copies",copies],["Full mesh","One copy per remote PE: "+memberPws.map((m)=>name(m.pe)+(m.state.up?" sent":" none (PW down)")).join(", ")],["To ACs",acs.join(", ")||"None"],["To PWs",up.map((m)=>name(m.pe)).join(", ")||"None"],...(dn.length?[["Not sent",notSent]]:[])],
        sros?{cmd:"show service id "+svcId+" sdp",why:"SAPs on "+srcPe.name+": "+bd.acs.filter((a)=>a.pe===srcPe.id).map((a)=>a.interface).join(", ")+"; mesh-SDPs: "+memberPws.map((m)=>bind(srcPe.id,m.pe)+" ("+loop(m.pe)+") "+(m.state.up?"Up":"Down ("+(m.state.code==="lsp"?"SDP "+sdp(srcPe.id,m.pe)+" oper Down, flag SdpOperDown: no tunnel to "+loop(m.pe):m.state.short)+")")).join(", ")+
          ". All the mesh-SDPs of a VPLS form one split-horizon group (implicitly) ≈."}:
        junos?{cmd:"show vpls connections instance "+bd.name,why:"Local interfaces: "+bd.acs.filter((a)=>a.pe===srcPe.id).map((a)=>a.interface).join(", ")+"; neighbors: "+memberPws.map((m)=>loop(m.pe)+" "+(m.state.up?"Up":"not Up ("+m.state.short+")")).join(", ")+
          ". All the instance's PWs are in its default mesh group."}:
        {cmd:"show l2vpn bridge-domain bd-name "+bd.name+" detail",why:"List of ACs: "+bd.acs.filter((a)=>a.pe===srcPe.id).map((a)=>a.interface).join(", ")+"; List of VFIs: VFI "+bd.name+" (up): "+memberPws.map((m)=>"PW: neighbor "+loop(m.pe)+", PW ID "+bd.pwId+", "+xrState(m.state)+(m.state.code==="lsp"?", LSP : Down":"")).join("; ")+"."},
        {badge:{text:"flood ×"+n+(dn.length?" ("+dn.length+" PW down)":""),tone:"rewrite"}});
      if (local) return deliver(srcPe.id,da.ac);
      if (!dstPw.state.up) return stop(srcPe.id,"PW down","No copy reaches "+dst.name,
        dst.name+" sits behind "+da.pe.name+", and the "+pwOf(da.pe.id)+" is down: "+dstPw.state.why+". The flood goes everywhere else; "+dst.name+" never gets the frame.",
        [["PW to "+da.pe.name,"Down · "+dstPw.state.short],["Result","No copy for "+dst.name]],"PW to "+da.pe.name+" down",
        sros?{cmd:"show service id "+svcId+" sdp",why:"Mesh-sdp "+bind(srcPe.id,da.pe.id)+" to "+loop(da.pe.id)+" is Down: "+(dstPw.state.code==="lsp"?"SDP "+sdp(srcPe.id,da.pe.id)+" is oper Down (no tunnel to "+loop(da.pe.id)+"), and the binding shows flag SdpOperDown":dstPw.state.short)+" ≈."}:
        junos?{cmd:"show vpls connections instance "+bd.name,why:"The PW to "+loop(da.pe.id)+" is not Up ("+dstPw.state.short+")."}:
        {cmd:"show l2vpn bridge-domain bd-name "+bd.name+" detail",why:"The VFI PW to "+loop(da.pe.id)+" is down ("+dstPw.state.short+")."},"PW to "+da.pe.name+" down: "+dstPw.state.short);
    } else if (local) {
      if (da.ac===sa.ac) return stop(srcPe.id,"Filtered",dst.name+" is behind the same AC",
        dst.mac+" was learned on "+sa.ac.interface+", the AC the frame came in on: the PE does not send it back (the customer's own switch delivers it).",
        [["AC",sa.ac.interface]],"same AC: filtered",{...macCmd,why:mt(dst.mac)+" on "+sa.ac.interface+"."},"Filtered: same AC","unsupported");
      return deliver(srcPe.id,da.ac);
    }

    // The copy (or the known-MAC frame) to the destination's PE.
    const lbl=pwLabel(cfg,da.pe.id,"bd:"+bd.id+":"+srcPe.id);
    crossCore(lbl,"the label "+da.pe.name+" allocated for its PW to "+srcPe.name+" in "+bd.name);
    add(da.pe.id,"pw-label","PW label","Pop PW label "+lbl,
      da.pe.name+" receives the PW label "+lbl+(k>1?" alone (the transport label was popped by "+name(path[k-1])+")":"")+". It allocated "+lbl+" for its PW to "+srcPe.name+" in "+bd.name+dx(" (VFI)"," (VFI)",""," (mesh-sdp "+bind(da.pe.id,srcPe.id)+")")+", so it pops the label and the frame enters "+bd.name+
      " on that PW. It learns "+src.mac+" on the "+pwOf(srcPe.id,da.pe.id)+": replies will go back on that PW.",
      [["PW label",lbl+" (illustrative)"],["Allocated for",bd.name+" · PW from "+srcPe.name],["Learned",src.mac+" on the PW to "+srcPe.name]],
      sros?{cmd:"show service id "+svcId+" sdp "+bind(da.pe.id,srcPe.id)+" detail",why:"Ingress Label "+lbl+" on mesh-sdp "+bind(da.pe.id,srcPe.id)+" (vc-id "+bd.pwId+", peer "+srcPe.loopback+"): pop; the frame enters VPLS "+svcId+" on mesh-sdp "+bind(da.pe.id,srcPe.id)+" ≈."}:
      junos?{cmd:"show route table mpls.0 label "+lbl,why:lbl+" *[VPLS/7] Pop, via an lsi interface (the PW from "+srcPe.name+"): the frame enters "+bd.name+" on that PW (no-tunnel-services: one lsi logical interface per PW) ≈."}:
      {cmd:"show mpls forwarding labels "+lbl,why:"Local Label "+lbl+", Outgoing Label Pop, Prefix or ID PW("+srcPe.loopback+":"+bd.pwId+"); the disposition is the bridge domain "+bd.name+" (shown as BD= or point2point depending on platform and release)."},
      {hop:true,badge:{text:lbl+" → "+bd.name,tone:"permit"}});
    const others=membersOf(bd).filter((pe)=>pe!==da.pe.id).map(name);
    if (learnable) {
      add(da.pe.id,"egress-lookup","MAC lookup","Look up "+dst.mac+" in "+bd.name,
        da.pe.name+" looks up "+dst.mac+" in "+bd.name+": learned on AC "+da.ac.interface+". A frame from a PW only ever leaves on an AC.",
        [["Destination MAC",dst.mac],["Result",dst.mac+" → "+da.ac.interface]],{...macCmd,why:mt(dst.mac)+" in "+bd.name+", learned on "+da.ac.interface+"."});
    } else {
      const acs=bd.acs.filter((a)=>a.pe===da.pe.id).map((a)=>a.interface);
      out.egressFlood={acs,pws:[]};
      add(da.pe.id,"split-horizon","Flood ACs","Split horizon: flood to local ACs only",
        da.pe.name+(broadcast?" floods the broadcast too":" does not know "+dstMac+" either, so it floods")+", but only to its ACs ("+acs.join(", ")+"). The frame came from a PW, and "+dx("the VFI PWs form one split-horizon group","the VFI PWs form one split-horizon group","the instance's PWs are all in its default mesh group",
          "the mesh-SDPs of a VPLS form one split-horizon group (implicitly, with no configuration)")+": a frame received on a PW is never sent on another PW, "+
        "not back to "+srcPe.name+(others.length>1?" and not on to "+others.filter((o)=>o!==srcPe.name).join(" or "):"")+". "+srcPe.name+" already sent every remote PE it could reach its own copy; relaying would loop frames around the full mesh, which runs no spanning tree.",
        [["To ACs",acs.join(", ")],["To PWs","None (split horizon: not to "+others.join(" or ")+")"],["Learned",src.mac+" on the PW to "+srcPe.name]],
        sros?{cmd:"show service id "+svcId+" sdp",why:"Every mesh-sdp of "+bd.name+" ("+membersOf(bd).filter((pe)=>pe!==da.pe.id).map((pe)=>bind(da.pe.id,pe)).join(", ")+") is in one split-horizon group (implicit for mesh-SDPs); the SAPs are not, so a frame from a mesh-SDP floods to the SAPs only."}:
        junos?{cmd:"show vpls connections instance "+bd.name+" extensive",why:"Every PW of "+bd.name+" is in its default mesh group (the full mesh needs no configuration for it); the local interfaces are not, so a frame from a PW floods to the local interfaces only."}:
        {cmd:"show l2vpn bridge-domain bd-name "+bd.name+" detail",why:"The VFI PWs share one split-horizon group (the default for VFI PWs); the ACs are in none, so a frame from a PW floods to the ACs only."},
        {badge:{text:"split horizon: ACs only",tone:"rewrite"}});
    }
    return deliver(da.pe.id,da.ac);
  }

  // Packet x-ray: the customer's frame (its VLAN tag popped at the AC), then control word, PW label and transport label.
  function packetsFor(steps,c) {
    const cf="Customer frame", mpls="MPLS label stack";
    const eth={id:"eth",name:"Ethernet",group:cf,fields:[["dst",c.broadcast?BCAST:c.dst.mac],["src",c.src.mac]]};
    const tag=(v)=>({id:"dot1q",name:"802.1Q",group:cf,fields:[["VLAN",String(v)]]});
    const ip=Boolean(c.src.ip&&c.dst.ip);
    const l4=c.protocol==="ICMP"?{id:"l4",name:"ICMP",group:cf,fields:[["type","echo request"]]}:{id:"l4",name:c.protocol,group:cf,fields:[["ports",c.srcPort+" → "+c.dstPort]]};
    const body=c.broadcast?ip?[{id:"arp",name:"ARP request",group:cf,fields:[["who has",c.dst.ip],["tell",c.src.ip]]}]:[{id:"data",name:"Payload",group:cf,fields:[["type","broadcast frame"]]}]:
      ip?[{id:"ip",name:"IP",group:cf,fields:[["src",c.src.ip],["dst",c.dst.ip]]},l4]:[{id:"data",name:"Payload",group:cf,fields:[["type","non-IP frame"]]}];
    const lsp=(label,ttl)=>({id:"lsp",name:"Transport label (SR)",group:mpls,fields:[["label",String(label)],["TC","0"],["S","0"],["TTL",String(ttl)]],approx:["TC","TTL"]});
    const pw=(label)=>({id:"pw",name:"PW label",group:mpls,fields:[["label",String(label)],["TC","0"],["S","1"],["TTL",String(TTL)]],approx:["label","TC","TTL"]});
    const cwl={id:"cw",name:"Control word",group:"Pseudowire",fields:[["first nibble","0000"],["flags","0"],["sequence","0"]]};
    const arrival=[eth,...(c.srcAc.vlan!==undefined?[tag(c.srcAc.vlan)]:[]),...body];
    return Xray.walk(steps,arrival,(s,stack)=>{
      const h=c.hops.find((x)=>x.step===s.id);
      if (s.id==="ingress") return {stack:stack.filter((l)=>l.id!=="dot1q"),read:{eth:["src"]}};
      if (s.id==="mac-lookup"||s.id==="egress-lookup"||s.id==="split-horizon"||s.id==="flood") return {read:{eth:["dst"]}};
      if (s.id==="impose") return {stack:[...(c.imposed.length>1?[lsp(c.imposed[0],TTL)]:[]),pw(c.imposed.at(-1)),...(c.cw?[cwl]:[]),...stack]};
      if (h&&h.out==="pop") return {stack:stack.filter((l)=>l.id!=="lsp"),read:{lsp:["label"]}};
      if (h) return {stack:stack.map((l)=>l.id==="lsp"?lsp(h.out,TTL-h.i):l),read:{lsp:["label"]}};
      if (s.id==="pw-label") return {stack:stack.filter((l)=>l.id!=="pw"&&l.id!=="cw")};
      if (s.id==="deliver"&&c.dstAc?.vlan!==undefined) return {stack:[stack[0],tag(c.dstAc.vlan),...stack.slice(1)]};
      return null;
    });
  }

  // ---- Use cases ----
  const schema={
    l2hosts:[{key:"name",label:"Name",type:"text"},{key:"mac",label:"MAC (0050.5600.0101)",type:"text"},{key:"ip",label:"IPv4 address",type:"text",optional:true}],
    xconnects:[{key:"name",label:"Name",type:"text"},{key:"pwId",label:"PW ID",type:"int"},{key:"mtu",label:"MTU (both sides unless a side sets its own)",type:"int",optional:true}],
    bridgeDomains:[{key:"name",label:"Name",type:"text"},{key:"pwId",label:"PW ID (VFI)",type:"int"}]
  };
  const typeLabels={l2hosts:"L2 host",xconnects:"Xconnect",bridgeDomains:"Bridge domain"};
  const packs=[
    {id:"vpws",group:"VPWS",title:"VPWS pseudowire",
      summary:"E1 at PE1 and E2 at PE2 share xconnect XC-100, a point-to-point pseudowire signalled by targeted LDP (pw-id 100). PE1 pops E1's VLAN tag, adds a control word, the PW label PE2 asked for and PE2's SR label; P1 swaps, P2 pops, PE2 pops the PW label and sends the frame out with its own VLAN. No MAC or IP lookup anywhere. The reply uses the label PE1 asked for.",
      presets:[{id:"e1-e2",label:"E1 → E2",flow:{source:"e1",destination:"e2"}},
        {id:"e2-e1",label:"Reply E2 → E1",flow:{source:"e2",destination:"e1",srcPort:443,dstPort:51000}}],
      verify:["show l2vpn xconnect neighbor {routers.pe2.loopback} pw-id {xconnects.xc100.pwId} detail  ({routers.pe1.name}: state up; MPLS Local / Remote label, MTU {xconnects.xc100.mtu} / {xconnects.xc100.mtu}, control word enabled / enabled, PW type Ethernet)",
        "show mpls ldp neighbor {routers.pe2.loopback}  ({routers.pe1.name}: the targeted session that signals the PW)",
        "show cef {routers.pe2.loopback}/32  ({routers.pe1.name}: labels imposed: the SR label of {routers.pe2.loopback}; the PW label goes under it)",
        "show mpls forwarding labels  ({routers.pe2.name}: the PW label, Outgoing Label Pop, Prefix or ID PW({routers.pe1.loopback}:{xconnects.xc100.pwId}))"]},
    {id:"mtu",group:"VPWS",title:"PW down: MTU mismatch",
      summary:"XC-200 has MTU 1500 on PE1 and 9000 on PE2. The interface MTU travels in the LDP label mapping, and a PE must not use a mapping whose MTU differs from its own: the PW never comes up, and PE1 drops F1's frames at the AC.",
      presets:[{id:"f1-f2",label:"F1 → F2 (MTU 1500 vs 9000)",flow:{source:"f1",destination:"f2"}}],
      verify:["show l2vpn xconnect neighbor {routers.pe2.loopback} pw-id {xconnects.xc200.pwId} detail  ({routers.pe1.name}: state down; the signalled MTUs differ: local {xconnects.xc200.mtu}, remote the MTU {routers.pe2.name} signals)",
        "show l2vpn xconnect  ({routers.pe1.name}: {xconnects.xc200.name} DN: the AC is UP, the PW is DN)",
        "show mpls ldp neighbor {routers.pe2.loopback}  (the targeted session is up: the PW is down for the MTU alone)"]},
    {id:"vpls-known",group:"VPLS",title:"VPLS: known MAC",
      summary:"VPLS-RED is a bridge domain on PE1, PE2 and PE3 with a full mesh of PWs (VFI, pw-id 300). R2's MAC is already learned on PE1's PW to PE2, so R1's frame goes on that one PW: push PE2's SR label and the PW label PE2 allocated for PE1; PE2 looks the MAC up and sends it on its AC.",
      presets:[{id:"r1-r2",label:"R1 → R2 (MAC known)",flow:{source:"r1",destination:"r2",learned:true}}],
      verify:["show l2vpn bridge-domain bd-name {bridgeDomains.red.name} detail  ({routers.pe1.name}: its ACs and the VFI PWs to {routers.pe2.loopback} and {routers.pe3.loopback})",
        "show l2vpn forwarding bridge-domain {bridgeDomains.red.group}:{bridgeDomains.red.name} mac-address location 0/0/CPU0  ({routers.pe1.name}: {l2hosts.r2.mac} learned on the PW to {routers.pe2.loopback})",
        "show mpls ldp neighbor  ({routers.pe1.name}: targeted sessions to the other members)"]},
    {id:"vpls-flood",group:"VPLS",title:"VPLS: unknown MAC flooded",
      summary:"R2's MAC is not learned yet, so PE1 floods: one copy to its other AC (R4) and one per remote PE over the full mesh. PE3 has no prefix-SID, so its PWs have no LSP and stay down: it gets no copy, and R3 is unreachable. PE2 delivers its copy on its ACs only.",
      presets:[{id:"r1-r2-flood",label:"R1 → R2, MAC unknown",flow:{source:"r1",destination:"r2",learned:false}},
        {id:"r1-r3",label:"R1 → R3 (PW to PE3 down)",flow:{source:"r1",destination:"r3",learned:false}}],
      verify:["show l2vpn bridge-domain bd-name {bridgeDomains.red.name} detail  ({routers.pe1.name}: the PW to {routers.pe2.loopback} up, the PW to {routers.pe3.loopback} down)",
        "show l2vpn forwarding bridge-domain {bridgeDomains.red.group}:{bridgeDomains.red.name} mac-address location 0/0/CPU0  ({routers.pe1.name}: no entry for {l2hosts.r2.mac} yet)",
        "show isis segment-routing label table  ({routers.pe1.name}: no entry for {routers.pe3.loopback}/32: no LSP for the PWs to {routers.pe3.name})"]},
    {id:"split-horizon",group:"VPLS",title:"Split horizon",
      summary:"R2 broadcasts an ARP request. PE2 sends one copy per remote PE; PE1 receives it on a PW and floods it to its two ACs, never to another PW: every PE already got its own copy, and relaying between PWs would loop frames around a mesh that runs no spanning tree.",
      presets:[{id:"r2-r1-arp",label:"R2 ARP for R1 (broadcast)",flow:{source:"r2",destination:"r1",broadcast:true}}],
      verify:["show l2vpn bridge-domain bd-name {bridgeDomains.red.name} detail  ({routers.pe1.name}: the VFI PWs share one split-horizon group)",
        "show l2vpn forwarding bridge-domain {bridgeDomains.red.group}:{bridgeDomains.red.name} mac-address location 0/0/CPU0  ({routers.pe1.name}: {l2hosts.r2.mac} learned on the PW to {routers.pe2.loopback})"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",learned:true,broadcast:false,...preset.flow});
  const available=(preset,cfg)=>preset.flow.source!==preset.flow.destination&&
    Boolean(find(cfg,"l2hosts",preset.flow.source))&&Boolean(find(cfg,"l2hosts",preset.flow.destination))&&
    (preset.flow.unavailableSpine===undefined||cfg.routers.some(({id})=>id===preset.flow.unavailableSpine));
  // The config a use case needs: its hosts, their xconnect or bridge domain, and every router.
  function entitiesFor(pack,cfg) {
    const ids={l2hosts:new Set(),xconnects:new Set(),bridgeDomains:new Set()};
    for (const preset of pack.presets.filter((p)=>available(p,cfg)))
      for (const id of [preset.flow.source,preset.flow.destination]) {
        const h=find(cfg,"l2hosts",id);
        if (!h) continue;
        ids.l2hosts.add(h.id);
        if (h.attach.xconnect!==undefined) ids.xconnects.add(h.attach.xconnect); else ids.bridgeDomains.add(h.attach.bd);
      }
    return [...Object.entries(ids).flatMap(([type,set])=>[...set].map((id)=>({type,id}))),...cfg.routers.map(({id})=>({type:"routers",id}))];
  }
  // The endpoint list: L2 hosts. A lab without them lists its L3 hosts so the menus never run empty (the walk says why).
  function endpoints(cfg,index) {
    const hosts=cfg.l2hosts??[];
    if (hosts.length<2) return cfg.hosts.map((h)=>[h.id,h.name+" · no L2VPN attachment"]);
    return hosts.map((h)=>{
      const svc=h.attach.xconnect!==undefined?index.xconnects.get(h.attach.xconnect):index.bridgeDomains.get(h.attach.bd);
      return [h.id,h.name+" · "+h.mac+" ("+index.routers.get(h.attach.pe).name+" "+h.attach.interface+", "+svc.name+")"];
    });
  }

  const flavor={id:"l2vpn",label:"L2VPN",title:"MPLS L2VPN: pseudowires and VPLS",
    tagline:"Follow a customer's Ethernet frame across a provider core: the attachment circuit, the pseudowire targeted LDP signalled, the control word, PW label and transport label the ingress PE pushes, MAC learning and flooding in VPLS, and split horizon.",
    trace,validate,packs,schema,typeLabels,available,resolveFlow,entitiesFor,endpoints,
    options:[
      {key:"learned",label:"Destination MAC learned (VPLS)",default:true,title:"Off: the destination MAC is not in the bridge domain's table yet, so the ingress PE floods the frame (unknown unicast)"},
      {key:"broadcast",label:"Broadcast (ARP request)",default:false,title:"Send a broadcast (an ARP request for the destination's address): flooded in a bridge domain, carried like any frame on an xconnect"}],
    flowFacts:(run)=>[["Service",run.service],["Pseudowire",run.pwText],["Transport",run.transport],["Destination",run.host]],
    notes:["The L2VPN flavor models LDP-signalled pseudowires on an IOS XR provider core (RFC 4447, RFC 4448, RFC 4762). A VPWS xconnect binds one attachment circuit (AC) to one pseudowire (PW); a VPLS bridge domain has ACs on several PEs and a VFI with a full mesh of PWs between them. "+
      "Targeted LDP between the PE loopbacks signals each PW with a FEC 128 label mapping (PW ID, PW type Ethernet, interface MTU, control word bit); each PE allocates the label it wants to receive, so the two directions use different labels. Route distinguishers and route targets play no part. "+
      "An AC with a VLAN is an l2transport subinterface with encapsulation dot1q and rewrite ingress tag pop 1 symmetric: the tag is popped on the way in and the egress AC pushes its own, so the two sides may use different VLANs. An AC without a VLAN is a whole port (port mode): everything is carried transparently. "+
      "The ingress PE pushes the optional control word, the PW label (S=1) and the SR transport label of the remote PE (SRGB base + its prefix-SID index); P routers swap only the transport label, the penultimate hop pops it (PHP), and the egress PE pops the PW label: straight to the AC for VPWS, into the bridge domain for VPLS. "+
      "A PW is down when the targeted LDP session is down, when the two sides signal different MTUs (the label mapping is not used), or when there is no LSP to the remote loopback (no prefix-SID). "+
      "VPLS learns MAC addresses in the data plane, per bridge domain: a known MAC goes on one PW; unknown unicast and broadcast are flooded to every other local AC and to every remote PE whose PW is up, one copy each; a frame received from a PW is never sent on another PW (split horizon) because the full mesh runs no spanning tree.",
      "Simplifications: PW transport is SR only in the twin: a PW to a PE without a prefix-SID stays down whatever LDP runs (a real PE could also use an LDP or RSVP-TE LSP). Every PE in an L2VPN service is assumed to run LDP for targeted sessions (the router's ldp flag is about link LDP and LSPs). PW and transport TTLs and the PW label values are illustrative (≈ in the packet x-ray); SR labels, the S bit, push, swap and pop are exact. "+
      "In the sample, PE3 has no prefix-SID, so the PWs to it have no LSP and stay down; give it one (routers, prefix-SID index) and the flood reaches every remote PE. "+
      "Not modelled: BGP auto-discovery and BGP-signalled VPLS, H-VPLS and spoke PWs, EVPN-VPWS and EVPN-MPLS, MAC withdraw (LDP address withdraw), MAC aging and limits, STP and storm control, control word negotiation (one setting per service), local switching, PW redundancy and preferred paths, VLAN-mode PWs (type 4) and other rewrite options, and FAT or entropy labels. "+
      "Commands follow IOS XR (show l2vpn xconnect, show l2vpn bridge-domain, show l2vpn forwarding, show mpls ldp neighbor); output may differ between releases."],
    // Arista EOS: LDP-signalled VPWS (the patch panel with an LDP pseudowire) but no LDP-signalled VPLS (Arista uses EVPN).
    eos:{
      unavailable:(preset,cfg)=>[preset.flow.source,preset.flow.destination].some((id)=>cfg.l2hosts?.find((h)=>h.id===id)?.attach?.bd!==undefined)?VPLS_REASON:undefined,
      notes:["In Arista EOS mode the L2VPN flavor shows LDP-signalled pseudowires (RFC 4447, RFC 4448) with EOS words and commands. A patch under patch panel joins two connectors: an interface (connector 1 interface Ethernet4.100) and an LDP pseudowire (connector 2 pseudowire ldp NAME), "+
        "and the pseudowire is defined under mpls ldp, pseudowires (pseudowire NAME: neighbor, pseudowire-id, mtu, control-word). "+
        "Targeted LDP between the PE loopbacks signals each pseudowire with a FEC 128 label mapping (pseudowire ID, type Ethernet, MTU, control word bit); each PE allocates the label it wants to receive, so the two directions use different labels. Route distinguishers and route targets play no part. "+
        "An AC with a VLAN is an L2 subinterface (encapsulation vlan, client dot1q): the tag is removed on the way in and the egress side pushes its own, so the two sides may use different VLANs. An AC without a VLAN is a whole port (port mode): everything is carried transparently. "+
        "The ingress PE pushes the optional control word, the pseudowire label (S=1) and the SR transport label of the remote PE (SRGB base + its node-segment index); P routers swap only the transport label, the penultimate hop pops it (PHP), and the egress PE pops the pseudowire label and sends the frame out of its connector. "+
        "A pseudowire is down when the targeted LDP session is down, when the two sides signal different MTUs (the label mapping is not used), or when there is no LSP to the remote loopback (no prefix-SID).",
        "VPLS: The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF). That is a MAC-VRF (VLAN-based EVPN instances over the MPLS core), so the VPLS use cases are shown as unavailable here, and a host on a VPLS bridge domain gets an explanation instead of a walk. The VPWS walks are unchanged.",
        "Simplifications: pseudowire transport is SR only in the twin: a pseudowire to a PE without a prefix-SID stays down whatever LDP runs. Every PE in an L2VPN service is assumed to run LDP for targeted sessions. Pseudowire and transport TTLs and the pseudowire label values are illustrative (≈ in the packet x-ray); SR labels, the S bit, push, swap and pop are exact. "+
        "Interface names follow EOS (Ethernet5, Ethernet4.100); the lab file keeps the names it was written with. Not modelled: EVPN-VPWS and EVPN-MPLS, pseudowire redundancy and preferred paths, VLAN-mode pseudowires (type 4), control word negotiation (one setting per service), FAT or entropy labels. "+
        "Commands follow EOS (show patch panel, show patch panel detail, show mpls ldp neighbor, show mpls lfib route); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        vpws:{summary:"E1 at PE1 and E2 at PE2 share patch XC-100: an interface and an LDP pseudowire to the other PE (pseudowire-id 100), signalled by targeted LDP. PE1 removes E1's VLAN tag, adds a control word, the pseudowire label PE2 asked for and PE2's SR label; P1 swaps, P2 pops, PE2 pops the pseudowire label and sends the frame out with its own VLAN. No MAC or IP lookup anywhere. The reply uses the label PE1 asked for.",
          verify:["show patch panel {xconnects.xc100.name} detail  ({routers.pe1.name}: up; the LDP pseudowire to {routers.pe2.loopback}, pseudowire-id {xconnects.xc100.pwId}: local and remote label, MTU {xconnects.xc100.mtu}, control word on)",
            "show mpls ldp neighbor {routers.pe2.loopback}  ({routers.pe1.name}: the targeted session that signals the pseudowire)",
            "show isis segment-routing tunnel  ({routers.pe1.name}: the SR label of {routers.pe2.loopback}; the pseudowire label goes under it)",
            "show mpls lfib route  ({routers.pe2.name}: the pseudowire label: pop, out of the patch's interface)"]},
        mtu:{verify:["show patch panel {xconnects.xc200.name} detail  ({routers.pe1.name}: the pseudowire is down; the signalled MTUs differ: local {xconnects.xc200.mtu}, remote the MTU {routers.pe2.name} signals)",
            "show patch panel  ({routers.pe1.name}: {xconnects.xc200.name} down: the interface is up, the pseudowire is not)",
            "show mpls ldp neighbor {routers.pe2.loopback}  (the targeted session is up: the pseudowire is down for the MTU alone)"]},
        "vpls-known":{title:"VPLS: known MAC (not on EOS)",verify:["show patch panel  (The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF).)"]},
        "vpls-flood":{title:"VPLS: unknown MAC flooded (not on EOS)",verify:["show patch panel  (The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF).)"]},
        "split-horizon":{title:"Split horizon (not on EOS)",verify:["show patch panel  (The twin does not walk LDP-signalled VPLS on EOS: Arista builds multipoint L2 services over MPLS with EVPN (MAC-VRF).)"]}}},
    // Juniper Junos: LDP-signalled VPWS (protocols l2circuit) and LDP-signalled VPLS (instance-type vpls): every use case stays.
    junos:{
      options:[
        {key:"learned",label:"Destination MAC learned (VPLS)",default:true,title:"Off: the destination MAC is not in the VPLS instance's MAC table yet, so the ingress PE floods the frame (unknown unicast)"},
        {key:"broadcast",label:"Broadcast (ARP request)",default:false,title:"Send a broadcast (an ARP request for the destination's address): flooded in a VPLS instance, carried like any frame on an l2circuit"}],
      notes:["In Juniper Junos mode (MX, Junos 23.x) the L2VPN flavor shows LDP-signalled pseudowires (RFC 4447, RFC 4448) and LDP-signalled VPLS (RFC 4762, FEC 128) with Junos words and commands. "+
        "A VPWS is protocols l2circuit neighbor <remote lo0.0> interface <unit> virtual-circuit-id <n> (the lab's xconnect and its PW ID); the interface is a logical unit with encapsulation vlan-ccc and a vlan-id (the port with flexible-vlan-tagging and encapsulation flexible-ethernet-services), or a whole port with encapsulation ethernet-ccc. "+
        "The lab pops the VLAN tag at the AC and lets the far side push its own: on Junos that is input-vlan-map pop and output-vlan-map push on the unit (without them vlan-ccc keeps the tag on the pseudowire ≈); vlan-ccc signals Ethernet VLAN (type 4) by default, and encapsulation-type ethernet under the l2circuit interface signals the lab's Ethernet (type 5). "+
        "Targeted LDP between the PE loopbacks signals each pseudowire with a FEC 128 label mapping (virtual circuit ID, type Ethernet, MTU, control word bit); each PE allocates the label it wants to receive, so the two directions use different labels. Route distinguishers and route targets play no part. "+
        "The control word is on by default on Junos (it is off by default elsewhere): a lab service with controlWord true is plain Junos, false reads as no-control-word under the l2circuit interface. An MTU mismatch shows as MM (mtu mismatch) in show l2circuit connections; set the same mtu under the l2circuit interface on both PEs, or ignore-mtu-mismatch. "+
        "The ingress PE pushes the control word, the PW label (S=1) and the SR transport label of the remote PE (SRGB start-label + its prefix-SID index); P routers swap only the transport label, the penultimate hop pops it (PHP), and the egress PE pops the PW label: straight to the interface for an l2circuit, into the VPLS instance for VPLS.",
        "VPLS: a routing instance with instance-type vpls, its interfaces (encapsulation vlan-vpls or ethernet-vpls), and protocols vpls with a vpls-id and a neighbor per remote PE (the lab's bridgeDomains entry and its PW ID); no-tunnel-services lets an MX without a tunnel PIC terminate each PW on an lsi logical interface. "+
        "MAC addresses are learned in the data plane, per instance: a known MAC goes on one PW; unknown unicast and broadcast are flooded to every other local interface and to every remote PE whose PW is up, one copy each. All the instance's PWs are in its default mesh group, so a frame received from a PW is never sent on another PW (split horizon needs no configuration, and there is no bridge-domain grouping knob). "+
        "Whether an LDP VPLS PW carries a control word is set under protocols vpls (no-control-word ≈); the lab's VPLS runs without one.",
        "Simplifications: PW transport is SR only in the twin (a real PE would also use an LDP or RSVP LSP in inet.3): a PW to a PE without a prefix-SID stays down. Every PE in an L2VPN service is assumed to run LDP for targeted sessions. PW and transport TTLs and the PW label values are illustrative (an MX allocates them from its dynamic pool, 299776 and up ≈); SR labels, the S bit, push, swap and pop are exact. "+
        "In the sample, PE3 has no prefix-SID, so the PWs to it have no LSP and stay down; give it one and the flood reaches every remote PE. Interface names follow Junos (ge-0/0/4.100, ge-0/0/5.0); the lab file keeps the names it was written with. "+
        "Not modelled: BGP-signalled VPLS and BGP L2VPN (route-distinguisher, vrf-target, site IDs), FEC 129 and BGP auto-discovery, H-VPLS and mesh groups beyond the default, EVPN-VPWS and EVPN-MPLS, MAC withdraw, MAC limits and aging, l2circuit redundancy (backup-neighbor), VLAN-mode pseudowires and other VLAN maps, and FAT or entropy labels. "+
        "Commands follow Junos operational mode (show l2circuit connections, show vpls connections, show vpls mac-table, show ldp neighbor, show route table mpls.0); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        vpws:{summary:"E1 at PE1 and E2 at PE2 share the l2circuit XC-100, a point-to-point pseudowire signalled by targeted LDP (virtual-circuit-id 100). PE1 pops E1's VLAN tag (input-vlan-map pop), adds a control word (on by default on Junos), the PW label PE2 asked for and PE2's SR label; P1 swaps, P2 pops, PE2 pops the PW label and sends the frame out with its own VLAN. No MAC or IP lookup anywhere. The reply uses the label PE1 asked for.",
          verify:["show l2circuit connections neighbor {routers.pe2.loopback} extensive  ({routers.pe1.name}: its interface (vc {xconnects.xc100.pwId}) Up; incoming and outgoing label, MTU {xconnects.xc100.mtu}, control word Yes)",
            "show ldp neighbor  ({routers.pe1.name}: the targeted session to {routers.pe2.loopback} that signals the PW)",
            "show route table inet.3 {routers.pe2.loopback}/32  ({routers.pe1.name}: the SR label of {routers.pe2.loopback}; the PW label goes under it)",
            "show route table mpls.0  ({routers.pe2.name}: the PW label as L2CKT: Pop, via its interface for {xconnects.xc100.name})"]},
        mtu:{summary:"XC-200 has MTU 1500 on PE1 and 9000 on PE2. The MTU travels in the LDP label mapping, and a PE must not use a mapping whose MTU differs from its own: the connection shows MM (mtu mismatch), the pseudowire never comes up, and PE1 drops F1's frames at the interface. The same mtu on both sides, or ignore-mtu-mismatch, brings it up.",
          verify:["show l2circuit connections neighbor {routers.pe2.loopback} extensive  ({routers.pe1.name}: its interface (vc {xconnects.xc200.pwId}) MM: local MTU {xconnects.xc200.mtu}, remote the MTU {routers.pe2.name} signals)",
            "show l2circuit connections  ({routers.pe1.name}: MM -- mtu mismatch)",
            "show ldp neighbor  ({routers.pe1.name}: the targeted session to {routers.pe2.loopback} is up: the pseudowire is down for the MTU alone)"]},
        "vpls-known":{summary:"VPLS-RED is a VPLS instance on PE1, PE2 and PE3 (instance-type vpls, vpls-id 300) with a full mesh of LDP-signalled PWs. R2's MAC is already learned on PE1's PW to PE2, so R1's frame goes on that one PW: push PE2's SR label and the PW label PE2 allocated for PE1; PE2 looks the MAC up and sends it on its interface.",
          verify:["show vpls connections instance {bridgeDomains.red.name}  ({routers.pe1.name}: its interfaces and the PWs to {routers.pe2.loopback} and {routers.pe3.loopback})",
            "show vpls mac-table instance {bridgeDomains.red.name}  ({routers.pe1.name}: {l2hosts.r2.mac} learned on the lsi interface of the PW to {routers.pe2.loopback})",
            "show ldp neighbor  ({routers.pe1.name}: targeted sessions to the other members)"]},
        "vpls-flood":{summary:"R2's MAC is not learned yet, so PE1 floods: one copy to its other interface (R4) and one per remote PE over the full mesh. PE3 has no prefix-SID, so there is no LSP to it in inet.3 and its PWs stay down: it gets no copy, and R3 is unreachable. PE2 delivers its copy on its local interfaces only.",
          verify:["show vpls connections instance {bridgeDomains.red.name}  ({routers.pe1.name}: the PW to {routers.pe2.loopback} Up, the PW to {routers.pe3.loopback} not)",
            "show vpls mac-table instance {bridgeDomains.red.name}  ({routers.pe1.name}: no entry for {l2hosts.r2.mac} yet)",
            "show route table inet.3 {routers.pe3.loopback}/32  ({routers.pe1.name}: no route: no LSP for the PWs to {routers.pe3.name})"]},
        "split-horizon":{summary:"R2 broadcasts an ARP request. PE2 sends one copy per remote PE; PE1 receives it on a PW and floods it to its two local interfaces, never to another PW: all the instance's PWs are in its default mesh group, every PE already got its own copy, and relaying between PWs would loop frames around a mesh that runs no spanning tree.",
          verify:["show vpls connections instance {bridgeDomains.red.name} extensive  ({routers.pe1.name}: every PW in the default mesh group)",
            "show vpls mac-table instance {bridgeDomains.red.name}  ({routers.pe1.name}: {l2hosts.r2.mac} learned on the lsi interface of the PW to {routers.pe2.loopback})"]}}},
    // Nokia SR OS (7750 SR, MD-CLI, SR OS 24.x): a VPWS is an Epipe (a SAP and a spoke-SDP), a VPLS service has mesh-SDPs; every use case stays.
    // Service IDs follow the twin's numbering (an Epipe or VPLS is 1000 + its vc-id); SDP IDs the last octet of the far end's system address.
    sros:{
      tagline:"Follow a customer's Ethernet frame across a provider core: the SAP, the Epipe's spoke-SDP that targeted LDP signals, the control word, service label and transport label the ingress PE pushes, MAC learning and flooding in a VPLS, and split horizon among its mesh-SDPs.",
      typeLabels:{xconnects:"Epipe",bridgeDomains:"VPLS service"},
      options:[
        {key:"learned",label:"Destination MAC learned (VPLS)",default:true,title:"Off: the destination MAC is not in the VPLS service's FDB yet, so the ingress PE floods the frame (unknown unicast)"},
        {key:"broadcast",label:"Broadcast (ARP request)",default:false,title:"Send a broadcast (an ARP request for the destination's address): flooded in a VPLS service, carried like any frame on an Epipe"}],
      notes:["In Nokia SR OS mode (7750 SR, MD-CLI, SR OS 24.x) the L2VPN flavor shows LDP-signalled pseudowires (RFC 4447, RFC 4448) and LDP-signalled VPLS (RFC 4762, FEC 128) the SR OS way: every L2 service is a service with a service-id and a customer. "+
        "A VPWS is an Epipe (configure service epipe \"XC-100\" service-id 1100 customer \"1\") that binds one SAP to one spoke-SDP: sap 1/1/c4/1:100 (a port with encap-type dot1q; the tag after the colon is stripped on the way in and pushed on the way out) or sap 1/1/c5/1 (encap-type null: the whole port), and spoke-sdp 4:100, "+
        "where 4 is the SDP and 100 the vc-id (the lab's PW ID). The SDP is the tunnel to one far end: sdp 4 delivery-type mpls with sr-isis true and far-end ip-address 10.0.0.4, the far end's system address; many services share one SDP. "+
        "The twin numbers an Epipe or VPLS service 1000 + its vc-id and an SDP after the last octet of the far end's system address; real networks pick their own. "+
        "Targeted LDP between the system addresses signals each spoke-SDP with a FEC 128 label mapping (vc-id, VC type Ether, MTU, control word bit); each PE allocates the label it wants to receive, so the two directions use different labels. Route distinguishers and route targets play no part. "+
        "The control word is off by default on SR OS: a lab service with controlWord true reads as control-word configured on the spoke-sdp of both PEs. "+
        "The signalled MTU is the service-mtu minus the 14-byte Ethernet header (≈): when the two sides differ the spoke-SDP stays down with a flag like ServiceMTUMismatch ≈; set the same service-mtu on both PEs. "+
        "The ingress PE pushes the control word, the service label (S=1) and the SR transport label of the far end (SRGB start + its node SID index); P routers swap only the transport label, the penultimate hop pops it (PHP), and the egress PE pops the service label: straight to the SAP for an Epipe, into the FDB lookup for VPLS.",
        "VPLS: configure service vpls \"VPLS-RED\" service-id 1300 with its SAPs and a mesh-sdp per remote PE (mesh-sdp 4:300 and 5:300 on PE1). MAC addresses are learned in the data plane into the service's FDB: a known MAC goes on one mesh-SDP; unknown unicast and broadcast are flooded to every other SAP and to every remote PE whose mesh-SDP is up, one copy each. "+
        "All the mesh-SDPs of a VPLS form one split-horizon group, implicitly: a frame received on a mesh-SDP is never sent on another mesh-SDP (spoke-SDPs, not walked here, may each be their own). The service has no grouping above it.",
        "Simplifications: the transport is SR only in the twin (sr-isis true on the SDP; a real SDP may use ldp or rsvp LSPs too): a spoke-SDP or mesh-SDP to a PE without a node SID stays down. Every PE is assumed to run targeted LDP. Service labels and TTLs are illustrative (SR OS allocates dynamic labels downward from 524287, and the twin shows them that way ≈); SR labels, the S bit, push, swap and pop are exact. "+
        "In the sample, PE3 has no node SID, so the SDP to it has no tunnel and its mesh-SDPs stay down. Port names follow SR OS connector form (1/1/c4/1, SAP 1/1/c4/1:100); the lab file keeps the names it was written with. "+
        "Not modelled: BGP-AD and BGP-signalled VPLS, EVPN-VPWS and EVPN-MPLS, H-VPLS with spoke-SDPs, split-horizon groups on SAPs, MAC move and FDB limits, pseudowire redundancy (endpoints), vc-type vlan, and hash or entropy labels. "+
        "Commands follow SR OS show commands (show service id <id> base, show service id <id> sdp, show service id <id> fdb detail, show service sdp, show router ldp bindings fec-type services); output wording varies between releases, and commands marked ≈ quote their output from memory."],
      packs:{
        vpws:{title:"VPWS: an Epipe",summary:"E1 at PE1 and E2 at PE2 share Epipe XC-100 (service-id 1100): SAP 1/1/c4/1:100 and spoke-sdp 4:100, a point-to-point pseudowire signalled by targeted LDP (vc-id 100) over SDP 4 (sr-isis). PE1 strips E1's VLAN tag, adds a control word (configured: SR OS's default is none), the service label PE2 asked for and PE2's SR label; P1 swaps, P2 pops, PE2 pops the service label and sends the frame out of its SAP with its own tag. No MAC or IP lookup anywhere. The reply uses the label PE1 asked for.",
          verify:["show service id {xconnects.xc100.service} base  ({routers.pe1.name}: Epipe {xconnects.xc100.name}, its SAP and the spoke-SDP to {routers.pe2.loopback} (vc-id {xconnects.xc100.pwId}), Up; the twin numbers an Epipe 1000 + its vc-id)",
            "show service sdp far-end {routers.pe2.loopback} detail  ({routers.pe1.name}: delivery-type mpls, sr-isis, Oper State Up ≈)",
            "show router ldp session  ({routers.pe1.name}: the targeted session to {routers.pe2.loopback} that signals the spoke-SDP)",
            "show router ldp bindings fec-type services  ({routers.pe1.name}: vc-id {xconnects.xc100.pwId}, ingress and egress labels, MTU {xconnects.xc100.mtu} ≈)",
            "show router tunnel-table {routers.pe2.loopback}/32  ({routers.pe1.name}: the sr-isis tunnel the SDP rides; the service label goes under it)"]},
        mtu:{summary:"XC-200 has MTU 1500 on PE1 and 9000 on PE2. The MTU travels in the LDP label mapping, and a PE must not use a mapping whose MTU differs from its own: the spoke-SDP stays down (a flag like ServiceMTUMismatch ≈), the Epipe is down, and PE1 drops F1's frames at the SAP. The same service-mtu on both sides brings it up.",
          verify:["show service id {xconnects.xc200.service} base  ({routers.pe1.name}: Epipe {xconnects.xc200.name} Down, the spoke-SDP down)",
            "show router ldp bindings fec-type services  ({routers.pe1.name}: vc-id {xconnects.xc200.pwId}: local MTU {xconnects.xc200.mtu}, the peer's MTU differs ≈)",
            "show router ldp session  ({routers.pe1.name}: the targeted session to {routers.pe2.loopback} is up: the spoke-SDP is down for the MTU alone)"]},
        "vpls-known":{summary:"VPLS-RED is a VPLS service (service-id 1300) on PE1, PE2 and PE3 with a mesh-sdp to each remote PE (vc-id 300). R2's MAC is already in PE1's FDB on the mesh-SDP to PE2, so R1's frame goes on that one mesh-SDP: push PE2's SR label and the service label PE2 allocated for PE1; PE2 looks the MAC up and sends it out of its SAP.",
          verify:["show service id {bridgeDomains.red.service} fdb detail  ({routers.pe1.name}: VPLS {bridgeDomains.red.name}: R2's MAC learned on the mesh-SDP to {routers.pe2.name}; the twin numbers a VPLS 1000 + its vc-id)",
            "show service sdp far-end {routers.pe2.loopback} detail  ({routers.pe1.name}: the SDP the mesh-sdp to {routers.pe2.name} rides ≈)",
            "show router ldp session  ({routers.pe1.name}: targeted sessions to the other members)"]},
        "vpls-flood":{summary:"R2's MAC is not learned yet, so PE1 floods: one copy to its other SAP (R4) and one per remote PE over the mesh-SDPs. PE3 has no node SID, so the SDP to it has no sr-isis tunnel and its mesh-SDP stays down: it gets no copy, and R3 is unreachable. PE2 delivers its copy on its SAPs only.",
          verify:["show service sdp far-end {routers.pe3.loopback} detail  ({routers.pe1.name}: the SDP to {routers.pe3.name} is down: no tunnel ≈)",
            "show router tunnel-table {routers.pe3.loopback}/32  ({routers.pe1.name}: no sr-isis tunnel: {routers.pe3.name} advertises no node SID)",
            "show router ldp bindings fec-type services  ({routers.pe1.name}: vc-id {bridgeDomains.red.pwId} toward {routers.pe2.loopback} and {routers.pe3.loopback} ≈)"]},
        "split-horizon":{summary:"R2 broadcasts an ARP request. PE2 sends one copy per remote PE; PE1 receives it on a mesh-SDP and floods it to its two SAPs, never to another mesh-SDP: the mesh-SDPs of a VPLS form one split-horizon group, every PE already got its own copy, and relaying between them would loop frames around a mesh that runs no spanning tree.",
          verify:["show service id {bridgeDomains.red.service} sdp  ({routers.pe1.name}: VPLS {bridgeDomains.red.name}: the mesh-SDPs, one split-horizon group)",
            "show service sdp far-end {routers.pe2.loopback} detail  ({routers.pe1.name}: the SDP the copy from {routers.pe2.name} arrives on ≈)"]}}},
    links:[["RFC 4447: Pseudowire setup and maintenance using LDP","https://www.rfc-editor.org/rfc/rfc4447"],
      ["RFC 4448: Encapsulation methods for Ethernet over MPLS","https://www.rfc-editor.org/rfc/rfc4448"],
      ["RFC 4762: VPLS using LDP signaling","https://www.rfc-editor.org/rfc/rfc4762"],
      ["RFC 4385: Pseudowire control word","https://www.rfc-editor.org/rfc/rfc4385"]]};
  Flavors.add(flavor);
  return {...flavor,pwLabel,pwState,membersOf};
})();

if (typeof module!=="undefined") module.exports=MplsL2vpn;
