"use strict";
// Campus flavor Wireless (Catalyst 9800 · CAPWAP), Cisco IOS XE 17.12 on the controllers, Wave 2 / Catalyst 9100 APs.
// Registers itself in flavors.js. The wired part is the Switching flavor's lab and walk (CampusSwitching.traceFrom).
//
// What it models:
// - 9800 configuration as configured: WLAN profiles (SSID, WLAN ID, security), policy profiles (VLAN, central or local
//   switching, IPv4 ACL, mobility anchors), policy tags (WLAN → policy profile), site tags (local site or not, flex
//   profile), flex profiles (native VLAN, VLANs). The AP mode comes from the site tag (local site → local mode, else
//   FlexConnect); the switching mode and VLAN from the policy profile the AP's policy tag maps the client's WLAN to.
// - Local mode: the AP decrypts the client's 802.11 frame (CCMP, with the PTK) and tunnels it, still an 802.11 frame
//   (+ LLC/SNAP), in CAPWAP data (UDP 5247, T=1, WBID 1) to the WLC's wireless management IP; the WLC converts
//   802.11 → 802.3 (DA = Addr3, SA = Addr2, EtherType from SNAP) and bridges it onto the policy profile's VLAN, tagged,
//   out its uplink. CAPWAP control (UDP 5246) never carries client data. Addr3 is the next L2 hop: the destination's MAC
//   in the same VLAN, else the gateway's (the HSRP virtual MAC). Downstream: 802.3 → 802.11 FromDS (Addr1 client,
//   Addr2 BSSID, Addr3 SA) on the WLC, CAPWAP to the AP, which encrypts.
// - FlexConnect local switching: the AP is the integration point (it converts and tags the policy profile's VLAN on
//   its own switch port); the VLAN must be in the flex profile and allowed on the AP's switch port. With the WLC down
//   the AP is standalone and keeps switching locally for associated clients; a local-mode AP drops its clients.
// - Mobility (UDP 16666 control, 16667 data, CAPWAP with T=0 and an 802.3 payload): guest auto-anchor (Export Foreign →
//   Export Anchor; web authentication and the guest VLAN live on the anchor) and the inter-controller L3 roam (the
//   foreign tunnels to the anchor, which keeps the client's VLAN and IP; an L3 roam is a different VLAN ID).
// - Client state: Run, L2 Authentication (no PTK: only EAPOL passes the AP), Webauth Pending (DHCP and DNS pass,
//   HTTP is redirected to the login page, everything else is dropped).
const CampusWireless = (() => {
  const Flavors = typeof CampusFlavors!=="undefined" ? CampusFlavors : require("./flavors.js");
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Switching = typeof CampusSwitching!=="undefined" ? CampusSwitching : require("./switching.js");
  const net=Core.net, {vlanSet,vlanText,gatewayFor}=Switching.lib;
  const ORIG="Original packet", HOST_TTL=64, AP_PORT=5272, KEYS=["wlcs","aps","wlans","policyProfiles","policyTags","siteTags","flexProfiles","acls","clients","mobility"];
  const STATES={run:"Run",l2auth:"L2 Authentication",webauth:"Webauth Pending"};
  const SECURITY={enterprise:"WPA2/WPA3-Enterprise (802.1X, CCMP)",psk:"WPA2-Personal (PSK, CCMP)",open:"Open"};
  const ipOf=(cidr)=>String(cidr).split("/")[0];
  const hex=(n,w)=>n.toString(16).padStart(w,"0");
  const macText=(n)=>{const h=hex(n,12);return h.slice(0,4)+"."+h.slice(4,8)+"."+h.slice(8);};
  const portName=(p)=>({22:"22",23:"telnet",25:"smtp",53:"domain",80:"www",443:"443"})[p]??String(p);

  // ---- Validation → index.wireless (every key optional: a lab without them validates and walks nothing here) ----
  function validate(cfg,index) {
    if (!KEYS.some((k)=>cfg[k]!==undefined)) { index.wireless=null; return; }
    const check=(t,m)=>{if(!t)throw new Error("Campus wireless: "+m);};
    const I=index.switching;
    check(I,"the wireless part needs the Switching lab (switches, vlans, trunks, hosts).");
    const L=(k)=>cfg[k]??[];
    for (const k of KEYS) check(Array.isArray(L(k))&&L(k).length<=64,k+" is a list (at most 64).");
    const isId=(v)=>typeof v==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(v), isName=(v)=>typeof v==="string"&&v.trim()&&v.length<=40;
    const isPort=(v)=>typeof v==="string"&&/^[A-Za-z][\w./-]{1,31}$/.test(v);
    const maps={};
    for (const k of KEYS.filter((k)=>k!=="mobility")) {
      const m=new Map();
      for (const x of L(k)) {
        check(x&&isId(x.id),k+": IDs start with a letter (letters, digits, - and _; at most 32).");
        check(!m.has(x.id),"duplicate "+k+" ID "+x.id+".");
        check(isName(x.name),k+" "+x.id+" needs a name.");
        m.set(x.id,x);
      }
      maps[k]=m;
    }
    const {wlcs,aps,wlans,policyProfiles:policies,policyTags,siteTags,flexProfiles,acls,clients}=maps;
    const macs=new Map([...I.hosts.values()].map((h)=>[h.mac.toLowerCase(),h.name]).concat([...I.switches.values()].map((s)=>[s.mac.toLowerCase(),s.name])));
    const takeMac=(mac,who)=>{check(net.isMac(mac),who+": "+mac+" is not a MAC address (aaaa.bbbb.cccc).");const k=mac.toLowerCase();check(!macs.has(k),"duplicate MAC "+mac+": "+macs.get(k)+" and "+who+".");macs.set(k,who);};
    const ips=new Map([...I.hosts.values()].map((h)=>[h.ip,h.name]));
    const takeIp=(ip,who)=>{check(!ips.has(ip),"duplicate IP "+ip+": "+ips.get(ip)+" and "+who+".");ips.set(ip,who);};
    const used=new Map();   // switch → Set of ports the wired lab uses
    const use=(sw,port)=>{const s=used.get(sw)??new Set();s.add(port);used.set(sw,s);};
    for (const t of I.trunks.values()) { use(t.a,t.aPort); use(t.b,t.bPort); }
    for (const h of I.hosts.values()) use(h.switch,h.port);
    const portFree=(sw,port,who)=>{check(isPort(port),who+": "+port+" is not an interface name.");check(!used.get(sw)?.has(port),who+": "+I.switches.get(sw).name+" "+port+" is already used by the wired lab or another device.");use(sw,port);};
    const inSubnet=(p,ip)=>{const n=net.ipNumber(ip);return n!==null&&net.inPrefix(p,n)&&n!==p.network&&n!==p.network+p.size-1;};

    // Controllers: a WLC on a lab switch bridges onto the lab's VLANs through its uplink trunk; one elsewhere (another
    // building, the DMZ) has its own VLAN list.
    const ownVlans=new Map();
    for (const w of wlcs.values()) {
      const where="WLC "+w.name, p=net.parsePrefix(w.wmi);
      check(p&&p.length>=8&&p.length<=30&&inSubnet(p,ipOf(w.wmi)),where+": wmi (wireless management interface) is an address/len, e.g. 10.1.99.10/24.");
      takeIp(ipOf(w.wmi),where);
      takeMac(w.mac,where);
      check(isName(w.group),where+": group is its mobility group name.");
      if (w.switch!==undefined) {
        check(I.switches.get(w.switch)?.role==="distribution",where+": "+w.switch+" is not a distribution switch of the lab.");
        portFree(w.switch,w.port,where);
        check(isPort(w.uplink),where+": uplink is the WLC's own port name, e.g. Te0/1/0.");
        check(vlanSet(w.allowed),where+": allowed is the uplink trunk's VLAN list, e.g. \"10,20,99\".");
        check(Number.isInteger(w.native)&&w.native>=1&&w.native<=4094,where+": native is the uplink trunk's native VLAN.");
      }
      const vl=new Map();
      for (const v of w.vlans??[]) {
        const vp=net.parsePrefix(v.subnet);
        check(Number.isInteger(v.vlan)&&v.vlan>=1&&v.vlan<=4094&&isName(v.name)&&vp&&vp.ip===vp.network,where+": each of its vlans has a VLAN ID, a name and a subnet.");
        vl.set(v.vlan,{...v,p:vp});
      }
      ownVlans.set(w.id,vl);
    }
    // vlanOf(wlcId, vlan) → {vlan, name, subnet, p} where that WLC bridges it, or null.
    const vlanOf=(wlcId,vlan)=>{
      const w=wlcs.get(wlcId);
      if (!w) return null;
      if (w.switch!==undefined) return vlanSet(w.allowed).has(vlan)&&I.vlans.get(vlan)?I.vlans.get(vlan):null;
      return ownVlans.get(wlcId).get(vlan)??null;
    };
    const peers=new Map([...wlcs.keys()].map((id)=>[id,new Set()]));
    for (const m of L("mobility")) {
      check(wlcs.has(m?.wlc)&&wlcs.has(m.peer)&&m.wlc!==m.peer,"mobility entries name two different WLCs (wlc, peer).");
      peers.get(m.wlc).add(m.peer);
    }
    for (const [a,set] of peers) for (const b of set) check(peers.get(b).has(a),"mobility peer "+wlcs.get(b).name+" is configured on "+wlcs.get(a).name+" but not the other way round: the tunnel stays down until both ends list each other.");

    for (const w of wlans.values()) {
      check(Number.isInteger(w.wlanId)&&w.wlanId>=1&&w.wlanId<=4096,"WLAN "+w.name+": wlanId is 1–4096.");
      check(![...wlans.values()].some((o)=>o!==w&&o.wlanId===w.wlanId),"WLAN ID "+w.wlanId+" is used twice.");
      check(typeof w.ssid==="string"&&w.ssid.length>=1&&w.ssid.length<=32,"WLAN "+w.name+": the SSID is 1–32 characters.");
      check(SECURITY[w.security],"WLAN "+w.name+": security is enterprise, psk or open.");
    }
    for (const a of acls.values()) {
      check(Array.isArray(a.rules)&&a.rules.length,"ACL "+a.name+" needs rules.");
      for (const r of a.rules) check(Number.isInteger(r.seq)&&["permit","deny"].includes(r.action)&&["ip","tcp","udp","icmp"].includes(r.protocol)&&
        [r.src??"any",r.dst??"any"].every((x)=>x==="any"||net.parsePrefix(x))&&(r.port===undefined||Number.isInteger(r.port)),"ACL "+a.name+": each rule has seq, action permit|deny, protocol ip|tcp|udp|icmp, src/dst any or a prefix, an optional port.");
    }
    for (const p of policies.values()) {
      const where="policy profile "+p.name;
      check(Number.isInteger(p.vlan)&&p.vlan>=1&&p.vlan<=4094,where+": vlan is 1–4094.");
      check(typeof p.central==="boolean",where+": central is true (central switching) or false (FlexConnect local switching).");
      check(p.acl===undefined||acls.has(p.acl),where+": ACL "+p.acl+" is not defined.");
      for (const a of p.anchors??[]) check(wlcs.has(a),where+": mobility anchor "+a+" is not a WLC.");
    }
    for (const t of policyTags.values()) {
      check(Array.isArray(t.map)&&t.map.length,"policy tag "+t.name+" maps at least one WLAN.");
      for (const m of t.map) {
        check(wlans.has(m.wlan),"policy tag "+t.name+" names an unknown WLAN "+m.wlan+".");
        check(policies.has(m.policy),"policy tag "+t.name+" names an unknown policy profile "+m.policy+".");
      }
    }
    for (const f of flexProfiles.values()) check(Number.isInteger(f.native)&&Array.isArray(f.vlans)&&f.vlans.every((v)=>Number.isInteger(v.vlan)&&isName(v.name)),"flex profile "+f.name+": native VLAN and vlans [{name, vlan}].");
    for (const s of siteTags.values()) {
      check(typeof s.local==="boolean","site tag "+s.name+": local is true (local site: local mode APs) or false (FlexConnect).");
      check(s.local||flexProfiles.has(s.flexProfile),"site tag "+s.name+" is not a local site (FlexConnect) and needs a flex profile.");
    }
    for (const ap of aps.values()) {
      const where="AP "+ap.name, w=wlcs.get(ap.wlc);
      check(w,where+": WLC "+ap.wlc+" is not defined.");
      takeMac(ap.mac,where); check(net.isMac(ap.radioMac),where+": radioMac is the 5 GHz radio's base MAC.");
      check(siteTags.has(ap.siteTag),where+": site tag "+ap.siteTag+" is not defined.");
      check(policyTags.has(ap.policyTag),where+": policy tag "+ap.policyTag+" is not defined.");
      check(Number.isInteger(ap.channel)&&ap.channel>=1&&ap.channel<=196,where+": channel is a 5 GHz channel number.");
      takeIp(ap.ip,where);
      if (ap.switch!==undefined) {
        const sw=I.switches.get(ap.switch);
        check(sw,where+": "+ap.switch+" is not a switch of the lab.");
        portFree(ap.switch,ap.port,where);
        const v=ap.trunk?ap.trunk.native:ap.vlan;
        if (ap.trunk) check(Number.isInteger(ap.trunk.native)&&vlanSet(ap.trunk.allowed),where+": trunk is {native, allowed}.");
        check(Number.isInteger(v)&&I.vlanSets.get(ap.switch).has(v)&&I.vlans.get(v),where+": VLAN "+v+" is not in "+sw.name+"'s VLAN database.");
        check(inSubnet(I.vlans.get(v).p,ap.ip),where+": "+ap.ip+" is not in VLAN "+v+"'s subnet "+I.vlans.get(v).subnet+".");
      }
      const site=siteTags.get(ap.siteTag);
      for (const m of policyTags.get(ap.policyTag).map) {
        const p=policies.get(m.policy), pw=where+" · WLAN "+wlans.get(m.wlan).name+" → "+p.name;
        if (!site.local&&!p.central) {
          check(flexProfiles.get(site.flexProfile).vlans.some((v)=>v.vlan===p.vlan),pw+": VLAN "+p.vlan+" is not in flex profile "+flexProfiles.get(site.flexProfile).name+" (the AP would not know it).");
          check(ap.switch!==undefined,pw+": a locally switched AP must sit on a lab switch.");
        } else {
          check(p.central,pw+": local switching needs a FlexConnect site tag (local-mode APs always switch centrally).");
          if (p.anchors?.length) for (const a of p.anchors) {
            check(peers.get(ap.wlc).has(a),pw+": anchor "+wlcs.get(a).name+" is not a mobility peer of "+w.name+".");
            check(vlanOf(a,p.vlan),pw+": anchor "+wlcs.get(a).name+" has no VLAN "+p.vlan+".");
          } else check(vlanOf(ap.wlc,p.vlan),pw+": VLAN "+p.vlan+(w.switch!==undefined?" is not in "+w.name+"'s uplink allowed list ("+w.allowed+") or not a lab VLAN.":" is not one of "+w.name+"'s VLANs."));
        }
      }
    }
    for (const c of clients.values()) {
      const where="client "+c.name, ap=aps.get(c.ap);
      check(ap,where+": AP "+c.ap+" is not defined.");
      takeMac(c.mac,where);
      check(STATES[c.state],where+": state is run, l2auth or webauth.");
      const m=policyTags.get(ap.policyTag).map.find((x)=>x.wlan===c.wlan);
      check(m,where+": "+ap.name+" does not broadcast WLAN "+c.wlan+" (not in its policy tag).");
      const p=policies.get(m.policy), site=siteTags.get(ap.siteTag);
      const v=!site.local&&!p.central?I.vlans.get(p.vlan):vlanOf(p.anchors?.[0]??ap.wlc,p.vlan);
      check(v&&inSubnet(v.p,c.ip),where+": "+c.ip+" is not in VLAN "+p.vlan+"'s subnet"+(v?" "+v.subnet:"")+".");
      takeIp(c.ip,where);
    }
    index.wireless={wlcs,aps,wlans,policies,policyTags,siteTags,flexProfiles,acls,clients,peers,vlanOf};
  }

  // BSSID: explicit per AP and WLAN (ap.bssids:{<wlanId>:mac}), else the radio's base MAC + (WLAN ID − 1), ≈.
  function bssid(ap,wlan) {
    const given=ap.bssids?.[wlan.id];
    return given?{mac:given,approx:false}:{mac:macText(net.macNumber(ap.radioMac)+wlan.wlanId-1),approx:true};
  }

  // Where a client is and what the 9800 makes of it: the AP it is on (its own, or flow.roamTo), that AP's WLC, site tag
  // (mode), the policy profile its WLAN maps to, the VLAN it is bridged on, and its mobility role.
  function resolveClient(cfg,index,clientId,flow={}) {
    const W=index.wireless, c=W?.clients.get(clientId);
    if (!c) throw new Error(clientId+" is not a Wi-Fi client in this lab.");
    const wlan=W.wlans.get(c.wlan), down=flow.unavailableSpine;
    const at=(apId)=>{
      const ap=W.aps.get(apId);
      if (!ap) throw new Error(apId+" is not an AP in this lab.");
      const m=W.policyTags.get(ap.policyTag).map.find((x)=>x.wlan===c.wlan);
      if (!m) throw new Error(ap.name+" does not broadcast "+wlan.ssid+" (its policy tag has no entry for it).");
      const site=W.siteTags.get(ap.siteTag), policy=W.policies.get(m.policy), mode=site.local?"local":"flex";
      return {ap,wlc:W.wlcs.get(ap.wlc),site,tag:W.policyTags.get(ap.policyTag),policy,mode,flex:site.local?null:W.flexProfiles.get(site.flexProfile),central:mode==="local"||policy.central};
    };
    const home=at(c.ap), roamAp=flow.roamTo&&flow.roamTo!==c.ap?flow.roamTo:null, here=roamAp?at(roamAp):home;
    let role="local", anchor=null, vlan=here.policy.vlan, roam=null, policy=here.policy;
    if (roamAp) roam=here.wlc.id===home.wlc.id?"intra":"inter";
    if (here.central&&here.policy.anchors?.length) {
      role="export-foreign";
      anchor=here.policy.anchors.map((id)=>W.wlcs.get(id)).find((w)=>w.id!==down)??null;
    } else if (roam==="inter"&&here.policy.vlan!==home.policy.vlan) {
      // L3 roam: a different VLAN ID on the new controller. The old controller stays the anchor (VLAN, IP, policy).
      role="foreign"; roam="inter-L3"; anchor=home.wlc.id===down?null:home.wlc; vlan=home.policy.vlan; policy=home.policy;
    } else if (roam==="inter") roam="inter-L2";
    return {client:c,...here,wlan,vlan,policy,localPolicy:here.policy,state:c.state,role,anchor,roam,home};
  }

  // The policy profile's IPv4 ACL on the client's traffic: first matching ACE, else the implicit deny.
  function aclDecide(acl,flow) {
    const hit=(x,ip)=>{if (!x||x==="any") return true;const p=net.parsePrefix(x);return net.inPrefix(p,net.ipNumber(ip));};
    const ace=(r)=>{const host=(x)=>!x||x==="any"?"any":/\/32$/.test(x)?"host "+ipOf(x):(()=>{const p=net.parsePrefix(x);return ipOf(x)+" "+net.ipString(2**32-p.size);})();
      return r.seq+" "+r.action+" "+r.protocol+" "+host(r.src)+" "+host(r.dst)+(r.port!==undefined?" eq "+portName(r.port):"");};
    for (const r of [...acl.rules].sort((a,b)=>a.seq-b.seq)) {
      const proto=r.protocol==="ip"||r.protocol===String(flow.protocol).toLowerCase();
      if (proto&&hit(r.src,flow.src)&&hit(r.dst,flow.dst)&&(r.port===undefined||(flow.protocol!=="ICMP"&&r.port===flow.dstPort))) return {permit:r.action==="permit",rule:r,text:ace(r)};
    }
    return {permit:false,rule:null,text:"implicit deny (end of "+acl.name+")"};
  }

  // ---- Packet x-ray layers ----
  const dot11L=(toDs,a1,a2,a3,prot,approx=[],desc=[])=>({id:"dot11",name:"802.11",group:ORIG,fields:[["type","QoS Data"],["Duration","44 µs"],["DS",toDs?"ToDS=1 FromDS=0":"ToDS=0 FromDS=1"],
    ["Addr1",a1],["Addr2",a2],["Addr3",a3],["Seq ctrl","seq 1024 · frag 0"],["QoS ctrl","TID 0 (UP 0, best effort)"],["Protected",prot?"1":"0"]],
    approx:["Duration","Seq ctrl",...approx],...(desc.length?{desc}:{})});
  const ccmpL=(who)=>({id:"ccmp",name:"CCMP",group:ORIG,enc:true,fields:[["header","8 bytes (PN, ExtIV)"],["PN","0x000000001a2b"],["KeyID","0 · ExtIV=1"],["cipher","CCMP-128 (AES)"],["key","PTK of "+who],["MIC","8 bytes"]],approx:["PN"]});
  const llcL=()=>({id:"llc",name:"LLC/SNAP",group:ORIG,fields:[["DSAP/SSAP/ctrl","AA-AA-03"],["OUI","00-00-00"],["type","0x0800 (IPv4)"]]});
  const ipL=(src,dst,ttl)=>({id:"ip",name:"IP",group:ORIG,fields:[["src",src],["dst",dst],["TTL",String(ttl)]],approx:["TTL"]});
  const l4L=(protocol,srcPort,dstPort)=>protocol==="ICMP"?{id:"l4",name:"ICMP",group:ORIG,fields:[["type","echo request"]]}:{id:"l4",name:protocol,group:ORIG,fields:[["ports",srcPort+" → "+dstPort]]};
  const ethL=(src,dst,desc=[])=>({id:"eth",name:"Ethernet",group:ORIG,fields:[["src",src],["dst",dst]],...(desc.length?{desc}:{})});
  const tagL=(vlan)=>({id:"dot1q",name:"802.1Q",group:ORIG,fields:[["VLAN",String(vlan)]]});
  const capwapL=(from,to,srcIp,dstIp,up,radio)=>{const group="CAPWAP · "+from+" → "+to;return [
    {id:"outer-ip",name:"IP",group,fields:[["src",srcIp],["dst",dstIp],["L2","rewritten at every routed hop"]],desc:["L2"]},
    {id:"outer-udp",name:"UDP",group,fields:[["ports",up?AP_PORT+" → 5247":"5247 → "+AP_PORT]],approx:["ports"]},
    {id:"capwap",name:"CAPWAP data",group,fields:[["HLEN","2 (8-byte header)"],["T","1 (native 802.11 frame)"],["F/K","F=0 K=0 (not fragmented, no keep-alive)"],["WBID","1 (IEEE 802.11)"],["radio ID",radio]]}];};
  const mobL=(from,to,srcIp,dstIp)=>{const group="Mobility tunnel · "+from+" → "+to;return [
    {id:"mob-ip",name:"IP",group,fields:[["src",srcIp],["dst",dstIp],["L2","rewritten at every routed hop"]],desc:["L2"]},
    {id:"mob-udp",name:"UDP",group,fields:[["ports","16667 → 16667"]]},
    {id:"mob-capwap",name:"CAPWAP data",group,fields:[["T","0 (802.3 frame)"],["WBID","1 (IEEE 802.11)"]]}];};
  const without=(stack,...ids)=>stack.filter((l)=>!ids.includes(l.id));
  const swap=(stack,layer)=>stack.map((l)=>l.id===layer.id?layer:l);
  const copy=(stack,read)=>stack.map(({read:_,...l})=>{const r=(read?.[l.id]??[]).filter((k)=>l.fields.some(([f])=>f===k));return {...l,fields:l.fields.map((f)=>[...f]),...(r.length?{read:r}:{})};});

  // ---- The walk ----
  function trace(cfg,index,flow) {
    const W=index.wireless, I=index.switching;
    if (!W) throw new Error("This lab has no wireless part (wlcs, aps, wlans, policy profiles, clients): load the sample or add them.");
    const {protocol="TCP",dstPort=443}=flow, srcPort=flow.srcPort??51000, down=flow.unavailableSpine;
    if (down&&!W.wlcs.has(down)&&!W.aps.has(down)) throw new Error(down+" is not a WLC or AP in this lab.");
    const party=(id)=>{
      if (id==="ext") return {ext:true,name:"Internet "+(flow.externalIp??""),ip:flow.externalIp};
      const [cid,ap]=String(id).split("@");
      if (W.clients.has(cid)) return {client:W.clients.get(cid),roamTo:ap??null};
      if (I.hosts.has(id)) return {host:I.hosts.get(id)};
      throw new Error(id+" is not a Wi-Fi client or wired host in this lab.");
    };
    const s=party(flow.source), d=party(flow.destination);
    const steps=[], legs=[];
    let stack, outcome="deliver", stopText, leg=1, tail=null, spine="dist1", context=[], arrival=null;
    const ck=(on,cmd,why,approx=false)=>({on,cmd,why,approx});
    const add=(at,id,label,title,detail,facts,check,extra={})=>{
      const {stack:next,read,...rest}=extra;
      if (next) stack=next;
      steps.push({id,label,title,at,detail,facts,check,leg,...rest,packet:copy(stack,read)});
    };
    const stop=(at,title,detail,facts,check,text,result="unreachable")=>{ add(at,"stop","Drop",title,detail,facts,check,{drop:true}); outcome=result; stopText=text; };
    const unsupported=(text)=>{ outcome="unsupported"; stopText=text; };

    // Exactly one side is a Wi-Fi client.
    let r=null, up=true, other;
    if (s.client&&!d.client) { r=resolveClient(cfg,index,s.client.id,{roamTo:s.roamTo,unavailableSpine:down}); other=d; }
    else if (d.client&&!s.client) { r=resolveClient(cfg,index,d.client.id,{roamTo:d.roamTo,unavailableSpine:down}); other=s; up=false; }
    const c=r?.client;
    if (!r) unsupported("Pick a Wi-Fi client on one side and a wired host (or, from a guest, an Internet address) on the other.");
    else if (other.ext&&r.role!=="export-foreign") unsupported(c.name+"'s WLAN is not anchored: only guest (auto-anchor) clients reach Internet addresses in this lab.");
    else if (other.host&&r.role==="export-foreign") unsupported(c.name+" is a guest: its traffic leaves the anchor in the DMZ, which reaches the Internet, not the campus hosts (the DMZ firewall is not modelled).");
    else if (!up&&(r.role!=="local"||r.roam)) unsupported("Traffic toward a roamed or anchored client is not walked; walk it from the client.");
    else if (!up&&other.ext) unsupported("Traffic from the Internet toward a guest client is not walked.");
    const A=r?.ap, C=r?.wlc, wl=r?.wlan, secured=wl&&wl.security!=="open";
    const B=r?bssid(A,wl):null, band="5 GHz ch "+(A?.channel??""), radio="1 (5 GHz)";
    const flexLocal=r&&r.mode==="flex"&&!r.policy.central;
    const dstIp=other?.ext?flow.externalIp:other?.host?.ip, srcIp=c?.ip;
    // The next L2 hop: in the same VLAN the destination, else the VLAN's gateway (HSRP virtual MAC).
    const gwOf=(v)=>I.vlans.has(v)?gatewayFor(cfg,I,v,{}):null;
    let addr3=null, addr3Desc=false;
    if (r&&outcome==="deliver"&&up) {
      if (r.role==="export-foreign") { const gv=W.vlanOf(r.policy.anchors[0],r.vlan); addr3="MAC of "+(gv?.gateway??"the guest VLAN's gateway")+" (DMZ)"; addr3Desc=true; }
      else if (other.host?.vlan===r.vlan) addr3=other.host.mac;
      else { const g=gwOf(r.vlan); if (g) addr3=g.vmac; else unsupported("VLAN "+r.vlan+" is not a VLAN of the wired lab: "+(C.site??C.name)+"'s wired network is not modelled."); }
    }
    const roles={local:"Local","export-foreign":"Export Foreign",foreign:"Foreign"};
    const mobilityText=r?(r.role==="local"?(r.roam==="intra"?"Local (intra-WLC roam: same controller, same client entry)":r.roam==="inter-L2"?"Local (inter-WLC L2 roam: the new WLC owns the client)":"Local"):roles[r.role]+(r.anchor?" · anchor "+r.anchor.name+" "+ipOf(r.anchor.wmi):" · no anchor available")):"";

    // ---- Upstream: client → wired host or Internet ----
    if (outcome==="deliver"&&up) {
      const ppName=r.localPolicy.name, apDown=down===A.id, wlcDown=down===C.id;
      const arrivalStack=[dot11L(true,B.mac+" (BSSID · RA)",c.mac+" (client · TA/SA)",addr3+" (DA: next L2 hop)",secured&&c.state!=="l2auth",B.approx?["Addr1"]:[],addr3Desc?["Addr3"]:[]),
        ...(secured&&c.state!=="l2auth"?[ccmpL(c.name)]:[]),llcL(),ipL(srcIp,dstIp,HOST_TTL),l4L(protocol,srcPort,dstPort)];
      stack=arrival=arrivalStack;
      legs.push({label:"802.11"+(flexLocal?" · "+A.name+" converts":" + CAPWAP · "+A.name+" → "+C.name)});
      const ingressCheck=flexLocal?ck(C.name,"show wireless tag site detailed "+r.site.name,"Site Tag Name "+r.site.name+": Local-site: No (the APs that carry it run FlexConnect); Flex Profile: "+r.flex.name+".",true):
        ck(C.name,"show wireless tag policy detailed "+r.tag.name,"Policy Tag Name "+r.tag.name+": WLAN Profile Name "+wl.name+" → Policy Name "+ppName+".");
      add(A.id,"ingress","802.11 RX",(apDown?"No BSS: "+A.name+" is down":"802.11 QoS Data from "+c.name+" on "+wl.ssid),
        apDown?c.name+" has no AP to send to: "+A.name+" is down, so its BSS on "+band+" is gone. The client scans for another AP broadcasting "+wl.ssid+".":
        c.name+" sends an 802.11 QoS Data frame to "+A.name+" on "+band+" (SSID "+wl.ssid+", WLAN ID "+wl.wlanId+"). ToDS=1, FromDS=0: the frame goes to the distribution system, so Addr1 is the BSSID "+B.mac+(B.approx?" (≈: the radio's base MAC + WLAN ID − 1)":"")+
          " (the receiver), Addr2 the client (transmitter and source) and Addr3 the real destination at layer 2, the next L2 hop: "+(addr3Desc?"the guest VLAN's gateway":other.host?.vlan===r.vlan?other.host.name+" in the same VLAN":"the gateway of VLAN "+r.vlan+", "+addr3+" (HSRP virtual MAC), because "+dstIp+" is in another subnet")+". "+
          (secured?(c.state==="l2auth"?"The client has not finished 802.1X yet: it has no PTK, so it cannot encrypt.":"The payload (LLC/SNAP and the IP packet) is encrypted with CCMP under the client's PTK; the 802.11 header stays in the clear."):"GUEST is an open WLAN: no encryption over the air.")+
          (r.roam?" "+c.name+" roamed from "+r.home.ap.name+" to "+A.name+".":"")+" "+A.name+"'s mode comes from its site tag "+r.site.name+" ("+(r.site.local?"local site → local mode":"not a local site → FlexConnect")+"), the WLAN → policy profile mapping from its policy tag "+r.tag.name+".",
        [["SSID",wl.ssid+" · WLAN ID "+wl.wlanId+" · "+SECURITY[wl.security]],["BSSID",B.mac+(B.approx?" ≈":"")],["Radio",band],["AP mode",(r.mode==="local"?"Local":"FlexConnect")+" (site tag "+r.site.name+")"],
          ["Policy tag",r.tag.name+": "+wl.name+" → "+ppName],...(r.roam?[["Roam",r.roam==="intra"?"intra-WLC ("+r.home.ap.name+" → "+A.name+" on "+C.name+"), Mobility Role Local":r.home.ap.name+" ("+r.home.wlc.name+") → "+A.name+" ("+C.name+"), "+(r.roam==="inter-L3"?"L3 roam: VLAN "+r.home.policy.vlan+" → "+r.localPolicy.vlan:"L2 roam: same VLAN")]]:[])],
        apDown?ck(C.name,"show ap summary",A.name+" is missing from the list (or Downloading/Discovering): it has no CAPWAP session.",true):ingressCheck,{read:{dot11:["DS","Addr1"]}});
      if (apDown) stop(A.id,A.name+" is down",A.name+" is down: its radios are off and nothing is received on "+band+".",[["Failure",A.name+" down"]],ck(C.name,"show ap summary",A.name+" is not in the joined AP list.",true),A.name+" is down: no BSS for "+c.name);
      else if (wlcDown&&!flexLocal) {
        stop(A.id,"Local mode without a controller",A.name+" is a local-mode AP and has lost CAPWAP to "+C.name+": a local-mode AP cannot forward client data without its controller (every frame goes to the WLC). It disassociates its clients, stops beaconing "+wl.ssid+" and goes back to CAPWAP discovery and join (primary/secondary controllers, DHCP option 43, DNS). Only a FlexConnect AP keeps switching locally in standalone mode.",
          [["CAPWAP",A.name+" → "+C.name+": down"],["Clients","disassociated (local mode)"]],ck(A.name,"show capwap client rcb","AdminState: ADMIN_ENABLED; no MwarName or MwarApMgrIp: the AP is in discovery, not joined.",true),A.name+" (local mode) lost "+C.name+": no data path");
      } else {
        // assoc: the client entry and its PTK on the AP.
        const pmState=STATES[c.state];
        if (c.state==="l2auth") {
          add(A.id,"assoc","Client · 802.1X","Client in L2 authentication: data dropped",
            c.name+" is associated to "+A.name+" but 802.1X has not finished: the 4-way handshake never ran, so there is no PTK and the 802.1X controlled port is closed. "+A.name+" accepts only EAPOL frames (EtherType 0x888E) from it, relayed to "+C.name+"; this IP data frame is dropped on the AP and never reaches the controller (no CAPWAP data is sent for it).",
            [["Client state","L2 Authentication (AireOS: 8021X_REQD)"],["PTK","none"],["Allowed","EAPOL only (0x888E)"]],
            ck(C.name,"show wireless client mac-address "+c.mac+" detail","Policy Manager State: L2 Authentication; Authentication Key Management: 802.1x; no IPv4 address learned yet.",true),{drop:true,read:{dot11:["Addr2"]}});
          outcome="deny"; stopText="Dropped on "+A.name+": "+c.name+" has not finished 802.1X";
        } else {
          add(A.id,"assoc","Client · decrypt",secured?"Client entry "+c.mac+": CCMP decrypted with the PTK":"Client entry "+c.mac+": open WLAN, nothing to decrypt",
            A.name+" finds "+c.name+" ("+c.mac+") in its client table (associated to "+wl.ssid+", AID assigned). "+(secured?"It checks the CCMP MIC and the packet number (replay check) and decrypts the payload with the client's pairwise key (PTK, from the 4-way handshake after "+(wl.security==="psk"?"the PSK":"802.1X")+"): Protected becomes 0. ":"The frame is not protected; ")+
              (flexLocal?"":"In local mode the AP stops here: it does not convert the frame to Ethernet and does not tag a VLAN. The 802.11 header, LLC/SNAP and the IP packet go to the WLC as they are."),
            [["Client",c.name+" · "+c.mac],["Cipher",secured?"CCMP-128 (AES), PTK":"none (open)"],["Policy Manager State",pmState],
              ...(down===C.id?[["CAPWAP","down: standalone, local switching continues for associated clients"]]:[])],
            down===C.id?ck(A.name,"show capwap client rcb","ApMode: FlexConnect; no MwarName / MwarApMgrIp: the AP is standalone, its associated clients keep their keys.",true):
              flexLocal?ck(A.name,"show capwap client rcb","ApMode: FlexConnect; MwarName: "+C.name+"; MwarApMgrIp: "+ipOf(C.wmi)+" (CAPWAP control only for this WLAN's data).",true):
              ck(C.name,"show wireless client mac-address "+c.mac+" detail","AP Name: "+A.name+"; BSSID: "+B.mac+"; Wireless LAN Id: "+wl.wlanId+"; Policy Manager State: "+pmState+"; Encryption Cipher: "+(secured?"CCMP (AES)":"None")+".",c.state!=="run"||B.approx),
            {stack:secured?swap(without(stack,"ccmp"),{...stack[0],fields:stack[0].fields.map(([k,v])=>[k,k==="Protected"?"0":v])}):stack,read:{dot11:["Addr2"]}});
          if (flexLocal) flex(); else central();
        }
      }
    }

    // FlexConnect local switching on the AP, then the AP's switch port and the Switching walk.
    function flex() {
      const eth=ethL(c.mac,addr3), tagged=A.trunk&&A.trunk.native!==r.vlan, vname=r.flex.vlans.find((v)=>v.vlan===r.vlan)?.name;
      add(A.id,"convert","802.11 → 802.3","Convert on the AP: Ethernet "+c.mac+" → "+addr3,
        "FlexConnect local switching: "+r.localPolicy.name+" has central switching disabled, so "+A.name+" is the integration point. It turns the 802.11 frame into Ethernet II: destination = Addr3 ("+addr3+"), source = Addr2 ("+c.mac+"), EtherType 0x0800 from the SNAP header; the 802.11 header and LLC/SNAP are removed. The frame never goes to "+C.name+".",
        [["DA (Addr3)",addr3],["SA (Addr2)",c.mac],["EtherType","0x0800 (from SNAP)"],["Switching","local (policy profile "+r.localPolicy.name+": central switching disabled)"]],
        ck(A.name,"show capwap client config","WLAN "+wl.wlanId+" ("+wl.ssid+") → VLAN "+r.vlan+", local switching; native VLAN "+r.flex.native+".",true),{stack:[eth,...without(stack,"dot11","llc")],read:{}});
      add(A.id,"bridge","Bridge · VLAN "+r.vlan,"Out "+A.name+"'s wired port "+(tagged?"tagged VLAN "+r.vlan:"untagged"),
        A.name+" maps "+r.localPolicy.name+"'s VLAN "+r.vlan+" through its flex profile "+r.flex.name+" (VLAN "+(vname?vname+" = ":"")+r.vlan+", native VLAN "+r.flex.native+")"+(tagged?" and sends the frame out its Ethernet port with an 802.1Q tag for VLAN "+r.vlan+".":", the native VLAN: the frame leaves untagged.")+" Its own CAPWAP traffic stays in the native VLAN "+r.flex.native+".",
        [["VLAN",r.vlan+(vname?" ("+vname+")":"")],["Flex profile",r.flex.name+" · native "+r.flex.native],["Tag",tagged?"802.1Q VLAN "+r.vlan:"none (native)"]],
        ck(C.name,"show wireless profile flex detailed "+r.flex.name,"Native vlan: "+r.flex.native+"; VLAN Name - VLAN ID mapping: "+r.flex.vlans.map((v)=>v.name+" - "+v.vlan).join(", ")+".",true),{stack:tagged?[stack[0],tagL(r.vlan),...stack.slice(1)]:stack});
      const sw=I.switches.get(A.switch), allowed=A.trunk?vlanSet(A.trunk.allowed):new Set([A.vlan]);
      leg=2; legs.push({label:"Wired campus · VLAN "+r.vlan});
      if (!allowed.has(r.vlan)) {
        add(A.switch,"trunk-in","Trunk port","VLAN "+r.vlan+" not allowed on "+A.port+": dropped",
          sw.name+" receives the frame on "+A.port+" ("+A.name+"'s port, "+(A.trunk?"an 802.1Q trunk, native VLAN "+A.trunk.native+", allowed "+vlanText(allowed):"an access port in VLAN "+A.vlan)+") "+(tagged?"tagged VLAN "+r.vlan:"untagged")+". VLAN "+r.vlan+" is not in the port's allowed list, so the switch drops it on ingress. The AP and "+C.name+" are fine: the fix is on the switch (switchport trunk allowed vlan add "+r.vlan+").",
          [["Port",A.port+(A.trunk?" (trunk, native "+A.trunk.native+")":" (access)")],["Allowed",vlanText(allowed)],["Frame","VLAN "+r.vlan]],
          ck(sw.name,"show interfaces "+A.port+" trunk",A.port+": Vlans allowed on trunk "+vlanText(allowed)+", without "+r.vlan+"."),{drop:true,hop:true,read:{dot1q:["VLAN"]}});
        outcome="unreachable"; stopText="Dropped on "+sw.name+": VLAN "+r.vlan+" is not allowed on "+A.port;
        return;
      }
      add(A.switch,"trunk-in","Trunk port","VLAN "+r.vlan+" allowed on "+A.port,
        sw.name+" receives the frame on "+A.port+", "+A.name+"'s port ("+(A.trunk?"an 802.1Q trunk, native VLAN "+A.trunk.native+", allowed "+vlanText(allowed):"an access port in VLAN "+A.vlan)+"). VLAN "+r.vlan+" is allowed, so the frame enters VLAN "+r.vlan+" and the Switching walk takes over.",
        [["Port",A.port+(A.trunk?" (trunk, native "+A.trunk.native+")":" (access)")],["Allowed",vlanText(allowed)],["Frame","VLAN "+r.vlan]],
        ck(sw.name,"show interfaces "+A.port+" trunk",A.port+": Vlans allowed on trunk "+vlanText(allowed)+"; VLAN "+r.vlan+" allowed and active."),{hop:true,read:{dot1q:["VLAN"]}});
      wired({switch:A.switch,port:A.port,vlan:r.vlan,name:A.name,mac:c.mac,ip:c.ip,as:"source",arrival:stack,...(A.trunk?{trunk:{native:A.trunk.native}}:{})});
    }

    // CAPWAP from the AP to its WLC (and on through a mobility tunnel to the anchor), then the WLC's uplink.
    function central() {
      add(A.id,"capwap-encap","CAPWAP encap","CAPWAP data to "+C.name+" (UDP 5247)",
        A.name+" (local mode) puts the whole 802.11 frame, still in 802.11 form with its LLC/SNAP header, into a CAPWAP data packet: CAPWAP header T=1 (native 802.11 frame), WBID 1 (IEEE 802.11), radio ID 1; then UDP to port 5247 (CAPWAP data; control uses 5246 and never carries client data) and IP from the AP's address "+A.ip+" to "+C.name+"'s wireless management interface "+ipOf(C.wmi)+". DTLS data encryption is off (the default).",
        [["Tunnel","CAPWAP data · UDP "+AP_PORT+" ≈ → 5247"],["Outer IP",A.ip+" → "+ipOf(C.wmi)],["CAPWAP","T=1 · WBID 1 · radio 1"]],
        ck(A.name,"show capwap client rcb","AdminState: ADMIN_ENABLED; Name: "+A.name+"; MwarName: "+C.name+"; MwarApMgrIp: "+ipOf(C.wmi)+"; ApMode: Local.",true),
        {stack:[...capwapL(A.name,C.name,A.ip,ipOf(C.wmi),true,radio),...stack]});
      tunnelTransit(A,C,true);
      add(C.id,"capwap-decap","CAPWAP decap","CAPWAP from "+A.name+": the 802.11 frame",
        C.name+" receives UDP 5247 from "+A.ip+", a joined AP ("+A.name+", local mode), and removes the outer IP, UDP and CAPWAP headers. What is left is the client's 802.11 frame, decrypted by the AP: the WLC never decrypts CCMP in local mode.",
        [["From",A.name+" · "+A.ip],["Payload","802.11 QoS Data (T=1)"]],ck(C.name,"show ap summary",A.name+" · "+(A.model??"C9130AXI")+" · "+A.ip+" · Registered.",true),
        {stack:without(stack,"outer-ip","outer-udp","capwap"),...(A.switch===undefined?{hop:true}:{})});
      const st=STATES[c.state], localFacts=[["WLAN",wl.name+" (ID "+wl.wlanId+")"],["Policy",r.tag.name+" → "+r.localPolicy.name],["Policy Manager State",r.role==="local"?st:"Run (foreign: policy on the anchor)"],["Mobility Role",mobilityText]];
      add(C.id,"client","Client DB","Client "+c.mac+": "+wl.name+", "+r.localPolicy.name+", "+(roles[r.role]??"Local"),
        C.name+" looks the source (Addr2 "+c.mac+") up in its client database: "+c.name+" on "+A.name+", WLAN "+wl.name+"; "+A.name+"'s policy tag "+r.tag.name+" maps "+wl.name+" to the policy profile "+r.localPolicy.name+". "+
          (r.role==="local"?"Policy Manager State "+st+", Mobility Role Local: this controller owns the client and bridges it itself"+(r.roam==="intra"?"; the roam from "+r.home.ap.name+" was inside "+C.name+", so the client entry (and its VLAN and IP) simply moved to "+A.name+".":r.roam==="inter-L2"?"; the client roamed from "+r.home.wlc.name+" with the same VLAN ID, an L2 roam: "+C.name+" took the client over.":"."):
          r.role==="export-foreign"?r.localPolicy.name+" names mobility anchor "+(r.anchor?r.anchor.name+" ("+ipOf(r.anchor.wmi)+")":r.localPolicy.anchors.map((id)=>W.wlcs.get(id).name).join(", "))+": "+C.name+" is the Export Foreign and does not bridge guest traffic locally; it sends everything to the anchor in a mobility tunnel.":
          c.name+" roamed from "+r.home.ap.name+" on "+r.home.wlc.name+" (VLAN "+r.home.policy.vlan+") to "+A.name+" here, where "+wl.name+" maps to VLAN "+r.localPolicy.vlan+": a different VLAN ID, so it is an L3 roam. "+C.name+" becomes the Foreign controller and "+r.home.wlc.name+" stays the Anchor: the client keeps VLAN "+r.vlan+" and its IP "+c.ip+"."),
        r.role==="local"?localFacts:[...localFacts,["Anchor",r.anchor?r.anchor.name+" · "+ipOf(r.anchor.wmi):"none reachable"]],
        ck(C.name,"show wireless client mac-address "+c.mac+" detail","Policy Profile: "+r.localPolicy.name+"; VLAN: "+r.localPolicy.vlan+"; Policy Manager State: "+(r.role==="local"?st:"Run")+"; Mobility Role: "+(roles[r.role]??"Local")+(r.anchor&&r.role!=="local"?"; Mobility Anchor IP Address: "+ipOf(r.anchor.wmi):"")+".",r.role!=="local"||c.state!=="run"),{read:{dot11:["Addr2"]}});
      if (r.role!=="local") {
        if (!r.anchor) {
          stop(C.id,"No anchor available",r.role==="export-foreign"?"The mobility anchor of "+r.localPolicy.name+" ("+r.localPolicy.anchors.map((id)=>W.wlcs.get(id).name).join(", ")+") is down: the mobility tunnel is down and "+C.name+" has no anchor available. It does not fall back to bridging guest traffic locally; the guest client is excluded until an anchor is up.":
            r.home.wlc.name+", the anchor of "+c.name+"'s L3 roam, is down: "+C.name+" cannot tunnel the client home and drops the traffic; the client must associate again and get an address in VLAN "+r.localPolicy.vlan+".",
            [["Anchor","down"],["Mobility","tunnel down"]],ck(C.name,"show wireless mobility summary","The anchor's peer entry is Down (control and data path).",true),"Dropped on "+C.name+": no anchor available");
          return;
        }
        mobility();
        return;
      }
      decide(C);
      if (outcome!=="deliver") return;
      convert(C,"convert");
      bridgeAndWire(C);
    }

    function tunnelTransit(from,to,first) {
      if (from.switch===undefined&&first) return;   // a building the lab does not model: no switch to draw
      const sw=I.switches.get(spine), ap=first?from:to, wlc=first?to:from, apV=ap.trunk?ap.trunk.native:ap.vlan;
      add(spine,"transit","Routed UDP",first?"Routes the CAPWAP packet: VLAN "+apV+" → "+C.name:"Routes the CAPWAP packet to "+A.name,
        "To the campus this is an ordinary UDP packet "+(first?from.ip+" → "+ipOf(to.wmi):ipOf(from.wmi)+" → "+to.ip)+". "+(first?ap.name+"'s port on "+I.switches.get(ap.switch).name+" ("+ap.port+") is in VLAN "+apV+"; "+sw.name+" is its gateway and routes it to "+wlc.name+"'s management subnet ("+wlc.wmi+", VLAN "+wlc.mgmtVlan+") out "+wlc.port+" toward "+wlc.name+".":
          sw.name+" routes it from "+wlc.name+"'s management subnet to VLAN "+apV+", down to "+ap.name+"'s port "+ap.port+" on "+I.switches.get(ap.switch).name+".")+" Nothing in the campus looks inside the tunnel.",
        [["Outer",first?from.ip+" → "+ipOf(to.wmi):ipOf(from.wmi)+" → "+to.ip],["UDP",first?"→ 5247":"5247 →"],["Path",first?ap.name+" → "+I.switches.get(ap.switch).name+" → "+sw.name+" → "+wlc.name:wlc.name+" → "+sw.name+" → "+I.switches.get(ap.switch).name+" → "+ap.name]],
        ck(sw.name,"show ip cef "+(first?ipOf(wlc.wmi):ap.ip),first?ipOf(wlc.wmi)+": attached, Vlan"+wlc.mgmtVlan+" ("+wlc.name+"'s management VLAN, tagged on "+wlc.port+").":ap.ip+": attached, Vlan"+apV+".",true),{read:{"outer-ip":["dst"]}});
    }

    // Policy: the policy profile's IPv4 ACL; Webauth Pending admits only DHCP and DNS.
    function decide(at,id="policy") {
      const pol=r.policy, acl=pol.acl?W.acls.get(pol.acl):null, name=at.name;
      if (c.state==="webauth") {
        const pre=protocol==="UDP"&&[53,67,68].includes(dstPort), http=protocol==="TCP"&&dstPort===80;
        if (!pre) {
          add(at.id,id,"Web auth",http?"Webauth Pending: HTTP redirected to the login page":"Webauth Pending: dropped",
            c.name+" is associated to "+wl.ssid+" but has not logged in: Policy Manager State Webauth Pending on "+name+", where web authentication runs. Until the login, only DHCP (UDP 67/68) and DNS (UDP 53) pass the pre-authentication rules. "+
              (http?"HTTP (TCP 80) is intercepted: "+name+" answers the client itself with a redirect to the login page (the virtual IP of the web-auth parameter map), so the packet never leaves toward "+dstIp+".":"Everything else, such as this "+protocol+" "+dstPort+" packet, is dropped"+(dstPort===443?" (HTTPS is intercepted only with intercept-https-enable in the parameter map; not here)":"")+"."),
            [["State","Webauth Pending (AireOS: WEBAUTH_REQD)"],["Allowed","DHCP (UDP 67/68), DNS (UDP 53)"],["HTTP (TCP 80)","redirected to the login page"],["This packet",protocol+" "+dstPort+(http?" → redirect":" → dropped")]],
            ck(name,"show wireless client mac-address "+c.mac+" detail","Policy Manager State: Webauth Pending; "+(r.role==="local"?"":"Mobility Role: Export Anchor; ")+"VLAN: "+r.vlan+".",true),{drop:true,read:{l4:["ports"]}});
          outcome="deny"; stopText=http?"Redirected on "+name+": "+c.name+" has not logged in":"Dropped on "+name+": "+c.name+" has not logged in (Webauth Pending)";
          return;
        }
      }
      if (!acl) {
        add(at.id,id,"Policy","No IPv4 ACL in "+pol.name+": permitted",
          pol.name+" has no IPv4 ACL, so "+name+" forwards the client's traffic unfiltered"+(c.state==="webauth"?" (DNS/DHCP pass before the login).":".")+(wl.security==="open"&&c.state==="run"?" "+c.name+" completed web authentication: Policy Manager State Run.":""),
          [["Policy profile",pol.name],["IPv4 ACL","none"],["State",STATES[c.state]]],
          ck(name,"show wireless profile policy detailed "+pol.name,"IPv4 ACL: Not Configured; VLAN: "+pol.vlan+"; Central Switching: ENABLED"+(r.role==="export-foreign"&&at.id===r.anchor?.id?"; Mobility Anchor: Export Anchor ENABLED (mobility anchor, no IP, on the anchor)":"")+".",true),{read:{ip:["dst"]}});
        return;
      }
      const v=aclDecide(acl,{protocol,src:srcIp,dst:dstIp,dstPort});
      add(at.id,id,"Policy · "+acl.name,(v.permit?"Permit: ":"Deny: ")+acl.name+(v.rule?" seq "+v.rule.seq:" implicit deny"),
        name+" applies "+pol.name+"'s IPv4 ACL "+acl.name+" to "+c.name+"'s traffic, first match wins: "+v.text+". "+(v.permit?"Permitted.":"The packet is dropped on the controller; it never reaches the wired network.")+(r.role==="foreign"?" The policy is applied on the anchor, "+name+", which owns the client's VLAN and policy profile (≈: 17.12 applies the anchor's policy profile).":""),
        [["ACL",acl.name+" (policy profile "+pol.name+")"],["Match",v.text],["Flow",protocol+" "+srcIp+" → "+dstIp+(protocol==="ICMP"?"":" port "+dstPort)],["Result",v.permit?"permit":"deny"]],
        ck(name,"show ip access-lists "+acl.name,"Extended IP access list "+acl.name+": "+v.text+(v.rule?" (the match counter goes up)":"")+".",r.role==="foreign"),{...(v.permit?{}:{drop:true}),read:{ip:["dst"],l4:["ports"]}});
      if (!v.permit) { outcome="deny"; stopText="Denied on "+name+": "+acl.name+(v.rule?" seq "+v.rule.seq:" implicit deny"); }
    }

    // 802.11 + LLC/SNAP → Ethernet II on a controller.
    function convert(at,id) {
      const a3=addr3;
      add(at.id,id,"802.11 → 802.3","Convert: Ethernet "+c.mac+" → "+(addr3Desc?"the guest gateway":a3),
        at.name+" is the integration point (central switching): it turns the 802.11 frame into Ethernet II. Destination MAC = Addr3 ("+(addr3Desc?"the guest VLAN's gateway, not modelled":a3)+"), source MAC = Addr2 ("+c.mac+"), EtherType 0x0800 from the SNAP header; the 802.11 header and LLC/SNAP are gone. The WLC is not the client's gateway: it bridges at layer 2.",
        [["DA (Addr3)",addr3Desc?"gateway MAC (DMZ, not modelled)":a3],["SA (Addr2)",c.mac],["EtherType","0x0800 (from SNAP)"]],
        ck(at.name,"show wireless profile policy detailed "+r.localPolicy.name,"Central Switching: ENABLED; Central DHCP: ENABLED; VLAN: "+r.localPolicy.vlan+".",true),
        {stack:[ethL(c.mac,addr3Desc?"gateway MAC (DMZ)":a3,addr3Desc?["dst"]:[]),...without(stack,"dot11","llc")],read:{}});
    }

    // Bridge onto the VLAN out the controller's uplink, then the Switching walk.
    function bridgeAndWire(at,newLeg=true) {
      if (at.switch===undefined) {
        add(at.id,"bridge","Bridge · VLAN "+r.vlan,"Bridged onto VLAN "+r.vlan,at.name+" bridges the frame onto VLAN "+r.vlan+" out "+at.uplink+". "+(at.site??"Its")+" wired network is not part of this lab.",
          [["VLAN",String(r.vlan)],["Uplink",at.uplink]],ck(at.name,"show interfaces "+at.uplink+" trunk",at.uplink+": trunking; VLAN "+r.vlan+" allowed.",true),{stack:[stack[0],tagL(r.vlan),...stack.slice(1)]});
        unsupported((at.site??at.name)+"'s wired network is not modelled");
        return;
      }
      const tagged=at.native!==r.vlan, sw=I.switches.get(at.switch);
      add(at.id,"bridge","Bridge · VLAN "+r.vlan,"Out "+at.uplink+" "+(tagged?"tagged VLAN "+r.vlan:"untagged (native)")+" to "+sw.name,
        at.name+" bridges the frame onto "+r.policy.name+"'s VLAN "+r.vlan+" ("+(I.vlans.get(r.vlan)?.name??"")+") and sends it out its uplink "+at.uplink+", an 802.1Q trunk to "+sw.name+" "+at.port+" (allowed "+at.allowed+", native "+at.native+")"+(tagged?", tagged VLAN "+r.vlan:", untagged")+". From here the frame is wired traffic in VLAN "+r.vlan+".",
        [["VLAN",r.vlan+" · "+(I.vlans.get(r.vlan)?.name??"")],["Uplink",at.uplink+" → "+sw.name+" "+at.port],["Tag",tagged?"802.1Q VLAN "+r.vlan:"none (native)"]],
        ck(at.name,"show interfaces "+at.uplink+" trunk",at.uplink+": Mode on, Encapsulation 802.1q, Status trunking, Native vlan "+at.native+"; Vlans allowed on trunk "+at.allowed+"."),
        {stack:tagged?[stack[0],tagL(r.vlan),...stack.slice(1)]:stack});
      if (newLeg) { leg=legs.length+1; legs.push({label:"Wired campus · VLAN "+r.vlan}); }
      wired({switch:at.switch,port:at.port,vlan:r.vlan,name:at.name,mac:c.mac,ip:c.ip,as:"source",arrival:stack,trunk:{native:at.native}});
    }

    // The mobility tunnel from the foreign WLC to the anchor (guest auto-anchor or an L3 roam).
    function mobility() {
      const F=C, K=r.anchor;
      convert(F,"convert");
      leg=2; legs.push({label:"Mobility tunnel · "+F.name+" → "+K.name});
      add(F.id,"mobility-encap","Mobility encap","Mobility tunnel to "+K.name+" (UDP 16667)",
        F.name+" sends the converted 802.3 frame to the anchor "+K.name+" ("+ipOf(K.wmi)+") in its mobility data tunnel: CAPWAP data with T=0 (an 802.3 payload), over UDP 16667 (mobility data; 16666 is mobility control). "+(r.role==="export-foreign"?"Guest traffic never leaves "+F.name+" locally: "+r.localPolicy.name+" names the anchor.":"The client's home VLAN "+r.vlan+" lives on "+K.name+", not here; "+F.name+" does not bridge it onto its own VLAN "+r.localPolicy.vlan+"."),
        [["Tunnel","mobility data · UDP 16667 → 16667"],["Outer IP",ipOf(F.wmi)+" → "+ipOf(K.wmi)],["Payload","802.3 (CAPWAP T=0)"],["Peer",K.name+" · group "+K.group]],
        r.role==="export-foreign"?ck(F.name,"show wireless profile policy detailed "+r.localPolicy.name,"Mobility Anchor List: IP Address "+ipOf(K.wmi)+", Priority 1.",true):
          ck(F.name,"show wireless mobility summary",K.name+" "+ipOf(K.wmi)+" · group "+K.group+" · Up (control and data).",true),
        {stack:[...mobL(F.name,K.name,ipOf(F.wmi),ipOf(K.wmi)),...stack]});
      add(spine,"transit-2","Routed UDP","Routes the mobility packet to "+K.name,
        "Another ordinary UDP packet for the campus: "+ipOf(F.wmi)+" → "+ipOf(K.wmi)+", port 16667. "+I.switches.get(spine).name+" routes it toward "+K.name+(K.site==="DMZ"?" through the DMZ firewall (not modelled; it must permit UDP 16666 and 16667 between the controllers).":K.switch!==undefined?", out "+K.port+" (VLAN "+K.mgmtVlan+").":" ("+(K.site??K.name)+")."),
        [["Outer",ipOf(F.wmi)+" → "+ipOf(K.wmi)],["UDP","16667 → 16667"]],ck(I.switches.get(spine).name,"show ip cef "+ipOf(K.wmi),K.switch!==undefined?ipOf(K.wmi)+": attached, Vlan"+K.mgmtVlan+" ("+K.name+"'s management VLAN, tagged on "+K.port+").":ipOf(K.wmi)+": via the next hop toward "+(K.site??K.name)+".",true),{hop:true,read:{"mob-ip":["dst"]}});
      add(K.id,"mobility-decap","Mobility decap","Mobility tunnel from "+F.name+": the 802.3 frame",
        K.name+" receives UDP 16667 from its mobility peer "+F.name+" ("+ipOf(F.wmi)+", group "+F.group+") and removes the outer IP, UDP and CAPWAP headers: the client's Ethernet frame.",
        [["From",F.name+" · "+ipOf(F.wmi)],["Peer","group "+F.group+" · configured both ways"]],ck(K.name,"show wireless mobility summary",F.name+" "+ipOf(F.wmi)+" · group "+F.group+" · Up (control and data).",true),
        {stack:without(stack,"mob-ip","mob-udp","mob-capwap"),hop:true});
      leg=3; legs.push({label:r.role==="export-foreign"?"Guest VLAN "+r.vlan+" · "+K.name:K.name+" · VLAN "+r.vlan+" and the wired campus"});
      add(K.id,"client-2","Client DB","Client "+c.mac+": "+(r.role==="export-foreign"?"Export Anchor":"Anchor")+", VLAN "+r.vlan,
        K.name+" holds "+c.name+" as the "+(r.role==="export-foreign"?"Export Anchor":"Anchor")+" (foreign "+F.name+"): it owns the client's VLAN "+r.vlan+", its IP "+c.ip+" and its policy profile "+r.policy.name+". "+
          (r.role==="export-foreign"?"Web authentication and the guest VLAN live here, in the DMZ.":"The L3 roam does not change the client's address: it keeps "+c.ip+" in VLAN "+r.vlan+"."),
        [["Mobility Role",r.role==="export-foreign"?"Export Anchor":"Anchor"],["Foreign",F.name+" · "+ipOf(F.wmi)],["VLAN",String(r.vlan)],["IP",c.ip+" (unchanged)"],["Policy Manager State",STATES[c.state]]],
        ck(K.name,"show wireless client mac-address "+c.mac+" detail","Mobility Role: "+(r.role==="export-foreign"?"Export Anchor":"Anchor")+"; Mobility Foreign IP Address: "+ipOf(F.wmi)+"; Policy Manager State: "+STATES[c.state]+"; VLAN: "+r.vlan+".",true),{read:{eth:["src"]}});
      decide(K);
      if (outcome!=="deliver") return;
      if (r.role==="export-foreign") {
        add(K.id,"bridge","Bridge · VLAN "+r.vlan,"Out onto guest VLAN "+r.vlan,K.name+" bridges the frame onto the guest VLAN "+r.vlan+" ("+(W.vlanOf(K.id,r.vlan)?.subnet??"")+") toward its gateway "+(W.vlanOf(K.id,r.vlan)?.gateway??"")+" in the DMZ (not modelled), which routes it to the Internet.",
          [["VLAN",r.vlan+" · "+(W.vlanOf(K.id,r.vlan)?.name??"")],["Uplink",K.uplink??"uplink"]],ck(K.name,"show interfaces "+(K.uplink??"Te0/1/0")+" trunk",(K.uplink??"Te0/1/0")+": trunking; VLAN "+r.vlan+" allowed and forwarding.",true),
          {stack:[stack[0],tagL(r.vlan),...stack.slice(1)]});
        add(K.id,"deliver","Deliver","To the Internet via the DMZ: "+dstIp,"The frame leaves "+K.name+" in VLAN "+r.vlan+" toward the DMZ firewall, which routes (and NATs) it to "+dstIp+". The firewall is outside this model.",
          [["Destination",dstIp],["Path","VLAN "+r.vlan+" → DMZ firewall (not modelled) → Internet"]],ck(K.name,"show wireless client summary",c.mac+" · "+A.name+" · "+wl.name+" · Run · Export Anchor.",true));
        return;
      }
      bridgeAndWire(K,false);
    }

    // The Switching walk after the hand-off (its ingress is wired-in, its other steps w-…; deliver and stop kept).
    function wired(attach) {
      tail=Switching.traceFrom(cfg,index,{...flow,source:other.host.id,destination:other.host.id,dialect:flow.dialect},attach);
      const rename=(id)=>id==="ingress"?"wired-in":id==="deliver"||id==="stop"?id:"w-"+id;
      tail.steps.forEach((t,i)=>{
        const {leg:_,hop,...rest}=t;
        steps.push({...rest,id:rename(t.id),leg,...(i===0?(steps.at(-1).at!==t.at?{hop:true}:{}):hop?{hop}:{})});
      });
      const win=steps.find((x)=>x.id==="wired-in");
      if (win&&steps[steps.indexOf(win)-1]?.id==="trunk-in") {
        const sw=I.switches.get(attach.switch).name;
        Object.assign(win,{label:"MAC learn",title:"MAC "+c.mac+" learned on "+attach.port+" · VLAN "+attach.vlan,
          detail:sw+" learns "+c.name+"'s MAC "+c.mac+" on "+attach.port+" in VLAN "+attach.vlan+" (behind "+attach.name+"): the frame now belongs to VLAN "+attach.vlan+" and replies to "+c.ip+" come back down this port."+(win.detail.match(/ \S+ is outside .*$/)?.[0]??""),
          facts:[["MAC table","VLAN "+attach.vlan+" · "+c.mac+" → "+attach.port],["Behind",attach.name+" (FlexConnect, local switching)"]],
          check:{on:sw,cmd:"show mac address-table address "+c.mac,why:"Vlan "+attach.vlan+" · "+c.mac+" · DYNAMIC · "+attach.port+".",approx:false}});
      }
      outcome=tail.outcome; stopText=tail.stopText; context=tail.context??[];
      stack=tail.steps.at(-1).packet;
    }

    // ---- Downstream: wired host → client (local mode, or FlexConnect) ----
    if (outcome==="deliver"&&!up) {
      const H=other.host, gwSide=flexLocal?{switch:A.switch,port:A.port,name:A.name,native:A.trunk?.native}:{switch:C.switch,port:C.port,name:C.name,native:C.native};
      if (gwSide.switch===undefined) unsupported(C.name+" is not on the lab's switches.");
      else if (down===C.id&&!flexLocal) unsupported(C.name+" is down: "+A.name+" (local mode) has no clients.");
      else if (down===A.id) unsupported(A.name+" is down.");
      else if (flexLocal&&A.trunk&&!vlanSet(A.trunk.allowed).has(r.vlan)) unsupported("VLAN "+r.vlan+" is not allowed on "+A.port+": the frame never reaches "+A.name+".");
      else {
        legs.push({label:"Wired campus · VLAN "+H.vlan+" → "+r.vlan},{label:flexLocal?"802.11 · "+A.name:"CAPWAP + 802.11 · "+C.name+" → "+A.name});
        const head=Switching.traceFrom(cfg,index,{...flow,source:H.id,destination:H.id},{switch:gwSide.switch,port:gwSide.port,vlan:r.vlan,name:c.name,via:gwSide.name,mac:c.mac,ip:c.ip,as:"destination",
          ...(gwSide.native!==undefined?{trunk:{native:gwSide.native}}:{})});
        head.steps.forEach((t)=>{const {leg:_,...rest}=t;steps.push({...rest,id:t.id==="deliver"?"uplink":t.id,leg:1});});
        stack=arrival=head.packet;
        if (head.outcome!=="deliver") { outcome=head.outcome; stopText=head.stopText; }
        else {
          stack=steps.at(-1).packet; leg=2; context=head.context??[];
          const eth=stack.find((l)=>l.id==="eth"), sa=eth.fields.find(([k])=>k==="src")[1], at=flexLocal?A:C;
          add(at.id,"bridge","Bridge · VLAN "+r.vlan,"Frame for "+c.mac+" in VLAN "+r.vlan+": "+c.name+" on "+A.name,
            at.name+" receives the frame on "+(flexLocal?"its wired port":C.uplink)+" in VLAN "+r.vlan+" and looks the destination MAC "+c.mac+" up"+(flexLocal?" in its client table: ":" in the client database: ")+c.name+", associated to "+A.name+" on "+wl.ssid+". The 802.1Q tag is removed.",
            [["Destination MAC",c.mac],["Client",c.name+" · "+A.name+" · "+wl.ssid],["VLAN",String(r.vlan)]],
            ck(C.name,"show wireless client mac-address "+c.mac+" detail","AP Name: "+A.name+"; VLAN: "+r.vlan+"; Policy Manager State: "+STATES[c.state]+".",true),{stack:without(stack,"dot1q"),hop:true,read:{eth:["dst"]}});
          add(at.id,"convert","802.3 → 802.11","Convert: 802.11 FromDS, Addr1 "+c.mac,
            at.name+" turns the Ethernet frame into an 802.11 QoS Data frame from the distribution system (ToDS=0, FromDS=1): Addr1 = the client "+c.mac+" (receiver and destination), Addr2 = the BSSID "+B.mac+" (transmitter), Addr3 = the original source MAC "+sa+"; an LLC/SNAP header carries EtherType 0x0800.",
            [["Addr1 (RA/DA)",c.mac],["Addr2 (TA, BSSID)",B.mac+(B.approx?" ≈":"")],["Addr3 (SA)",sa]],
            flexLocal?ck(A.name,"show capwap client rcb","ApMode: FlexConnect: the AP switches "+wl.name+" locally.",true):ck(C.name,"show wireless profile policy detailed "+r.localPolicy.name,"Central Switching: ENABLED; VLAN: "+r.localPolicy.vlan+".",true),
            {stack:[dot11L(false,c.mac+" (client · RA/DA)",B.mac+" (BSSID · TA)",sa+" (SA)",false,B.approx?["Addr2"]:[]),llcL(),...without(stack,"eth")]});
          if (!flexLocal) {
            add(C.id,"capwap-encap","CAPWAP encap","CAPWAP data to "+A.name+" (UDP 5247)",
              C.name+" puts the 802.11 frame in CAPWAP data (T=1, WBID 1, radio 1) from "+ipOf(C.wmi)+" UDP 5247 to "+A.name+" ("+A.ip+"), the AP the client is associated to.",
              [["Tunnel","CAPWAP data · UDP 5247 → "+AP_PORT+" ≈"],["Outer IP",ipOf(C.wmi)+" → "+A.ip]],ck(C.name,"show ap name "+A.name+" config general","AP Mode: Local; IP Address: "+A.ip+"; Primary Cisco Controller Name: "+C.name+".",true),
              {stack:[...capwapL(C.name,A.name,ipOf(C.wmi),A.ip,false,radio),...stack]});
            tunnelTransit(C,A,false);
            add(A.id,"capwap-decap","CAPWAP decap","CAPWAP from "+C.name+": the 802.11 frame",A.name+" removes the outer IP, UDP and CAPWAP headers: the 802.11 frame for "+c.name+", ready for the air.",
              [["From",C.name+" · "+ipOf(C.wmi)]],ck(A.name,"show capwap client rcb","MwarName: "+C.name+"; MwarApMgrIp: "+ipOf(C.wmi)+"; ApMode: Local.",true),{stack:without(stack,"outer-ip","outer-udp","capwap")});
          }
          add(A.id,"assoc","Client · encrypt",secured?"Encrypt with "+c.name+"'s PTK (CCMP)":"Open WLAN: sent in the clear",
            secured?A.name+" encrypts the payload with "+c.name+"'s pairwise key (CCMP, PTK) and sets Protected=1: only the client can read it.":"GUEST is open: nothing to encrypt.",
            [["Cipher",secured?"CCMP-128 (AES), PTK":"none"]],ck(C.name,"show wireless client mac-address "+c.mac+" detail","Encryption Cipher: "+(secured?"CCMP (AES)":"None")+"; Policy Manager State: "+STATES[c.state]+".",true),
            {stack:secured?(()=>{const [d,...rest]=stack;return [{...d,fields:d.fields.map(([k,v])=>[k,k==="Protected"?"1":v])},ccmpL(c.name),...rest];})():stack});
          add(A.id,"deliver","Deliver","Over the air to "+c.name,A.name+" transmits the frame on "+band+" ("+wl.ssid+"); "+c.name+" acknowledges it, decrypts it and hands the IP packet up.",
            [["Radio",band],["Client",c.name+" · "+c.ip]],ck(C.name,"show wireless client summary",c.mac+" · "+A.name+" · WLAN "+wl.wlanId+" · Run · 11ax(5).",true));
        }
      }
    }

    // ---- Scene ----
    const nodes={}, links=[];
    const accIds=cfg.switches.filter((x)=>x.role==="access").map((x)=>x.id), distIds=cfg.switches.filter((x)=>x.role==="distribution").map((x)=>x.id);
    const plan=Core.layout.fabric(accIds,distIds,accIds);
    for (const sw of cfg.switches) nodes[sw.id]={type:"Switch",label:sw.name,xyz:plan.xyz[sw.id],pipeline:true,standby:sw.role==="access"?["Access port","STP","MAC lookup","Trunk"]:["HSRP","Route","ARP","MAC lookup"]};
    const src=(tail??null)?.nodes;
    if (src) for (const id of Object.keys(nodes)) if (src[id]?.tag) nodes[id].tag=src[id].tag;
    const trunkLinks=(tail?.links??cfg.trunks.map((t)=>[t.a,t.b])).filter(([a,b])=>a!=="web"&&b!=="web"&&a!=="app"&&b!=="app");
    links.push(...trunkLinks);
    const usedAt=new Set(steps.map((x)=>x.at));
    const wlist=[...W?.wlcs.values()??[]], alist=[...W?.aps.values()??[]];
    const distX=(id)=>plan.xyz[id]?.[0]??0;
    const right=Math.max(...cfg.switches.map((x)=>plan.xyz[x.id][0]))+2.6;
    for (const w of wlist) {
      const xyz=w.switch!==undefined?[distX(w.switch)+(distX(w.switch)<=0?-5.4:5.4),3.1,-1.6]:w.site==="DMZ"?[right+2.6,3.1,-6.4]:[right+.4,1.9,-1.4];
      const live=usedAt.has(w.id)||w.id===C?.id||w.id===down;
      nodes[w.id]={type:"WLC",label:w.name,xyz,...(live?{pipeline:true,standby:["CAPWAP","Client","Policy","Convert","Bridge"],tag:w.site?w.site:"9800"}:{compact:true})};
      if (w.switch!==undefined) links.push([w.id,w.switch]);
    }
    const perSwitch=new Map();
    for (const ap of alist) {
      const k=perSwitch.get(ap.switch??"_")??0; perSwitch.set(ap.switch??"_",k+1);
      const base=ap.switch!==undefined?plan.xyz[ap.switch]:[right+.4,.6,.1];
      const xyz=[base[0]+(ap.switch!==undefined?-3.2+k*2.2:0),.3,2.6];
      const mode=W.siteTags.get(ap.siteTag).local?"local":"flex", live=usedAt.has(ap.id)||ap.id===A?.id||ap.id===down;
      nodes[ap.id]={type:"AP",label:ap.name,xyz,tag:mode,...(live?{pipeline:true,size:"slim",standby:["802.11","Client","CAPWAP"]}:{compact:true})};
      if (ap.switch!==undefined) links.push([ap.id,ap.switch]);
      links.push([ap.id,ap.wlc,{kind:"tunnel",label:mode==="flex"?"CAPWAP 5246 (control only)":"CAPWAP 5246/5247"}]);
    }
    const seen=new Set();
    for (const [a,set] of W?.peers??[]) for (const b of set) { const k=[a,b].sort().join(); if (!seen.has(k)) { seen.add(k); links.push([a,b,{kind:"tunnel",label:"Mobility 16666/16667"}]); } }
    const endpoint=(p)=>{
      if (p.client) { const rr=r&&p.client.id===c.id?r:resolveClient(cfg,index,p.client.id,{roamTo:p.roamTo}); const ax=nodes[rr.ap.id].xyz;
        return {node:{type:"Endpoint",label:p.client.name,port:rr.wlan.ssid+" · 5 GHz ch "+rr.ap.channel,xyz:[ax[0],0,5.2]},link:rr.ap.id,radio:true}; }
      if (p.host) { const hx=plan.xyz[p.host.switch]; return {node:{type:"Endpoint",label:p.host.name,port:p.host.port+" · VLAN "+p.host.vlan,xyz:[hx[0]+(hx[0]<0?1.2:0),0,3.6]},link:p.host.switch}; }
      const anchor=wlist.find((w)=>w.site==="DMZ")??wlist[0];
      return {node:{type:"Endpoint",label:p.name,shape:"cloud",xyz:[nodes[anchor.id].xyz[0]+1.2,1.4,nodes[anchor.id].xyz[2]+3.4]},link:anchor.id};
    };
    const [ew,ea]=[endpoint(s),endpoint(d)];
    nodes.web=ew.node; nodes.app=ea.node;
    links.unshift(["web",ew.link,...(ew.radio?[{kind:"radio",label:ew.node.port}]:[])],["app",ea.link,...(ea.radio?[{kind:"radio",label:ea.node.port}]:[])]);
    if (!steps.length) {
      const at=ew.link;
      stack=arrival=[{id:"ip",name:"IP",group:ORIG,fields:[["src",srcIp??s.host?.ip??"—"],["dst",dstIp??d.host?.ip??d.ip??"—"]]}];
      if (nodes[at].compact) { delete nodes[at].compact; Object.assign(nodes[at],{pipeline:true}); }
      add(at,"stop","Not walked","Not walked: "+stopText,stopText+".",[["Source",s.name??s.client?.name??s.host?.name],["Destination",d.name??d.client?.name??d.host?.name]],ck(nodes[at].label,"show running-config","—",true),{drop:true});
    } else if (outcome==="unsupported"&&steps.at(-1).id!=="stop") {
      const last=steps.at(-1);
      add(last.at,"stop","Not walked","Not walked: "+stopText,stopText+".",[["Reason",stopText]],ck(nodes[last.at].label,last.check.cmd,last.check.why,true),{});
    }
    for (const st of steps) if (nodes[st.at]?.compact) { delete nodes[st.at].compact; nodes[st.at].pipeline=true; }
    const run={nodes,links,steps,outcome,spine,source:s.client?.name??s.host?.name??s.name,destination:d.client?.name??d.host?.name??d.name,protocol,dstPort,srcPort,
      host:nodes.app.label,legs,...(stopText&&outcome!=="deliver"?{stopText}:{}),...(down&&nodes[down]?{unavailableSpine:down}:{}),
      context:[...(r?[["Client",c.name+" · "+c.ip+" · "+c.mac],["WLAN",wl.ssid+" (ID "+wl.wlanId+") → "+r.localPolicy.name+" · VLAN "+r.localPolicy.vlan],
        ["AP",A.name+" · "+(r.mode==="local"?"local mode":"FlexConnect")+" (site tag "+r.site.name+")"],["Switching",r.central?"central: "+C.name+" converts"+(r.role!=="local"?", "+(r.anchor?r.anchor.name:"the anchor")+" bridges (mobility tunnel)":" and bridges"):"local: "+A.name+" converts and bridges"],
        ["Mobility role",mobilityText]]:[]),["Failure",down?(W.wlcs.get(down)??W.aps.get(down)).name+" down":"None"],...context.filter(([k])=>k!=="Failure")]};
    run.packet=copy(arrival??steps[0].packet);
    return run;
  }

  // ---- Sample: WLC-1 on Dist-1, WLC-2 in Building B, the anchor in the DMZ; four APs ----
  const sample={
    wlcs:[
      {id:"wlc1",name:"WLC-1",model:"C9800-40",wmi:"10.1.99.10/24",mgmtVlan:99,mac:"00a2.ee99.0010",group:"CAMPUS",switch:"dist1",port:"Te1/0/10",uplink:"Te0/1/0",allowed:"10,20,99",native:999},
      {id:"wlc2",name:"WLC-2",model:"C9800-40",site:"Building B",wmi:"10.2.99.10/24",mgmtVlan:99,mac:"00a2.ee99.0020",group:"CAMPUS",uplink:"Te0/1/0",vlans:[{vlan:110,name:"USERS-B",subnet:"10.2.10.0/24"}]},
      {id:"anchor",name:"Anchor-WLC",model:"C9800-L",site:"DMZ",wmi:"172.16.50.10/24",mgmtVlan:51,mac:"00a2.ee99.0050",group:"DMZ",uplink:"Te0/1/0",vlans:[{vlan:50,name:"GUEST",subnet:"192.168.50.0/24",gateway:"192.168.50.1"}]}],
    mobility:[{wlc:"wlc1",peer:"wlc2"},{wlc:"wlc2",peer:"wlc1"},{wlc:"wlc1",peer:"anchor"},{wlc:"anchor",peer:"wlc1"}],
    aps:[
      {id:"ap1",name:"AP-1",model:"C9130AXI",wlc:"wlc1",switch:"acc1",port:"Gi1/0/11",vlan:30,ip:"10.1.30.21",mac:"6c71.0d30.0021",radioMac:"6c71.0d31.a020",channel:36,siteTag:"st-hq",policyTag:"pt-hq"},
      {id:"ap2",name:"AP-2",model:"C9130AXI",wlc:"wlc1",switch:"acc1",port:"Gi1/0/12",vlan:30,ip:"10.1.30.22",mac:"6c71.0d30.0022",radioMac:"6c71.0d31.a040",channel:52,siteTag:"st-hq",policyTag:"pt-hq"},
      {id:"ap3",name:"AP-3",model:"C9120AXI",wlc:"wlc1",switch:"acc1",port:"Gi1/0/22",trunk:{native:30,allowed:"10,30"},ip:"10.1.30.23",mac:"6c71.0d30.0023",radioMac:"6c71.0d31.a060",channel:100,siteTag:"st-flex",policyTag:"pt-flex"},
      {id:"ap4",name:"AP-4",model:"C9130AXI",wlc:"wlc2",ip:"10.2.30.21",mac:"6c71.0d30.0024",radioMac:"6c71.0d31.a080",channel:149,siteTag:"st-b",policyTag:"pt-b"}],
    wlans:[
      {id:"corp",name:"CORP",ssid:"CORP",wlanId:1,security:"enterprise"},
      {id:"guest",name:"GUEST",ssid:"GUEST",wlanId:2,security:"open",webauth:true},
      {id:"flex-corp",name:"FLEX-CORP",ssid:"FLEX-CORP",wlanId:3,security:"enterprise"},
      {id:"flex-scan",name:"FLEX-SCAN",ssid:"FLEX-SCAN",wlanId:4,security:"psk"}],
    policyProfiles:[
      {id:"pp-corp",name:"PP-CORP",vlan:10,central:true,acl:"acl-corp"},
      {id:"pp-guest",name:"PP-GUEST",vlan:50,central:true,anchors:["anchor"]},
      {id:"pp-flex",name:"PP-FLEX",vlan:10,central:false},
      {id:"pp-scan",name:"PP-SCAN",vlan:20,central:false},
      {id:"pp-corp-b",name:"PP-CORP-B",vlan:110,central:true}],
    policyTags:[
      {id:"pt-hq",name:"PT-HQ",map:[{wlan:"corp",policy:"pp-corp"},{wlan:"guest",policy:"pp-guest"}]},
      {id:"pt-flex",name:"PT-FLEX",map:[{wlan:"flex-corp",policy:"pp-flex"},{wlan:"flex-scan",policy:"pp-scan"}]},
      {id:"pt-b",name:"PT-B",map:[{wlan:"corp",policy:"pp-corp-b"}]}],
    siteTags:[{id:"st-hq",name:"ST-HQ",local:true},{id:"st-flex",name:"ST-FLEX",local:false,flexProfile:"flex-acc1"},{id:"st-b",name:"ST-B",local:true}],
    flexProfiles:[{id:"flex-acc1",name:"FLEX-ACC1",native:30,vlans:[{name:"USERS",vlan:10},{name:"VOICE-PRINT",vlan:20}]}],
    acls:[{id:"acl-corp",name:"ACL-CORP",rules:[{seq:10,action:"deny",protocol:"tcp",dst:"10.1.20.50/32",port:23},{seq:20,action:"permit",protocol:"ip"}]}],
    clients:[
      {id:"laptop1",name:"Laptop-1",mac:"8c85.9001.0001",ip:"10.1.10.101",ap:"ap1",wlan:"corp",state:"run"},
      {id:"laptop3",name:"Laptop-3",mac:"8c85.9001.0003",ip:"10.1.10.103",ap:"ap1",wlan:"corp",state:"l2auth"},
      {id:"guest1",name:"Guest-1",mac:"8c85.9001.0011",ip:"192.168.50.101",ap:"ap1",wlan:"guest",state:"run"},
      {id:"guest2",name:"Guest-2",mac:"8c85.9001.0012",ip:"192.168.50.102",ap:"ap2",wlan:"guest",state:"webauth"},
      {id:"phone1",name:"Phone-1",mac:"8c85.9001.0021",ip:"10.1.10.120",ap:"ap3",wlan:"flex-corp",state:"run"},
      {id:"scanner1",name:"Scanner-1",mac:"8c85.9001.0031",ip:"10.1.20.130",ap:"ap3",wlan:"flex-scan",state:"run"}],
  };

  // ---- Use cases ----
  const lp={source:"laptop1",destination:"prn1"}, inet={destination:"ext",externalIp:"198.51.100.20"};
  const packs=[
    {id:"local",group:"Local mode",title:"Local mode: the WLC converts and bridges",
      summary:"Laptop-1 on AP-1 (local mode, site tag ST-HQ) sends to Printer-1. AP-1 decrypts the CCMP frame but does not convert it: the 802.11 frame goes in CAPWAP data (UDP 5247) to WLC-1, which converts it to Ethernet (DA = Addr3, the HSRP virtual MAC) and bridges it onto VLAN 10 out its uplink to Dist-1; the HSRP active routes it to VLAN 20. ACL-CORP in PP-CORP denies Telnet to the printer.",
      presets:[{id:"laptop-printer",label:"Laptop-1 → Printer-1",flow:lp},{id:"laptop-telnet",label:"Laptop-1 → Printer-1, Telnet (ACL-CORP)",flow:{...lp,dstPort:23}},
        {id:"printer-laptop",label:"Printer-1 → Laptop-1 (downstream)",flow:{source:"prn1",destination:"laptop1"}}],
      verify:["show wireless client mac-address {clients.laptop1.mac} detail  (AP Name AP-1, Policy Profile {policyProfiles.pp-corp.name}, VLAN {policyProfiles.pp-corp.vlan}, Policy Manager State Run, Mobility Role Local)",
        "show wireless tag policy detailed {policyTags.pt-hq.name}  ({wlans.corp.name} → {policyProfiles.pp-corp.name})","show ip access-lists {acls.acl-corp.name}","show ap summary  ({aps.ap1.name} {aps.ap1.ip} Registered)"]},
    {id:"roam",group:"Local mode",title:"Roaming: intra-controller and inter-controller L3",
      summary:"An intra-WLC roam (AP-1 → AP-2, both on WLC-1) moves the client entry: same VLAN, Mobility Role Local. Roaming to AP-4 on WLC-2, where CORP maps to VLAN 110, is an L3 roam: WLC-2 becomes Foreign and tunnels the client's traffic (UDP 16667) to WLC-1, the Anchor, which keeps it in VLAN 10 with its IP.",
      presets:[{id:"roam-intra",label:"Laptop-1 roamed to AP-2 → Printer-1",flow:{source:"laptop1@ap2",destination:"prn1"}},{id:"roam-l3",label:"Laptop-1 roamed to AP-4 (WLC-2) → Printer-1",flow:{source:"laptop1@ap4",destination:"prn1"}}],
      verify:["show wireless client mac-address {clients.laptop1.mac} detail  (on {wlcs.wlc2.name}: Mobility Role Foreign; on {wlcs.wlc1.name}: Anchor)","show wireless mobility summary  ({wlcs.wlc2.name} {wlcs.wlc2.wmi} group {wlcs.wlc2.group} Up)"]},
    {id:"flex",group:"FlexConnect",title:"FlexConnect local switching on the AP",
      summary:"AP-3's site tag ST-FLEX is not a local site, so AP-3 runs FlexConnect. Its WLANs' policy profiles switch locally: the AP converts the frame and tags the flex profile's VLAN on its own trunk to Acc-1 Gi1/0/22. FLEX-SCAN maps to VLAN 20, which that switch port does not allow: Acc-1 drops it.",
      presets:[{id:"phone-pc",label:"Phone-1 (AP-3) → PC-1",flow:{source:"phone1",destination:"pc1"}},{id:"scanner-printer",label:"Scanner-1 (AP-3) → Printer-1 (VLAN 20 not allowed)",flow:{source:"scanner1",destination:"prn1"}}],
      verify:["show wireless tag site detailed {siteTags.st-flex.name}  (Local-site: No, Flex Profile {flexProfiles.flex-acc1.name})","show wireless profile flex detailed {flexProfiles.flex-acc1.name}  (native {flexProfiles.flex-acc1.native})",
        "show interfaces {aps.ap3.port} trunk  ({switches.acc1.name}: allowed {aps.ap3.trunk.allowed})"]},
    {id:"wlc-down",group:"FlexConnect",title:"WLC down: local mode against FlexConnect standalone",
      summary:"With WLC-1 down, local-mode AP-1 loses CAPWAP and drops its clients: no data path. FlexConnect AP-3 goes standalone and keeps switching locally for its associated clients.",
      presets:[{id:"local-down",label:"Laptop-1 → Printer-1, WLC-1 down",flow:{...lp,unavailableSpine:"wlc1"}},{id:"flex-down",label:"Phone-1 → PC-1, WLC-1 down",flow:{source:"phone1",destination:"pc1",unavailableSpine:"wlc1"}}],
      verify:["show capwap client rcb  (on {aps.ap3.name}: no controller, standalone)","show ap summary  ({wlcs.wlc1.name}, after it returns: the APs join again)"]},
    {id:"guest",group:"Mobility",title:"Guest auto-anchor and web authentication",
      summary:"PP-GUEST names Anchor-WLC in the DMZ as mobility anchor. WLC-1 (Export Foreign) converts the guest frame and sends it in the mobility tunnel (CAPWAP T=0 over UDP 16667) to the anchor (Export Anchor), which runs web authentication and bridges onto guest VLAN 50. Guest-2 has not logged in: Webauth Pending, HTTP is redirected.",
      presets:[{id:"guest-anchor",label:"Guest-1 → 198.51.100.20",flow:{source:"guest1",...inet}},{id:"guest-webauth",label:"Guest-2 → 198.51.100.20, HTTP (Webauth Pending)",flow:{source:"guest2",...inet,dstPort:80}}],
      verify:["show wireless profile policy detailed {policyProfiles.pp-guest.name}  (Mobility Anchor {wlcs.anchor.wmi})","show wireless mobility summary  ({wlcs.anchor.name} group {wlcs.anchor.group} Up)",
        "show wireless client mac-address {clients.guest2.mac} detail  (on {wlcs.anchor.name}: Export Anchor, Webauth Pending)"]},
    {id:"l2auth",group:"Client state",title:"A client still in 802.1X",
      summary:"Laptop-3 is associated but 802.1X has not finished: no PTK, only EAPOL passes. Its IP frame is dropped on AP-1 and never reaches WLC-1.",
      presets:[{id:"laptop3-printer",label:"Laptop-3 → Printer-1 (L2 authentication)",flow:{source:"laptop3",destination:"prn1"}}],
      verify:["show wireless client mac-address {clients.laptop3.mac} detail  (Policy Manager State: L2 Authentication)"]},
  ];
  const find=(cfg,type,id)=>cfg[type]?.find((item)=>item.id===id);
  const resolveFlow=(preset)=>({protocol:"TCP",dstPort:443,traffic:"unicast",...preset.flow});
  const available=(preset,cfg)=>{
    const {source,destination,unavailableSpine:u}=preset.flow, ok=(id)=>{if (id==="ext") return true;const [c,ap]=id.split("@");return Boolean(find(cfg,"clients",c)&&(!ap||find(cfg,"aps",ap))||!ap&&find(cfg,"hosts",id));};
    return source!==destination&&ok(source)&&ok(destination)&&(!u||Boolean(find(cfg,"wlcs",u)||find(cfg,"aps",u)));
  };
  function entitiesFor(pack,cfg) {
    const out=new Map(), put=(type,id)=>{if (id&&find(cfg,type,id)) out.set(type+"|"+id,{type,id});};
    for (const p of pack.presets.filter((x)=>available(x,cfg))) for (const id of [p.flow.source,p.flow.destination]) {
      const [cid,apId]=id.split("@"), c=find(cfg,"clients",cid);
      if (!c) { put("hosts",id); continue; }
      put("clients",c.id); put("wlans",c.wlan);
      for (const a of [c.ap,apId]) { const ap=find(cfg,"aps",a); if (!ap) continue; put("aps",ap.id); put("wlcs",ap.wlc); put("siteTags",ap.siteTag); put("policyTags",ap.policyTag);
        const m=find(cfg,"policyTags",ap.policyTag)?.map.find((x)=>x.wlan===c.wlan), pp=find(cfg,"policyProfiles",m?.policy); put("policyProfiles",pp?.id); put("acls",pp?.acl);
        for (const an of pp?.anchors??[]) put("wlcs",an);
        put("flexProfiles",find(cfg,"siteTags",ap.siteTag)?.flexProfile); }
    }
    return [...out.values()];
  }
  const schema={
    clients:[{key:"ip",label:"IP address",type:"text"},{key:"mac",label:"MAC",type:"text"}],
    aps:[{key:"port",label:"Switch port",type:"text",optional:true},{key:"ip",label:"AP IP",type:"text"},{key:"channel",label:"5 GHz channel",type:"int"}],
    wlcs:[{key:"wmi",label:"Wireless management IP/len",type:"text"},{key:"port",label:"Switch port (uplink)",type:"text",optional:true}],
    wlans:[{key:"ssid",label:"SSID",type:"text"},{key:"wlanId",label:"WLAN ID",type:"int"}],
    policyProfiles:[{key:"name",label:"Policy profile name",type:"text"},{key:"vlan",label:"VLAN",type:"int"},{key:"acl",label:"IPv4 ACL",type:"ref",of:"acls",optional:true}],
    // A site tag decides the AP mode: a local site → local mode, otherwise FlexConnect with its flex profile.
    siteTags:[{key:"name",label:"Site tag name",type:"text"},{key:"local",label:"Local site (local-mode APs; off = FlexConnect)",type:"bool"},
      {key:"flexProfile",label:"Flex profile (FlexConnect)",type:"ref",of:"flexProfiles",optional:true}],
    // The WLAN → policy profile mapping is a list (map) and is edited in the configuration editor.
    policyTags:[{key:"name",label:"Policy tag name",type:"text"}],
    acls:[{key:"name",label:"ACL name",type:"text"}],
    flexProfiles:[{key:"native",label:"Native VLAN",type:"int"}],
    hosts:[{key:"ip",label:"IP address",type:"text"},{key:"port",label:"Access port",type:"text"}]};
  const typeLabels={clients:"Wi-Fi client",aps:"AP",wlcs:"WLC",wlans:"WLAN",policyProfiles:"Policy profile",policyTags:"Policy tag",siteTags:"Site tag",flexProfiles:"Flex profile",acls:"ACL",hosts:"Host"};

  function endpoints(cfg,index) {
    const W=index.wireless, out=[];
    if (W) for (const c of W.clients.values()) {
      const ap=W.aps.get(c.ap), wl=W.wlans.get(c.wlan);
      out.push([c.id,c.name+" (Wi-Fi "+wl.ssid+" · "+ap.name+")"]);
      for (const other of W.aps.values()) if (other.id!==ap.id&&W.policyTags.get(other.policyTag).map.some((m)=>m.wlan===c.wlan)) out.push([c.id+"@"+other.id,c.name+" roamed to "+other.name]);
    }
    return [...out,...cfg.hosts.map(({id,name,vlan})=>[id,name+" (wired, VLAN "+vlan+")"]),["ext","Internet address"]];
  }
  function summary(cfg,index) {
    const W=index.wireless;
    if (!W) return {title:"No wireless part in this lab",cards:[]};
    return {title:W.wlcs.size+" WLCs · "+W.aps.size+" APs · "+W.wlans.size+" WLANs",
      cards:[...W.wlans.values()].map((wl)=>{
        const uses=[...W.aps.values()].map((ap)=>({ap,m:W.policyTags.get(ap.policyTag).map.find((x)=>x.wlan===wl.id)})).filter((x)=>x.m);
        const pp=[...new Set(uses.map(({m})=>m.policy))].map((id)=>W.policies.get(id));
        return {title:"WLAN "+wl.wlanId+" · "+wl.ssid,info:SECURITY[wl.security]+" · "+pp.map((p)=>p.name+" VLAN "+p.vlan+(p.anchors?.length?" (anchor "+p.anchors.map((a)=>W.wlcs.get(a).name).join(", ")+")":p.central?" (central)":" (local switching)")).join("; ")+" · on "+uses.map(({ap})=>ap.name).join(", ")};
      })};
  }

  const flavor={id:"wireless",label:"Wireless (9800 · CAPWAP)",title:"Campus wireless: Catalyst 9800, CAPWAP and FlexConnect",
    tagline:"Follow a Wi-Fi client's frame: decrypted on the AP, tunnelled in CAPWAP to a Catalyst 9800 that converts it to Ethernet (local mode), or converted and switched on the AP itself (FlexConnect); then guest anchoring, roaming and the client states that drop it.",
    sample,validate,trace,packs,schema,typeLabels,available,resolveFlow,entitiesFor,endpoints,summary,
    focusTargets:(cfg)=>[...cfg.switches.map(({id,name})=>[id,name]),...(cfg.wlcs??[]).map(({id,name})=>[id,name]),...(cfg.aps??[]).map(({id,name})=>[id,name])],
    failable:{label:"Unavailable WLC or AP",choices:(cfg)=>[...(cfg.wlcs??[]).map(({id,name})=>[id,name]),...(cfg.aps??[]).map(({id,name})=>[id,name])]},
    options:[],flowFacts:(run)=>run.context??[],
    notes:["Wireless models Cisco Catalyst 9800 controllers (IOS XE 17.12) with Wave 2 / Catalyst 9100 APs, on top of the Switching lab: APs hang off Acc-1, WLC-1 is trunked to Dist-1, corporate clients share VLAN 10 USERS with the wired PCs, and everything after the WLC (or a FlexConnect AP) is the Switching walk. "+
      "The 9800 configuration model is used as configured: a policy tag maps each WLAN profile to a policy profile (VLAN, central or local switching, IPv4 ACL, mobility anchors); a site tag decides the AP mode (a local site → local mode, otherwise FlexConnect with its flex profile).",
      "Local mode: the AP decrypts the client's frame (CCMP with the PTK) but does not convert or tag it; it tunnels the 802.11 frame with its LLC/SNAP header in CAPWAP data (UDP 5247, T=1) to the WLC, which converts it to Ethernet II (DA = Addr3, SA = Addr2, EtherType from SNAP) and bridges it onto the policy profile's VLAN. CAPWAP control (UDP 5246) never carries client data; DTLS data encryption is off. "+
      "Addr3 of an upstream frame is the next L2 hop: the destination in the same VLAN, else the gateway's MAC (the HSRP virtual MAC). Downstream frames are FromDS: Addr1 the client, Addr2 the BSSID, Addr3 the source. BSSIDs not given per AP and WLAN (ap.bssids) are the 5 GHz radio's base MAC + WLAN ID − 1 (≈).",
      "FlexConnect local switching: the AP converts the frame and tags the policy profile's VLAN (which must be in the flex profile) on its own port; the access switch must allow that VLAN. With the controller down, a FlexConnect AP is standalone and keeps switching for associated clients; a local-mode AP drops its clients. "+
      "Mobility: control UDP 16666, data UDP 16667 (CAPWAP with T=0, an 802.3 payload), peers configured both ways. Guest auto-anchor: the foreign (Export Foreign) converts and tunnels everything to the anchor (Export Anchor), where web authentication and the guest VLAN live. An inter-controller roam to a different VLAN ID is an L3 roam: the new controller is Foreign, the old one stays Anchor, and the client keeps its VLAN, IP and policy (the anchor applies the policy profile's ACL; ≈ where 17.12 differs).",
      "Client states as 17.12 prints them in Policy Manager State: Run, L2 Authentication (no PTK: only EAPOL passes the AP), Webauth Pending (DHCP and DNS pass, HTTP is redirected to the login page, the rest is dropped); AireOS called them RUN, 8021X_REQD and WEBAUTH_REQD. Commands follow IOS XE 17.12 on the 9800 and AP-COS on the APs; output marked ≈ is quoted from memory and differs between releases.",
      "Not modelled: SD-Access fabric wireless (the AP's VXLAN to the fabric edge needs L2 VNIs, a later SD-Access follow-up), mesh and workgroup bridges (4-address frames), FlexConnect central switching per WLAN, Flex ACLs, OfficeExtend, FlexConnect groups and fast-roaming caches, CAPWAP discovery/join, DTLS, the 802.1X/EAPOL and RADIUS exchanges, DHCP, ARP proxy, multicast and mDNS, QoS (UP → DSCP), 802.11r/k/v, band steering and RF, N+1 and SSO HA, the DMZ firewall, and the wired networks of Building B and the DMZ."],
    links:[["RFC 5415: CAPWAP protocol specification","https://www.rfc-editor.org/rfc/rfc5415"],["RFC 5416: CAPWAP binding for IEEE 802.11","https://www.rfc-editor.org/rfc/rfc5416"]],
    editorIntro:"Wireless keys (on top of the Switching lab): wlcs (wireless management IP, mobility group; on a lab switch: switch, port, uplink, allowed, native; elsewhere: vlans), mobility (one entry per configured peer, both ways), aps (WLC, switch and port with vlan or trunk {native, allowed}, IP, MAC, radioMac, channel, site tag, policy tag), wlans (SSID, WLAN ID, security enterprise|psk|open), policyProfiles (VLAN, central, acl, anchors), policyTags (WLAN → policy profile), siteTags (local, flexProfile), flexProfiles (native, vlans), acls (rules: seq, action, protocol, src, dst, port) and clients (AP, WLAN, IP, MAC, state run|l2auth|webauth).",
    mapperIntro:"Map the sample to your WLAN: client and AP addresses, the AP's switch port, the controller's management address and uplink, SSIDs and the policy profiles' VLANs. IDs stay; the walks follow your values.",
    aoscx:{label:"Wireless (9800 · CAPWAP)",
      unavailable:"HPE Aruba wireless is a different architecture (Aruba APs with Instant, mobility gateways or AOS 10 tunnels, not CAPWAP to a Catalyst 9800) and is not modelled: the Wireless flavor walks Cisco Catalyst 9800 only. Switch the vendor to Cisco to walk it."},
  };
  Flavors.add(flavor);
  return {...flavor,lib:{resolveClient,bssid,aclDecide,layers:{dot11L,ccmpL,llcL,capwapL,mobL}}};
})();

if (typeof module!=="undefined") module.exports=CampusWireless;
