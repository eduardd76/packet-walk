"use strict";
// Firewall pack (Cisco ASA 9.x / FTD Lina): sample firewall and validation.
// One routed-mode ASA: named interfaces with security levels, static routes, network objects, NAT rules in their
// three sections, ACLs and the access-group that binds each one inbound on an interface, and the hosts around it.
const FirewallConfig = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const {ipNumber,parsePrefix,inPrefix,isMac}=Core.net;

  const demo = {
    version:1, name:"ASA-1", platform:"ASA 9.x",
    // id is the nameif. level is the security-level (0–100). ip is the interface address with its prefix length.
    interfaces:[
      {id:"inside",hw:"GigabitEthernet0/1",ip:"10.1.1.1/24",level:100,mac:"5000.0001.0001"},
      {id:"dmz",hw:"GigabitEthernet0/2",ip:"172.16.1.1/24",level:50,mac:"5000.0001.0002"},
      {id:"outside",hw:"GigabitEthernet0/0",ip:"203.0.113.1/24",level:0,mac:"5000.0001.0000"}],
    // Static routes (route <nameif> <network> <mask> <next hop>); connected routes come from the interfaces.
    routes:[{id:"default",prefix:"0.0.0.0/0",interface:"outside",nextHop:"203.0.113.254"}],
    // Hosts around the firewall. A host outside every connected subnet is reached through a route on its interface.
    hosts:[
      {id:"pc1",name:"PC-1",interface:"inside",ip:"10.1.1.10",mac:"0050.5600.0110"},
      {id:"web1",name:"Web-1",interface:"dmz",ip:"172.16.1.10",mac:"0050.5600.1610"},
      {id:"inet1",name:"Internet host",interface:"outside",ip:"198.51.100.20"},
      {id:"vpn1",name:"VPN partner",interface:"outside",ip:"192.168.50.10"}],
    // object network <id>: host <value> or subnet <value>.
    objects:[
      {id:"obj-web1",type:"host",value:"172.16.1.10"},
      {id:"WEB1-PUBLIC",type:"host",value:"203.0.113.10"},
      {id:"INSIDE-NET",type:"subnet",value:"10.1.1.0/24"},
      {id:"VPN-NET",type:"subnet",value:"192.168.50.0/24"}],
    // NAT rules. Section 1 and 3 (manual, "twice" NAT) keep the order they are listed in; section 2 (auto NAT, inside an
    // object) is ordered by the ASA itself: static before dynamic, then the longest prefix, the lowest address, the name.
    nat:[
      {id:"vpn-exempt",section:1,realIf:"inside",mappedIf:"outside",
        source:{type:"static",real:"INSIDE-NET",mapped:"INSIDE-NET"},destination:{type:"static",mapped:"VPN-NET",real:"VPN-NET"},
        noProxyArp:true,routeLookup:true},
      {id:"web-static",section:2,object:"obj-web1",realIf:"dmz",mappedIf:"outside",type:"static",mapped:"WEB1-PUBLIC"},
      {id:"inside-pat",section:2,object:"INSIDE-NET",realIf:"inside",mappedIf:"outside",type:"dynamic",mapped:"interface"}],
    // Extended ACLs. src/dst: any, an object ID, or an address (10.1.1.10) or prefix (10.1.1.0/24). port: eq <port>.
    accessLists:[
      {id:"outside_in",entries:[{action:"permit",protocol:"tcp",src:"any",dst:"obj-web1",port:443}]},
      // The classic pre-8.3 habit: the ACL names the public (mapped) address. Applied only by the "mistaken ACL" option.
      {id:"outside_in_mapped",entries:[{action:"permit",protocol:"tcp",src:"any",dst:"WEB1-PUBLIC",port:443}]}],
    // access-group <acl> in interface <nameif>
    accessGroups:[{acl:"outside_in",interface:"outside"}],
    // What the "Apply the mistaken ACL" option binds instead: access-group outside_in_mapped in interface outside.
    mistakenAcl:{acl:"outside_in_mapped",interface:"outside"},
    sameSecurityPermit:false,
    // The same network on a Palo Alto PAN-OS firewall (the PAN-OS dialect; Cisco ASA mode ignores it). interfaces maps each
    // interface ID above to its PAN-OS name; zones group interfaces; rules name zones and address objects (or any).
    panos:{
      name:"PA-1", platform:"PAN-OS",
      interfaces:{inside:"ethernet1/2",dmz:"ethernet1/3",outside:"ethernet1/1"},
      zones:[{id:"trust",interfaces:["inside"]},{id:"dmz",interfaces:["dmz"]},{id:"untrust",interfaces:["outside"]}],
      addresses:[
        {id:"WEB1-PRIVATE",value:"172.16.1.10"},{id:"WEB1-PUBLIC",value:"203.0.113.10"},
        {id:"TRUST-NET",value:"10.1.1.0/24"},{id:"VPN-NET",value:"192.168.50.0/24"}],
      // NAT policy, first match wins, on the original packet: from = ingress zone, to = the zone the route to the original
      // destination leaves by (for destination NAT that is still untrust, the pre-NAT zone).
      nat:[
        {id:"vpn-no-nat",from:["trust"],to:"untrust",source:["TRUST-NET"],destination:["VPN-NET"]},
        {id:"web1-dnat",from:["untrust"],to:"untrust",source:["any"],destination:["WEB1-PUBLIC"],destinationTranslation:"WEB1-PRIVATE"},
        {id:"trust-dipp",from:["trust"],to:"untrust",source:["TRUST-NET"],destination:["any"],sourceTranslation:{type:"dynamic-ip-and-port",interface:"outside"}}],
      // Security policy, first match wins: pre-NAT addresses, post-NAT zones. Then intrazone-default (allow), interzone-default (deny).
      security:[
        {id:"trust-to-internet",from:["trust"],to:["untrust"],source:["TRUST-NET"],destination:["any"],application:["web-browsing","ssl"],service:"application-default",action:"allow"},
        {id:"inbound-web1",from:["untrust"],to:["dmz"],source:["any"],destination:["WEB1-PUBLIC"],application:["ssl"],service:"application-default",action:"allow"}],
      // What the "rule on the post-NAT address" and "destination zone untrust" options change in a rule.
      mistakes:{postNatIp:{rule:"inbound-web1",destination:["WEB1-PRIVATE"]},preNatZone:{rule:"inbound-web1",to:["untrust"]}}
    },
    // The same network on a Fortinet FortiGate (the FortiOS dialect; the other vendors ignore it). interfaces maps each
    // interface ID above to its FortiOS port; policies and VIPs name ports. Policies are matched in list order (the
    // sequence), not by ID; addresses: all, an address object, or (dstaddr only) a VIP.
    fortios:{
      name:"FG-1", platform:"FortiOS 7.x",
      interfaces:{inside:"port1",dmz:"port2",outside:"port3"},
      addresses:[{id:"LAN-NET",value:"10.1.1.0/24"},{id:"WEB1-REAL",value:"172.16.1.10"},{id:"WEB1-PUBLIC",value:"203.0.113.10"},{id:"VPN-NET",value:"192.168.50.0/24"}],
      // config firewall vip: static NAT of one address (all ports), applied to packets arriving on extintf.
      vips:[{id:"WEB1-VIP",extip:"203.0.113.10",mappedip:"172.16.1.10",extintf:"port3"}],
      // config firewall policy. nat: true = source NAT to the outgoing interface address (policy NAT mode only).
      policies:[
        {id:1,name:"LAN-to-Internet",srcintf:["port1"],dstintf:["port3"],srcaddr:["LAN-NET"],dstaddr:["all"],service:["HTTP","HTTPS"],action:"accept",nat:true},
        {id:2,name:"Internet-to-Web1",srcintf:["port3"],dstintf:["port2"],srcaddr:["all"],dstaddr:["WEB1-VIP"],service:["HTTPS"],action:"accept",nat:false}],
      // Central NAT mode (config system settings: set central-nat enable): policies have no nat setting; source NAT comes
      // from config firewall central-snat-map (first match; no pool = the outgoing interface address), VIPs apply on their own.
      centralNat:false,
      centralSnat:[{id:1,srcintf:["port1"],dstintf:["port3"],origAddr:["LAN-NET"],dstAddr:["all"]}],
      // What the "Policy on the real server address" option (and the central NAT public-address preset) change in a policy.
      mistakes:{realIp:{policy:2,dstaddr:["WEB1-REAL"]},publicIp:{policy:2,dstaddr:["WEB1-PUBLIC"]}}
    },
    // The same network on a Juniper SRX in flow mode (the SRX dialect; the other vendors ignore it). interfaces maps each
    // interface ID above to its logical interface; zones, NAT contexts (from/to interface or zone) and proxy-ARP entries name
    // the interface IDs. NAT rules match prefixes; policies name address-book entries (or any) and applications.
    srx:{
      name:"SRX-1", platform:"SRX · Junos 23.x",
      interfaces:{inside:"ge-0/0/1.0",dmz:"ge-0/0/2.0",outside:"ge-0/0/0.0"},
      zones:[
        {id:"trust",interfaces:["inside"],hostInbound:{services:["ping","ssh"]}},
        {id:"dmz",interfaces:["dmz"],hostInbound:{services:["ping"]}},
        {id:"untrust",interfaces:["outside"],screen:"untrust-screen",hostInbound:{services:["ping"]}}],
      screens:[{id:"untrust-screen",ipSpoofing:true}],
      // set security address-book global address <id> <value>
      addresses:[{id:"TRUST-NET",value:"10.1.1.0/24"},{id:"WEB1",value:"172.16.1.10/32"},{id:"WEB1-PUBLIC",value:"203.0.113.10/32"},{id:"VPN-NET",value:"192.168.50.0/24"}],
      nat:{
        // Static NAT, both ways; inactive in the sample (deactivate security nat static) unless staticEnabled.
        static:[{id:"web1-static",from:{zone:"untrust"},rules:[{id:"web1",match:{destination:"203.0.113.10/32"},then:{prefix:"172.16.1.10/32"}}]}],
        destination:[{id:"from-untrust",from:{zone:"untrust"},rules:[{id:"web1-dnat",match:{destination:"203.0.113.10/32"},then:{pool:"web1-pool"}}]}],
        // then: "interface" (the egress interface address, with port translation), "off" (source-nat off) or {pool}.
        source:[
          {id:"trust-to-untrust",from:{zone:"trust"},to:{zone:"untrust"},rules:[
            {id:"vpn-no-nat",match:{source:"10.1.1.0/24",destination:"192.168.50.0/24"},then:"off"},
            {id:"trust-out",match:{source:"0.0.0.0/0"},then:"interface"}]},
          {id:"dmz-to-untrust",from:{zone:"dmz"},to:{zone:"untrust"},rules:[{id:"dmz-out",match:{source:"0.0.0.0/0"},then:"interface"}]}],
        pools:[{id:"web1-pool",address:"172.16.1.10/32"}],
        proxyArp:[{interface:"outside",address:"203.0.113.10/32"}]},
      // Zone-pair policies (in order per from-zone/to-zone), then global policies, then the default policy.
      policies:[
        {from:"trust",to:"untrust",name:"trust-to-internet",source:["TRUST-NET"],destination:["any"],application:["junos-http","junos-https"],then:"permit"},
        {from:"untrust",to:"dmz",name:"inbound-web1",source:["any"],destination:["WEB1"],application:["junos-https"],then:"permit"},
        {from:"dmz",to:"untrust",name:"web1-out",source:["WEB1"],destination:["any"],application:["junos-http","junos-https"],then:"permit"}],
      global:[{name:"admin-ssh-to-dmz",fromZone:"trust",toZone:"dmz",source:["TRUST-NET"],destination:["WEB1"],application:["junos-ssh"],then:"permit"}],
      defaultPolicy:"deny-all",
      staticEnabled:false,
      // What the "Policy on the public address" and "Proxy-ARP removed" options change.
      mistakes:{publicIp:{policy:"inbound-web1",destination:["WEB1-PUBLIC"]},noProxyArp:true}
    },
    // The same network on a Check Point gateway (the Check Point dialect; the other vendors ignore it). interfaces maps each
    // interface ID above to its Gaia name; topology is each interface's Leads To. Objects carry their automatic NAT; the
    // automatic NAT rules are derived from them (never stored). layers: ordered layers in policy order, then inline layers.
    checkpoint:{
      name:"CP-GW", platform:"Quantum · Gaia R81.20", management:"SMS-1",
      interfaces:{inside:"eth1",dmz:"eth2",outside:"eth0"},
      topology:{outside:{leadsTo:"external"},inside:{leadsTo:"specific",objects:["LAN-NET"]},dmz:{leadsTo:"this-network"}},
      antiSpoofing:{outside:"prevent",inside:"prevent",dmz:"prevent"},
      objects:[
        {id:"LAN-NET",type:"network",value:"10.1.1.0/24",nat:{method:"hide",behind:"gateway"}},
        {id:"DMZ-NET",type:"network",value:"172.16.1.0/24",nat:{method:"hide",behind:"gateway"}},
        {id:"Web-1",type:"host",value:"172.16.1.10",nat:{method:"static",address:"203.0.113.10"}},
        {id:"Web-1-Public",type:"host",value:"203.0.113.10"},
        {id:"VPN-NET",type:"network",value:"192.168.50.0/24"},
        {id:"CP-GW",type:"gateway"}],
      // Services beyond the predefined ones (http, https, ssh, telnet, domain-udp, echo-request, FW1, CPD).
      services:[],
      layers:[
        {id:"Network",type:"ordered",implicitCleanup:"drop",rules:[
          {no:1,name:"Stealth",source:["Any"],destination:["CP-GW"],service:["Any"],action:"drop"},
          {no:2,name:"VPN partner",source:["LAN-NET"],destination:["VPN-NET"],service:["https"],action:"accept"},
          {no:3,name:"DMZ",source:["Any"],destination:["DMZ-NET","Web-1"],service:["Any"],action:{inline:"DMZ-Inline"}},
          {no:4,name:"DMZ to LAN",source:["DMZ-NET"],destination:["LAN-NET"],service:["Any"],action:"drop"},
          {no:5,name:"LAN web out",source:["LAN-NET"],destination:["Any"],service:["http","https"],action:"accept"},
          {no:6,name:"DMZ web out",source:["DMZ-NET"],destination:["Any"],service:["http","https"],action:"accept"},
          {no:7,name:"Cleanup",source:["Any"],destination:["Any"],service:["Any"],action:"drop"}]},
        {id:"Egress-Control",type:"ordered",implicitCleanup:"accept",rules:[
          {no:1,name:"No clear-text web from DMZ",source:["DMZ-NET"],destination:["Any"],service:["http"],action:"drop"},
          {no:2,name:"Cleanup",source:["Any"],destination:["Any"],service:["Any"],action:"accept"}]},
        {id:"DMZ-Inline",type:"inline",rules:[
          {no:1,name:"Web published",source:["Any"],destination:["Web-1"],service:["https"],action:"accept"},
          {no:2,name:"Admin SSH",source:["LAN-NET"],destination:["Web-1"],service:["ssh"],action:"accept"},
          {no:3,name:"Inline cleanup",source:["Any"],destination:["Any"],service:["Any"],action:"drop"}]}],
      // Implied rules (Global Properties > Firewall): only these two are modelled, at their positions in the first layer.
      implied:[{name:"Accept control connections",position:"first",services:["FW1","CPD"]},{name:"Accept ICMP requests",position:"before-last",services:["echo-request"]}],
      // Manual NAT rules (top: before the automatic rules, bottom: after them). translated: original or an object.
      nat:{
        manual:[
          {no:1,position:"top",original:{source:"LAN-NET",destination:"VPN-NET",service:"Any"},translated:{source:"original",destination:"original",service:"original"}},
          {no:2,position:"top",original:{source:"LAN-NET",destination:"DMZ-NET",service:"Any"},translated:{source:"original",destination:"original",service:"original"}}],
        clientSide:true,automaticArp:true,mergeManualArp:true,bidirectional:true},
      // Gaia manual proxy ARP entries (address answered on interface with the MAC of real).
      proxyArp:[],
      secureXL:{enabled:true,acceptTemplates:true,natTemplates:true},
      stateful:{dropOutOfStateTcp:true},
      // What the "Manual NAT for Web-1", "Proxy ARP added" and "Rule names Web-1-Public" options change.
      mistakes:{
        manualNat:{object:"Web-1",rules:[
          {no:3,position:"top",original:{source:"Web-1",destination:"Any",service:"Any"},translated:{source:{object:"Web-1-Public",method:"static"},destination:"original",service:"original"}},
          {no:4,position:"top",original:{source:"Any",destination:"Web-1-Public",service:"Any"},translated:{source:"original",destination:{object:"Web-1"},service:"original"}}],
          proxyArp:{address:"203.0.113.10",interface:"outside",real:"203.0.113.1"}},
        publicInRule:{layer:"Network",rules:["3","3.1"],add:"Web-1-Public"}}
    }
  };

  function validate(cfg) {
    const check=(test,message)=>{if(!test)throw new Error(message);};
    const text=(v)=>typeof v==="string"&&v.trim().length>0&&v.length<=80;
    const name=(v)=>typeof v==="string"&&/^[a-zA-Z][\w-]{0,31}$/.test(v);
    const unique=(values,label)=>{const seen=new Set();for(const v of values){check(!seen.has(v),"Duplicate "+label+": "+v+".");seen.add(v);}};
    check(cfg&&cfg.version===1&&text(cfg.name),"Use version 1 and a firewall name.");
    const groups={interfaces:[2,16],routes:[0,64],hosts:[2,100],objects:[0,200],nat:[0,100],accessLists:[0,50],accessGroups:[0,16]};
    const index={};
    for (const [key,[min,max]] of Object.entries(groups)) {
      const items=cfg[key]??(min===0?[]:undefined);
      check(Array.isArray(items)&&items.length>=min&&items.length<=max,"Expected "+min+"–"+max+" entries in "+key+(Array.isArray(items)?" (found "+items.length+").":"."));
      if (key!=="accessGroups") {
        for (const item of items) check(item&&name(item.id),"Each "+key+" entry needs an ID (a letter, then letters, digits, - or _; up to 32).");
        unique(items.map(({id})=>id),key+" ID");
        index[key]=new Map(items.map((item)=>[item.id,item]));
      }
    }
    // Interfaces: nameif, security level, address, non-overlapping subnets.
    index.subnets=new Map();
    for (const i of cfg.interfaces) {
      check(text(i.hw),"Interface "+i.id+" needs its hardware name (for example GigabitEthernet0/1).");
      check(Number.isInteger(i.level)&&i.level>=0&&i.level<=100,"Interface "+i.id+": security-level is a whole number 0–100.");
      const p=/\//.test(i.ip??"")&&parsePrefix(i.ip);
      check(p&&p.length>=8&&p.length<=30&&p.ip!==p.network&&p.ip!==p.network+p.size-1,"Interface "+i.id+" needs its address with a prefix length, for example 10.1.1.1/24.");
      check(i.mac===undefined||isMac(i.mac),"Interface "+i.id+": the MAC looks like 5000.0001.0001.");
      for (const [other,q] of index.subnets) check(!inPrefix(p,q.network)&&!inPrefix(q,p.network),"Interfaces "+other+" and "+i.id+" have overlapping subnets.");
      index.subnets.set(i.id,p);
    }
    unique(cfg.interfaces.map(({hw})=>hw),"hardware interface");
    const subnetOf=(ip)=>[...index.subnets].find(([,p])=>inPrefix(p,ipNumber(ip)))?.[0];
    for (const r of cfg.routes) {
      const p=parsePrefix(r.prefix);
      check(p&&p.network===p.ip,"Route "+r.id+": the prefix must look like 0.0.0.0/0 or 192.168.50.0/24.");
      check(index.interfaces.has(r.interface),"Route "+r.id+" names interface "+r.interface+", which does not exist.");
      check(ipNumber(r.nextHop)!==null&&subnetOf(r.nextHop)===r.interface,"Route "+r.id+": next hop "+r.nextHop+" must be inside the subnet of "+r.interface+".");
    }
    unique(cfg.routes.map(({prefix})=>prefix),"route prefix");
    // A host sits on a connected subnet of its interface, or behind a route that leaves through that interface.
    const routeIf=(ip)=>{
      const n=ipNumber(ip);let best=null;
      for (const r of cfg.routes) { const p=parsePrefix(r.prefix); if (inPrefix(p,n)&&(!best||p.length>best.length)) best={...p,iface:r.interface}; }
      return best?.iface;
    };
    for (const h of cfg.hosts) {
      check(text(h.name),"Host "+h.id+" needs a name.");
      check(index.interfaces.has(h.interface),h.name+" names interface "+h.interface+", which does not exist.");
      check(ipNumber(h.ip)!==null,h.name+" needs an IPv4 address.");
      const on=subnetOf(h.ip)??routeIf(h.ip);
      check(on===h.interface,h.name+": "+h.ip+" is not reachable through "+h.interface+(on?" (the firewall reaches it through "+on+")":" (no connected subnet or route covers it)")+".");
      check(h.mac===undefined||isMac(h.mac),h.name+": the MAC looks like 0050.5600.0110.");
      check(!cfg.interfaces.some((i)=>i.ip.split("/")[0]===h.ip),h.name+" uses an interface address of the firewall.");
    }
    unique(cfg.hosts.map(({ip})=>ip),"host address");
    // Objects.
    for (const o of cfg.objects) {
      check(o.type==="host"||o.type==="subnet","Object "+o.id+": type is host or subnet.");
      if (o.type==="host") check(ipNumber(o.value)!==null,"Object "+o.id+": a host object holds one address, for example 172.16.1.10.");
      else { const p=parsePrefix(o.value); check(p&&p.network===p.ip,"Object "+o.id+": a subnet object holds a prefix, for example 10.1.1.0/24."); }
    }
    const isAddress=(v)=>v==="any"||index.objects.has(v)||ipNumber(v)!==null||(/\//.test(v??"")&&parsePrefix(v)?.network===parsePrefix(v)?.ip);
    const size=(ref)=>{const o=index.objects.get(ref);return o?o.type==="host"?32:parsePrefix(o.value).length:null;};
    // NAT rules.
    const ifRef=(v)=>v==="any"||index.interfaces.has(v);
    for (const r of cfg.nat) {
      check([1,2,3].includes(r.section),"NAT rule "+r.id+": section is 1 (manual, before auto NAT), 2 (auto NAT) or 3 (manual, after auto).");
      check(ifRef(r.realIf)&&ifRef(r.mappedIf),"NAT rule "+r.id+": realIf and mappedIf must be interface names (or any).");
      if (r.section===2) {
        check(index.objects.has(r.object),"NAT rule "+r.id+": auto NAT lives in a network object; object "+r.object+" does not exist.");
        check(r.type==="static"||r.type==="dynamic","NAT rule "+r.id+": type is static or dynamic.");
        if (r.type==="static") {
          check(index.objects.has(r.mapped)||ipNumber(r.mapped)!==null,"NAT rule "+r.id+": static needs a mapped object or address.");
          const m=index.objects.has(r.mapped)?size(r.mapped):32;
          check(m===size(r.object),"NAT rule "+r.id+": the mapped address must be the same size as "+r.object+".");
        } else check(r.mapped==="interface"||ipNumber(r.mapped)!==null||index.objects.get(r.mapped)?.type==="host","NAT rule "+r.id+": dynamic PAT maps to interface or one address.");
      } else {
        const s=r.source, d=r.destination;
        check(s&&(s.type==="static"||s.type==="dynamic")&&index.objects.has(s.real)&&(s.mapped==="interface"||index.objects.has(s.mapped)),
          "NAT rule "+r.id+": source needs a type (static or dynamic) and real and mapped objects that exist.");
        if (s.type==="static") check(size(s.real)===size(s.mapped),"NAT rule "+r.id+": static source objects must be the same size.");
        if (d) {
          check(d.type==="static"&&index.objects.has(d.mapped)&&index.objects.has(d.real),"NAT rule "+r.id+": destination is static, with mapped and real objects that exist.");
          check(size(d.real)===size(d.mapped),"NAT rule "+r.id+": destination objects must be the same size.");
        }
        check(!r.routeLookup||s.type==="static"&&s.real===s.mapped,"NAT rule "+r.id+": route-lookup is only allowed on identity NAT.");
      }
    }
    // ACLs and access-groups.
    for (const acl of cfg.accessLists) {
      check(Array.isArray(acl.entries)&&acl.entries.length>0&&acl.entries.length<=100,"ACL "+acl.id+" needs 1–100 entries.");
      acl.entries.forEach((e,i)=>{
        const where="ACL "+acl.id+" line "+(i+1);
        check(e.action==="permit"||e.action==="deny",where+": action is permit or deny.");
        check(["ip","tcp","udp","icmp"].includes(e.protocol),where+": protocol is ip, tcp, udp or icmp.");
        check(isAddress(e.src)&&isAddress(e.dst),where+": src and dst are any, an object, an address or a prefix.");
        check(e.port===undefined||(e.protocol==="tcp"||e.protocol==="udp")&&Number.isInteger(e.port)&&e.port>=1&&e.port<=65535,where+": port (eq) is 1–65535 and only for tcp or udp.");
      });
    }
    for (const g of cfg.accessGroups) {
      check(index.accessLists.has(g.acl),"access-group: ACL "+g.acl+" does not exist.");
      check(index.interfaces.has(g.interface),"access-group "+g.acl+": interface "+g.interface+" does not exist.");
    }
    unique(cfg.accessGroups.map(({interface:i})=>i),"access-group on one interface (one inbound ACL per interface)");
    const m=cfg.mistakenAcl;
    if (m) check(index.accessLists.has(m.acl)&&index.interfaces.has(m.interface),"mistakenAcl needs an existing ACL and interface.");
    check(cfg.sameSecurityPermit===undefined||typeof cfg.sameSecurityPermit==="boolean","sameSecurityPermit is true or false.");
    // Every name in one namespace on the ASA command line must be unique: objects and ACLs share none with interfaces here.
    unique([...cfg.objects.map(({id})=>id),...cfg.accessLists.map(({id})=>id)],"object or ACL name");
    return index;
  }

  return {demo,validate};
})();

if (typeof module!=="undefined") module.exports=FirewallConfig;
