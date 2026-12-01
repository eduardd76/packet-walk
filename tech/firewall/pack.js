"use strict";
// Firewall technology pack (Cisco ASA / FTD order of operations, Palo Alto PAN-OS packet flow, Fortinet FortiOS debug flow order, Juniper SRX flow-mode first path, and the Check Point gateway packet flow): registers the model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof FirewallConfig!=="undefined" ? FirewallConfig : require("./config.js");
  const Lab = typeof FirewallLab!=="undefined" ? FirewallLab : require("./model.js");
  const Packs = typeof FirewallPacks!=="undefined" ? FirewallPacks : require("./packs.js");
  const Panos = typeof PanosLab!=="undefined" ? PanosLab : require("./panos.js");
  const Fortios = typeof FortiosLab!=="undefined" ? FortiosLab : require("./fortios.js");
  const Srx = typeof SrxLab!=="undefined" ? SrxLab : require("./srx.js");
  const Checkpoint = typeof CheckpointLab!=="undefined" ? CheckpointLab : require("./checkpoint.js");

  // Vendor dialects: one lab (interfaces, routes, hosts); Cisco ASA reads its NAT rules and ACLs, PAN-OS its panos section, FortiOS its fortios section, the SRX its srx section, Check Point its checkpoint section.
  const dialects=[["asa","Cisco ASA / FTD","Cisco"],["panos","Palo Alto PAN-OS","Palo Alto"],["fortios","Fortinet FortiOS","Fortinet"],["srx","Juniper SRX (Junos)","Juniper"],["checkpoint","Check Point (Gaia R81)","Check Point"]];
  const asa={
    id:"firewall",
    dialect:"asa",
    dialects,
    name:"Firewall",
    title:"Cisco ASA / FTD order of operations",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"FIREWALL",
      tagline:"Follow a packet through a Cisco ASA the way packet-tracer reports it: connection lookup, un-NAT, route, ACL on real addresses, NAT sections, and state.",
      summary:(cfg)=>({title:cfg.name+" · "+cfg.interfaces.length+" interfaces",
        cards:cfg.interfaces.map((i)=>({title:i.id+" · security-level "+i.level,
          info:i.ip+" · "+i.hw+" · ACL "+(cfg.accessGroups.find((g)=>g.interface===i.id)?.acl??"none (security-level defaults)")}))}),
      focusTargets:(cfg)=>[["asa1",cfg.name]],
      endpoints:(cfg)=>[...cfg.hosts.map((h)=>[h.id,h.name+" · "+h.ip+" ("+h.interface+")"]),["ext","Another address (any interface, by route)…"]],
      failable:{label:"Interface down",choices:(cfg)=>cfg.interfaces.map(({id,hw})=>[id,id+" ("+hw+")"])},
      options:[
        {key:"reply",label:"Reply in an existing connection",default:false,title:"The packet answers a connection the other direction opened: if that direction is permitted, the connection lookup hits and the fast path forwards it."},
        {key:"asymmetric",label:"First packet took another path (asymmetric)",default:false,title:"A reply whose SYN never crossed this firewall: no connection, so a TCP packet that is not a SYN is dropped."},
        {key:"mistakenAcl",label:"Apply the mistaken ACL (mapped IP)",default:false,title:"Bind the ACL in mistakenAcl instead of the configured access-group on its interface."}],
      // Context the headers do not carry (addresses and ports are in the packet x-ray).
      flowFacts:(run)=>[["Source",run.source.name+" · "+run.source.interface],["Destination",run.host],
        ["Connection",run.steps.find((s)=>s.id==="conn")?.badge?"Existing (fast path)":"New (slow path)"]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host and interface addresses, security levels, the objects NAT and the ACLs use, and the routes. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk firewall JSON file or edit it below: interfaces (nameif as id, hardware name, address/prefix, security level, MAC), static routes, hosts, "+
        "network objects, NAT rules (section 1 and 3 manual/twice NAT with source and destination, section 2 auto NAT inside an object, static or dynamic), ACLs and access-groups, "+
        "and mistakenAcl (an ACL a preset applies instead). Valid configurations are saved in this browser.",
      notes:["The Firewall pack models one Cisco ASA 9.x in routed mode, single context. A new connection goes through the slow path in the order packet-tracer reports it: connection lookup, UN-NAT (destination translation; a static rule's interface diverts the packet to the egress interface, NAT divert, unless the rule is identity NAT with route-lookup), ROUTE-LOOKUP, ACCESS-LIST, NAT (source translation), inspection, NAT rpf-check, FLOW-CREATION, then the next hop and ARP. "+
        "A packet that matches a connection takes the fast path: its xlate is reversed and no ACL is checked. A TCP packet that is not a SYN and matches no connection is dropped (tcp-not-syn). "+
        "Since 8.3 the ACL is checked against real (untranslated) addresses, and NAT is optional (no nat-control). Without an access-group on the ingress interface, higher to lower security level is permitted, lower to higher denied, and equal levels denied unless same-security-traffic permit inter-interface; once an ACL is applied, only the ACL and its implicit deny decide, except that equal levels still need same-security-traffic permit inter-interface. "+
        "NAT rules are evaluated Section 1 (manual), Section 2 (auto NAT: static before dynamic, then the longest prefix, the lowest address, the object name), Section 3 (manual after-auto); first match wins. Dynamic PAT keeps the real source port when it is free (shown ≈).",
        "Cisco FTD uses the same Lina data path for these phases; Access-control rules without Layer 7 conditions that Block are enforced in Lina; allowed traffic is sent to Snort (Trust: only the first packets, then offloaded; prefilter Fastpath: never). "+
        "Not modelled: multiple contexts, transparent mode, failover, VPN crypto (sysopt connection permit-vpn, the crypto map is only named), identity and user firewall, Snort rules, global ACLs, outbound ACLs, object-groups, NAT64, policy NAT beyond twice NAT, dynamic NAT pools, ICMP inspection state, TCP state bypass, per-session PAT details, hairpinning (same-security intra-interface) and IPv6. "+
        "Phase numbers, flags and counters in the commands vary by release and are marked approximate."],
      links:[["Cisco Secure Firewall ASA configuration guides (Firewall book: Network Address Translation)","https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/products-installation-and-configuration-guides-list.html"],
        ["Cisco Secure Firewall ASA command references (packet-tracer, show nat, show conn)","https://www.cisco.com/c/en/us/support/security/adaptive-security-appliance-asa-software/products-command-reference-list.html"],
        ["RFC 3022: Traditional NAT (NAPT/PAT)","https://www.rfc-editor.org/rfc/rfc3022"]],
    },
  };
  const panos={...asa,dialect:"panos",title:"Palo Alto PAN-OS packet flow",validate:Panos.validate,trace:Panos.trace,useCases:Packs.forDialect("panos"),ui:Panos.ui};
  const fortios={...asa,dialect:"fortios",title:"Fortinet FortiOS debug flow order",validate:Fortios.validate,trace:Fortios.trace,useCases:Packs.forDialect("fortios"),ui:Fortios.ui};
  const srx={...asa,dialect:"srx",title:"Juniper SRX flow-mode packet processing",validate:Srx.validate,trace:Srx.trace,useCases:Packs.forDialect("srx"),ui:Srx.ui};
  const checkpoint={...asa,dialect:"checkpoint",title:"Check Point gateway packet flow (SecureXL and firewall kernel)",validate:Checkpoint.validate,trace:Checkpoint.trace,useCases:Packs.forDialect("checkpoint"),ui:Checkpoint.ui};
  const variants={asa,panos,fortios,srx,checkpoint};
  Core.registerTech({...asa,forDialect:(d)=>variants[d]??asa});
})();
