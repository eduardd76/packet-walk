"use strict";
// Fortinet SD-WAN technology pack: registers the FortiGate SD-WAN model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof FortisdwanConfig!=="undefined" ? FortisdwanConfig : require("./config.js");
  const Lab = typeof FortisdwanLab!=="undefined" ? FortisdwanLab : require("./model.js");
  const Packs = typeof FortisdwanPacks!=="undefined" ? FortisdwanPacks : require("./packs.js");

  Core.registerTech({
    id:"fortisdwan",
    vendor:"Fortinet",
    name:"SD-WAN",
    title:"Fortinet SD-WAN",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"FORTINET SD-WAN",
      tagline:"Follow a packet out of a FortiGate branch: SD-WAN rules in order, the member each strategy picks from the performance SLA, the firewall policy, and the IPsec overlay, breakout or ADVPN shortcut.",
      summary:(cfg)=>({title:cfg.name+" · "+cfg.sites.length+" FortiGates",
        cards:cfg.rules.map((r)=>({title:"Rule "+r.id+" · "+r.name,info:r.mode+" · "+r.members.join(", ")}))}),
      focusTargets:(cfg)=>cfg.sites.map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>cfg.endpoints.map((ep)=>[ep.id,ep.name+" · "+ep.ip+" ("+(ep.internet?"Internet":index.sites.get(index.lans.get(ep.lan).site).name)+")"]),
      failable:{label:"Unavailable transport or member",choices:(cfg)=>[...cfg.transports.map(({id,name})=>[id,name+" (transport)"]),
        ...cfg.members.map((m)=>[m.id,cfg.sites.find((s)=>s.id===m.site).name+" "+m.interface+" (member)"]),...cfg.sites.map(({id,name})=>[id,name+" (FortiGate)"])]},
      options:[{key:"shortcut",label:"ADVPN shortcut is up",default:false,title:"Spoke to spoke goes straight over the shortcut tunnel instead of through the hub"}],
      flowFacts:(run)=>[["Source",run.source.name],["Destination",run.host]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses, LAN prefixes, member interfaces, addresses and costs. IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk Fortinet SD-WAN JSON file or edit it below: sites (one hub), transports, members (the underlay interface, transport, address, its overlay tunnel, cost, seq and the latency/jitter/loss measured through the overlay), LANs and hosts, "+
        "healthChecks (server, protocol, SLA thresholds), rules (in order: dst LANs or dstAddr prefixes, protocol, port, mode, members, health check) and policies. Valid configurations are saved in this browser.",
      notes:["The pack models FortiGates running FortiOS 7.x with two SD-WAN zones: underlay (the WAN ports, port1 MPLS and port2 Internet) and overlay (the IPsec tunnels to the hub over each port, H1_MPLS and H1_INET). DC-SLA probes through the overlays; a port that is down takes its overlay with it. Rules toward the DC list overlays; Office365 lists port2 for direct breakout with source NAT. "+
        "SD-WAN rules are checked top-down on the spoke (destination LAN or prefix, protocol, port; not source, users, ISDB applications or DSCP). Strategies: manual, best quality (lowest link-cost factor; link-cost-threshold, the 10 % hysteresis, is not modelled), "+
        "lowest cost (SLA) (cheapest member in SLA, equal cost: set tie-break {zone|cfg-order|fib-best-match|input-device}) and maximize bandwidth (SLA) (sessions spread over members in SLA; the twin shows the first). A dead member is removed from a rule; a rule with no alive member is skipped. "+
        "When members are alive but none meets the SLA, 7.x keeps the rule and orders the out-of-SLA members by cost (≈). The implicit rule follows the routing table: equal routes over every member, source-ip-based by default.",
        "The firewall policy is looked up after the SD-WAN decision, with dstintf the SD-WAN zone (overlay, or underlay with NAT for breakout); first match, implicit deny. The measured SLA values are fixed numbers in the config, not live probes. "+
        "ADVPN: the hub forwards the first spoke-to-spoke packets and sends a shortcut offer; the shortcut option walks a packet over the shortcut tunnel. BGP on the overlay, NAT-T, the remote spoke's own policy, IPv6, "+
        "application steering (ISDB), per-rule SLA targets, FortiManager templates are not modelled. Commands follow FortiOS 7.x; output varies between releases (≈ marks illustrative commands)."],
      links:[["FortiOS SD-WAN administration guide","https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/19246/sd-wan"],
        ["SD-WAN rules (services)","https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/716691/sd-wan-rules"],
        ["ADVPN","https://docs.fortinet.com/document/fortigate/7.4.0/administration-guide/823841/advpn"]],
    },
  });
})();
