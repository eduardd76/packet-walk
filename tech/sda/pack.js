"use strict";
// Cisco SD-Access technology pack: registers the SD-Access model with the Packet Walk core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof SdaConfig!=="undefined" ? SdaConfig : require("./config.js");
  const Lab = typeof SdaLab!=="undefined" ? SdaLab : require("./model.js");
  const Packs = typeof SdaPacks!=="undefined" ? SdaPacks : require("./packs.js");

  Core.registerTech({
    id:"sda",
    vendor:"Cisco",
    name:"Cisco SD-Access",
    title:"Cisco SD-Access Fabric",
    sample:Config.demo,
    validate:Config.validate,
    trace:Lab.trace,
    useCases:Packs,
    ui:{
      viewLabel:"SD-ACCESS FABRIC",
      tagline:"Follow a packet across a campus fabric: the SGT from ISE, LISP resolution, the VXLAN-GPO header that carries the group, and the SGACL at the egress edge.",
      summary:(cfg)=>({title:cfg.fabric.name+" · "+cfg.edges.length+(cfg.edges.length===1?" edge":" edges"),
        cards:cfg.vns.map((vn)=>({title:"VN "+vn.name+" · instance-id "+vn.instanceId,
          info:cfg.pools.filter((p)=>p.vn===vn.id).map((p)=>p.name+" "+p.prefix+" (VLAN "+p.vlan+")").join(" / ")||"No pools"}))}),
      focusTargets:(cfg)=>[...cfg.edges,...cfg.borders].map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>[...cfg.endpoints.map((ep)=>{
        const pool=index.pools.get(ep.pool);
        return [ep.id,ep.name+" · "+ep.ip+" ("+index.edges.get(ep.edge).name+", "+index.vns.get(pool.vn).name+", SGT "+index.groups.get(ep.group).sgt+")"];
      }),["ext","Outside the fabric (enter an IP) · destination only"]],
      // An intermediate node, or the border (which is also the only control-plane node).
      failable:{label:"Unavailable intermediate or border",choices:(cfg)=>[...cfg.intermediates.map(({id,name})=>[id,name+" (intermediate)"]),
        ...cfg.borders.map(({id,name})=>[id,name+" (border and control plane)"])]},
      options:[{key:"learned",label:"Destination in the map-cache",default:true,
        title:"When off, the ingress edge has no map-cache entry yet: it sends a Map-Request to the control plane and walks the packet after the Map-Reply."}],
      checkFlow:(flow)=>flow.source==="ext"?"Traffic from outside the fabric is not modelled: pick a fabric host as the source.":"",
      // Context the headers do not carry (addresses and ports are in the packet x-ray).
      flowFacts:(run)=>[["Source",run.source.name+(run.srcSgt!==undefined?" · SGT "+run.srcSgt:"")],
        ["Destination",run.destination.name+(run.dstSgt!==undefined?" · SGT "+run.dstSgt:"")+(run.host!==run.destination.name?" · via "+run.host:"")],["VN",run.vn+" · instance-id "+run.instanceId]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample values with your own: host addresses and ports, pool prefixes and VLANs, VN names and instance-ids, SGTs, and the RLOCs of your edges and border. "+
        "Only the objects this use case uses are listed. Their IDs stay the same, so the traces keep working.",
      editorIntro:"Import a Packet Walk SD-Access JSON file or edit it below: edges and the border (RLOC = Loopback0), intermediates and links, VNs (instance-id), pools (prefix, anycast gateway, VLAN, L2 instance-id), "+
        "groups (SGT), hosts (edge, port, pool, group), SGACLs, the matrix, and the fusion routes per VN. Valid configurations are saved in this browser.",
      notes:["The SD-Access pack models one fabric site of Catalyst 9000 switches (IOS XE 17.x): fabric edges, intermediate nodes, and one Anywhere border (internal and external) with the control plane collocated (Border/CP-1). A VN is a VRF on the switches and a LISP L3 instance-id in the overlay; every pool has an SVI on every edge with the same IP and MAC (the anycast gateway, no HSRP). "+
        "ISE assigns the host's SGT (802.1X or MAB), or a static binding does, and pushes the TrustSec matrix (authored in Catalyst Center, Policy > Group-Based Access Control, and synced to ISE); ISE is drawn with control links only and never forwards data. Catalyst Center provisions the fabric and appears only in the commands. "+
        "Edges register their hosts with the Map-Server with proxy-reply, so the control plane answers Map-Requests itself. A map-cache miss sends a Map-Request (UDP 4342); the twin then walks the packet after the reply. On a real edge the packet that caused the miss is not held: with use-petr it goes to the proxy ETR, otherwise it is dropped, and the next packets use the new entry. "+
        "An address no fabric host owns gets a negative Map-Reply for the largest prefix around it that overlaps no fabric pool or registered prefix, with action forward-native: with use-petr the edge encapsulates it to the border. An unregistered address inside a pool gets a negative Map-Reply for the unregistered hole (TTL 1 minute); the border then finds no registration and drops it. TTLs shown are typical defaults. "+
        "The data plane is VXLAN-GPO between Loopback0 RLOCs (UDP 4789, flags G=1 I=1, VNI = the instance-id, Group Policy ID = the source SGT) over an IS-IS underlay; intermediate nodes route only the outer header. The outer UDP source port is illustrative (a hash of the inner flow). The ingress edge routes the packet, so inside VXLAN-GPO the inner Ethernet source is the edge's SVI MAC and the destination a fixed placeholder the egress edge ignores (shown as a description, not a value).",
        "Group-based policy is enforced at the egress edge, after decap: the source SGT comes from the header and the destination SGT from the egress edge's local binding. Traffic between two hosts of one edge is enforced on that edge: bridged traffic needs cts role-based enforcement vlan-list for the VLAN and routed traffic the global cts role-based enforcement (Catalyst Center provisions both). The decision is the matrix cell's SGACL (ACEs in order, first match), then the cell's catch-all, then the matrix default. SGACLs are stateless. "+
        "The border decapsulates into the VRF, looks up what the fusion device advertises into that VN (eBGP), and hands off over VRF-lite with one 802.1Q VLAN per VN; the SGT is not carried over a plain VRF-lite hand-off, and no policy is applied toward the outside. "+
        "Not modelled: traffic entering from outside the fabric, same-subnet bridging between edges (L2 instance-ids, ARP through the control plane, L2 flooding), SMR and host mobility, multicast, wireless and fabric APs, extended and policy extended nodes, SD-Access or IP transit and multi-site, route leaking on the fusion device, LISP pub/sub, a second border or control-plane node, inline SGT tagging, and IPv6. "+
        "With the border unavailable, the data plane between edges keeps working on what the map-caches already hold; misses and traffic to the border fail. Commands follow IOS XE 17.x; output varies between releases."],
      links:[["Cisco SD-Access solution design guide (CVD)","https://www.cisco.com/c/en/us/td/docs/solutions/CVD/Campus/cisco-sda-design-guide.html"],
        ["Cisco TrustSec configuration guide (IOS XE, Catalyst 9000)","https://www.cisco.com/c/en/us/support/switches/catalyst-9300-series-switches/products-installation-and-configuration-guides-list.html"],
        ["RFC 9301: LISP control plane","https://www.rfc-editor.org/rfc/rfc9301"],
        ["VXLAN Group Policy Option (IETF draft)","https://datatracker.ietf.org/doc/html/draft-smith-vxlan-group-policy"]],
    },
  });
})();
