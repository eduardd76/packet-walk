"use strict";
// The AWS segment of the Hybrid walk: from the Direct Connect location or the AWS VPN endpoint to the instance, and back.
// It never reads cfg.onprem: what on-prem advertises comes through the seam (ctx.advertise), the packet as ctx.arrival.
//   advertised(cfg, index, faults) → [{prefix, path, from, asPath}]    what AWS advertises to on-prem (R10)
//   inbound(cfg, index, flow, {arrival, path, advertise}) → {steps, outcome}           transit … deliver
//   outbound(cfg, index, flow, {advertise}) → {steps, exit?, outcome?, arrival}        ingress … transit
const AwsCloud = (() => {
  const Lib = typeof AwsLib!=="undefined" ? AwsLib : require("./lib.js");

  // R10: over a transit VIF, a TGW association advertises exactly its allowed prefixes (from the DXGW's ASN); over a private VIF,
  // a VGW association advertises the VPC CIDR filtered by the allowed prefixes (same or smaller); over a BGP VPN on a TGW,
  // the routes of the route table the VPN attachment is associated with. Paths that are down advertise nothing.
  function advertised(cfg,index,faults) {
    const out=[];
    for (const v of cfg.dx.vifs) {
      if (!Lib.vifUp(index,v.id,faults)) continue;
      const g=index.dxgws.get(v.dxgw);
      for (const a of g.associations) {
        if (v.type==="transit"&&index.tgws.has(a.to)) for (const p of a.allowed) out.push({prefix:p,path:"vif:"+v.id,from:"dxgw:"+g.id,asPath:[g.asn]});
        if (v.type==="private"&&index.vgws.has(a.to)) {
          const cidr=index.vpcs.get(index.vgws.get(a.to).vpc).cidr;
          if (a.allowed.some((p)=>Lib.covers(p,cidr.split("/")[0])&&Number(cidr.split("/")[1])>=Number(p.split("/")[1]))) out.push({prefix:cidr,path:"vif:"+v.id,from:"dxgw:"+g.id,asPath:[g.asn],approx:true});
        }
      }
    }
    for (const c of cfg.vpn.connections) {
      if (c.routing!=="bgp"||Lib.activeTunnel(cfg,index,c.id,faults)===null) continue;
      const tgw=index.tgws.get(c.attach.tgw), att=tgw?.attachments.find((a)=>a.type==="vpn"&&a.resource===c.id);
      if (!att) continue;
      for (const r of Lib.tgwRoutes(cfg,index,att.routeTable,{advertise:[],faults})) if (!r.blackhole&&r.attachment!==att.id) out.push({prefix:r.prefix,path:"vpn:"+c.id,from:"tgw:"+tgw.id,asPath:[tgw.asn]});
    }
    return out;
  }

  // Filled in with the Hybrid walk.
  function inbound() { return {steps:[],outcome:"deliver"}; }
  function outbound() { return {steps:[],outcome:"deliver"}; }

  return {advertised,inbound,outbound};
})();

if (typeof module!=="undefined") module.exports=AwsCloud;
