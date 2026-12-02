"use strict";
// AWS pack model: AwsLab.trace dispatches on flow.flavor to the flavor's walk (tech/aws/<flavor>.js, registered in AwsFlavors).
// Shared here: the lab's mistakes (applied only when their option is set), the scene layout (on-prem left, transports in the
// middle, AWS right; unused nodes compact) and checkFor. The steps' commands and header stacks are built by the segment that
// owns the step (AwsOnprem, AwsCloud), so a segment can be swapped at the seam with its commands and packets.
const AwsLab = (() => {
  const Config = typeof AwsConfig!=="undefined" ? AwsConfig : require("./config.js");
  const Flavors = typeof AwsFlavors!=="undefined" ? AwsFlavors : require("./flavors.js");
  const Lib = typeof AwsLib!=="undefined" ? AwsLib : require("./lib.js");

  // The options that switch on one of the lab's mistakes (cfg.mistakes); the copy is validated like any lab.
  const MISTAKES=["staticOverride","specificOverVpn","noPropagation","blackhole","strictNacl"];
  function applyMistakes(cfg,index,flow) {
    const on=MISTAKES.filter((k)=>flow[k]&&cfg.mistakes?.[k]);
    if (!on.length) return {cfg,index};
    const c=JSON.parse(JSON.stringify(cfg)), M=c.mistakes;
    const rt=(id)=>c.tgws.flatMap((t)=>t.routeTables).find((r)=>r.id===id), att=(id)=>c.tgws.flatMap((t)=>t.attachments).find((a)=>a.id===id);
    for (const k of on) {
      const m=M[k];
      if (k==="staticOverride") rt(m.routeTable).static.push({prefix:m.prefix,attachment:m.attachment});
      if (k==="blackhole") rt(m.routeTable).static.push({prefix:m.prefix,blackhole:true});
      if (k==="noPropagation") for (const a of m.attachments) att(a).propagateTo=att(a).propagateTo.filter((r)=>r!==m.routeTable);
      if (k==="specificOverVpn") c.onprem.advertise.push({prefix:m.prefix,path:m.path});
      if (k==="strictNacl") c.nacls.find((n)=>n.id===m.nacl).outbound=m.outbound.map((r)=>({...r}));
    }
    return {cfg:c,index:Config.validate(c)};
  }

  // ---- Layout: on-prem (core, firewall, CE) left, the DX location and the Internet in the middle, AWS right. Each gateway (TGW,
  // VGW) has a lane with its VPCs; the lane the walk uses is in front. DXGWs (BGP route servers) are raised above, outside the data path (R9). ----
  function layout(cfg,index,{used,web,app,vif,faults}) {
    const O=cfg.onprem, dev=(r)=>O.devices.find((d)=>d.role===r), core=dev("core"), fw=dev("firewall"), ce=dev("ce");
    const nodes={}, links=[];
    const put=(id,spec,xyz,standby)=>{ nodes[id]={...spec,xyz,...(used.has(id)?(standby?{pipeline:true,standby}:{}):{compact:true})}; };
    put(core.id,{type:"Router",label:core.name,tag:"core"},[-17,.6,.1],["Route"]);
    put(fw.id,{type:"Firewall",label:fw.name,tag:"zone-based firewall",size:"slim",accent:"ember"},[-11.5,.6,.1],["Zones","IPsec"]);
    put(ce.id,{type:"Router",label:ce.name,tag:"CE · AS "+O.asn},[-6.5,.6,.1],["eBGP"]);
    const conns=cfg.dx.connections;
    conns.forEach((c,i)=>put(Lib.node.dx(cfg,c.id),{type:"DX location",label:c.name+" · "+c.bandwidth.replace("bps","")},[-1,.6,.1-i*2.6],["VIF"]));
    nodes.inet={type:"Internet",label:"Internet",xyz:[-4,3.4,-3.4],...(used.has("inet")?{}:{compact:true})};
    // Lanes: every TGW with its VPC attachments, every VGW with its VPC; the used lane first.
    const gws=[...cfg.tgws.map((t)=>({g:t,vpcs:t.attachments.filter((a)=>a.type==="vpc").map((a)=>a.resource),tgw:true})),...cfg.vgws.map((g)=>({g,vpcs:[g.vpc],tgw:false}))];
    gws.sort((a,b)=>Number(used.has(b.g.id))-Number(used.has(a.g.id)));
    const placed=new Set();
    gws.forEach(({g,vpcs,tgw},lane)=>{
      const z=.1-lane*5.2;
      put(g.id,tgw?{type:"Transit gateway",label:g.name,tag:"ASN "+g.asn}:{type:"VGW",label:g.name,tag:"ASN "+g.asn,size:"slim"},[5.5,.6,z],tgw?["Attach","Route table"]:["VGW"]);
      vpcs.filter((v)=>!placed.has(v)).forEach((v,i)=>{ placed.add(v); const vpc=index.vpcs.get(v);
        put(v,{type:"VPC",label:vpc.name,tag:vpc.cidr,accent:"steel"},[11.5+i*6,.6,z],["Route","NACL","SG"]); });
      // DXGWs associated with this gateway, raised; VPN connections attached to it, beside the DX location.
      cfg.dx.gateways.filter((d)=>d.associations.some((a)=>a.to===g.id)).forEach((d,i)=>{ if (nodes[d.id]) return;
        nodes[d.id]={type:"Controller",label:d.name+" · ASN "+d.asn,tag:"BGP route server",xyz:[2.4+i*2.6,4.6,z-1.8],...(used.has(d.id)?{}:{compact:true})}; });
      cfg.vpn.connections.filter((c)=>(c.attach.tgw??c.attach.vgw)===g.id).forEach((c,i)=>
        put(Lib.node.vpn(cfg,c.id),{type:"VPN endpoint",label:c.name,size:"slim"},[2+i*2.4,.6,z-2.9],["IPsec"]));
    });
    cfg.vpcs.filter((v)=>!placed.has(v.id)).forEach((v,i)=>put(v.id,{type:"VPC",label:v.name,tag:v.cidr,accent:"steel"},[11.5,.6,.1-(gws.length+i)*5.2],["Route","NACL","SG"]));
    // Endpoints in front of the node they hang off (both on one node: side by side).
    const front=(e,shift=0)=>{const n=nodes[e.at];return [n.xyz[0]+shift,0,n.xyz[2]+3.5];};
    nodes.web={type:"Endpoint",label:web.label,port:web.port,xyz:front(web,web.at===app.at?-1.6:0),...(web.cloud?{shape:"cloud"}:{})};
    nodes.app={type:"Endpoint",label:app.label,port:app.port,xyz:front(app,web.at===app.at?1.6:0),...(app.cloud?{shape:"cloud"}:{})};
    if (app.cloud) nodes.app.xyz=[nodes.inet.xyz[0]-3.5,0,nodes.inet.xyz[2]];
    links.push(["web",web.at],["app",app.at],[core.id,fw.id],[fw.id,ce.id],[fw.id,"inet"]);
    for (const c of conns) {
      const dxn=Lib.node.dx(cfg,c.id), vifs=cfg.dx.vifs.filter((v)=>v.connection===c.id), shown=vifs.find((v)=>v.id===vif)??null;
      links.push([ce.id,dxn,faults.dx.has(c.id)?{kind:"down",label:c.name+" down"}:{kind:"peer",label:shown?"VLAN "+shown.vlan+" · "+shown.type+" VIF · MTU "+shown.mtu:vifs.map((v)=>"VLAN "+v.vlan).join(" · ")}]);
      for (const v of vifs) {
        const d=index.dxgws.get(v.dxgw);
        for (const a of d.associations) if (nodes[a.to]&&!links.some(([p,q])=>p===dxn&&q===a.to)) links.push([dxn,a.to]);
        if (!links.some(([p,q])=>p===dxn&&q===d.id)) links.push([dxn,d.id,{kind:"control",label:"BGP route server"}]);
        for (const a of d.associations) if (nodes[a.to]&&!links.some(([p,q])=>p===d.id&&q===a.to)) links.push([d.id,a.to,{kind:"control",label:"BGP"}]);
      }
    }
    for (const c of cfg.vpn.connections) {
      const n=Lib.node.vpn(cfg,c.id);
      c.tunnels.forEach((t,i)=>links.push([fw.id,n,faults.tunnels.has(c.id+"/"+(i+1))?{kind:"down",label:"Tunnel "+(i+1)+" down"}:{kind:"tunnel",label:"Tunnel "+(i+1)+" · "+t.inside}]));
      links.push(["inet",n],[n,c.attach.tgw??c.attach.vgw]);
    }
    for (const t of cfg.tgws) for (const a of t.attachments.filter((a)=>a.type==="vpc")) links.push([t.id,a.resource]);
    for (const g of cfg.vgws) links.push([g.id,g.vpc]);
    if (app.cloud) links.push(["app","inet"]);
    return {nodes,links};
  }

  function trace(cfg,index,flow) {
    const f=Flavors.get(flow.flavor)??Flavors.list()[0];
    if (!f) throw new Error("No AWS flavor is loaded.");
    return f.trace(cfg,index,flow);
  }
  // Every step's command is built by the segment that owns it (AwsOnprem: IOS XE-style on Core-1, FW-1, CE-1; AwsCloud: AWS CLI).
  const checkFor=(step)=>step.check;

  return {trace,applyMistakes,layout,checkFor,MISTAKES};
})();

if (typeof module!=="undefined") {
  module.exports=AwsLab;
  // In Node the flavor files register themselves when required; in the browser index.html loads them before this file.
  for (const f of ["hybrid","vpc"]) require("./"+f+".js");
}
