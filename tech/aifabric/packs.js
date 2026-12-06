"use strict";
// AI Fabric use cases: presets, verify commands, and the mapping-form schema.
const AiPacks = (() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");

  // UDP source ports chosen so the model hash (≈) puts each golden flow on the spine its README row names. def: a port for
  // walks with no uplink choice. The NIC derives the port per QP (≈); a preset only records the one its row needs.
  const PORTS={def:49411,a3c3:{s2:49155},a1c1:{s2:49155,s3:49156},a1d1:{s2:49153},a5c5:{s1:49154,s3:49156},a5d5:{s2:49413},stor:51456};

  const schema={
    servers:[{key:"name",label:"Server name",type:"text"}],
    leaves:[{key:"name",label:"Leaf name",type:"text"}],
    spines:[{key:"name",label:"Spine name",type:"text"}],
    storage:[{key:"name",label:"Name",type:"text"},{key:"ip",label:"IPv4 address (odd /31 address)",type:"text"}],
  };
  const typeLabels={servers:"Server",leaves:"Rail leaf",spines:"Spine",storage:"Storage target"};
  const f=(source,destination,srcPort,extra)=>({source,destination,srcPort,...extra});
  const hot=(extra)=>f("a-g1","c-g1",PORTS.a1c1.s2,{unavailableSpine:"state:hot-uplink",...extra});
  const a5d5=(extra)=>f("a-g5","d-g5",PORTS.a5d5.s2,extra), a5b5=(extra)=>f("a-g5","b-g5",PORTS.a5d5.s2,extra), a5c5=(port,state)=>f("a-g5","c-g5",port,{unavailableSpine:state});

  const packs=[
    {id:"rails",group:"Rails and PXN",title:"Rails and PXN: who crosses the spine",
      summary:"GPU n of every server sits on rail n. Same rail inside an SU: one switch. Same rail across SUs: leaf, spine, leaf. Cross-rail: the spine, unless NCCL's PXN moves the data over NVLink to the GPU on the destination's rail first.",
      presets:[
        {id:"rail-local",label:"A·GPU3 → B·GPU3 (one switch)",flow:f("a-g3","b-g3",PORTS.def)},
        {id:"same-rail-su",label:"A·GPU3 → C·GPU3 (across SUs)",flow:f("a-g3","c-g3",PORTS.a3c3.s2)},
        {id:"cross-spine",label:"A·GPU3 → D·GPU5, PXN off",flow:f("a-g3","d-g5",PORTS.def,{pxn:false})},
        {id:"cross-pxn",label:"A·GPU3 → D·GPU5, PXN on",flow:f("a-g3","d-g5",PORTS.a5d5.s2)},
        {id:"pxn-local",label:"A·GPU3 → B·GPU5, PXN on",flow:f("a-g3","b-g5",PORTS.a5d5.s2)}],
      verify:["show ip route 172.16.3.5  ({leaves.su1-r3.name}: C·mlx5_3's /31 via each spine, eBGP ECMP; B·mlx5_3's /31 is connected)",
        "show ip bgp summary  (every rail leaf: one eBGP session per spine)",
        "nvidia-smi topo -m  ({servers.a.name}: GPU ↔ GPU over NVLink, GPU ↔ NIC on the same PCIe switch)",
        "NCCL_DEBUG=INFO  (NCCL logs the rings and trees it builds and whether PXN is used; NCCL_PXN_DISABLE=0 is the default)"]},
    {id:"ecn",group:"ECN and CNP",title:"ECN and CNP: the queue marks, the receiver notifies, the sender slows",
      summary:"An incast fills the queue toward D·GPU5. Between Kmin and Kmax WRED-ECN marks some packets CE; above Kmax every ECT packet. The receiving NIC sends a CNP to each sender's QP, in a strict class; each sender cuts its rate.",
      presets:[
        {id:"incast",label:"A·GPU5 → D·GPU5, incast above Kmin",flow:a5d5({unavailableSpine:"state:incast"})},
        {id:"ecn-below",label:"A·GPU5 → D·GPU5, below Kmin",flow:a5d5({unavailableSpine:"state:ecn-below"})},
        {id:"ecn-kmax",label:"A·GPU5 → D·GPU5, above Kmax",flow:a5d5({unavailableSpine:"state:ecn-kmax"})}],
      verify:["show policy-map type queuing  (the RoCE class: random-detect minimum-threshold 150 kbytes maximum-threshold 3000 kbytes drop-probability 7 weight 0 ecn)",
        "show queuing interface ethernet1/2  ({leaves.su2-r5.name}: qos-group 3 depth and WRED/ECN counters ≈)",
        "cat /sys/class/infiniband/mlx5_5/ports/1/hw_counters/np_cnp_sent  ({servers.d.name}: CNPs sent)",
        "cat /sys/class/infiniband/mlx5_5/ports/1/hw_counters/rp_cnp_handled  ({servers.a.name} and {servers.b.name}: CNPs handled)"]},
    {id:"lb",group:"Load balancing",title:"Load balancing: hash collisions and their fixes",
      summary:"Two elephant QPs hash onto the same leaf uplink while the others sit idle: CE on the uplink, PFC back to the server port, a victim flow. DLB moves the QP only at an idle gap; per-packet spray removes the collision but needs a receiver with out-of-order placement; BTH QP hashing, a second QP or static pinning avoid it.",
      presets:[
        {id:"hot-uplink",label:"A·GPU1 → C·GPU1, same uplink as an elephant",flow:hot()},
        {id:"hot-uplink-dlb-nogap",label:"… with DLB, no idle gap",flow:hot({lb:"dlb"})},
        {id:"hot-uplink-dlb",label:"… with DLB after an idle gap",flow:hot({lb:"dlb",unavailableSpine:"state:gap"})},
        {id:"hot-uplink-spray",label:"… with per-packet spray (ConnectX-7)",flow:hot({lb:"spray"})},
        {id:"spray-supernic",label:"A·GPU1 → D·GPU1, spray to a SuperNIC",flow:hot({destination:"d-g1",srcPort:PORTS.a1d1.s2,lb:"spray"})},
        {id:"selective-spray",label:"A·GPU1 → D·GPU1, policy-driven DLB",flow:hot({destination:"d-g1",srcPort:PORTS.a1d1.s2,lb:"selective-spray"})},
        {id:"high-entropy",label:"A·GPU1 → C·GPU1, BTH QP in the hash",flow:hot({lb:"high-entropy"})},
        {id:"entropy",label:"A·GPU1 → C·GPU1, a second QP",flow:hot({qpIndex:2,srcPort:PORTS.a1c1.s3})},
        {id:"pinning",label:"A·GPU1 → C·GPU1, static pinning",flow:hot({lb:"pinning"})}],
      verify:["show routing hash <src> <dst>  ({leaves.su1-r1.name}: the uplink an ECMP flow takes ≈; not for DLB groups)",
        "show hardware profile dlb  (DLB mode flowlet or per-packet, flowlet-aging, DLB interfaces, static pinning pairs)",
        "show ip load-sharing  (RoCEv2 queuepair in the hash, Silicon One 10.5(3)F)",
        "show queuing interface ethernet1/34  ({leaves.su1-r1.name}: the uplink to {spines.s2.name}, qos-group 3 ≈)",
        "show hardware profile spectrum-x  (adaptive routing and out-of-order placement negotiated with NVIDIA NICs, 10.6(1)F)"]},
    {id:"pfc",group:"PFC",title:"PFC and head-of-line blocking",
      summary:"A leaf whose ingress buffer for priority 3 crosses xoff pauses the link partner that feeds it: hop by hop, upstream, the whole priority. Flows to idle GPUs wait too. A NIC that never resumes is a storm; the watchdog drops instead of letting it spread.",
      presets:[
        {id:"pfc-victim",label:"A·GPU5 → C·GPU5, Spine-1 paused",flow:a5c5(PORTS.a5c5.s1,"state:pfc-1")},
        {id:"pfc-spread",label:"A·GPU5 → C·GPU5, pause spread to the NICs",flow:a5c5(PORTS.a5c5.s1,"state:pfc-3")},
        {id:"pfc-other-spine",label:"A·GPU5 → C·GPU5 via Spine-3",flow:a5c5(PORTS.a5c5.s3,"state:pfc-1")},
        {id:"storm",label:"A·GPU5 → D·GPU5, PFC storm",flow:a5d5({unavailableSpine:"state:storm"})}],
      verify:["show interface priority-flow-control  (RxPPP and TxPPP per port: who pauses whom)",
        "show queuing pfc-queue detail  (paused queues, the watchdog state)",
        "show running-config interface ethernet1/2  (priority-flow-control mode on, priority-flow-control watch-dog-interval on)",
        "ethtool -S enp6s0f0 | grep prio3_pause  ({servers.a.name}: PAUSE frames received)"]},
    {id:"lossless",group:"Lossless mistakes",title:"Lossless mistakes and the losses PFC cannot stop",
      summary:"A DSCP mismatch (the CVD's 24 on one leaf, 26 on the NICs) puts RoCE in the lossy class-default: fine until that queue fills, then tail drops. A bad optic corrupts frames: PFC is about congestion and cannot help. RoCE recovers with NAK and go-back-N.",
      presets:[
        {id:"dscp-24",label:"A·GPU5 → B·GPU5, leaf matches DSCP 24",flow:a5b5({mistakenQos:true})},
        {id:"dscp-24-drop",label:"… and class-default is full",flow:a5b5({mistakenQos:true,unavailableSpine:"state:default-full"})},
        {id:"crc",label:"A·GPU5 → B·GPU5, bad optic",flow:a5b5({unavailableSpine:"state:crc"})}],
      verify:["show policy-map interface ethernet1/1 input type qos  ({leaves.su1-r5.name}: which class counts the RoCE packets)",
        "show queuing interface ethernet1/2  (class-default tail drops ≈)",
        "show interface ethernet1/1 counters errors  (FCS-Err on the port from the bad optic; the egress port counts stomped CRC)",
        "ethtool -S enp6s0f0 | grep rx_crc_errors_phy  ({servers.b.name}: the stomped frames it discarded)",
        "show interface ethernet1/1 transceiver details  (optic power and alarms)"]},
    {id:"failures",group:"Failures and separation",title:"Failures and separation",
      summary:"A spine down: the leaves remove it as a next hop when its links go down (or BFD or the BGP hold timer fires), and ECMP rehashes onto the others. Storage marked with the RoCE DSCP shares the no-drop class with the collectives: a separate network or class keeps them apart.",
      presets:[
        {id:"spine-down",label:"A·GPU3 → C·GPU3, Spine-2 down",flow:f("a-g3","c-g3",PORTS.a3c3.s2,{unavailableSpine:"down:s2"})},
        {id:"storage-tc3",label:"Storage-1 → A·GPU0",flow:f("stor1","a-g0",PORTS.stor)}],
      verify:["show ip bgp summary  (the sessions to the spine that is down are Idle)",
        "show ip route  (3 next hops instead of 4 for every remote /31)",
        "show policy-map interface ethernet1/9 input type qos  ({leaves.su1-r0.name}: {storage.stor1.name} counted in the RoCE class)"]},
  ];

  const resolveFlow=(preset)=>({protocol:"UDP",dstPort:4791,traffic:"rdma-write",pxn:true,lb:"ecmp",mistakenQos:false,...preset.flow});
  const endpointOk=(cfg,id)=>{const m=/^([a-z]\w*)-g(\d+)$/.exec(id);return m?cfg.servers.some((s)=>s.id===m[1])&&Number(m[2])<cfg.rails:(cfg.storage??[]).some((s)=>s.id===id);};
  const faultOk=(cfg,v)=>{
    if (v===undefined) return true;
    const m=/^(state|down):(.+)$/.exec(v);
    return Boolean(m)&&(m[1]==="state"?(cfg.states??[]).some((s)=>s.id===m[2]):cfg.spines.some((s)=>s.id===m[2]));
  };
  const available=(p,cfg)=>p.flow.source!==p.flow.destination&&endpointOk(cfg,p.flow.source)&&endpointOk(cfg,p.flow.destination)&&faultOk(cfg,p.flow.unavailableSpine);
  const find=(cfg,type,id)=>cfg[type]?.find((x)=>x.id===id);
  function entitiesFor(pack,cfg) {
    const servers=new Set(), storage=new Set();
    for (const p of pack.presets.filter((x)=>available(x,cfg))) for (const id of [p.flow.source,p.flow.destination]) {
      const m=/^([a-z]\w*)-g\d+$/.exec(id);
      if (m) servers.add(m[1]); else storage.add(id);
    }
    return [...[...servers].map((id)=>({type:"servers",id})),...[...storage].map((id)=>({type:"storage",id})),
      ...cfg.leaves.map(({id})=>({type:"leaves",id})).filter(({id})=>find(cfg,"leaves",id)),...cfg.spines.map(({id})=>({type:"spines",id}))];
  }

  // NVIDIA Cumulus Linux (NVUE): words, verify commands and the presets with no NVIDIA source (dialects.js has the rulings).
  const NO_FLOWLET="Cumulus Linux has no flowlet mode: its adaptive routing (Spectrum-4) decides per packet, not at idle gaps. See the adaptive routing presets.";
  const cumulus={
    labels:{"hot-uplink-dlb-nogap":"… flowlet mode, no idle gap","hot-uplink-dlb":"… flowlet mode after an idle gap","hot-uplink-spray":"… with adaptive routing (ConnectX-7)",
      "spray-supernic":"A·GPU1 → D·GPU1, adaptive routing to a SuperNIC","selective-spray":"A·GPU1 → D·GPU1, adaptive routing, RoCE only","pinning":"A·GPU1 → C·GPU1, a port pinned to one uplink","dscp-24":"A·GPU5 → B·GPU5, leaf maps DSCP 24","incast":"A·GPU5 → D·GPU5, incast above the min-threshold","ecn-below":"A·GPU5 → D·GPU5, below the min-threshold","ecn-kmax":"A·GPU5 → D·GPU5, above the max-threshold","dscp-24-drop":"… and traffic class 0 is full"},
    unavailable:{"hot-uplink-dlb-nogap":NO_FLOWLET,"hot-uplink-dlb":NO_FLOWLET,
      "high-entropy":"Cumulus Linux's ECMP hash fields (nv show system forwarding ecmp-hash) have no RoCEv2 BTH field. A second QP (its own UDP source port) or adaptive routing spreads the QPs instead.",
      "pinning":"Cumulus Linux documents no pinning of a server port to one uplink."},
    packs:{
      rails:{verify:["nv show vrf default router rib ipv4 route 172.16.3.4/31  ({leaves.su1-r3.name}: C·mlx5_3's /31 via each spine, eBGP ECMP; B·mlx5_3's /31 is connected)",
        "nv show vrf default router bgp neighbor  (every rail leaf: one eBGP session per spine)",
        "nvidia-smi topo -m  ({servers.a.name}: GPU ↔ GPU over NVLink, GPU ↔ NIC on the same PCIe switch)",
        "NCCL_DEBUG=INFO  (NCCL logs the rings and trees it builds and whether PXN is used; NCCL_PXN_DISABLE=0 is the default)"]},
      ecn:{summary:"An incast fills the queue toward D·GPU5. Between the ECN min- and max-threshold the switch marks some packets CE; above the max-threshold every ECN-capable packet. The receiving NIC sends a CNP to each sender's QP, in the strict CNP class; each sender cuts its rate.",
        verify:["nv show qos roce  (mode lossless; congestion-control ECN on traffic class 3 with min-threshold, max-threshold and probability: the defaults are 146.48 KB, 1.43 MB and 100, the lab uses 150 KB, 3000 KB and 7)",
        "nv show interface swp2 qos roce counters  ({leaves.su2-r5.name}: tx-ecn-stats ecn-marked-packets, tx-roce-stats buffer usage ≈)",
        "cat /sys/class/infiniband/mlx5_5/ports/1/hw_counters/np_cnp_sent  ({servers.d.name}: CNPs sent)",
        "cat /sys/class/infiniband/mlx5_5/ports/1/hw_counters/rp_cnp_handled  ({servers.a.name} and {servers.b.name}: CNPs handled)"]},
      lb:{title:"Load balancing: hash collisions and adaptive routing",
        summary:"Two elephant QPs hash onto the same leaf uplink while the others sit idle: CE on the uplink, PFC back to the server port, a victim flow. Adaptive routing (Spectrum-4, off by default) sends each eligible RoCE packet to the less loaded uplink: no collision, but the receiver must place packets out of order (a SuperNIC). A second QP gives the hash another UDP source port.",
        verify:["sudo cl-ecmpcalc -i swp1 -s 172.16.1.1 -d 172.16.1.5 -p udp --sport 49155 --dport 4791  ({leaves.su1-r1.name}: the uplink an ECMP flow takes)",
        "nv show system forwarding ecmp-hash  (source-port on: the UDP source port is in the hash)",
        "nv show router adaptive-routing  (state enabled; per uplink: nv show interface swp34 router adaptive-routing)",
        "nv show interface swp34 qos roce counters  ({leaves.su1-r1.name}: the uplink to {spines.s2.name}, tx-ecn-stats)"]},
      pfc:{verify:["nv show interface swp2 counters qos pfc-stats  (switch-priority 3: rx-pause-frames and tx-pause-frames, who pauses whom)",
        "nv show interface swp2 qos pfc-watchdog  (enabled; traffic class 3 status OK or DEADLOCK, deadlock-count)",
        "nv show qos pfc-watchdog  (polling interval 100 ms, robustness 3)",
        "ethtool -S enp6s0f0 | grep prio3_pause  ({servers.a.name}: PAUSE frames received)"]},
      lossless:{summary:"A DSCP mismatch (one leaf's map hand-edited to 24, 26 on the NICs) puts RoCE in the lossy traffic class 0: fine until that queue fills, then tail drops. A bad optic corrupts frames: PFC is about congestion and cannot help. RoCE recovers with NAK and go-back-N.",
        verify:["nv show interface swp1 qos roce status  ({leaves.su1-r5.name}: the PCP/DSCP → switch priority map, the roce and cnp rows)",
        "nv show interface swp2 counters qos egress-queue-stats  (traffic-class 0: tx-uc-buffer-discards)",
        "nv show interface swp1 counters errors  (FCS errors on the port from the bad optic)",
        "ethtool -S enp6s0f0 | grep rx_crc_errors_phy  ({servers.b.name}: the stomped frames it discarded)"]},
      failures:{verify:["nv show vrf default router bgp neighbor  (the sessions to the spine that is down are not Established)",
        "nv show vrf default router rib ipv4 route  (3 next hops instead of 4 for every remote /31)",
        "nv show interface swp9 qos roce counters  ({leaves.su1-r0.name}: {storage.stor1.name} counted as RoCE)"]},
    },
  };
  // Edgecore Enterprise SONiC (sonic-cli): words, verify commands and the presets with no Enterprise SONiC source (dialects.js has
  // the rulings and the sources). ≈ marks what the sources do not show (output columns, a CLI spelling).
  const ARS_BY_ROUTE="Enterprise SONiC attaches ARS to routes (an ars object set by a route-map, applied by ip protocol any route-map …), not to a traffic class: the cited sources show no way to spray only the RoCE class. In a backend where every GPU route carries RoCE, ARS on those routes is the per-packet preset.";
  const sonic={
    labels:{"hot-uplink-dlb-nogap":"… ARS per flowlet, no idle gap","hot-uplink-dlb":"… ARS per flowlet after an idle gap","hot-uplink-spray":"… ARS per packet (ConnectX-7)",
      "spray-supernic":"A·GPU1 → D·GPU1, ARS per packet to a SuperNIC","selective-spray":"A·GPU1 → D·GPU1, spray the RoCE class only","pinning":"A·GPU1 → C·GPU1, a port pinned to one uplink",
      "high-entropy":"A·GPU1 → C·GPU1, RoCE QP in the hash","dscp-24":"A·GPU5 → B·GPU5, leaf maps only DSCP 24",
      "incast":"A·GPU5 → D·GPU5, incast above the minimum-threshold","ecn-below":"A·GPU5 → D·GPU5, below the minimum-threshold","ecn-kmax":"A·GPU5 → D·GPU5, above the maximum-threshold","dscp-24-drop":"… and traffic class 0 is full"},
    unavailable:{"selective-spray":ARS_BY_ROUTE,"pinning":"The cited Enterprise SONiC sources document no pinning of a server port to one uplink."},
    packs:{
      rails:{verify:["show ip route 172.16.3.4/31  ({leaves.su1-r3.name}: C·mlx5_3's /31 via each spine, eBGP ECMP; B·mlx5_3's /31 is connected)",
        "show bgp ipv4 unicast summary  (every rail leaf: one eBGP session per spine)",
        "nvidia-smi topo -m  ({servers.a.name}: GPU ↔ GPU over NVLink, GPU ↔ NIC on the same PCIe switch)",
        "NCCL_DEBUG=INFO  (NCCL logs the rings and trees it builds and whether PXN is used; NCCL_PXN_DISABLE=0 is the default)"]},
      ecn:{summary:"An incast fills the queue toward D·GPU5. Between the WRED minimum- and maximum-threshold (ecn green) the switch marks some packets CE; above the maximum-threshold the twin marks every ECN-capable packet (≈). The receiving NIC sends a CNP to each sender's QP, in the strict CNP queue; each sender cuts its rate.",
        verify:["show qos wred-policy  (the RoCE policy: green minimum-threshold, maximum-threshold, drop-probability and ecn green; the lab uses 150 KB, 3000 KB and 7, Supermicro recommends 500, 1500 and 20 at 400G)",
        "show queue wred-ecn counters  ({leaves.su2-r5.name}: queue 3 on Eth1/2, ECN-marked packets ≈)",
        "cat /sys/class/infiniband/mlx5_5/ports/1/hw_counters/np_cnp_sent  ({servers.d.name}: CNPs sent)",
        "cat /sys/class/infiniband/mlx5_5/ports/1/hw_counters/rp_cnp_handled  ({servers.a.name} and {servers.b.name}: CNPs handled)"]},
      lb:{title:"Load balancing: hash collisions and ARS",
        summary:"Two elephant QPs hash onto the same leaf uplink while the others sit idle: CE on the uplink, PFC back to the server port, a victim flow. ARS per flowlet moves the QP only at an idle gap; ARS per packet removes the collision but needs a receiver with out-of-order placement; the RoCE QP in the hash or a second QP spreads the QPs.",
        verify:["show ip route 172.16.1.4/31  ({leaves.su1-r1.name}: one eBGP next hop per spine; no per-flow hash command is documented, so the uplink one QP takes is ≈)",
        "show running-configuration | grep load-share  (ip load-share hash ipv4 … with the 5-tuple fields; ip load-share hash roce qpn adds the RoCE queue pair)",
        "show ars object default  (ARS path (re)assignment mode and the flowlet idle duration)",
        "show ars port-quality  (DLB Quality on egress ports: the quality [0-7] of each uplink)",
        "show ars bind  (where the ARS profile and the port profiles are bound)",
        "show queue wred-ecn counters  ({leaves.su1-r1.name}: queue 3 on the uplink to {spines.s2.name}, ECN-marked packets ≈)"]},
      pfc:{verify:["show qos interface Eth all priority-flow-control statistics  (per port and priority: PFC frames sent and received, who pauses whom; ≈ column names)",
        "show priority-flow-control watchdog  (the watchdog summary)",
        "show qos map pfc-priority-queue  (pfc-priority 3 → queue 3, the no-drop queue)",
        "ethtool -S enp6s0f0 | grep prio3_pause  ({servers.a.name}: PAUSE frames received)"]},
      lossless:{summary:"A DSCP mismatch (one leaf's DSCP-to-TC map replaced by hand with 24, 26 on the NICs) puts RoCE in the lossy traffic class 0: fine until that queue fills, then tail drops. A bad optic corrupts frames: PFC is about congestion and cannot help. RoCE recovers with NAK and go-back-N.",
        verify:["show qos map dscp-tc  ({leaves.su1-r5.name}: which traffic class DSCP 26 lands in; roce enable maps 24 and 26 to traffic class 3)",
        "show queue counters  (Eth1/2, queue 0: Drop/pkts ≈)",
        "show interface Eth1/1  ({leaves.su1-r5.name}: input errors from the bad optic ≈)",
        "ethtool -S enp6s0f0 | grep rx_crc_errors_phy  ({servers.b.name}: the stomped frames it discarded)"]},
      failures:{verify:["show bgp ipv4 unicast summary  (the sessions to the spine that is down are not Established)",
        "show ip route  (3 next hops instead of 4 for every remote /31)",
        "show queue counters  ({leaves.su1-r0.name}: {storage.stor1.name}'s packets counted in queue 3, the RoCE queue, on the port toward A·GPU0 ≈)"]},
    },
  };
  const overrides={cumulus,sonic};
  const kit=(d)=>{
    const o=overrides[d];
    if (!o) return Core.useCaseKit({schema,typeLabels,packs,available,resolveFlow,entitiesFor});
    const dPacks=packs.map((u)=>({...u,...(o.packs[u.id]??{}),presets:u.presets.map((p)=>({...p,label:o.labels[p.id]??p.label}))}));
    return Core.useCaseKit({schema,typeLabels,packs:dPacks,available:(p,cfg)=>!o.unavailable[p.id]&&available(p,cfg),resolveFlow,entitiesFor,
      unavailableReason:(p)=>o.unavailable[p.id]});
  };
  const kits={nxos:kit("nxos"),cumulus:kit("cumulus"),sonic:kit("sonic")};
  return {PORTS,...kits.nxos,forDialect:(d)=>kits[d]??kits.nxos};
})();

if (typeof module!=="undefined") module.exports=AiPacks;
