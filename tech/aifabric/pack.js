"use strict";
// AI Fabric technology pack: registers the RoCEv2 GPU backend model (Cisco NX-OS rail leaves and spines, NVIDIA NICs) with the core.
(() => {
  const Core = typeof PacketWalk!=="undefined" ? PacketWalk : require("../../core/registry.js");
  const Config = typeof AiConfig!=="undefined" ? AiConfig : require("./config.js");
  const Lab = typeof AiLab!=="undefined" ? AiLab : require("./model.js");
  const Packs = typeof AiPacks!=="undefined" ? AiPacks : require("./packs.js");
  const Dialects = typeof AiDialects!=="undefined" ? AiDialects : require("./dialects.js");

  const M=Lab.lib.MODE;
  const NV_LAB="In NVIDIA Cumulus Linux mode the same lab runs on Spectrum-4 switches (SN5600, labels only) with NVUE: two scalable units, 2 servers × 8 GPUs in each, one rail leaf per rail per SU (16 leaves), 4 spines, every link 400G (64×800G broken out 2×400G: a real switch names them swp1s0 and swp1s1, the twin keeps one swp number per 400G port), 1:1, 8 parallel 400G links to each spine drawn as one line; eBGP with a /31 per NIC, derived. QoS is nv set qos roce (NVUE defaults to lossless): trust pcp,dscp, DSCP 26 → switch priority 3 → traffic class 3 with PFC (the RoCE lossless pool), DSCP 48 → switch priority 6 → traffic class 6 strict priority for CNPs, everything else traffic class 0. The ECN thresholds shown are the lab's (150/3000 KB, probability 7 %); nv set qos roce defaults to 146.48 KB, 1.43 MB and probability 100. Adaptive routing (nv set router adaptive-routing state enabled, and per uplink) is off by default; NVIDIA supports it only on the NVIDIA Spectrum-X networking platform (Spectrum-4 or later switches, BlueField-3 SuperNICs as endpoints); enabling or disabling it reloads switchd, and it is mutually exclusive with resilient hashing. It is not supported on 800G links of a Spectrum-4 (the lab's links are 400G), and spreads adaptive-routing-eligible RoCEv2 packets per packet by queue occupancy and port utilization; the port decision takes one microsecond (fixed), and a custom profile sets the link-utilization threshold (default 70 %). Cumulus Linux has no flowlet mode, no pinning of a port to one uplink and no RoCEv2 BTH field in the ECMP hash: those presets are unavailable. The PFC watchdog is enabled per port (nv set interface swpN qos pfc-watchdog). Cut-through is always on for Spectrum (it cannot be disabled); CRC stomping on Spectrum is ≈. Host commands (mlnx_qos, ethtool, the RDMA hw_counters) are the same as with any switch.";
  const NV_LINKS=[["NVIDIA Cumulus Linux: RDMA over Converged Ethernet (RoCE)","https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-1-and-Switch-Ports/Quality-of-Service/RDMA-over-Converged-Ethernet-RoCE/"],
    ["NVIDIA Cumulus Linux: Quality of Service","https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-1-and-Switch-Ports/Quality-of-Service/"],
    ["NVIDIA Cumulus Linux: ECMP and adaptive routing","https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-3/Routing/Equal-Cost-Multipath-Load-Sharing/"],
    ["NVUE reference: adaptive routing (default disabled)","https://docs.nvidia.com/networking-ethernet-software/nvue-reference/Set-and-Unset-Commands/Adaptive-Routing"],
    ["NVIDIA Spectrum-X: adaptive routing and SuperNIC reordering","https://developer.nvidia.com/blog/optimize-large-scale-ai-workloads-with-nvidia-spectrum-x/"],
    ["IEEE 802.1Qbb-2011 Priority-based Flow Control","https://web.ics.purdue.edu/~vshriva/courses/papers/8021Qbb_2011.pdf"],
    ["RFC 3168: ECN","https://www.rfc-editor.org/rfc/rfc3168"],
    ["NVIDIA DOCA: DCQCN parameters","https://networking-docs.nvidia.com/doca/sdk/dcqcn-cc-parameters"],
    ["NVIDIA NCCL 2.12: PXN","https://developer.nvidia.com/blog/doubling-all2all-performance-with-nvidia-collective-communication-library-2-12/"],
    ["NCCL environment variables","https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/env.html"]];
  // Vendor dialects: the same model, lab and use cases; the words and switch commands change (dialects.js).
  const DIALECTS=[["nxos","Cisco NX-OS","Cisco"],["cumulus","NVIDIA Cumulus Linux","NVIDIA"]];
  const nv=(d)=>d==="cumulus", P=Dialects.util.labText;
  const make=(dialect)=>({
    id:"aifabric",
    dialect,
    dialects:DIALECTS,
    forDialect:(d)=>variants[d]??variants.nxos,
    name:"AI Fabric",
    title:"AI backend fabric (RoCEv2, rail-optimized)",
    sample:Config.demo,
    validate:Config.validate,
    trace:(cfg,index,flow)=>Lab.trace(cfg,index,{...flow,dialect}),
    useCases:Packs.forDialect(dialect),
    ui:{
      viewLabel:"AI BACKEND FABRIC",
      tagline:"Follow one RoCEv2 RDMA WRITE through a rail-optimized GPU backend: the NIC's DSCP, the no-drop class, the leaf's uplink choice, ECN marks and the CNP back to every sender, PFC PAUSE upstream hop by hop, and the losses lossless cannot stop.",
      summary:(cfg,index)=>({title:cfg.sus.length+" SUs · "+cfg.rails+" rails · "+cfg.leaves.length+" leaves · "+cfg.spines.length+" spines · "+(nv(dialect)?"SN5600 (Spectrum-4)":cfg.hardware.switch)+" · "+(nv(dialect)?Dialects.terms.cumulus.mode[cfg.loadBalancing.mode]??"ECMP (5-tuple hash)":M[cfg.loadBalancing.mode]),
        cards:[...cfg.sus.map((su)=>({title:su.name,info:cfg.servers.filter((s)=>s.su===su.id).map((s)=>s.name+" ("+s.nic.model+")").join(", ")+" · rail leaves "+cfg.leaves.filter((l)=>l.su===su.id).map((l)=>l.name).join(", ")})),
          {title:"Spines",info:cfg.spines.map((s)=>s.name+" "+s.loopback).join(", ")+" · every leaf has 8 parallel 400G links to each, drawn as one line (1:1)"},
          nv(dialect)?{title:"QoS "+cfg.leafQos,info:"nv set qos roce (lossless): DSCP "+cfg.hostQos.roceDscp+" → switch priority "+cfg.hostQos.pfcPriority+" → traffic class 3 no-drop (PFC, ECN 150/3000 KB), DSCP "+cfg.hostQos.cnpDscp+" → switch priority "+cfg.hostQos.cnpPriority+" → traffic class 6 strict (CNP), traffic class 0 lossy · MTU 9216"}
            :{title:"QoS "+cfg.leafQos,info:"DSCP "+cfg.hostQos.roceDscp+" → qos-group 3 no-drop (PFC priority "+cfg.hostQos.pfcPriority+", WRED-ECN 150/3000 KB), DSCP "+cfg.hostQos.cnpDscp+" → qos-group 7 strict (CNP), class-default lossy · MTU 9216"},
          nv(dialect)?{title:"Hardware",info:"SN5600 · Spectrum-4 51.2T · 64×800G (2×400G breakout: swp1s0 and swp1s1 on a real switch; the twin keeps one swp number per 400G port) (labels only)"}
            :{title:"Hardware",info:cfg.hardware.switch+" · "+cfg.hardware.asic+" · "+cfg.hardware.buffer+" · "+cfg.hardware.ports+" (labels only)"},
          ...(cfg.storage??[]).map((s)=>({title:s.name,info:s.ip+" on "+index.leaves.get(s.leaf).name+" "+(nv(dialect)?P(s.leafPort):s.leafPort)+" · DSCP "+s.dscp}))]}),
      focusTargets:(cfg)=>[...cfg.leaves,...cfg.spines].map(({id,name})=>[id,name]),
      endpoints:(cfg,index)=>[...[...index.gpus.values()].map((g)=>[g.id,g.name+" · "+g.ip+" ("+index.leaves.get(g.leaf).name+")"]),
        ...(cfg.storage??[]).map((s)=>[s.id,s.name+" · "+s.ip])],
      failable:{label:"Congestion state / failure",choices:(cfg)=>[...(cfg.states??[]).map((s)=>["state:"+s.id,nv(dialect)?P(s.name):s.name]),...cfg.spines.map((s)=>["down:"+s.id,s.name+" down"])]},
      options:[{key:"pxn",label:"PXN (NCCL)",default:true,title:"Cross-rail writes go over NVLink to the GPU on the destination's rail first (NCCL default)"},
        nv(dialect)?{key:"mistakenQos",label:"Leaf maps DSCP 24",default:false,title:"One rail leaf's DSCP map puts 24, not 26, in switch priority 3 while the NICs mark 26"}
          :{key:"mistakenQos",label:"Leaf matches DSCP 24",default:false,title:"One rail leaf (the CVD example) matches DSCP 24 for the RoCE class while the NICs mark 26"}],
      traffic:[["rdma-write","RoCEv2 RDMA WRITE"]],
      checkFlow:(flow)=>flow.protocol!=="UDP"||flow.dstPort!==4791?"RoCEv2 uses UDP destination port 4791: set the protocol to UDP and the destination port to 4791.":"",
      flowFacts:(run)=>[["Operation","RDMA WRITE, 1 MiB → 256 packets at PMTU 4096 (this is the first)"],
        ...(run.sNic&&run.dNic?[["QP pair",(run.sNic.qp?"0x"+run.sNic.qp.toString(16):"?")+" → 0x"+run.dNic.qp.toString(16)],["GPU ↔ NIC",run.source.name+" ↔ "+run.sNic.dev+(run.pxn?" (via NVLink, PXN)":"")],
          ["Receiving NIC reorders",run.dNic.reorder?"yes (out-of-order placement)":"no"]]:[]),
        ["PXN",run.pxn?"on (NCCL)":"off or not needed"],["Load balancing",run.lb],["Congestion state",run.state],
        ["Host QoS","trust dscp, PFC on priority 3, NCCL_IB_TC=106 (set by the operator; NCCL's default is 0/AUTO)"]],
      choices:(of,cfg)=>(cfg[of]??[]).map(({id,name})=>[id,name??id]),
      mapperIntro:"Replace the sample names with your own: servers, rail leaves, spines, the storage target. IDs stay the same, so the traces keep working. NIC addresses, QoS profiles, the load-balancing mode and the congestion states are in the JSON editor.",
      editorIntro:"Import a Packet Walk AI Fabric JSON file or edit it below: sus, rails, leaves (su, rail, loopback, asn, design), spines, links (leaf, spine, leafPort, spinePort, speed), servers (su, nvlink, nic {model, reorder}, nics per rail {dev, netdev, leafPort, ip, mac, qpBase}), "+
        "hostQos, qosProfiles (classes with match dscp, group, noDrop, pfcPriority, ecn {kminKB, kmaxKB, pmax, weight}, strict), leafQos, spineQos, mistakenQos, loadBalancing (mode, flowletUs, pins), storage, background flows and states. Valid configurations are saved in this browser.",
      notes:[nv(dialect)?NV_LAB:"The lab is a rail-optimized RoCEv2 backend: two scalable units, 2 servers × 8 GPUs in each, one rail leaf per rail per SU (16 leaves), 4 spines, every link 400G (64×800G switches broken out 2×400G), 1:1: 32×400G down and 32×400G up per leaf, that is 8 parallel 400G links to each spine, drawn as one line per spine. The hash picks one of the 32 next hops (which member is ≈); a hot uplink is one 400G member. eBGP with a /31 per NIC; the routing tables are derived. The NX-OS QoS follows the Cisco CVD for the AI/ML blueprint (WRED-ECN 150/3000 KB, marking probability 7 % at Kmax, weight 0; pause pfc-cos 3; priority level 1 for CNPs; MTU 9216; PFC watchdog), with DSCP 26 as in NDFC and on the NVIDIA NICs. Hardware names are labels, never inputs.",
        "Every GPU node has four networks: backend (this one), frontend, storage and management; storage and frontend may be converged. Only the backend is walked; one storage target shows what sharing the no-drop class means.",
        "Congestion is a picked state, not a simulation: queue depths come from the state; DCQCN rate curves, PFC storms over time and PFC deadlocks (cyclic buffer dependencies) are explained in text. The ECMP hash is the model's own (≈): the ASIC's fields, hash and seed differ; the lesson (one QP = one 5-tuple = one uplink, the UDP source port is the entropy) does not. CNPs are drawn back through the data's spine (≈).",
        ((t)=>nv(dialect)?t.replace("and Nexus Dashboard job correlation","and NetQ"):t)("Not modelled: InfiniBand, NCCL algorithms (rings and trees become point-to-point RDMA WRITEs between GPU pairs), Ultra Ethernet Transport and scheduled (cell) fabrics, lossy RoCE, h-WCMP, IPv6, EVPN multi-tenant backends, RDMA READ, SEND and atomics, connection setup, ARP, BGP itself, telemetry (flow telemetry, INT) and Nexus Dashboard job correlation, SHARP, packet trimming, MACsec, DPUs as endpoints.")],
      links:nv(dialect)?NV_LINKS:[["Cisco Data Center Networking Blueprint for AI/ML Applications","https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cisco-data-center-networking-blueprint-for-ai-ml-applications.html"],
        ["Cisco Validated Design for the AI/ML blueprint","https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cvd-for-data-center-networking-blueprint-for-ai.html"],
        ["NX-OS 10.6(x) unicast routing: Dynamic Load Balancing","https://www.cisco.com/c/en/us/td/docs/dcn/nx-os/nexus9000/106x/configuration/unicast-routing-configuration/cisco-nexus-9000-series-nx-os-unicast-routing-configuration-guide/m-configure-dynamic-load-balancing.html"],
        ["IEEE 802.1Qbb-2011 Priority-based Flow Control","https://web.ics.purdue.edu/~vshriva/courses/papers/8021Qbb_2011.pdf"],
        ["RFC 3168: ECN","https://www.rfc-editor.org/rfc/rfc3168"],
        ["Nexus 9000 Cloud Scale: CRC errors, cut-through and stomped CRC","https://www.cisco.com/c/en/us/support/docs/switches/nexus-9000-series-switches/216239-nexus-9000-cloud-scale-asic-crc-identif.html"],
        ["NVIDIA DOCA: DCQCN parameters","https://networking-docs.nvidia.com/doca/sdk/dcqcn-cc-parameters"],
        ["NVIDIA NCCL 2.12: PXN","https://developer.nvidia.com/blog/doubling-all2all-performance-with-nvidia-collective-communication-library-2-12/"],
        ["NCCL environment variables","https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/env.html"]],
    },
  });
  const variants={nxos:make("nxos"),cumulus:make("cumulus")};
  Core.registerTech(variants.nxos);
})();
