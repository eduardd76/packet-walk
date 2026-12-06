"use strict";
// AI Fabric vendor dialects: one model, the words (terms) and the switch commands (check) per vendor.
// nxos: Cisco NX-OS on Nexus 9000 (the Cisco CVD for the AI/ML blueprint). cumulus: NVIDIA Cumulus Linux with NVUE on a Spectrum-4
// switch (SN5600). Host steps (NIC, NCCL, Linux) are the same in every dialect and stay in model.js.
//
// NVIDIA rulings (primary sources only, fetched 2026-12-02; Cumulus Linux 5.19 user guide, NVUE 5.x command reference):
// - Adaptive routing is OFF by default: "nv set router adaptive-routing state" and "nv set interface <id> router adaptive-routing
//   state": "The default setting is disabled" (introduced in Cumulus Linux 5.1.0; 5.14 and earlier: "enable on"). It needs a
//   Spectrum-4 or later switch (5.6+), is per packet ("forwards adaptive routing eligible packets to the less loaded path for each
//   packet"), covers "RoCE2 unicast traffic that is adaptive routing eligible", and is not supported on 800G links of a Spectrum-4,
//   on SVIs, subinterfaces or bonds. How a packet becomes eligible is not documented (≈). Cisco's NX-OS DLB guide says "On NVIDIA
//   Spectrum switches, adaptive routing is enabled by default": NVIDIA's own reference says disabled, and the twin follows it.
//   https://docs.nvidia.com/networking-ethernet-software/nvue-reference/Set-and-Unset-Commands/Adaptive-Routing
//   https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-3/Routing/Equal-Cost-Multipath-Load-Sharing/
// - RoCE: "NVUE defaults to RoCE lossless" (nv set qos roce; lossy: nv set qos roce mode lossy). Switch priority 3 → traffic
//   class 3 (RoCE, DWRR 50 %), switch priority 6 → traffic class 6 (CNP, strict priority), PFC on switch priority 3 (lossless
//   only), RoCE DSCP 26 and CNP DSCP 48 (nv show interface <id> qos roce status), DSCP 24–31 → switch priority 3, trust pcp,dscp,
//   ECN on traffic class 3: min-threshold 146.48 KB, max-threshold 1.43 MB, probability 100 (the lab keeps its own 150/3000 KB, 7).
//   Above the max-threshold Cumulus Linux "marks all ECN-capable packets" (Quality of Service page). Counters: nv show interface <id> qos roce counters (tx-ecn-stats
//   ecn-marked-packets, tx-cnp-stats, rx-/tx-pfc-stats pause-packets).
//   https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-1-and-Switch-Ports/Quality-of-Service/RDMA-over-Converged-Ethernet-RoCE/
// - QoS: nv show interface <id> counters qos egress-queue-stats (tx-uc-buffer-discards, wred-discards) | pfc-stats (rx-/tx-pause-frames)
//   | port-stats (ecn-marked-packets); PFC watchdog per port (nv set interface <id> qos pfc-watchdog; polling 100 ms, robustness 3;
//   it stops processing received PAUSE for the priority and discards packets to that egress queue until the storm clears).
//   https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-1-and-Switch-Ports/Quality-of-Service/
// - ECMP: nv show system forwarding ecmp-hash (source and destination port on by default; no RoCEv2 BTH field), sudo cl-ecmpcalc
//   for the next hop of one flow, nv show vrf default router rib ipv4 route <prefix>. No flowlet mode and no static pinning are
//   documented: those presets are unavailable on NVIDIA.
// - Cut-through: "Cut-through is disabled by default on all chips with the exception of Spectrum" and cannot be disabled on
//   Spectrum (Quality of Service page). CRC stomping on Spectrum is not documented (≈).
// - Adaptive routing "is only supported on the NVIDIA Spectrum-X networking platform"; enabling or disabling it reloads switchd;
//   "Resilient hashing and adaptive routing are mutually exclusive"; the port decision takes one microsecond (fixed); a custom
//   profile sets the link-utilization threshold (default 70 %) (ECMP page and NVUE reference above).
//
// sonic: Edgecore Enterprise SONiC (Broadcom's distribution, sonic-cli) on Edgecore AIS800-64D (Tomahawk 5, 64×800G). Rulings
// (fetched 2026-12-06; every command below is from one of these sources or carries ≈):
// - roce enable {force-defaults} needs a restart and applies the RoCEv2 lossless buffer, WRED/ECN, scheduler and QoS-map defaults
//   (Supermicro Enterprise Advanced SONiC 4.5 quick start guide pp.55–68). Its output on Dell Enterprise SONiC SN-4.5.1: qos map
//   dscp-tc ROCE: dscp 24,26 traffic-class 3, dscp 4 traffic-class 4, dscp 48 traffic-class 6, every other DSCP traffic-class 0;
//   traffic-class 3 queue 3, traffic-class 6 queue 6, traffic-class 0-2,5,7 queue 0; traffic-class 3 priority-group 3; per port
//   priority-flow-control priority 3 (and 4), queue 3 wred-policy ROCE, scheduler-policy ROCE (queue 6 strict), and the PFC
//   watchdog: priority-flow-control watchdog on detect-time 200, watchdog action drop, watchdog restore-time 400 (Dell, "AI Fabrics
//   NVIDIA Spectrum with Dell SONiC, proof of concept"). Supermicro: "PFC is enabled specifically for Traffic Class 3"; CNPs use
//   DSCP 48 and traffic class 6. WRED: qos wred-policy <name>, green minimum-threshold … maximum-threshold … drop-probability …,
//   ecn green; Supermicro recommends 500/1500/20 at 400G and above. What the ASIC does above the maximum threshold: not stated (≈).
// - Show commands: show qos map dscp-tc|tc-queue|tc-pg|pfc-priority-queue, show qos scheduler-policy, show buffer pool (Supermicro);
//   show queue wred-ecn counters, show qos interface Eth all priority-flow-control statistics, show queue counters, show interface
//   counters, show queue watermark unicast (Dell PoC); show qos wred-policy (Dell QoS brief); show priority-flow-control watchdog
//   (Dell Ansible collection). Column names of these outputs are not in the sources (≈).
// - ECMP: ip load-share hash ipv4 … (Dell KB 000220698), ip load-share hash roce qpn (Dell Ansible sonic_ecmp_load_share; Supermicro
//   lists "QPN-aware hashing"); show ip route for the next hops. No per-flow hash calculator is documented (≈).
// - ARS (Adaptive Routing and Switching): ars profile, ars bind profile, ars port-profile + enable, ars bind <port-profile> per
//   uplink, ars object, route-map … set ars-object, ip protocol any route-map … (Dell QoS brief, Supermicro). Path reassignment
//   modes fixed, flowlet-quality, flowlet-random, packet-quality, packet-random; idle-time 16–32767 µs (Dell Ansible sonic_ars:
//   the mode's CLI spelling is not shown, ≈). show ars object default prints "ARS path (re)assignment mode: Per flow-let quality"
//   and "Idle duration to classify a flow-let in a macro flow: 80 microsecond(s)"; show ars port-quality prints "DLB Quality on
//   egress ports:" (Supermicro). ARS is attached to routes, not to a traffic class: no source sprays one class only, and none pins
//   a port to an uplink, so those presets are unavailable.
// - Ports: interface-naming standard, Eth1/N; a 2×400G breakout names Eth1/N/1 and Eth1/N/2 (Dell PoC). Cut-through and CRC
//   stomping on Tomahawk 5: not in the sources (≈).
const AiDialects = (() => {
  // Port names: the lab's Eth1/N (or Ethernet1/N) is swpN on Cumulus Linux; anything else is kept.
  const swp=(p)=>String(p).replace(/^(?:Eth|Ethernet)1\/(\d+)$/,"swp$1");
  const swpText=(t)=>typeof t==="string"?t.replace(/\b(?:Ethernet|Eth)1\/(\d+)\b/g,"swp$1"):t;
  // Lab text (state names) the Cumulus way: swpN ports, and the lossy class is traffic class 0.
  const labText=(t)=>typeof t==="string"?swpText(t).replace(/\bclass-default\b/g,"traffic class 0").replace(/\bKmin\b/g,"the min-threshold").replace(/\bKmax\b/g,"the max-threshold"):t;

  const terms={
    nxos:{
      trust:"dscp", trusts:(leaf,dscp,id,g,cls)=>leaf+" trusts DSCP: "+dscp+" matches class "+id+" → "+cls,
      policyFact:(d)=>["Policy matches","DSCP "+d+" for the RoCE class"], fix:"Fix the match",
      kmin:"Kmin", kmax:"Kmax", wred:"WRED-ECN", wredKey:"WRED", wredMarks:"WRED with ECN marks instead of dropping ECN-capable packets.",
      ct:"(≈ for the G200)", ctFact:"cut-through (400G → 400G, ≈): CRC stomped", stompNote:"",
      class:(g)=>"qos-group "+g, port:(p)=>p, cmdPort:(p)=>p.replace(/^Eth/,"ethernet"),
      noDrop:(p)=>"pause pfc-cos "+p, cnpClass:"qos-group 7, priority level 1 (strict)",
      pauseMac:"0180.c200.0001",
      dflt:"class-default", lossy:(g)=>"class-default → qos-group "+g+" (lossy, no ECN, no PFC)", asic:"the G200",
      aboveKmax:"Above the WRED maximum threshold (Kmax) the switch ECN-marks every outgoing ECT packet of the queue; it does not drop them.",
      pmax:(e)=>"marking probability "+e.pmax+" % at Kmax (the "+e.pmax+" in drop-probability … ecn is a marking probability, not a drop rate)",
      oooYes:(n)=>n.name+" places out-of-order packets directly in memory (out-of-order placement, enabled together with adaptive routing by the Spectrum-X pairing: NVIDIA Spectrum-4 switches, or a Nexus with hardware profile spectrum-x, 10.6(1)F, which needs feature lldp).",
      oooNo:(n)=>n.name+" ("+n.model+") has out-of-order placement off (no adaptive routing negotiated with it), so a PSN ahead of the expected one is a sequence error: it discards the packet.",
      mismatch:(leaf,dscps,dscp,g)=>leaf+" was built from Cisco's blueprint example (match dscp "+dscps+" for the RoCE class) and meets NICs left at NVIDIA's default "+dscp+": both values are valid, they only have to agree. Here they do not, so no class matches, so the packet falls into class-default, qos-group "+g+": lossy, no ECN profile, no PFC.",
      watchdog:()=>"The PFC watchdog (priority-flow-control watch-dog-interval on) sees the queue paused too long and shuts that no-drop queue: it ignores further PAUSE on it and drops what is queued and what arrives for it, so the pause does not spread through the fabric. It restores the queue on its own when the PAUSE frames stop.",
      anomaly:"This is the anomaly in Cisco's deck (DC-AI-Era p.48)\"server-facing interfaces congested due to ECN and PFC counts\", traced back to an uplink hash imbalance: the ECN marks are counted here on the uplink, the PFC pause on the server port.",
      reorderNeed:" The cost moves to the receiver: packets of one QP take different paths and arrive out of order whenever the paths are skewed, so the receiving NIC needs out-of-order placement (a SuperNIC, enabled toward a Nexus by hardware profile spectrum-x). That is why Cisco pairs PLB with it.",
      mode:{ecmp:"ECMP (5-tuple hash)","high-entropy":"ECMP on the RoCEv2 BTH destination QP",dlb:"DLB (flowlet)",spray:"per-packet load balancing (PLB)",
        "selective-spray":"policy-driven DLB (selective spray: per-packet for the RoCE class)",pinning:"ECMP static pinning"},
      noLb:[],
    },
    cumulus:{
      trust:"pcp,dscp (nv set qos roce)", trusts:(leaf,dscp,id,g,cls)=>leaf+" trusts PCP and DSCP (trust pcp,dscp): its DSCP map puts "+dscp+" in switch priority "+g+" → "+cls,
      policyFact:(d)=>["DSCP map","DSCP "+d+" → switch priority 3 (the RoCE class)"], fix:"Fix the map",
      kmin:"min-threshold", kmax:"max-threshold", wred:"ECN (congestion-control)", wredKey:"ECN", wredMarks:"With ECN on, the switch marks ECN-capable packets instead of dropping them.",
      ct:"(always on for Spectrum)", ctFact:"cut-through (always on for Spectrum): CRC stomped ≈", stompNote:"; ≈ on Spectrum, where NVIDIA does not document it",
      class:(g)=>"traffic class "+g, port:swp, cmdPort:swp,
      noDrop:(p)=>"PFC on switch priority "+p+", RoCE lossless pool", cnpClass:"switch priority 6 → traffic class 6 (strict priority)",
      pauseMac:"0180.c200.0001",
      dflt:"traffic class 0", lossy:(g)=>"switch priority "+g+" → traffic class "+g+" (lossy, no PFC)", asic:"Spectrum-4",
      aboveKmax:"Above the ECN max-threshold the switch marks every ECN-capable packet of the queue CE (NVIDIA: Cumulus Linux \"marks all ECN-capable packets when buffer congestion crosses this threshold\"); it does not drop them.",
      pmax:(e)=>"marking probability "+e.pmax+" % at the max-threshold (the lab's value; nv set qos roce defaults to probability 100)",
      oooYes:(n)=>n.name+" places out-of-order packets directly in memory (out-of-order placement: the Spectrum-X pairing of Spectrum-4 adaptive routing with BlueField-3 SuperNICs relies on it).",
      oooNo:(n)=>n.name+" ("+n.model+") is not a SuperNIC: NVIDIA supports adaptive routing only on the NVIDIA Spectrum-X networking platform (Spectrum-4 switches with BlueField-3 SuperNICs as the endpoints), so adaptive routing toward this NIC is an unsupported combination, not just a slow one. Its out-of-order placement is off, so a PSN ahead of the expected one is a sequence error: it discards the packet.",
      mismatch:(leaf,dscps,dscp,g)=>leaf+"'s DSCP map was edited by hand (DSCP "+dscps+" → switch priority 3, the value of some vendors' examples) and meets NICs left at NVIDIA's default "+dscp+": both values are valid, they only have to agree. Here they do not: "+dscp+" maps to switch priority "+g+" → traffic class "+g+": lossy, no PFC. (nv set qos roce alone maps DSCP 24–31 to switch priority 3, so this mistake needs a hand-edited map.)",
      watchdog:(port)=>"The PFC watchdog (nv set interface "+port+" qos pfc-watchdog, enabled here; it polls every 100 ms and acts after 3 intervals by default) declares traffic class 3 in DEADLOCK: it stops processing the PAUSE frames received for that priority and discards the packets for that egress queue until the storm clears, so the pause does not spread through the fabric.",
      anomaly:"This is the classic AI-fabric anomaly, \"server-facing interfaces congested, with ECN and PFC counts\", traced back to an uplink hash imbalance: the ECN marks are counted here on the uplink, the PFC pause on the server port.",
      reorderNeed:" The cost moves to the receiver: packets of one QP take different paths and arrive out of order whenever the paths are skewed, so the receiving NIC needs out-of-order placement: the BlueField-3 SuperNIC of the Spectrum-X pairing.",
      mode:{ecmp:"ECMP (5-tuple hash)",spray:"adaptive routing (per packet, Spectrum-4)","selective-spray":"adaptive routing (AR-eligible RoCEv2 only)"},
      noLb:["high-entropy","dlb","pinning"],
      // Adaptive routing in place of NX-OS per-packet and policy-driven DLB.
      ar:(selective,dscp,port)=>(selective?"On Cumulus Linux, spraying only the RoCE class is the same feature as plain adaptive routing: adaptive routing always acts only on adaptive-routing-eligible packets, RoCEv2 unicast (how the ASIC decides eligibility is not documented, ≈), and other traffic keeps the ECMP hash; there is no separate selective knob. This packet (DSCP "+dscp+", RoCEv2) is eligible. ":"")+
        "Adaptive routing (Spectrum-4; nv set router adaptive-routing state enabled and the same on each uplink, e.g. nv set interface "+port+" router adaptive-routing state enabled: off by default) sends each eligible packet to the less loaded uplink, by queue occupancy and port utilization.",
      notAr:(dscp)=>"Adaptive routing acts only on adaptive-routing-eligible RoCEv2 packets (≈: the eligibility rule is not documented). This packet is in traffic class 0, not the RoCE class, so the twin keeps it on the ECMP hash: ",
      osName:"Cumulus Linux",
    },
    sonic:{
      osName:"Enterprise SONiC",
      trust:"DSCP (qos-map dscp-tc ROCE)", trusts:(leaf,dscp,id,g,cls)=>leaf+" classifies by DSCP: its DSCP-to-TC map (qos map dscp-tc ROCE, from roce enable) puts "+dscp+" in "+cls,
      policyFact:(d)=>["DSCP map","dscp "+d+" traffic-class 3 (the RoCE class)"], fix:"Fix the map",
      kmin:"minimum-threshold", kmax:"maximum-threshold", wred:"WRED-ECN (ecn green)", wredKey:"WRED", wredMarks:"With ecn green on the WRED policy, the switch marks ECN-capable packets instead of dropping them.",
      ct:"(≈ for Tomahawk 5)", ctFact:"cut-through (400G → 400G, ≈): CRC stomped", stompNote:"; ≈ on Tomahawk 5, where the cited sources do not document it",
      class:(g)=>"traffic class "+g, port:(p)=>p, cmdPort:(p)=>p,
      noDrop:(p)=>"priority-flow-control priority "+p+", priority group "+p+" lossless", cnpClass:"traffic class 6 → queue 6 (strict)",
      pauseMac:"0180.c200.0001",
      dflt:"traffic class 0", lossy:(g)=>"traffic class "+g+" → queue "+g+" (lossy, no PFC)", asic:"Tomahawk 5",
      aboveKmax:"Above the WRED maximum-threshold the twin marks every ECN-capable packet of the queue CE (≈: the cited Enterprise SONiC sources do not say whether the ASIC marks or drops ECN-capable packets there).",
      pmax:(e)=>"marking probability "+e.pmax+" % at the maximum-threshold (the lab's value; on a WRED policy with ecn green the drop-probability applies as a marking probability to ECN-capable packets, ≈)",
      oooYes:(n)=>n.name+" places out-of-order packets directly in memory (out-of-order placement, a SuperNIC feature; ≈: the cited Enterprise SONiC sources do not say how it is enabled toward a Broadcom ARS fabric).",
      oooNo:(n)=>n.name+" ("+n.model+") has out-of-order placement off, so a PSN ahead of the expected one is a sequence error: it discards the packet.",
      mismatch:(leaf,dscps,dscp,g)=>leaf+"'s DSCP-to-TC map was replaced by hand (dscp "+dscps+" traffic-class 3, the value of some vendors' examples) and meets NICs left at NVIDIA's default "+dscp+": both values are valid, they only have to agree. Here they do not: "+dscp+" falls into traffic class "+g+" → queue "+g+": lossy, no PFC. (roce enable alone maps both 24 and 26 to traffic class 3, so this mistake needs a hand-edited map.)",
      watchdog:(port)=>"The PFC watchdog (on "+port+": priority-flow-control watchdog on detect-time 200, watchdog action drop and watchdog restore-time 400, the values in Dell's Enterprise SONiC AI-fabric guide; ≈ milliseconds) finds the queue paused past the detect time and, with action drop, drops what is queued and what arrives for it, so the pause does not spread through the fabric. It restores the queue after the restore time once the PAUSE frames stop.",
      anomaly:"This is the classic AI-fabric anomaly, \"server-facing interfaces congested, with ECN and PFC counts\", traced back to an uplink hash imbalance: the ECN marks are counted here on the uplink, the PFC pause on the server port.",
      reorderNeed:" The cost moves to the receiving NIC: packets of one QP take different paths and arrive out of order whenever the paths are skewed, so it needs out-of-order placement (a SuperNIC).",
      mode:{ecmp:"ECMP (5-tuple hash)","high-entropy":"ECMP with the RoCE QP in the hash (ip load-share hash roce qpn)",dlb:"ARS per flowlet (flowlet-quality)",spray:"ARS per packet (packet-quality)"},
      noLb:["selective-spray","pinning"],
      // ARS in place of NX-OS DLB (flowlet) and PLB (per packet); the QP number in the ECMP hash in place of the BTH hash.
      flowlet:{
        noGap:(us,hashText)=>"ARS per flowlet (Adaptive Routing and Switching; path reassignment mode flowlet-quality, the mode of the default ars object in Supermicro's guide): a new flowlet, and with it a new uplink choice by port quality, starts only after an idle gap longer than the ars object's idle-time ("+us+" µs, the lab's value; Supermicro's default object shows 80 µs). A streaming RDMA elephant rarely pauses that long, so this QP keeps its current uplink (≈: ARS placed the current flowlet by port quality when it began; the twin shows it where the model hash puts it): "+hashText+".",
        gap:(us,to,from)=>"ARS per flowlet (Adaptive Routing and Switching; path reassignment mode flowlet-quality): this QP has just been idle longer than the ars object's idle-time ("+us+" µs, the lab's value), so this packet starts a new flowlet and the leaf gives it the uplink with the best port quality: "+to+" instead of "+from+". Packets of the old flowlet have drained, so the order is kept.",
      },
      bth:(qp,spine)=>"ECMP with the RoCE queue-pair number in the hash (ip load-share hash roce qpn; Supermicro's guide lists QPN-aware hashing): the destination QP "+qp+" joins the 5-tuple, so QPs between the same two NICs spread even when their UDP source ports collide. Result (≈): "+spine+".",
      ar:(selective,dscp,port)=>"ARS per packet (Adaptive Routing and Switching; path reassignment mode packet-quality, the Dell Enterprise SONiC Ansible module's name for it, ≈ its CLI spelling) sends each packet to the uplink with the best port quality, which the ASIC derives from past, current and future port load (the ars profile's port-load-past, port-load-current and port-load-future). It acts on the routes the ars object is attached to (route-map ars-map with set ars-object, applied by ip protocol any route-map ars-map), here the GPU /31s, over the uplinks with an enabled ars port-profile bound (ars bind on "+port+" and the other uplinks).",
    },
  };

  // Switch commands per dialect. h: {ck, dev, R} from the model.
  const check={
    nxos(s,c,h) {
      const {index,sNic,dNic,dLeaf}=c, H=c.cfg.hostQos, T=terms.nxos, {ck,dev,R}=h;
      const q=(on,port,why)=>ck(dev(on),"show queuing interface "+T.cmdPort(port),why,true);
      const out=s.facts.find(([k])=>k==="Out")?.[1];
      const pfcWhy=(rx)=>(rx?"RxPPP":"TxPPP")+" for priority "+H.pfcPriority+" grows on the port: PAUSE frames "+(rx?"received":"sent")+"; show queuing pfc-queue detail shows the paused queue";
      switch (s.id) {
        case "classify": return c.crc?ck(dev(s.at),"show interface "+T.cmdPort(sNic.leafPort)+" counters errors","FCS-Err grows on "+T.port(sNic.leafPort)+": frames with a bad CRC from "+sNic.name+"; the egress port counts them as stomped CRC")
          :ck(dev(s.at),"show policy-map interface "+T.cmdPort(sNic.leafPort)+" input type qos","class-map "+(s.badge?.text==="lossy class!"?"class-default matches the packets (set qos-group 0)":"matching dscp "+c.dscp+" counts the packets, set qos-group 3"));
        case "lookup": {
          if (c.local||s.drop) return ck(dev(s.at),"show ip route "+dNic.ip,s.drop?"no route: every path to "+dLeaf.name+" is down":"directly connected via "+T.cmdPort(dNic.leafPort));
          const m=c.lbr.mode, why="the uplink this QP uses";
          if (m==="high-entropy") return ck(dev(s.at),R.cmd.bth,"the ECMP hash includes the RoCEv2 queue pair ("+R.conf.bth()+")");
          if (m==="dlb"||m==="spray"||m==="pinning") return ck(dev(s.at),R.cmd.dlb,"DLB mode "+(m==="dlb"?"flowlet, flowlet-aging "+c.cfg.loadBalancing.flowletUs:m==="spray"?"per-packet":"with static-pinning "+T.port(sNic.leafPort)+" → the pinned uplink")+", DLB interfaces Eth1/33-36");
          if (m==="selective-spray"&&c.lbr.why==="spray") return ck(dev(s.at),R.cmd.policy(T.cmdPort(sNic.leafPort)),"class dlb-class (match dscp "+H.roceDscp+") with set dlb mode per-packet counts the packets");
          return ck(dev(s.at),R.cmd.hash(sNic.ip,dNic.ip),why+": the outgoing interface the hardware hash picks (≈ syntax; not for DLB groups)",true);
        }
        case "uplink": return q(s.at,c.uplink.port,"qos-group 3 toward "+index.spines.get(c.spine).name+": queue depth above Kmin, WRED/ECN counters for the queue grow (≈ row names)");
        case "transit": return c.held?ck(dev(s.at),"show interface priority-flow-control",pfcWhy(true)+" from "+dLeaf.name)
          :q(s.at,index.uplinks.get(dLeaf.id).find((u)=>u.spine===c.spine).spinePort,"qos-group 3 toward "+dLeaf.name+": transmitted packets grow");
        case "queue": return s.badge?.text==="PFC watchdog: drop"?ck(dev(s.at),"show queuing pfc-queue interface "+T.cmdPort(dNic.leafPort)+" detail","the watchdog shows the queue stuck and shut, with dropped packets")
          :q(s.at,dNic.leafPort,s.drop?"class-default (qos-group 0): tail drops grow":"qos-group "+(s.facts.find(([k])=>k==="Class")?.[1].match(/qos-group (\d)/)?.[1]??"3")+": depth and WRED/ECN counters for the queue (≈ row names)");
        case "pause": case "pause-3": return ck(dev(s.at),"show interface priority-flow-control",pfcWhy(false));
        case "pause-2": return ck(dev(s.at),"show interface priority-flow-control",pfcWhy(true));
        default:
          if (s.id.startsWith("cnp")) return q(s.at,(out??"Eth1/1").split(" ")[0],"qos-group 7 (priority level 1): the CNPs go out ahead of the data");
          return ck(dev(s.at)??s.at,"show interface","the port");
      }
    },
    cumulus(s,c,h) {
      const {index,sNic,dNic,dLeaf,sLeaf}=c, H=c.cfg.hostQos, {ck,dev}=h, P=swp;
      const p31=(ip)=>{const n=ip.split(".").map(Number);n[3]-=n[3]%2;return n.join(".")+"/31";};
      const roce=(port,why,approx=false)=>ck(dev(s.at),"nv show interface "+P(port)+" qos roce counters",why,approx);
      const pfc=(port,rx)=>ck(dev(s.at),"nv show interface "+P(port)+" counters qos pfc-stats","switch-priority "+H.pfcPriority+": "+(rx?"rx-pause-frames":"tx-pause-frames")+" grow: PAUSE frames "+(rx?"received":"sent")+" on "+P(port));
      const up=(leaf,spine)=>index.uplinks.get(leaf).find((u)=>u.spine===spine);
      const out=s.facts.find(([k])=>k==="Out")?.[1];
      switch (s.id) {
        case "classify": return c.crc?ck(dev(s.at),"nv show interface "+P(sNic.leafPort)+" counters errors","FCS errors grow in the rx column of "+P(sNic.leafPort)+": frames with a bad CRC from "+sNic.name)
          :ck(dev(s.at),"nv show interface "+P(sNic.leafPort)+" qos roce status",s.badge?.text==="lossy class!"?"the PCP/DSCP → switch priority map: on this leaf "+c.dscp+" is not in the RoCE row, so it lands in switch priority 0 → traffic class 0"
            :"the roce row maps DSCP "+c.dscp+" → switch priority 3, PFC tx-enabled on priority "+H.pfcPriority+", the cnp row DSCP "+H.cnpDscp+" → switch priority "+H.cnpPriority);
        case "lookup": {
          if (c.local||s.drop) return ck(dev(s.at),"nv show vrf default router rib ipv4 route "+p31(dNic.ip),s.drop?"no route: every path to "+dLeaf.name+" is down":"directly connected via "+P(dNic.leafPort));
          if (c.lbr.why==="spray") return ck(dev(s.at),"nv show router adaptive-routing","state enabled; each uplink too (nv show interface "+P(c.uplink.port)+" router adaptive-routing)");
          return ck(dev(s.at),"sudo cl-ecmpcalc -i "+P(sNic.leafPort)+" -s "+sNic.ip+" -d "+dNic.ip+" -p udp --sport "+c.srcPort+" --dport 4791","the uplink the hardware hash picks for this 5-tuple (the twin's own hash is ≈)");
        }
        case "uplink": return roce(c.uplink.port,"tx-ecn-stats ecn-marked-packets grows, and tx-roce-stats shows the traffic class's buffer usage (≈ row names), on the uplink to "+index.spines.get(c.spine).name,true);
        case "transit": return c.held?pfc(up(dLeaf.id,c.spine).spinePort,true)
          :ck(dev(s.at),"nv show interface "+P(up(dLeaf.id,c.spine).spinePort)+" counters qos egress-queue-stats","traffic-class 3: tx-frames grow toward "+dLeaf.name);
        case "queue": return s.badge?.text==="PFC watchdog: drop"?ck(dev(s.at),"nv show interface "+P(dNic.leafPort)+" qos pfc-watchdog","traffic class 3: status DEADLOCK, deadlock-count grows")
          :s.drop?ck(dev(s.at),"nv show interface "+P(dNic.leafPort)+" counters qos egress-queue-stats","traffic-class 0: tx-uc-buffer-discards grow")
          :roce(dNic.leafPort,"tx-roce-stats: the traffic class's buffer usage for the queue (≈ row names); tx-ecn-stats ecn-marked-packets grows when it marks",true);
        case "pause": return pfc(c.held?up(dLeaf.id,c.st.from).port:sNic.leafPort,false);
        case "pause-2": return pfc(up(dLeaf.id,c.spine).spinePort,true);
        case "pause-3": return pfc(up(sLeaf.id,c.spine).port,true);
        default:
          if (s.id.startsWith("cnp")) return roce((out??"Eth1/1").split(" ")[0],"tx-cnp-stats cnp-packets grow: CNPs out in switch priority "+H.cnpPriority+" → traffic class "+H.cnpPriority+" (strict priority), ahead of the data");
          return ck(dev(s.at)??s.at,"nv show interface","the port");
      }
    },
    // Enterprise SONiC (sonic-cli). Every command is from a source named at the top of this file; a "why" that names output
    // columns or rows the sources do not show carries ≈ (approx).
    sonic(s,c,h) {
      const {index,sNic,dNic,dLeaf,sLeaf}=c, H=c.cfg.hostQos, {ck,dev}=h;
      const p31=(ip)=>{const n=ip.split(".").map(Number);n[3]-=n[3]%2;return n.join(".")+"/31";};
      const pfc=(port,rx)=>ck(dev(s.at),"show qos interface Eth all priority-flow-control statistics","the "+port+" row, priority "+H.pfcPriority+": PFC frames "+(rx?"received":"sent")+" grow: PAUSE "+(rx?"received":"sent")+" on "+port+" (≈ column names)",true);
      const ecn=(port,why)=>ck(dev(s.at),"show queue wred-ecn counters","queue 3 on "+port+": "+why+" (≈ column names)",true);
      const queues=(why)=>ck(dev(s.at),"show queue counters",why+" (≈ row names)",true);
      const up=(leaf,spine)=>index.uplinks.get(leaf).find((u)=>u.spine===spine);
      const out=s.facts.find(([k])=>k==="Out")?.[1];
      switch (s.id) {
        case "classify": return c.crc?ck(dev(s.at),"show interface "+sNic.leafPort,"Input statistics: the error count grows on "+sNic.leafPort+": frames with a bad CRC from "+sNic.name+" (≈ field name)",true)
          :ck(dev(s.at),"show qos map dscp-tc",s.badge?.text==="lossy class!"?"the map bound on this leaf has no dscp "+c.dscp+" traffic-class 3 line, so "+c.dscp+" lands in traffic class 0"
            :"the ROCE map from roce enable: DSCP 24 and 26 → traffic class 3, DSCP "+H.cnpDscp+" → traffic class 6");
        case "lookup": {
          if (c.local||s.drop) return ck(dev(s.at),"show ip route "+p31(dNic.ip),s.drop?"no route: every path to "+dLeaf.name+" is down":"directly connected via "+dNic.leafPort);
          const m=c.lbr.mode;
          if (m==="high-entropy") return ck(dev(s.at),"show running-configuration | grep load-share","ip load-share hash roce qpn: the RoCE queue pair is in the ECMP hash, with the 5-tuple fields (ip load-share hash ipv4 …)");
          if (m==="dlb") return ck(dev(s.at),"show ars object default","ARS path (re)assignment mode: Per flow-let quality; Idle duration to classify a flow-let in a macro flow: "+c.cfg.loadBalancing.flowletUs+" microsecond(s) (the lab's idle-time; Supermicro's default object shows 80)");
          if (m==="spray") return ck(dev(s.at),"show ars port-quality","DLB Quality on egress ports: the quality [0-7] of each uplink, "+c.uplink.port+" among them; in packet-quality mode each packet goes to the best one",true);
          return ck(dev(s.at),"show ip route "+p31(dNic.ip),"one eBGP next hop per spine; which uplink this QP takes is the hardware hash's choice (no per-flow hash command is documented; the twin's own hash is ≈)",true);
        }
        case "uplink": return ecn(c.uplink.port,"ECN-marked packets grow on the uplink to "+index.spines.get(c.spine).name);
        case "transit": return c.held?pfc(up(dLeaf.id,c.spine).spinePort,true)
          :queues("the "+up(dLeaf.id,c.spine).spinePort+" rows: queue 3 packets grow toward "+dLeaf.name);
        case "queue": return s.badge?.text==="PFC watchdog: drop"?ck(dev(s.at),"show priority-flow-control watchdog","the watchdog summary; the storm state of "+dNic.leafPort+" queue 3 is ≈ (no per-queue output in the cited sources)",true)
          :s.drop?queues("the "+dNic.leafPort+" queue 0 row: Drop/pkts grows")
          :ecn(dNic.leafPort,"ECN-marked packets grow when it marks; show queue watermark unicast shows its buffer use");
        case "pause": return pfc(c.held?up(dLeaf.id,c.st.from).port:sNic.leafPort,false);
        case "pause-2": return pfc(up(dLeaf.id,c.spine).spinePort,true);
        case "pause-3": return pfc(up(sLeaf.id,c.spine).port,true);
        default:
          if (s.id.startsWith("cnp")) return queues("the "+(out??"Eth1/1").split(" ")[0]+" queue 6 row: the CNPs leave in traffic class 6 → queue 6, strict priority, ahead of the data");
          return ck(dev(s.at)??s.at,"show interface counters","the port");
      }
    },
  };

  // A run in Cumulus Linux form: colon MACs and swpN port names in every text the learner reads, the node labels and the x-ray.
  function cumulusRun(run,net) {
    net.colonRun(run);
    const t=swpText, stack=(p)=>p&&p.map((l)=>({...l,fields:l.fields.map(([k,v])=>[k,t(v)])}));
    for (const k of ["deliverText","stopText","host","lb"]) if (typeof run[k]==="string") run[k]=t(run[k]);
    run.state=labText(run.state);
    if (run.packet) run.packet=stack(run.packet);
    for (const s of run.steps) {
      for (const k of ["label","title","detail","result"]) if (typeof s[k]==="string") s[k]=t(s[k]);
      if (typeof s.badge?.text==="string") s.badge={...s.badge,text:t(s.badge.text)};
      if (s.facts) s.facts=s.facts.map((f)=>f.map(t));
      if (s.check) s.check={...s.check,cmd:t(s.check.cmd),why:t(s.check.why)};
      if (s.packet) s.packet=stack(s.packet);
    }
    for (const n of Object.values(run.nodes)) for (const k of ["port","tag","label"]) if (typeof n[k]==="string") n[k]=t(net.colonMacs(n[k]));
    return run;
  }

  // Lab text (state names) the Enterprise SONiC way: Eth1/N stays, the lossy class is traffic class 0, the WRED keywords are spelled out.
  const sonicText=(t)=>typeof t==="string"?t.replace(/\bclass-default\b/g,"traffic class 0").replace(/\bKmin\b/g,"the minimum-threshold").replace(/\bKmax\b/g,"the maximum-threshold"):t;
  // A run in Enterprise SONiC form: colon MACs everywhere (the x-ray, node labels), the state name in SONiC words.
  function sonicRun(run,net) {
    net.colonRun(run);
    run.state=sonicText(run.state);
    for (const n of Object.values(run.nodes)) for (const k of ["port","tag","label"]) if (typeof n[k]==="string") n[k]=net.colonMacs(n[k]);
    return run;
  }

  return {terms,check,util:{swp,swpText,labText,cumulusRun,sonicText,sonicRun}};
})();

if (typeof module!=="undefined") module.exports=AiDialects;
