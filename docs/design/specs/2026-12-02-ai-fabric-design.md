# AI Fabric (RoCEv2 backend, rail-optimized): design

Status: approved (2026-12-02)

## Intent and why

Enterprise and data-centre engineers are now asked to build the GPU **backend** fabric: the network that carries collective traffic (NCCL AllReduce, AllGather, all-to-all) between GPUs in different servers. It looks like a leaf-spine they know, and it runs BGP like one, but the packet that matters is not TCP. It is an RDMA WRITE carried in **RoCEv2** (InfiniBand transport headers inside UDP 4791), and the network is asked to be **lossless** for it: one drop costs a go-back-N retransmission of everything after the lost packet, and one slow flow holds up the whole collective.

What goes wrong is invisible in a classic `show interface`: the packet lands in the wrong queue because the switch matches DSCP 24 and the NIC marks 26; it is ECN-marked on a congested egress queue and the receiving NIC sends a CNP that cuts the sender's rate; a switch runs out of ingress buffer and sends PFC PAUSE upstream, which stops traffic to an idle GPU behind the same link (head-of-line blocking); two elephant QPs hash onto the same leaf uplink while the others sit idle, and the congestion spreads back to the server ports through ECN and PFC; per-packet spraying sends packets of one QP over different spines to a NIC that cannot reorder them. Packet Walk's job is the same as everywhere else: walk **one packet** through a fixed state and say, at each hop, what the device decided and why, with the command that proves it.

Each step is explained twice: in RoCE terms, and in terms a classic DC engineer already owns (a DSCP-to-queue policy, WRED, 802.3x pause, ECMP hashing, a TCP retransmit).

**Congestion is a scenario state, not a simulation.** The learner picks a state from a select, like the existing failure select ("SU2-Rail5 Eth1/4 (to D·GPU5) above Kmin, incast from A and B", "SU2-Rail5 ingress from Spine-1 above xoff", "Elephant B·GPU1 → D·GPU1 on SU1-Rail1's uplink to Spine-2"), and the walk shows what that state does to this packet. This mirrors how operators see it: a per-interface congestion picture, as in the "congestion scores" of Cisco Nexus Dashboard (AI-3223 p.10). DCQCN rate curves, PFC storms over time and deadlock formation are explained in text, never simulated. Thresholds are the lab's (sourced vendor example values where a source exists, ≈ otherwise).

## Audience

vExpertAI's audience: network engineers with NX-OS/EOS leaf-spine experience, little or no RDMA. The reviewer has run production RoCEv2 fabrics; every asserted default carries a source below, and everything else is ≈ and listed under "Unverified (≈)".

## Goals

- A new technology `aifabric`, tab **"AI Fabric"**, title "AI backend fabric (RoCEv2, rail-optimized)", dialects `nxos` (default, Cisco), `cumulus` (NVIDIA, a new vendor) and `eos` (Arista). Phase 1 ships NX-OS only.
- One lab: two scalable units (SU1, SU2) × 2 servers × 8 GPUs/NICs, 8 rails, one rail leaf per rail per SU (16 leaves), 4 spines, all 400G (64×800G switches broken out 2×400G, 1:1); QoS profiles; a fabric load-balancing mode; congestion states; background flows; one storage target.
- Walk paths: rail-local (1 switch hop), same rail across SUs (leaf → spine → leaf), cross-rail through the spine, cross-rail with **PXN** (NVLink to the GPU on the destination's rail, then that rail), the leaf's **load-balancing decision** (static ECMP, high-entropy ECMP, DLB/flowlet, per-packet spray, static pinning), ECN mark with the **CNP** walked back to every incast sender, **PFC PAUSE** walked upstream hop by hop, drops (lossy-queue tail drop, PFC watchdog, CRC on a bad optic, out-of-order discard at a NIC that cannot reorder).
- X-ray of a real RoCEv2 frame (Eth · IPv4 with DSCP/ECN · UDP 4791 · BTH · RETH · payload · ICRC), the CNP, and the PFC PAUSE frame.
- One command per step per dialect (switch) plus host commands on NIC steps (NVIDIA ConnectX/BlueField on Linux, the same in every dialect).

## Non-goals

InfiniBand (a later pack; noted), NCCL algorithms (one sentence: NCCL picks rings/trees and turns them into point-to-point RDMA WRITEs between GPU pairs), the frontend, storage and management networks as walkable fabrics (one storage-leak preset; the four-network split is a note), Ultra Ethernet Transport and "scheduled Ethernet" (VOQ/cell fabrics) (noted), DCQCN rate dynamics, PFC storm and deadlock dynamics (text), buffer carving numbers (headroom, xoff, xon are named and ≈; the 256 MB shared buffer is a device fact, never a per-queue value), lossy RoCE as a separate mode, h-WCMP (text in v1, a failure preset later), IPv6 underlay, EVPN/VXLAN multi-tenant backends (GPUaaS), RDMA READ/SEND/atomics (WRITE only), RDMA connection setup (the QPs exist), ARP/ND, BGP itself (the RIB is derived), telemetry streams (flow telemetry, INT) and Nexus Dashboard job correlation, SHARP, packet trimming, MACsec on backend links, DPUs as endpoints.

## Anti-goals (what a RoCE operator would call wrong)

- PFC described as end to end, or as sent toward the receiver. It is hop by hop, sent **upstream** by the device whose **ingress** buffer for that priority crossed xoff, to the link partner that feeds it.
- PFC stopping only the congested flow. It stops the whole priority on that link: every TC3 flow on it waits, including flows to idle GPUs (head-of-line blocking, victim flows).
- PFC presented as protection against every loss. Lossless covers congestion only; a CRC error on a bad optic still drops the packet (DC-AI-Era p.49) and RoCE recovers with NAK + go-back-N.
- ECN marking at ingress or on the receiving NIC, or the switch sending the CNP. The **egress queue** marks CE; the **receiving NIC** (notification point) sends the CNP; the **sending NIC** (reaction point) cuts its rate. The switch only forwards the CNP, in its own strict-priority class.
- CNP in the RoCE no-drop class, or CNP paused behind the data it is meant to slow down.
- WRED with ECN shown dropping ECN-capable packets between Kmin and Kmax.
- A drop in the no-drop class shown as normal; a lossy-queue drop shown as "PFC failed".
- ECMP shown as per-packet or load-aware by default. Default ECMP hashes the 5-tuple per flow; one QP is one flow and stays on one uplink.
- Per-packet spraying shown as free. A standard RoCEv2 RC receiver treats a PSN ahead of the expected one as a sequence error: it discards the packet, NAKs, and the sender goes back N. Only a NIC that places out-of-order packets (e.g. an NVIDIA SuperNIC with that feature on, on a Spectrum-X capable fabric, DC-AI-Era p.31) tolerates it. The deck's "server NICs do the packet reordering" (DC-AI-Era p.29) is true only for such NICs, and the walk says so.
- Flowlet/DLB shown as moving an elephant at will. A flowlet starts only after an idle gap longer than the flowlet timer; a streaming RDMA elephant rarely has one, so DLB re-picks the uplink only at such gaps.
- NVIDIA "adaptive routing" (per-packet, with SuperNIC reordering) equated with Cisco DLB (flowlet). Each dialect keeps its own word.
- PXN shown as a network feature. It is NCCL using NVLink inside the server so the data enters the fabric on the destination's rail; the switches see an ordinary rail-local flow.
- The rail-optimized fabric shown as "GPU n can only talk to GPU n". Cross-rail traffic exists (without PXN) and crosses the spine.
- Any word of another vendor in a dialect's text (leak lists below).

## Approaches

**A. New technology `aifabric` with its own lab (chosen).** `tech/aifabric/` with `config.js`, `model.js`, `packs.js`, `dialects.js`, `pack.js`; leaves and spines laid out with `PacketWalk.layout.fabric`; NIC nodes in front of their leaf, GPU endpoints in front of the NIC. Its own schema (servers, GPUs, rails, SUs, QoS profiles, load balancing, congestion states), step IDs and x-ray. Dialects follow the EVPN/MPLS pattern (`dialects` + `forDialect`, one shared model, words through `terms`, commands per dialect, the default pinned to a baseline). Cost: a new pack (~1,800 lines plus tests). Benefit: the lesson is QoS, load balancing and transport, not overlay; nothing in EVPN's goldens moves.

**B. A flavor of the EVPN pack.** Reuse EVPN's leaf-spine, dialects and Switches dialog. Rejected: an AI backend is a pure routed L3 fabric (eBGP, /31 per NIC) with no VNI, VTEP or EVPN route; EVPN's lab, mapper and `terms` would be dead weight on every step, its dialect baselines would churn with every AI change, and the backend's entities (servers, GPUs, rails, QoS profiles, congestion states) have no place in the EVPN schema. Junos/AOS-CX/SR Linux would appear as AI dialects without a source.

**C. A technology-neutral "QoS overlay" for any pack.** Rejected: too broad; the lesson needs RoCE-specific x-ray (BTH, CNP, PAUSE) and rail topology.

Within A: **congestion as a picked scenario state** (chosen, the owner's call) versus computing queue depth from a set of active flows (rejected: it would pretend to be a throughput simulator, with numbers an expert would immediately find wrong). And the load-balancing mode as **lab configuration with a per-preset override** (`flow.lb`) rather than a new core select hook (no core change; see open question 6).

## The lab (`cfg`, schema)

```
{
  version:1,
  hardware:{switch:"N9364E-SG2", asic:"G200 51.2T", buffer:"256 MB shared", ports:"64×800G (2×400G breakout)"},
  sus:[{id:"su1", name:"SU1"}, {id:"su2", name:"SU2"}],
  rails:8,                                                   // rails 0..7; GPU n and NIC n are on rail n
  leaves:[{id:"su1-r0", name:"SU1-Rail0", su:"su1", rail:0, loopback:"10.0.1.0", asn:65101,
           design:{down:32, up:32, speed:400}}, …],          // 16; design = the real SU (32 servers), drives the oversubscription fact
  spines:[{id:"s1", name:"Spine-1", loopback:"10.0.0.1", asn:65000}, … "s4"],
  links:[{leaf:"su1-r0", spine:"s1", leafPort:"Eth1/33", spinePort:"Eth1/1", speed:400}, …],       // full mesh: 64
  servers:[{id:"a", name:"Server-A", su:"su1", model:"8-GPU HGX server", nvlink:true,
            nic:{model:"ConnectX-7", reorder:false},          // NIC capability: places out-of-order packets?
            nics:[{rail:0, dev:"mlx5_0", netdev:"enp1s0f0", leafPort:"Eth1/1", ip:"172.16.0.1", mac:"b8ce.f600.0a00", qpBase:0x100}, … 8]},
           "b" (SU1, Eth1/2, ConnectX-7), "c" (SU2, Eth1/1, ConnectX-7), "d" (SU2, Eth1/2, BlueField-3 SuperNIC, reorder:true)],
  // NIC n of server k: 172.16.<n>.<2k+1>/31, the leaf takes the even address (derived and checked). Routes are derived, never stored.
  hostQos:{trust:"dscp", roceDscp:26, ecn:"ECT(0)", pfcPriority:3, cnpDscp:48, cnpPriority:6, mtu:4096, ncclTc:106, retransmit:"go-back-N"},
  qosProfiles:[{id:"ai-lossless", name:"AI lossless",
                classes:[{id:"roce", match:{dscp:[26]}, group:3, noDrop:true, pfcPriority:3,
                          ecn:{kminKB:150, kmaxKB:3000, pmax:7, weight:0}, bandwidth:60},
                         {id:"cnp", match:{dscp:[48]}, group:7, strict:true},
                         {id:"default", group:0, bandwidth:40}],
                mtu:9216, watchdog:true}],
  leafQos:"ai-lossless", spineQos:"ai-lossless",
  mistakenQos:{leaf:"su1-r5", match:{dscp:[24]}},           // the CVD example's DSCP 24 vs the NIC's 26, on one leaf
  loadBalancing:{mode:"ecmp",                                // ecmp | high-entropy | dlb | spray | selective-spray | pinning
                 flowletUs:500,                              // ≈ illustrative flowlet timer
                 pins:[{leaf:"su1-r1", downlink:"Eth1/1", uplink:"s3"}, …]},  // static pinning: server port → spine
  storage:[{id:"stor1", name:"Storage-1 (NVMe/RoCE)", leaf:"su1-r0", leafPort:"Eth1/9", ip:"172.16.0.17", mac, dscp:26, qp:0x900}],
  background:[{id:"bg1", name:"B·GPU1 → D·GPU1 (QP 0x2c1)", src:"b-g1", dst:"d-g1", srcPort:<chosen>, qp:0x2c1},
              {id:"bg2", name:"B·GPU5 → D·GPU5 (QP 0x2c5)", src:"b-g5", dst:"d-g5", srcPort:<chosen>, qp:0x2c5}],
  states:[                                                   // the "Congestion state / failure" select; one at a time
    {id:"incast",    name:"SU2-Rail5 Eth1/2 (to D·GPU5) above Kmin: incast from A and B", kind:"queue", leaf:"su2-r5", port:"Eth1/2", group:3, depthKB:600, thisPacket:"marked", senders:["bg2"]},
    {id:"ecn-below", name:"SU2-Rail5 Eth1/2 (to D·GPU5) below Kmin", kind:"queue", leaf:"su2-r5", port:"Eth1/2", group:3, depthKB:100},
    {id:"ecn-kmax",  name:"SU2-Rail5 Eth1/2 (to D·GPU5) above Kmax", kind:"queue", leaf:"su2-r5", port:"Eth1/2", group:3, depthKB:3200},
    {id:"pfc-1",     name:"SU2-Rail5 ingress from Spine-1 above xoff (incast to D·GPU5)", kind:"xoff", leaf:"su2-r5", from:"s1", priority:3, spread:1},
    {id:"pfc-3",     name:"… and the pause has spread to the senders' NICs", kind:"xoff", leaf:"su2-r5", from:"s1", priority:3, spread:3},
    {id:"hot-uplink",name:"SU1-Rail1 uplink to Spine-2 congested by elephant B·GPU1 → D·GPU1", kind:"uplink", leaf:"su1-r1", spine:"s2", flow:"bg1", spread:"server"},
    {id:"storm",     name:"D·GPU5's NIC sends PAUSE without end (PFC storm)", kind:"storm", leaf:"su2-r5", port:"Eth1/2", priority:3},
    {id:"default-full", name:"SU1-Rail5 Eth1/2 class-default queue full", kind:"queue", leaf:"su1-r5", port:"Eth1/2", group:0, depthKB:"full"},
    {id:"crc",       name:"Bad optic: CRC errors on SU1-Rail5 Eth1/1 (from A·mlx5_5)", kind:"crc", leaf:"su1-r5", port:"Eth1/1"},
    {id:"gap",       name:"Hot uplink, and this QP was idle longer than the flowlet timer", kind:"gap", with:"hot-uplink"}
  ]
}
```

GPU endpoint IDs are `<server>-g<rail>` (`a-g3`), NIC node IDs `<server>-nic<rail>` (`a-nic3`), NVSwitch node IDs `<server>-nvsw`. Names "A·GPU3", "A·mlx5_3". Hardware labels follow the Cisco decks (N9364E-SG2: 2RU, 51.2T G200, 256 MB fully shared buffer, 64×800G or 128×400G with 2×400G breakout, DC-AI-Era p.20, AI-3223 p.11; 8-GPU servers, AI-3223 p.15); they are labels and facts, never inputs to a decision.

### Validate rules (`AiConfig.validate`, readable errors naming the path)

1–24 leaves, 1–8 spines, `rails` 1–8; every leaf has a `su` and `rail`, exactly one leaf per (SU, rail); every server's SU exists and it has exactly `rails` NICs, one per rail, each NIC's `leafPort` unique on its rail leaf; every link names an existing leaf and spine, ports unique per device; IDs unique; IPs parse, NIC addresses unique and each the odd address of its /31; MACs parse; `hostQos.roceDscp`, `cnpDscp` 0–63, priorities 0–7, `hostQos.ncclTc === roceDscp<<2 | 2` (ECT(0)) or the error says what it maps to; a QoS profile has exactly one `noDrop` class with `pfcPriority` 0–7, at most one `strict` class, `kminKB < kmaxKB`, `pmax` 1–100, DSCP values unique across classes, a `default` class; `mistakenQos.leaf` exists; `loadBalancing.mode` is one of the six; every pin names an existing leaf, one of its server ports and a spine it links to; every state names an existing leaf/port/spine/flow; `background` endpoints exist. The index: `leaves`, `spines`, `nics` (Map id → NIC with server, rail, leaf, reorder), `gpus`, `endpoints`, `uplinks` (leaf → [{spine, port, speed}] in config order), `rib(deviceId)` (derived), `profileOf(leafId, flow)`, `states`, `oversub(leafId)` (`down×speed ÷ up×speed`, DC-AI-Era p.14).

## Model (`AiLab.trace(cfg, index, flow)`)

`flow = {source, destination, srcPort (UDP source port), dstPort 4791, unavailableSpine?, pxn?, lb?, mistakenQos?, dialect?}`. `flow.unavailableSpine` carries the select value: `state:<id>` or `down:<spineId>`, like DMVPN's prefixed faults. `flow.lb` overrides `cfg.loadBalancing.mode` (presets set it; Custom trace uses the lab's mode).

- **Placement.** Source GPU (`web`) → its NIC; with PXN on a cross-rail pair the source NIC is the one on the **destination's rail** in the same server, reached over NVLink through `<server>-nvsw` (NCCL 2.12 blog).
- **Routing (derived).** A leaf has its NIC /31s connected and every other leaf's /31s through all its up spines (ECMP); a spine has every leaf's /31s. Same leaf → no spine.
- **Load balancing (`lb`, the uplink decision on the ingress leaf).** The **hash** is the model's own, always ≈: `h = (ip(src) ^ ip(dst) ^ ((srcPort << 16) | 4791) ^ 17) >>> 0; up[h % up.length]`; facts say "model hash (≈); the ASIC's fields, hash and seed differ; the lesson (one QP = one 5-tuple = one uplink, the UDP source port is the entropy) does not".
  - `ecmp`: the hash.
  - `high-entropy`: the hash also mixes the BTH destination QP (`^ qp`) ≈ (Cisco "High Entropy ECMP" / "RoCEv2 header filter", DC-AI-Era p.28, NX-OS 10.6(1)F per the deck, unverified).
  - `dlb` (Cisco "DLB", flowlet, load-aware): if the state is `gap` the leaf starts a new flowlet on the least-loaded up uplink (the state says which is loaded); otherwise the QP keeps its current path (= the hash) and the text says why.
  - `spray` (per-packet, Cisco "PLB"): the walked packet takes the least-loaded uplink; the previous packet of the same QP took the hash's uplink. If those differ and the receiving NIC has `reorder:false`, the packet can arrive ahead of its predecessor: `deliver` discards it (PSN ahead of expected → NAK sequence error → go-back-N), `drop:true`, outcome `deny`. With `reorder:true` it is placed out of order and delivered.
  - `selective-spray`: spray only for packets the leaf classifies into the RoCE class (DSCP match); anything else uses `ecmp` ("Selective Packet Spray (RDMA vs non-RDMA)", DC-AI-Era p.28). With `mistakenQos` the RoCE packet misses both the no-drop class and the spray policy.
  - `pinning` (Cisco "ECMP static pinning"): the uplink is the pin for the server port, no hash.
- **Classification.** The ingress switch trusts DSCP and maps it by its profile (`mistakenQos` replaces the `roce` match on one leaf). Unmatched → `default` (qos-group 0, lossy, no ECN profile, no PFC).
- **Queue states.** `queue` on the walked egress port and class: below Kmin no mark; between Kmin and Kmax "marked with probability ≈ pmax·(q−Kmin)/(Kmax−Kmin)", `thisPacket` decides; above Kmax every ECT packet marked (≈). A full `default` queue tail-drops. `senders` lists the other incast senders: each gets its own CNP branch.
- **Uplink state** (`hot-uplink`): if the walked packet's uplink is the hot one (the background elephant and the walked QP both on SU1-Rail1 → Spine-2: two 400G flows into one 400G link) the leaf's egress queue toward the spine marks CE (`uplink` step), and with `spread:"server"` the leaf's ingress buffer for the server port crossed xoff: PAUSE goes to the source NIC, which stops **every** priority-3 QP, including its QP to B·GPU1 that never touches the hot uplink (the victim). On any other uplink the state does not touch the packet and `lookup` says why. This is the Nexus Dashboard anomaly "server-facing interfaces congested due to ECN and PFC counts" traced to an uplink hash imbalance (DC-AI-Era p.48).
- **PFC states** (`xoff`): if the packet enters `leaf` from `from`, the spine's TC3 egress toward `leaf` is paused; the packet waits at the spine (not dropped) and is delivered after resume. `spread` 1: leaf → spine; 2: + spine → source leaf; 3: + source leaf → source NIC. Off the path: no effect, `lookup` says why. `storm`: the destination NIC keeps sending PAUSE; the leaf's TC3 queue toward it cannot drain; the watchdog declares it stuck and drops what is queued (Cisco blueprint).
- **CRC state**: a frame received with a bad FCS on that port is discarded at the receiving device's first step (`classify` on the leaf, `drop:true`); the text: lossless is about congestion, PFC cannot prevent this; the receiver sees a PSN gap, NAKs, the sender goes back N.
- **Outcome.** `deliver` (including held-then-delivered and ECN-marked), `deny` for a drop (`drop:true` on the step), `unreachable` (no up uplink), `unsupported` (a source or destination that is not a GPU or the storage target).

## Steps

Node IDs: `web`, `app` (GPU endpoints), `<srv>-nic<n>` (NIC, `type:"NIC"`, `pipeline`, `size:"slim"`, `accent:"steel"`, `tag` "ConnectX-7 · rail n"), `<srv>-nvsw` (`type:"NVSwitch"`, `size:"slim"`), other incast senders' NICs (CNP branches), leaves and spines (`pipeline`, `tag` "SU2 · rail 5").

### Data path

| # | ID | At | Label | What it says |
| --- | --- | --- | --- | --- |
| 1 | `ingress` | source NIC (or `<srv>-nvsw` with PXN) | Post / NVLink | No PXN: the NIC turns a posted RDMA WRITE into RoCEv2 packets: ToS 106 (DSCP 26, ECT(0)), UDP source port per QP, dport 4791, BTH dest QP/PSN, RETH on the first packet; classic view: "the host marks DSCP, as a phone marks EF". PXN: the GPU writes the buffer over NVLink into the GPU on the destination's rail |
| 1b | `post` | source NIC (PXN only, `hop:true`) | Post | That NIC's proxy posts the RDMA WRITE; the data enters on the destination's rail |
| 2 | `classify` | ingress leaf | Classify | Trust DSCP → class → qos-group 3, no-drop, PFC priority 3; or class-default (lossy) on a mismatch (badge "lossy class!"); CRC state: FCS bad, discarded (`drop:true`) |
| 3 | `lookup` | ingress leaf | Route + LB | Connected /31 (rail-local) or the uplink decision by `lb` mode: hash inputs and result, the chosen uplink, why it differs (DLB/spray/pinning), the background flow's uplink, oversubscription fact (1:1) |
| 3b | `uplink` | ingress leaf | Uplink queue | Only with `hot-uplink` on the hot uplink: egress queue to the spine over Kmin, CE (badge "ECN CE") |
| 4 | `transit` | spine | Spine | TC3 egress toward the destination leaf; `xoff`: held (badge "PAUSED p3") |
| 5 | `queue` | egress leaf | Egress queue | The port to the destination NIC: depth vs Kmin/Kmax, CE or not; lossy tail drop, watchdog drop (`drop:true`) |
| 6 | `deliver` | destination NIC | Receive | ICRC ok, PSN in order, DMA into GPU memory (GPUDirect RDMA); CE seen → notification point; spray to a non-reordering NIC: discarded out of order (`drop:true`) |

Rail-local: `ingress, classify, lookup, queue, deliver`. Through the spine: `ingress, classify, lookup, transit, queue, deliver` (`uplink` after `lookup` when hot). PXN: `ingress (nvsw), post, classify, lookup, …`.

### ECN + CNP leg (after `deliver` when the packet arrived with CE; leg 2 "CNP back to the senders", violet)

Main chain: `cnp` @ destination NIC (BTH opcode 0x81 to the sender's QP, DSCP 48, priority 6), `cnp-leaf` @ egress leaf (`hop`: DSCP 48 → strict-priority class, never paused behind TC3), `cnp-spine` @ spine (`hop`, when the data crossed one), `cnp-leaf-2` @ ingress leaf (`hop`), `rate-cut` @ source NIC (`hop`: the reaction point lowers this QP's rate; recovery in text). Each other incast sender in the state's `senders` gets a branch (the DC-AI-Era p.47 picture: two senders, one receiver, CNPs back to both): `cnp-b` with `from:"cnp-leaf"` @ that sender's path (spine or its leaf), then `hop` steps to `rate-cut-b` @ its NIC. With `hot-uplink` the CNP chain starts at the destination NIC the same way (the mark happened at `uplink`).

### PFC PAUSE leg (after `deliver`; leg 3 "PFC PAUSE (upstream)", ember)

`xoff` states: `pause` @ egress leaf (ingress buffer of the port from Spine-1 above xoff for priority 3 → PAUSE out of that port; classic view: "802.3x pause, but for one priority"), `pause-2` @ spine (`hop`: TC3 egress toward the leaf stopped, other classes flow; with `spread ≥ 2` its ingress from the source leaf fills and it pauses that leaf), `pause-3` @ ingress leaf (`hop`), `pause-4` @ source NIC (`hop`, spread 3: the NIC stops every priority-3 QP). The walked flow A·GPU5 → C·GPU5 is the victim: C is idle, D (same leaf) is the incast target. The paused link is drawn `{kind:"blocked", label:"PAUSE p3", at:<spine>}`. Deadlock (cyclic buffer dependency, e.g. after a failure makes traffic bounce leaf → spine → leaf → spine) is explained in `pause-2` and the notes, never walked.

`hot-uplink`: `pause` @ ingress leaf (server port's ingress above xoff → PAUSE to the source NIC), `pause-4` @ source NIC (`hop`; result "Every priority-3 QP on A·mlx5_1 stops, including the QP to B·GPU1 that never uses Spine-2"). Paused link `{kind:"blocked", at:"<leaf>"}` on the access link.

### Drops

`classify` (CRC), `queue` (lossy tail drop; watchdog), `deliver` (out of order at a non-reordering NIC): `drop:true`, outcome `deny`, text continues with the receiver's view (NAK, go-back-N). `lookup` with `drop:true`: no up uplink, outcome `unreachable`.

## X-ray (layer IDs, group names)

Data packet, outermost first; group `Ethernet · IPv4` for `eth`, `ip`; group `RoCEv2 (IBTA Annex A17)` for `l4`, `bth`, `reth`, `payload`, `icrc`.

| ID | Fields | Notes |
| --- | --- | --- |
| `eth` | src, dst, type 0x0800 | rewritten per routed hop; a router MAC the lab does not hold is `desc` |
| `ip` | src, dst, DSCP, ECN, TTL, DF, length | ECN `10 ECT(0)` → `11 CE`; TTL −1 per routed hop; length = 20+8+12+16+payload+4 computed |
| `l4` | type UDP, src port, dst port 4791 | src port `read` by `lookup` |
| `bth` | opcode, dest QP, PSN, A, P_Key 0xFFFF, TVer 0 | 0x06 RDMA WRITE First (message > PMTU) or 0x0A WRITE Only; PSN `approx`; dest QP `read` by `lookup` in `high-entropy` |
| `reth` | VA, R_Key, DMA length | VA and R_Key `desc`; DMA length from the message size |
| `payload` | bytes | = PMTU 4096 |
| `icrc` | value | `desc` "CRC over the invariant fields" |

CNP (replaces the stack at `cnp`): `eth`, `ip` (DSCP 48, ECN `desc`, addresses swapped), `l4` (dport 4791), `bth` (opcode 0x81, dest QP = the sender's QP), `cnp-rsvd` (16 bytes reserved, ≈), `icrc`. Group `RoCEv2 CNP`.

PFC PAUSE (replaces the stack at `pause`): `eth` (dst 01:80:C2:00:00:01 in the dialect's MAC form, src `desc`, type 0x8808), `pfc` (opcode 0x0101, class-enable vector 0x08 = priority 3, time[3] 0xFFFF quanta `approx`, other times 0). Group `MAC Control (802.1Qbb)`.

## Commands (`checkFor(step, ctx)`, `check.on` = switch name or `<server> (host)`)

Host commands (all dialects): `ingress`/`post` `mlnx_qos -i <netdev>` (trust, PFC per priority, dscp2prio) and `show_gids <dev>` ≈; `deliver` `ibv_devinfo -d <dev>` (state, active_mtu 4096, link_layer Ethernet), with CE `cat /sys/class/infiniband/<dev>/ports/1/hw_counters/np_ecn_marked_roce_packets` ≈, out of order `…/hw_counters/out_of_sequence` ≈; `cnp` `…/np_cnp_sent` ≈; `rate-cut` `…/rp_cnp_handled` ≈; `pause-4` `ethtool -S <netdev> | grep prio3_pause` ≈.

| Step | NX-OS (phase 1) | NVIDIA Cumulus/NVUE (phase 2) | EOS (phase 2) |
| --- | --- | --- | --- |
| `classify` | `show policy-map interface ethernet1/1 input type qos`; CRC: `show interface ethernet1/1 counters errors` | `nv show qos roce`; CRC: `nv show interface swp1 counters` ≈ | `show qos interfaces Ethernet1` ≈; CRC: `show interfaces Ethernet1 counters errors` |
| `lookup` | `show ip route 172.16.5.5` · ECMP `show routing hash …` ≈; DLB/spray/pinning: command from the NX-OS 10.6 guide (Task 0), else `show running-config` section ≈ | `nv show vrf default router rib ipv4 route <prefix>` ≈ · adaptive routing `nv show router adaptive-routing` ≈ | `show ip route …` · `show load-balance destination …` ≈ |
| `uplink`, `transit` | `show queuing interface ethernet1/34` ≈ | `nv show interface swp34 qos roce counters` | `show interfaces Ethernet34 counters queue` ≈ |
| `queue` | `show queuing interface ethernet1/2` ≈; watchdog `show queuing pfc-queue interface ethernet1/2 detail` | `nv show interface swp2 qos roce counters` (tx-ecn-stats) · `… qos roce status` | `show qos interfaces Ethernet2 ecn` ≈; `show priority-flow-control counters watchdog` |
| `cnp-*` | `show queuing interface ethernet1/33` (qos-group 7, priority level 1) ≈ | `nv show interface swp33 qos roce counters` (tx-cnp-stats) | `show interfaces Ethernet33 counters queue` ≈ |
| `pause*` | `show interface priority-flow-control` (RxPPP/TxPPP) · `show queuing pfc-queue detail` | `nv show interface swp33 qos roce counters` (tx-pfc-stats, rx-pfc-stats) | `show priority-flow-control interfaces Ethernet33` · `show priority-flow-control counters` |

NX-OS config lines quoted in facts come from the Cisco CVD: `random-detect minimum-threshold 150 kbytes maximum-threshold 3000 kbytes drop-probability 7 weight 0 ecn`, `pause pfc-cos 3`, `mtu 9216`, `priority level 1`, `bandwidth remaining percent 60/40`, `priority-flow-control mode on`, `priority-flow-control watch-dog-interval on`. Fabric-wide settings may carry a second line "Nexus Dashboard › fabric settings › AI/ML: PFC/ECN, DLB" (DC-AI-Era p.47), text only. NVIDIA: `nv set qos roce` (lossless default), `nv set router adaptive-routing state enabled`. EOS: `priority-flow-control mode on`, `priority-flow-control priority 3 no-drop`, `random-detect ecn …` on tx-queue 3.

## flowFacts

"Operation: RDMA WRITE, 1 MiB → 256 packets at PMTU 4096 (this is the first)", "QP pair: 0x103 → 0x203", "GPU ↔ NIC: A·GPU3 ↔ mlx5_3", "PXN: on/off (NCCL)", "Load balancing: <mode>", "Receiving NIC reorders: yes/no", "Congestion state: <name> | none", "Host QoS: trust dscp, PFC on priority 3, NCCL_IB_TC 106 ≈".

## UI hooks

`endpoints` (GPUs by server, Storage-1), `summary` (SUs, rails, leaves, spines, servers, hardware, profile, LB mode), `focusTargets`, `failable = {label:"Congestion state / failure", choices}` (`state:<id>`, `down:<spine>`), `options` (`pxn` default **true**, `mistakenQos` false), `traffic [["rdma-write","RoCEv2 RDMA WRITE"]]`, `checkFlow` ("RoCEv2 uses UDP destination port 4791"), `flowFacts`, `notes` (four networks per GPU node: backend, frontend, storage, management, AI-3223 p.9, DC-AI-Era p.11; storage and frontend may be converged; UEC, scheduled Ethernet, InfiniBand out of scope; DCQCN, storm and deadlock dynamics), `links`. No Switches dialog in v1.

## Layout and scene

`PacketWalk.layout.fabric(leafIds, spineIds, focus)`, `focus` = the leaves the walk touches (1–2, or 3 with a CNP branch to a sender on another leaf). With 16 leaves only the focus leaves stay open; the others are compact in up to 3 rows behind; spines above. NIC nodes sit in front of their leaf, GPU endpoints in front of the NIC, the NVSwitch beside the source NIC. Only the NICs and GPUs a run uses are nodes. No scene change: `blocked` and `down` exist; branches use `from` + `hop` (no `to`).

## Use cases and presets (README golden table)

`pxn` true and `lb` `ecmp` unless the row says otherwise. The builder fixes each `srcPort` so the model hash gives the spine in the table and records it in the README.

| # | Preset | Source → destination | Input | Expected |
| --- | --- | --- | --- | --- |
| 1 | `rail-local` | A·GPU3 → B·GPU3 | — | deliver; `ingress, classify, lookup, queue, deliver`; one switch (SU1-Rail3), qos-group 3 |
| 2 | `same-rail-su` | A·GPU3 → C·GPU3 | srcPort → Spine-2 | deliver; `… lookup, transit, queue, deliver`; TTL −2 |
| 3 | `cross-spine` | A·GPU3 → D·GPU5 | pxn off | deliver via the spine; source NIC mlx5_3 (rail 3 → rail 5) |
| 4 | `cross-pxn` | A·GPU3 → D·GPU5 | pxn on | deliver; `ingress (A-nvsw), post (A·mlx5_5), classify (SU1-Rail5), lookup, transit, queue, deliver` |
| 5 | `pxn-local` | A·GPU3 → B·GPU5 | pxn on | deliver; one switch (SU1-Rail5) |
| 6 | `incast` | A·GPU5 → D·GPU5 | `state:incast` | deliver; `queue` CE; `cnp, cnp-leaf, cnp-spine, cnp-leaf-2, rate-cut` plus branch `cnp-b…rate-cut-b` to B·mlx5_5 |
| 7 | `ecn-below` | A·GPU5 → D·GPU5 | `state:ecn-below` | deliver; no CE, no CNP |
| 8 | `ecn-kmax` | A·GPU5 → D·GPU5 | `state:ecn-kmax` | deliver; CE (≈ every ECT packet); CNP chain |
| 9 | `hot-uplink` (flagship) | A·GPU1 → C·GPU1 | `state:hot-uplink`, srcPort → Spine-2 | deliver; `lookup` badge "same uplink as B·GPU1 → D·GPU1"; `uplink` CE; `pause` (SU1-Rail1 → A·mlx5_1), `pause-4` victim text; CNP chain |
| 10 | `hot-uplink-dlb-nogap` | as 9 | `lb:dlb` | as 9: no flowlet gap, DLB keeps the path |
| 11 | `hot-uplink-dlb` | as 9 | `lb:dlb`, `state:gap` (hot uplink + idle gap) | deliver; new flowlet on the least-loaded spine; no CE, no pause |
| 12 | `hot-uplink-spray` | A·GPU1 → C·GPU1 | `lb:spray`, `state:hot-uplink` | deny; `deliver` `drop:true`: C·mlx5_1 (ConnectX-7) cannot reorder, PSN ahead → NAK, go-back-N |
| 13 | `spray-supernic` | A·GPU1 → D·GPU1 | `lb:spray`, `state:hot-uplink` | deliver; D (BlueField-3 SuperNIC) places it out of order (≈ feature on) |
| 14 | `entropy` | A·GPU1 → C·GPU1 | `state:hot-uplink`, srcPort → Spine-3 | deliver, no collision; text: more QPs/ports per connection (`NCCL_IB_QPS_PER_CONNECTION` ≈) |
| 15 | `pinning` | A·GPU1 → C·GPU1 | `lb:pinning`, `state:hot-uplink` | deliver on the pinned Spine-3 whatever the hash |
| 16 | `pfc-victim` | A·GPU5 → C·GPU5 | `state:pfc-1`, srcPort → Spine-1 | deliver after the pause; `transit` held; `pause, pause-2` |
| 17 | `pfc-spread` | A·GPU5 → C·GPU5 | `state:pfc-3` | as 16 plus `pause-3, pause-4` |
| 18 | `pfc-other-spine` | A·GPU5 → C·GPU5 | `state:pfc-1`, srcPort → Spine-3 | deliver, no pause; `lookup` says the paused link is not on this path |
| 19 | `storm` | A·GPU5 → D·GPU5 | `state:storm` | deny; `queue` `drop:true`, badge "PFC watchdog: drop" |
| 20 | `dscp-24` | A·GPU5 → B·GPU5 | `mistakenQos` | deliver; `classify` qos-group 0, badge "lossy class!" |
| 21 | `dscp-24-drop` | A·GPU5 → B·GPU5 | `mistakenQos`, `state:default-full` | deny; `queue` tail drop `drop:true`; NAK, go-back-N |
| 22 | `crc` | A·GPU5 → B·GPU5 | `state:crc` | deny; `classify` `drop:true` (FCS); PFC cannot help; NAK, go-back-N |
| 23 | `spine-down` | A·GPU3 → C·GPU3 | `down:s2` | deliver via the next bucket; Spine-2 links `{kind:"down"}` |
| 24 | `storage-tc3` | Storage-1 → A·GPU0 | — | deliver; `classify` qos-group 3, badge "shares no-drop TC3"; text: separate network or class |

Rows 10/11: the `gap` state is defined as "hot uplink, and this QP has just been idle longer than the flowlet timer" (`kind:"gap", with:"hot-uplink"`), so preset 11 uses `state:gap` only. Use cases: 1–5 "Rails and PXN", 6–8 "ECN and CNP", 9–15 "Load balancing: hash collisions and fixes", 16–19 "PFC and head-of-line blocking", 20–22 "Lossless mistakes and losses PFC cannot stop", 23–24 "Failures and separation".

## Dialects

Shared model; words through `AiDialects.terms[d]`, commands through `check[d]`.

| Term | NX-OS | NVIDIA (Cumulus Linux NVUE) | EOS |
| --- | --- | --- | --- |
| class | qos-group 3 | switch priority 3 → traffic class 3 | traffic class 3 |
| CNP class | qos-group 7, priority level 1 | switch priority 6 → TC 6, strict | traffic class 6, strict ≈ |
| no-drop | `pause pfc-cos 3` | RoCE lossless pool, PFC on SP 3 | `priority-flow-control priority 3 no-drop` |
| ECN | `random-detect … ecn` | congestion-control (ECN) on TC 3 | `random-detect ecn` on tx-queue 3 |
| LB words | DLB (flowlet), per-packet load balancing (PLB), selective spray, ECMP static pinning, high-entropy ECMP | adaptive routing (per-packet; SuperNIC reorders) | DLB ≈, ECMP |
| ports | `Eth1/2` | `swp2` | `Ethernet2` |
| MAC form | dotted | colon | dotted |

The lab's numbers (classes, thresholds) are shown in every dialect; only the words and the CNP class name come from `terms`. A mode a dialect has no source for (e.g. `pinning` on NVIDIA) gets `unavailableReason` on its presets.

Baselines and leak lists (phase 2): `tech/aifabric/nxos-baseline.json` pins NX-OS (`AI_BASELINE=write`). `NOT_CUMULUS`: `/qos-group/`, `/network-qos/`, `/pfc-cos/`, `/show queuing/`, `/tx-queue/`, `/\bEthernet\d/`, `/\bEth1\//`, `/priority-flow-control/`, `/\bDLB\b/`, `/\bPLB\b/`, `/static pinning/i`, dotted MACs. `NOT_EOS`: `/qos-group/`, `/network-qos/`, `/pfc-cos/`, `/show queuing/`, `/\bEth1\//`, `/\bswp\d/`, `/\bnv (show|set)\b/`, `/switch priority/i`, `/adaptive routing/i`, `/\bPLB\b/`. `NOT_NXOS`: `/\bswp\d/`, `/\bnv (show|set)\b/`, `/tx-queue/`, `/\bEthernet\d/`, `/adaptive routing/i`. Host steps (`check.on` ending "(host)") are excluded; their NVIDIA NIC words are right in every dialect.

MAC format: NVIDIA (Cumulus Linux) is a colon vendor; `core/mac-format.test.js` and the `colonMac` comment add NVIDIA. Host (Linux) output is colon form in every dialect.

Header: vendors today are Cisco, Arista, Juniper, HPE Aruba, Nokia, Palo Alto, Fortinet, Check Point (8); AWS would be 9th, NVIDIA 10th. The desktop vendor tabs must fit at 1440 and 1024 (browser task). NVIDIA lists only "AI Fabric".

Trademark lines (index.html fine print, NOTICE): add "Nexus" to Cisco's list; "NVIDIA, ConnectX, BlueField, Spectrum-X, Cumulus, NVLink, NVSwitch and NCCL are trademarks of NVIDIA Corporation"; "InfiniBand is a trademark of the InfiniBand Trade Association".

## Phasing

- **Phase 1 (NX-OS):** pack, lab, model, 24 presets, x-ray, NX-OS and host commands, README section, docs.
- **Phase 2 (NVIDIA, then EOS):** NX-OS baseline first. NVIDIA first: its RoCE defaults are the best documented (`nv set qos roce`, `nv show qos roce`), it makes the NICs, and its "adaptive routing" + SuperNIC reordering is the counterpart of presets 12–13.

## Tests

`config.test.js` (sample validates, each rule rejects), `trace.test.js` (one test per golden row), `lb.test.js` (each mode's uplink choice, pins, gap), `xray.test.js` (lengths, ECN 10 → 11, TTL, CNP and PAUSE stacks), `packs.test.js` (every preset resolves, every step has a command, the README table row by row as DMVPN does), and `core/contract.test.js` (from/hop branches checked). Phase 2: `dialect.test.js` (baseline, parity of NVIDIA and EOS with NX-OS, leak lists), `core/mac-format.test.js`.

## Sources

- IEEE 802.1Qbb-2011 PFC (dst 01-80-C2-00-00-01, EtherType 0x8808, opcode 0x0101, class-enable vector, eight time fields; time 0 resumes): https://web.ics.purdue.edu/~vshriva/courses/papers/8021Qbb_2011.pdf ; https://grouper.ieee.org/groups/802/1/files/public/docs2008/bb-pelissier-pfc-proposal-0408.pdf
- RFC 3168 ECN (ECT(0) = 10, CE = 11): https://www.rfc-editor.org/rfc/rfc3168
- IBTA Annex A17 RoCEv2 (UDP 4791, CNP opcode 0x81, 17.9.3): https://www.infinibandta.org/ibta-specification/ (member download); CNP opcode corroborated by https://patches.dpdk.org/comment/160335/ and https://www.ietf.org/archive/id/draft-xiao-rtgwg-rocev2-fast-cnp-02.html
- Cisco Data Center Networking Blueprint for AI/ML Applications (ECN reacts first, PFC as fail-safe; CE → receiver sends CNP; PFC watchdog drops; AFD): https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cisco-data-center-networking-blueprint-for-ai-ml-applications.html
- Cisco Validated Design for that blueprint (match dscp 24 / qos-group 3, dscp 48 / qos-group 7, priority level 1, WRED-ECN 150/3000 KB, 7 %, weight 0, `pause pfc-cos 3`, `mtu 9216`, `priority-flow-control mode on`, `priority-flow-control watch-dog-interval on`): https://www.cisco.com/c/en/us/td/docs/dcn/whitepapers/cvd-for-data-center-networking-blueprint-for-ai.html
- Cisco NDFC-generated AI QoS (DSCP 26 → qos-group 3, 48 → 7): https://cisco.com/c/dam/m/en_us/training-events/events-webinars/cisco-connect-us/unlocking-the-future-of-data-centers-with-ai.pdf
- NVIDIA Cumulus Linux 5.19 RoCE (lossless default, trust pcp,dscp, DSCP 26 → SP3 → TC3, 48 → SP6 → TC6 strict, ECN ≈146 KB / ≈1.43 MB / 100, show commands and counter names): https://docs.nvidia.com/networking-ethernet-software/cumulus-linux/Layer-1-and-Switch-Ports/Quality-of-Service/RDMA-over-Converged-Ethernet-RoCE
- NVIDIA DOCA: DCQCN (cnp_dscp 48, cnp_802p_prio 6): https://networking-docs.nvidia.com/doca/sdk/dcqcn-cc-parameters ; Ethernet QoS (`mlnx_qos -i`, `--trust`, `--pfc`, `--dscp2prio`; default trust PCP): https://networking-docs.nvidia.com/doca/sdk/ethernet-qos ; ECN sysfs: https://docs.nvidia.com/networking/display/ofed/explicit+congestion+notification+(ecn)
- NVIDIA NCCL 2.12 blog (rail-optimized; PXN = PCI × NVLink; before PXN cross-rail = three switch hops): https://developer.nvidia.com/blog/doubling-all2all-performance-with-nvidia-collective-communication-library-2-12/ ; NCCL env: https://docs.nvidia.com/deeplearning/nccl/user-guide/docs/env.html
- NVUE adaptive routing (`nv set router adaptive-routing state enabled`, default disabled): https://docs.nvidia.com/networking-ethernet-software/nvue-reference/Set-and-Unset-Commands/Adaptive-Routing
- Arista: https://www.arista.com/assets/data/pdf/Broadcom-RoCE-Deployment-Guide.pdf (`priority-flow-control mode on`, `priority-flow-control priority <TC> no-drop`); https://arista.com/assets/data/pdf/AI-Network-Fabric_Deployment_Guide.pdf (CS3 → TC3 by default; `random-detect ecn minimum-threshold 256 kbytes maximum-threshold 512 kbytes max-mark-probability 100 weight 0`); https://arista.com/um-eos/eos-dcbx-and-flow-control (watchdog, `show priority-flow-control counters watchdog`)
- Cisco Community (`show interface priority-flow-control` RxPPP/TxPPP, `show queuing pfc-queue detail`): https://community.cisco.com/t5/switching/pfc-triggered-before-ecn/m-p/5113874

### Sources supplied by the owner

Two Cisco decks, both marketing/product overviews with **no** QoS values or CLI; never cited for DSCP, priority, ECN, PFC or MTU values.
- **AI-3223**, "Building AI-Ready Data Centers: Integrating Networking, Compute, and Storage", Cisco Live EMEA, February 2026. Used for: four networks per GPU node including management (p.9); Cisco load-balancing names DLB (flowlet), PLB (per-packet), flow pinning, WCMP and Nexus Dashboard "congestion scores" (p.10); N9364E-SG2 hardware labels (p.11); 8 GPUs per server (p.15).
- **DC-AI-Era**, "Data Center Networking for the AI Era", Cisco Engage Tech Day, February 2026. Used for: four networks, storage/frontend may converge (p.11); oversubscription formula and its 3:1 classic example, backend 1:1 (p.14); N9364E-SG2 (p.20); load-balancing list incl. h-WCMP, per-packet and selective spray, policy-based flowlet with RoCEv2 header filter, static pinning, high-entropy ECMP, "NX-OS 10.6.1F" footnote (p.28); spray needs receiver reordering (p.29), SuperNIC reordering on Spectrum-X (p.31), corrected as above; rail drawing 32 nodes × 8 NICs, 8 leaves, 4 spines (p.29); CNP incast picture (p.47); the uplink-imbalance anomaly behind preset 9 (p.48); CRC/optic anomaly behind preset 22 (p.49). Telemetry names in the decks (FT, FTE, SSX, INT-XD) are not used: unverified in Cisco documentation.

## Unverified (≈)

1. ECMP hash function (model only).
2. Behaviour above Kmax per vendor (marks every ECT packet vs drops).
3. CNP layout beyond the opcode (16 reserved bytes, IP ECN value, PSN); CNP rate limiting per QP.
4. PFC quantum = 512 bit times (802.3 Annex 31B); the XOFF time value 0xFFFF switches send.
5. EOS default DSCP→TC for DSCP 26; EOS CNP class and strictness; EOS show commands marked ≈; EOS DLB wording.
6. NX-OS: `show routing hash` syntax; `show queuing interface` ECN counter names on G200/Cloud Scale; the CLI and show commands for DLB, per-packet, selective spray, static pinning, high-entropy ECMP and the RoCEv2 header filter, and the release that brings each (the deck says 10.6(1)F for the spray integration and the header filter).
7. Host counters (`np_ecn_marked_roce_packets`, `np_cnp_sent`, `rp_cnp_handled`, `out_of_sequence`) and `ethtool -S` PFC counter names; `show_gids` output.
8. NCCL: PXN on by default, `NCCL_IB_TC` sets the ToS (106), `NCCL_IB_QPS_PER_CONNECTION`; whether NCCL uses RDMA-CM (if not, `cma_roce_tos` is left out).
9. UDP source port derived per QP on ConnectX.
10. Go-back-N as the ConnectX default on a sequence error; selective repeat on newer NICs/firmware.
11. SuperNIC out-of-order placement: which NICs, firmware and switch pairing turn it on; whether a Nexus switch with the "Spectrum-X integration" enables it.
12. Flowlet timer value (500 µs is illustrative).
13. Hardware labels (NIC model per server, MAC OUI).
14. Cumulus `nv show vrf … rib`, `nv show router adaptive-routing`, `nv show interface … counters` (CRC) output.

## Open questions for the owner (recommended default in bold)

1. Tab name and id: **"AI Fabric", `aifabric`**, a new technology (not an EVPN flavor).
2. Sample size: one SU as in the Cisco rail drawing (8 leaves, 4 spines; same-rail traffic never crosses a spine) or **two SUs × 2 servers × 8 rails (16 leaves, 4 spines)**, so same-rail traffic between SUs crosses the spine as in real multi-SU pods.
3. Sample RoCE DSCP: **26 on the NIC and the switch (NVIDIA and NDFC values)**, the CVD's 24 as the mismatch preset.
4. NVIDIA timing: **phase 2, before EOS**.
5. PXN default in Custom trace: **on** (NCCL default ≈).
6. Load-balancing mode in Custom trace: **the lab's `loadBalancing.mode` (edited in the config), presets override it**; or a new core select hook (`ui.selects`) that adds a dropdown for any pack.
7. Host commands on host steps in every dialect: **yes**, `check.on` "<server> (host)".
8. Ship phase 1 before an RoCE reviewer rules on Unverified 2, 4, 6, 8, 10, 11: **no**; Task 0 gets a ruling on those (they change text and commands, not step IDs); the rest ship as ≈.

## Owner decisions

2026-12-02: the owner approved every recommended default ("approve all defaults, start the AI fabric build"):
1. "AI Fabric", id `aifabric`, a new technology.
2. Sample of 2 scalable units, 16 rail leaves, 4 spines.
3. DSCP 26 on NIC and switch; the Cisco CVD's 24 is the mismatch preset.
4. NVIDIA (Cumulus/NVUE) in phase 2, before EOS.
5. PXN on by default in Custom trace.
6. The load-balancing mode comes from the lab config; presets override it (no new core hook).
7. Host NIC commands shown in every dialect.
8. Phase 1 does not ship until Task 0 has ruled on Unverified 2, 4, 6, 8, 10 and 11; a command that cannot be confirmed ships marked ≈ with the Spec's fallback.

