# Edgecore Enterprise SONiC: VXLAN EVPN and AI Fabric dialects, and a fault-and-fix incident: design

Status: proposed · 2026-12-06 · branch `edgecore-sonic`

## Intent and why

Accton's Edgecore ships switches with Broadcom's Enterprise SONiC and sells them through MSPs, system integrators and enterprises. Packet Walk has no SONiC vendor, so an Edgecore engineer cannot see their own fabric in it. Add **Edgecore** as a vendor, as a 3D twin of an Edgecore fabric:

1. **VXLAN EVPN in Enterprise SONiC words and commands** (phase 1): the same model and packets as the other EVPN dialects.
2. **AI Fabric (RoCEv2) in Enterprise SONiC** (phase 2): the same model, SONiC QoS, RoCE and adaptive-routing commands.
3. **A fault-and-fix incident** (phase 3): a BGP EVPN session fault breaks a trace; an agent (vExpertAI, on an Edgecore Praxis edge box) diagnoses it with read-only commands, proposes a fix, waits for a human to approve it, and proves it by tracing again. Every action lands in an audit log, and a kill switch stops the agent at any point.

Owner's choices (6 Dec 2026): all three parts, in one branch with a pull request.

## Goals

### Phase 1: EVPN dialect `sonic`

- `dialects` entry `["sonic","Edgecore Enterprise SONiC","Edgecore"]`; `?vendor=edgecore` and `?vendor=sonic` pick it.
- Management Framework CLI (`sonic-cli`) commands per step, from the sources below: `show vxlan interface`, `show vxlan vlanvnimap`, `show vxlan vrfvnimap`, `show vxlan remote vtep`, `show vxlan remote mac`, `show vxlan remote vni`, `show vxlan tunnel`, `show bgp l2vpn evpn summary`, `show bgp l2vpn evpn route`, `show bgp l2vpn evpn vni <vni>`, `show mac address-table`, `show ip arp vrf <vrf>`, `show ip route vrf <vrf>`, `show mclag brief`, `show mclag interface <po> <domain>`. Commands that the sources do not show verbatim are marked `approx`.
- SONiC words: `interface vxlan vtep1` with `source-ip` (the VTEP), `map vni <vni> vlan <vlan>` and `map vni <l3vni> vrf <vrf>`, the distributed anycast gateway (`ip anycast-address` on `interface Vlan<n>`, one global `ip anycast-mac-address`), `neigh-suppress` per VLAN for ARP suppression, standard interface names (`Eth1/5`, `PortChannel20`), MACs in colon form.
- MCLAG on the shared-VTEP path the model already has: both peers configure the same `source-ip` on `vtep1` (the anycast VTEP), and each keeps its own `primary-ip`. That's the NX-OS VIP/PIP split, so the vPC traces stay available in MCLAG words. The MCLAG peer-link carries every VNI's VLAN, including the L3VNI's VLAN.
- BUM by ingress replication only (`irOnly`): the lab's multicast group is not used in this mode.
- EVPN multihoming (ESI) traces unavailable with a reason: none of the cited Enterprise SONiC designs uses it, and the twin does not invent its commands.
- Importer: `show vxlan remote vni` (columns Vlan, Tunnel, Group, VNI) adds remote VTEPs as leaves.

### Phase 2: AI Fabric dialect `sonic`

- The same AI Fabric model and lab, with Enterprise SONiC commands: `roce enable` defaults, `show qos map dscp-tc|tc-queue|tc-pg|pfc-priority-queue`, `show qos wred-policy`, `show buffer …`, and the Adaptive Routing and Switching (ARS) objects for the load-balancing modes the platform supports (`show ars profile`, `show ars object`, `show ars bind`, `show ars nhg-statistics`, `show ip route nexthop-group`). The modes the twin offers in SONiC mode, and their names, follow the sources. Details are left to the builder after reading `tech/aifabric/`.

### Phase 3: incident (fault and fix)

- A fault knob in the EVPN model: `flow.unavailableSpine = "evpn:<leaf>"`, a leaf whose BGP EVPN sessions are down. The leaf stays up, but it advertises no Type-2 or Type-3 routes. So a host on it is unreachable from other leaves (no MAC/IP route, and the leaf is missing from every flood list), and the trace stops at the ingress lookup with that reason. It is guarded: runs without the knob are unchanged.
- A technology-neutral incident panel in the core, fed by a pack hook (`ui.incidents(cfg, dialect)`). An incident is pure data:
  - the broken flow and the fixed flow, both traced by the real model;
  - the agent's read-only investigation, with each command, an illustrative output marked ≈, and the finding;
  - one blocked action, a write that an instruction planted in device data tries to trigger, denied by the read-only policy;
  - the root cause, and the proposed fix as configuration lines;
  - the post-check.
- The flow through the panel: the broken trace plays, the investigation steps follow, then Approve, the change, the fixed trace and the post-check. An audit log records each action with a timestamp, and a kill switch stops the agent and logs it.
- An agent node, "vExpertAI agent · Edgecore Praxis", is drawn beside the fabric with control links while an incident is open. No trace step is ever on it.
- The first incident is SONiC-only: a wrong `remote-as` on a leaf's spine peer-group. Other dialects show no incident card.

## Non-goals

- SONiC click (Linux shell) commands. The sources use the Management Framework CLI, and the importer accepts only its output.
- EVPN multihoming, underlay multicast for BUM, and `advertise-pip` behaviour in SONiC mode: mentioned in the notes only.
- An agent that runs: the incident is a recorded, deterministic scenario. Nothing connects to a switch or a model.
- Changing the JSON lab (a dialect is a view choice, not lab data).

## Anti-goals (what a SONiC expert would call wrong)

- Any NX-OS, EOS, Junos, AOS-CX or SR Linux word in SONiC mode (`nve`, `vPC`, `VIP`, `anycast-gateway`, `Vxlan1`, `MLAG`, `irb`, `mac-vrf`, `lag<n>`).
- Click commands (`show vxlan remotemac`, `show vxlan remotevtep`) presented as `sonic-cli` commands.
- SONiC behaviour the sources do not show, stated as fact rather than marked ≈.
- An incident where the agent writes without approval, where the fix is not proven by tracing again, or where the illustrative outputs are not marked ≈.

## Approaches

- **Chosen: one more dialect in each pack's `dialects.js`, sharing the model** (as EOS, Junos, AOS-CX and SR Linux did). The pack registers it, `forDialect` returns it, and `packs.js` overrides use-case texts and verify lines.
- **Incident: data from the pack, UI in the core.** The two runs come from the model, and the agent transcript is data checked by tests. Rejected: a separate demo page (it would lose the real model and the vendor picker); an LLM in the page (it would break "no network calls" and the deterministic goldens).

## Validation

- `node --test` passes, and the NX-OS baseline is unchanged.
- `tech/evpn/sonic.test.js`: every available preset equals NX-OS step for step, with a command on every step. Packets match NX-OS up to MAC notation, except where the lab's multicast group is involved.
- There is a leak test for other vendors' words, and a command test for each step type. The importer accepts `show vxlan remote vni` and rejects other vendors' output.
- `core/mac-format.test.js` covers the Edgecore variants automatically.
- Phase 3 tests: incident data contract (approval before the change, the post-check delivers, every output marked ≈, the blocked action never executes), and the `evpn:<leaf>` fault goldens.
- In a browser at 1366, 1024 and 390 px, with 0 console errors and the header still fitting 11 vendors.
- A review by an Enterprise SONiC / Edgecore engineer before merge, and the owner's go.

## Sources

- Supermicro, *Enterprise Advanced SONiC v4.5.0 Quick Start Guide*: VXLAN EVPN sample (`ip anycast-mac-address`, `ip anycast-address enable`, `interface vxlan vtep1`, `source-ip`, `map vni … vlan …`, `map vni … vrf …`, `advertise-all-vni`); verification `show vxlan tunnel`, `show vxlan vrfvnimap`, `show vxlan vlanvnimap`, `show bgp ipv4 unicast summary`, `show bgp l2vpn evpn route`; AI fabric ARS and QoS/RoCE commands. https://www.supermicro.com/manuals/network/enterprise-advanced-sonic-quick-start-guide-pdf.pdf
- Dell, *Enterprise SONiC Distribution by Dell Technologies, proof-of-concept deployment guide*: MCLAG with VXLAN (the VTEP loopback address and `source-ip` are the same on both MCLAG peers, `primary-ip` is per peer; the peer-link must include the L3 VNI's VLAN; `interface-naming standard`; `PortChannel 100`). https://infohub.delltechnologies.com/en-us/l/enterprise-sonic-distribution-by-dell-technologies-proof-of-concept-deployment-guide/border-leafs-configuration-steps/
- Dell, *EVPN-VXLAN multisite DCI using Dell Enterprise SONiC*: `show vxlan remote vni`, `show vxlan remote mac`, `show ip arp vrf`, `show bgp l2vpn evpn vni`. https://infohub.delltechnologies.com/l/evpn-vxlan-based-multisite-data-center-interconnect-dci-using-dell-enterprise-sonic/show-command-output-from-fabric-a-bl1
- Dell, *OS10 and Enterprise SONiC BGP EVPN comparison*: `neigh-suppress` and `ip anycast-address` under `interface Vlan`. https://infohub.delltechnologies.com/document_parser/crosslinks/chapter/9d185470P3/11
- Celestica, *SONiC CLI reference guide*: `show vxlan remote mac [<rem-vtep-ip>] [count]` (click equivalent `show vxlan remotemac`). https://documentationportal.celestica.com/en/software/sonic/cli-reference-guide/revision-1.1/vxlan/vxlan-show-commands/show-vxlan-remote-mac
- Edgecore and Broadcom Enterprise SONiC (Edgecore's own SONiC distribution since 2018; Broadcom's Enterprise SONiC since 2025). https://www.businesswire.com/news/home/20250424554276/en/Edgecore-Networks-Strategic-Move-to-Accelerate-the-Maturity-and-Broader-Adoption-of-SONiC
- Edgecore Praxis edge-AI platform (the agent box in phase 3). https://www.businesswire.com/news/home/20260520889743/en/

## Left to the builder

The exact command per step case, the terms table, the AI Fabric mode mapping (after reading the pack), the incident's scripted outputs, the panel layout (match the use-case column), and the `localStorage` key for the incident state.
