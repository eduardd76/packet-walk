# VXLAN EVPN: Arista EOS dialect and vendor picker: design

Status: proposed · 2026-12-01 · branch `evpn-eos`

## Intent and why

Every tab today speaks Cisco. Arista is the number two in data-centre VXLAN EVPN, and Arista engineers are a large audience. The packet is the same on both vendors, so the EVPN tab gets a vendor picker: Cisco NX-OS (today) or Arista EOS. This is also a cheap test of whether "same packet, two vendors" resonates before a bigger multi-vendor investment (Fortinet SD-WAN).

## Goals

- A "Vendor" dropdown in the header, beside the technology picker, shown only for a technology that declares more than one dialect (EVPN now). Choice remembered per browser (`localStorage`, per technology); default NX-OS.
- With Arista EOS selected, an Arista engineer recognises their own box (owner's choice B: commands **and** terms):
  - every step's command and its explanation in EOS syntax (`show vxlan vni`, `show vxlan vtep`, `show vxlan address-table`, `show vxlan flood vtep`, `show interfaces vxlan 1`, `show bgp evpn route-type mac-ip|imet|ip-prefix`, `show ip virtual-router`, `show mlag`, `show mlag interfaces`, `show arp vrf`, …);
  - step text and facts use EOS terms: MLAG (not vPC), MLAG peer-link, `Vxlan1` (not `nve1`), `ip address virtual` / virtual-router MAC (not `fabric forwarding anycast-gateway`), the MLAG shared logical VTEP on Loopback1 (not PIP/VIP secondary), HER flood list;
  - the pack's notes, editor intro and importer follow the dialect; an EOS importer parses `show vxlan vtep`.
- The forwarding model, the step IDs, the packet x-ray and the goldens' outcomes stay identical across dialects.

## Non-goals

Dialects for other packs (the hook is generic, only EVPN uses it); Arista-only features (EVPN A-A multihoming with ESI, CloudVision, `vxlan virtual-router encapsulation mac-address mlag-system-id` modelled as behaviour: mentioned in notes only); per-release syntax differences; changing the JSON config (the dialect is a view choice, not lab data).

## Anti-goals (what an Arista expert would call wrong)

NX-OS commands or words left in EOS mode (`nve`, `vPC`, `anycast-gateway`, `show l2route`, TCAM carving); EOS commands that do not exist; claiming a behaviour difference that is only a naming difference, or hiding a real default difference (to be checked by the expert: ARP suppression default, MLAG shared-VTEP and router-MAC handling, unknown-unicast flooding).

## Approaches

- **Chosen: dialect passed into the trace.** The pack declares `ui.dialects` (`[["nxos","Cisco NX-OS"],["eos","Arista EOS"]]`); `app.js` adds `flow.dialect` like an option; `EvpnLab.trace` picks a vocabulary + command set from a new `tech/evpn/dialects.js` (`nxos`, `eos`: `terms` and `check(step,ctx)`). One model, two voices; core stays technology-neutral.
- Rejected: a separate Arista pack/tab (duplicates the model and goldens, and loses the side-by-side comparison); a post-processing text replace on the run (fragile, misses commands whose structure differs).

## Validation

`node --test` green; existing NX-OS goldens unchanged; new EOS tests: every preset in EOS has a command on every step and no NX-OS-only token (`nve`, `vPC`, `vpc`, `anycast-gateway`, `l2route`) in commands, titles, details or facts; picker hidden on other tabs; browser 1366/1024/390, 0 console errors; review by an Arista EOS / data-centre expert before merge; owner's go before merge.

## Left to the builder

The exact EOS command per step case, the `terms` table shape, the dropdown styling (match the technology picker), the `localStorage` key name.
