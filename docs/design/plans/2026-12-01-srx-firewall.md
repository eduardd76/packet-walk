# Juniper SRX Firewall Dialect Implementation Plan

**Goal:** A Juniper SRX (Junos flow mode) dialect in the Firewall tab, beside Cisco ASA, Palo Alto PAN-OS and Fortinet FortiOS, walking the first-path order screens → static NAT → destination NAT → route → zone → policy → reverse static NAT → source NAT → session.

**Architecture:** The FortiOS pattern. A new `tech/firewall/srx.js` (`SrxLab`) owns validation of `cfg.srx`, the trace, commands, x-ray, use cases and UI texts; it reuses `FirewallConfig.validate` and `FirewallLab.routeLookup` for the shared interfaces, routes and hosts. `pack.js` registers the `srx` variant, `packs.js` routes `forDialect("srx")`. Nothing in `model.js`, `panos.js` or `fortios.js` changes; a FortiOS baseline is pinned first so that is provable.

**Tech Stack:** Vanilla JS, `node --test`.

**Spec:** `docs/design/specs/2026-12-01-srx-firewall-design.md`

## Global Constraints

- Dialect `["srx","Juniper SRX (Junos)","Juniper"]`, title "Juniper SRX flow-mode packet processing", node `srx1`, `check.on` = `cfg.srx.name` ("SRX-1"), `run.dialect:"srx"`.
- ASA, PAN-OS and FortiOS output byte-identical: `asa-baseline.json`, `panos-baseline.json`, `fortios-baseline.json` never regenerated after Task 1. Adding `srx` to `FirewallConfig.demo` must not change them.
- SRX text never leaks other vendors' words (`NOT_SRX` in `dialect.test.js`): the ASA list with `/xlate/i` replaced by `/\bxlate\b/` and `/show xlate/`; PAN-OS (`test security-policy-match`, `nat-policy-match`, `App-ID`, `interzone-default`, `intrazone-default`, `DIPP`, `show session all`, `PAN-OS`, `Palo Alto`); FortiOS (`diagnose`, `\bVIP\b`, `extintf`, `mappedip`, `iprope`, `central-snat`, `policy 0`, `FortiGate`, `FortiOS`, `Fortinet`, `port[1-3]\b`).
- Every `check.cmd` is real Junos CLI; release-dependent output (drop strings, session IDs, policy indexes, translated ports) is marked ≈ / `approx`.
- Step IDs unique per run; `drop:true` on the dropping step; legs 1/2 split at `reverse-static` (or `nat` on the fast path).
- `srx` is optional: a lab without it validates in the other dialects, and SRX presets show unavailable with `unavailableReason`.
- No `innerHTML`; dense house style; cache bump (integrator); commits without AI markers; docs in `docs/design/`.

## Review Focus

1. Policy sees the translated destination and the original source; the to-zone comes from the route to the translated address; the public-address policy falls to `default-policy deny-all`. Task 3 goldens.
2. Static NAT beats destination NAT inbound, and reverse static NAT beats the `dmz → untrust` source rule-set outbound (Web-1 leaves as 203.0.113.10, not 203.0.113.1). Task 3 goldens.
3. Policy order zone-pair → global → default-policy, intra-zone not permitted by default; rule-set precedence interface > zone > routing-instance, first rule in order. Task 2 (validate/lookup) and Task 3.
4. Proxy-ARP: without the entry the inbound packet never arrives; interface source NAT needs none. No RPF unless the `ip spoofing` screen; host-inbound-traffic, not policy, decides traffic to the box. Task 4.
5. The three baselines byte-identical and the leak test strict (the `xlate` narrowing is the only relaxation). Tasks 1 and 5.

---

### Task 1: Pin FortiOS (lead, branch `srx`)

**Files:** `tech/firewall/fortios-baseline.json` (new, generated), `tech/firewall/dialect.test.js`, `tech/firewall/baseline.js` (comment only).

- [ ] Before any SRX change: `node tech/firewall/baseline.js fortios > tech/firewall/fortios-baseline.json`.
- [ ] Test: "Fortinet FortiOS runs and texts are unchanged by later dialect work", same shape as the PAN-OS one. `node --test` green. Commit "Firewall: pin the FortiOS output to a baseline".

### Task 2: The `srx` section and its validation (builder)

**Files:** `tech/firewall/config.js` (demo `srx` key only), `tech/firewall/srx.js` (new: `validate`, `natLookup`, `policyLookup`), `tech/firewall/srx.test.js` (new).

**Interfaces (produced):**
- `cfg.srx = {name, platform, interfaces:{<ifId>:"ge-0/0/n.0"}, zones:[{id, interfaces:[ifId], screen?, hostInbound:{services:[…], protocols?:[…]}}], screens:[{id, ipSpoofing?}], addresses:[{id, value}], applications?` (predefined `junos-http`, `junos-https`, `junos-ssh`, `junos-dns-udp`, `junos-icmp-ping`, `any` built in)`, nat:{static:[ruleSet], destination:[ruleSet], source:[ruleSet], pools:[{id, address}], proxyArp:[{interface, address}]}, policies:[{from, to, name, source, destination, application, then:"permit"|"deny"|"reject"}], global:[{name, fromZone?, toZone?, source, destination, application, then}], defaultPolicy:"deny-all"|"permit-all", staticEnabled?:false, mistakes:{publicIp:{policy, destination}, noProxyArp:true}}`; rule-set `{id, from:{interface|zone|routingInstance}, to?:{…} (source only), rules:[{id, match:{source?, destination?, destinationPort?}, then}]}`.
- `SrxLab.validate(cfg) → {...FirewallConfig index, srxIfs, zoneOf(ifId), addrs}`; errors name the `srx.` path (e.g. "srx.nat.destination rule-set from-untrust: a destination rule-set has from only.").
- `SrxLab.natLookup(kind, index, ctx) → {ruleSet, rule} | null` (precedence interface > zone > routing-instance; rules in order; source matches `from` and `to`).
- `SrxLab.policyLookup(index, fromZone, toZone, src, dst, protocol, port) → {scope:"zone"|"global"|"default", policy?, permits}`.

- [ ] Tests first: sample validates and the three baselines still pass; rejected: unknown interface or zone, an interface in two zones, `to` on a destination/static rule-set, an address object that does not parse, a policy naming an unknown address/application, a proxy-ARP entry outside the interface subnet; `natLookup` picks an interface-scoped rule-set over a zone one (fixture), first rule in order (`vpn-no-nat` before the interface rule); `policyLookup` zone-pair before global before default, intra-zone with no policy = default.
- [ ] Implement; a lab without `srx` still validates in ASA mode; `node --test` green; commit "Firewall SRX: configuration and lookups".

### Task 3: First path and fast path (builder)

**Files:** `tech/firewall/srx.js` (`trace`, `checkFor`, `packetsFor`), `tech/firewall/srx.test.js`.

- [ ] Tests first (goldens, each a README row): PC-1 → Internet (ids `ingress, session, screen, static-nat, dnat, route, zone, policy, reverse-static, snat, setup, egress, deliver`; policy `trust-to-internet`; source 203.0.113.1 only from `snat` on in the x-ray; first command `set security flow traceoptions …`); outside down (stops at `route`, unreachable); Internet → 203.0.113.10:443 (dst 172.16.1.10 from `dnat`; `route` egress ge-0/0/2.0; `zone` dmz; policy `inbound-web1` on WEB1; `policy` check cmd is `show security match-policies from-zone untrust to-zone dmz source-ip 198.51.100.20 destination-ip 172.16.1.10 source-port 51000 destination-port 443 protocol tcp`); port 80 (default-policy deny-all, drop on `policy`); `publicIp` (default-policy, the detail says the policy must name the translated address); `staticEnabled` inbound (`static-nat` hit, `dnat` "skipped: static NAT matched"); `staticEnabled` Web-1 → Internet (`reverse-static` → 203.0.113.10, `snat` "skipped"); Web-1 → Internet without it (`dmz → untrust` interface rule → 203.0.113.1); PC-1 → VPN partner (`vpn-no-nat`, source unchanged); PC-1 → Web-1 TCP/22 (global `admin-ssh-to-dmz`), TCP/443 (default-policy); Web-1 → PC-1 (default-policy); replies (fast path `ingress, session, screen, nat, egress, deliver`, wing translation reversed, no policy); asymmetric ("first pak not syn" ≈, drop on `session`, mentions `set security flow tcp-session no-syn-check` as the last resort).
- [ ] Implement trace (pure; `standby` labels; `legs`; `badge` on session, policy, NAT steps; `stopText`), commands per step (Spec list), x-ray (DNAT rewrites `ip.dst` at `dnat`/`static-nat`, source at `reverse-static`/`snat`, Ethernet at `egress`; NAT port `approx`). Green; commit "Firewall SRX: first path and fast path".

### Task 4: Screens, proxy-ARP and host-inbound (builder)

**Files:** `tech/firewall/srx.js`, `tech/firewall/srx.test.js`.

- [ ] Tests first: `spoof` (PC-1's address arriving on ge-0/0/0.0: `screen` drop "ip spoofing" on untrust-screen, detail says the SRX has no reverse path check without it; on a copy without the screen the packet reaches `policy`); `noProxyArp` (Internet → 203.0.113.10: `ingress` then `stop`, unreachable, check `show security nat proxy-arp`, detail: the upstream router's ARP is not answered; PC-1 → Internet unaffected); self: Internet host → 203.0.113.1 ICMP (`route` local, `zone` junos-host, `host-inbound` allows ping, deliver to "SRX-1 · Routing Engine"), TCP/22 (`host-inbound` drop, check `show security zones security-zone untrust detail`).
- [ ] Implement; green; commit "Firewall SRX: screens, proxy-ARP and host-inbound traffic".

### Task 5: Use cases, UI and registration (builder)

**Files:** `tech/firewall/srx.js` (`useCases`, `ui`), `tech/firewall/pack.js`, `tech/firewall/packs.js`, `tech/firewall/dialect.test.js`, `index.html` (script tag after `fortios.js`, cache bump).

- [ ] Tests first (`dialect.test.js`): `vendorsOf("firewall")` = Cisco, Palo Alto, Fortinet, Juniper; `NOT_SRX` leak test over `textsOf("srx")`; every SRX preset available on the sample and every step has `check.on === "SRX-1"`, `cmd`, `why`; three baselines still pass.
- [ ] Implement packs per the Spec's use-case list (verify templates with `{hosts.…}` placeholders), options (`reply`, `asymmetric`, `spoof`, `publicIp`, `staticEnabled`, `noProxyArp`), `failable` "Interface down", notes (model scope, not modelled list, ≈ policy), links (Juniper TechLibrary flow, NAT and security-policy user guides; RFC 3022), `flowFacts`, `editorIntro`. Contract test covers the variant. Green; commit "Firewall: Juniper SRX dialect".

### Task 6: Integrate, review, ship (lead)

- [ ] README: "Juniper SRX" section and golden table (one row per Task 3/4 golden); `vexpertai.md` bullet "Firewall Junos SRX (`tech/firewall/srx.js`)"; README file table and test list mention `srx.js`, `srx.test.js`, `fortios-baseline.json`.
- [ ] JNCIE-SEC review of every step text and command (traceoptions strings, `match-policies` syntax, NAT precedence, host-inbound); fixes as their own commit.
- [ ] Browser 1440/1024/390 on every SRX preset and one preset per other vendor, 0 console errors; cache bump; `node --test` green; owner's go; merge to main and push.
