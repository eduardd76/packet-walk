# Check Point (Gaia R81.x/R82) in the Firewall tab: design

Status: approved (owner delegated 2026-12-01 22:45; recommended defaults taken, rulings below)

## Intent and why

Check Point is the fifth firewall vendor, and its lesson is where things happen in the kernel. A Check Point gateway is a Linux (Gaia) router with an inspection module hooked into the IP stack. Every packet passes the **SecureXL** acceleration layer first; only packets SecureXL cannot handle are forwarded to the firewall kernel (**F2F**, "firewall path"), whose inbound and outbound chains (`fw ctl chain`) wrap the operating system's own routing. `fw monitor` captures at four classic inspection points around the firewall virtual machine: **i** (pre-inbound), **I** (post-inbound), **o** (pre-outbound), **O** (post-outbound). On the first packet of a connection the gateway runs, in this order:

**SecureXL lookup (miss → F2F) → i → anti-spoofing (interface topology) → connections table lookup (miss; a TCP packet that is not a SYN is dropped here, "out of state") → Access Control policy (ordered layers, each first match, inline layers, cleanup) → NAT rule base match → destination NAT ("translate destination on client side", the default) → I → Gaia routing on the translated destination → o → outbound inspection (the connection is already known) → source NAT (hide or static) → O → connection offloaded to SecureXL → egress.**

Later packets of the connection (and replies) are matched by SecureXL in the **accelerated path** and never reach the firewall kernel; an **accept template** lets even the first packet of a similar new connection be created by SecureXL. The consequences engineers get wrong, especially coming from the SRX (policy on the translated destination) or the ASA (ACL after un-NAT): the Check Point rule base is matched on the **original packet** (pre-NAT); destination NAT happens on the inbound side **before routing**, so no host route to the real server is needed; source NAT happens last, between o and O; **manual NAT rules come before automatic ones, automatic static before automatic hide**; automatic NAT gets proxy ARP for free (Global Properties, Automatic ARP configuration) while manual NAT needs a Gaia proxy ARP entry; a drop in **any** ordered layer drops the connection; inside an **inline layer** its own cleanup rule is final; anti-spoofing comes from the interface topology (Leads To), not from a route check; an out-of-state TCP packet is dropped before the rule base is consulted.

Sources: Check Point R81.10/R81.20 Security Management Administration Guide ("Working with Automatic NAT Rules", "Working with Manual NAT Rules": "For Manual NAT rules, it is necessary to configure Proxy ARP entries"; "Configure the Access Control Policy to allow traffic to the applicable translated objects with the valid IP addresses"); sk30583 (fw monitor, `-F` filter `"src,sport,dst,dport,proto"`, SecureXL-aware capture since R80.20 without `fwaccel off`); sk98348 (SecureXL and performance best practices: accelerated / medium / firewall path) and the CheckMates article "R81.x Security Gateway Architecture (Logical Packet Flow)" (SK numbers to be confirmed by the reviewer); CheckMates threads on `fw ctl zdebug + drop` output (`dropped by fw_first_packet_state_checks Reason: First packet isn't SYN`, `Reason: Rulebase drop - rule N`). Points marked "unverified" in the "Could not verify" section must be confirmed on an R81.20 lab gateway before the goldens are frozen (Task 0 of the plan).

## Goals

- Dialect `["checkpoint","Check Point (Gaia R81)","Check Point"]` in the Firewall pack (`forDialect`); a new vendor **Check Point** appears in the header and lists only Firewall. ASA, PAN-OS, FortiOS and SRX output stay byte-identical (`asa-baseline.json`, `panos-baseline.json`, `fortios-baseline.json`, and a new `srx-baseline.json` taken before any Check Point change).
- One lab: the shared topology (interfaces inside/dmz/outside, routes, hosts PC-1, Web-1, Internet host, VPN partner) plus an optional `checkpoint` section. Gateway `CP-GW` (platform "Quantum · Gaia R81.20"), managed by a Security Management Server (named only). Interfaces: outside → `eth0` (Leads To: Internet (External)), inside → `eth1` (Leads To: specific, `LAN-NET`), dmz → `eth2` (Leads To: this network). Anti-spoofing **Prevent** on all three.
- Objects: `LAN-NET` 10.1.1.0/24 (automatic **hide** behind the gateway), `DMZ-NET` 172.16.1.0/24 (automatic hide behind the gateway), `Web-1` 172.16.1.10 (automatic **static** to 203.0.113.10), `Web-1-Public` 203.0.113.10 (used only by the manual-NAT presets), `VPN-NET` 192.168.50.0/24, `CP-GW` (the gateway object: its interface addresses).
- NAT rule base as SmartConsole shows it: manual 1 `LAN-NET → VPN-NET = Original` (no NAT), manual 2 `LAN-NET → DMZ-NET = Original` (keeps inside → DMZ untranslated); automatic static 3 `Web-1 → Any: source Web-1 (valid 203.0.113.10)`, 4 `Any → Web-1 (valid): destination Web-1`; automatic hide 5 `LAN-NET → LAN-NET = Original`, 6 `LAN-NET → Any: hide behind gateway`, 7 `DMZ-NET → DMZ-NET = Original`, 8 `DMZ-NET → Any: hide behind gateway`. "Hide behind gateway" (0.0.0.0) = the address of the interface the packet leaves by. Global Properties: translate destination on client side **on**, Automatic ARP configuration **on**, Merge manual proxy ARP configuration **on**, bidirectional NAT **on** (one automatic rule for the source and one for the destination may apply to the same connection).
- Access Control policy, two **ordered layers**:
  - Layer `Network`: 1 `Stealth` Any → CP-GW → Any → Drop; 2 `VPN partner` LAN-NET → VPN-NET → https → Accept; 3 `DMZ` Any → DMZ-NET, Web-1 → Any → **inline layer `DMZ-Inline`** (3.1 `Web published` Any → Web-1 → https → Accept; 3.2 `Admin SSH` LAN-NET → Web-1 → ssh → Accept; 3.3 `Inline cleanup` Any → Any → Any → Drop); 4 `DMZ to LAN` DMZ-NET → LAN-NET → Any → Drop; 5 `LAN web out` LAN-NET → Any → http, https → Accept; 6 `DMZ web out` DMZ-NET → Any → http, https → Accept; 7 `Cleanup` Any → Any → Any → Drop.
  - Layer `Egress-Control`: 1 `No clear-text web from DMZ` DMZ-NET → Any → http → Drop; 2 `Cleanup` Any → Any → Any → Accept.
  - Implied rules (Global Properties, positions First / Before Last / Last) are listed and checked at their positions; only "Accept control connections" (First) and "Accept ICMP requests" (Before Last) are modelled.
- Own trace in `tech/firewall/checkpoint.js`, `CheckpointLab`, following the SRX/FortiOS pattern (reuses `FirewallConfig.validate` and `FirewallLab.routeLookup`; no change to `model.js`, `panos.js`, `fortios.js`, `srx.js`).

### Steps (all on node `cp1`)

First packet (F2F), 13 blocks with one ordered layer, one more per extra ordered layer:

| # | ID | Label | What it teaches | Inspection point |
| --- | --- | --- | --- | --- |
| 1 | `ingress` | Ingress (i) | Arrives on ethN; `fw monitor` point **i** shows the original packet | i |
| 2 | `securexl` | SecureXL | No connection and no accept template in SecureXL: forwarded to the firewall (F2F) | |
| 3 | `antispoof` | Anti-spoofing | Source checked against the interface topology (Leads To); spoofed → drop | |
| 4 | `conn` | Connections table | Miss → new connection; TCP not SYN → drop (out of state) before any rule | |
| 5 | `policy` | Layer Network | First match in the first ordered layer, inline layer descent (3 → 3.1), implied rules at their positions, cleanup | |
| 5+n | `policy-2` … | Layer Egress-Control | Each further ordered layer; must also accept | |
| 6 | `nat` | NAT rule base | First match on the original packet: manual top → automatic static → automatic hide → manual bottom; bidirectional | |
| 7 | `dnat` | Destination NAT (I) | Client-side destination translation; `fw monitor` **I** shows the translated destination | I |
| 8 | `route` | Route (Gaia) | Linux routing on the translated destination; no route → drop (`fw monitor` shows i, I and no o) | |
| 9 | `outbound` | Outbound (o) | Outbound chain; the connection entry is found, no new rule match | o |
| 10 | `snat` | Source NAT (O) | Hide (with port ≈) or static source translation; **O** shows it | O |
| 11 | `offload` | Offload | Connection handed to SecureXL (`fwaccel conns`), accept template created if templates are enabled for that rule | |
| 12 | `egress` | Egress | ARP for the next hop, frame built (colon MACs) | |
| 13 | `deliver` | Deliver | Sent | |

Accelerated path (connection known to SecureXL, i.e. replies and later packets): `ingress, securexl (hit: accelerated), nat (SecureXL applies the connection's translation), egress, deliver`. Accept-template path (option `template`): `ingress, securexl (template hit: SecureXL creates the connection and notifies the firewall), egress, deliver`. Legs: 1 up to `route`, 2 from `outbound` (or from `nat` on the accelerated path); `run.legs` labels "Inbound ethN", "Outbound ethM".

Drops (each `drop:true` and a `badge`):
- `antispoof`: PC-1's address arriving on eth0 (option `spoof`).
- `conn`: asymmetric TCP without SYN ("First packet isn't SYN", out of state) regardless of the policy.
- `policy`/`policy-n`: explicit Drop rule, inline cleanup, layer cleanup, stealth rule (traffic to CP-GW).
- `route`: no route (outside interface down).
- Missing proxy ARP for manual NAT: `ingress` then `stop`, outcome `unreachable` ("the upstream router's ARP for 203.0.113.10 is never answered").
- No ARP reply for the next hop: `stop` after `egress`.

### Commands (`check.on` is `CP-GW` or `SmartConsole`)

| Step | `on` | Command (expert mode unless noted) |
| --- | --- | --- |
| `ingress` | CP-GW | `fw monitor -F "<src>,0,<dst>,<dport>,<proto>" -F "<dst>,<dport>,<src>,0,<proto>"`, line `[vs_0][fw_1] eth0:i[60]: 198.51.100.20 -> 203.0.113.10 (TCP) len=60 … TCP: 51000 -> 443 .S....` (≈ format) |
| `securexl` | CP-GW | `fwaccel stat` (Accelerator Status, Accept Templates, NAT Templates) · `fwaccel stats -s` (F2Fed pkts/Total pkts) · hit: `fwaccel conns \| grep <ip>` |
| `antispoof` | SmartConsole | Gateway > Network Management > eth0 > Topology: Leads To, Perform Anti-Spoofing: Prevent; drop: on CP-GW `fw ctl zdebug + drop \| grep <src>` (≈ reason text) |
| `conn` | CP-GW | `fw tab -t connections -u -f \| grep <src>` (miss: nothing); out of state: `fw ctl zdebug + drop` → `dropped by fw_first_packet_state_checks Reason: First packet isn't SYN` |
| `policy`, `policy-n` | SmartConsole | Security Policies > Access Control > layer, rule N (Hits); Logs & Monitor shows Accept/Drop with rule and layer name; a drop also gets CP-GW `fw ctl zdebug + drop` → `Reason: Rulebase drop - on layer "<layer>" rule N` (≈ the kernel number may differ from the SmartConsole number) |
| `nat` | SmartConsole | Security Policies > Access Control > NAT, rule N (manual or automatic); log fields Xlate Source/Destination (≈) |
| `dnat` | CP-GW | `fw monitor -F …` line `eth0:I[60]: 198.51.100.20 -> 172.16.1.10` |
| `route` | CP-GW | clish `show route` · expert `ip route get <ip>` |
| `outbound` | CP-GW | `fw monitor -F …` line `eth2:o[60]` |
| `snat` | CP-GW | `fw monitor -F …` line `eth0:O[60]: 203.0.113.1 -> 198.51.100.20` (hide port ≈) · `fw tab -t connections -u -f \| grep <src>` (the entry with its translation) |
| `offload` | CP-GW | `fwaccel conns \| grep <ip>` · `fwaccel stat` (templates) |
| `egress` | CP-GW | `arp -an \| grep <next hop>` (colon MAC) |
| `deliver` | CP-GW | `fw monitor -F …` O line (revised after the CCSM review) |
| `stop` (no proxy ARP) | CP-GW | clish `show arp proxy all` · `add arp proxy ipv4-address 203.0.113.10 interface eth0 real-ipv4-address 203.0.113.1` (≈ syntax) |

`fw tab -t connections -u -f` is used rather than `fw ctl conntab` (R80.20+, output not pinned here).

### Use cases (preset → expected result)

1. **LAN → Internet (Hide NAT)**: `hide` PC-1 → Internet host 443 (all 13 blocks + `policy-2`; rule 5 accepts, Egress-Control rule 2 accepts; NAT rule 6 hides behind eth0 = 203.0.113.1 at `snat`, port ≈; delivered); `outside-down` eth0 down (`route` drop; the text says fw monitor shows i and I but no o).
2. **Internet → DMZ web (automatic static NAT)**: `static` Internet → 203.0.113.10:443 (rule 3 → 3.1 accepts on the original packet; NAT rule 4; `dnat` I shows 172.16.1.10; route via eth2 without any host route; delivered); `static-80` port 80 (3 → inline, 3.1 and 3.2 do not match, 3.3 inline cleanup drops).
3. **NAT rule order**: `vpn` PC-1 → VPN partner (manual 1 `= Original` beats automatic hide 6; source unchanged); `web-out` Web-1 → Internet 443 (automatic static 3 beats hide 8: source 203.0.113.10, not 203.0.113.1); `internet` PC-1 → Internet (rule 6, hide).
4. **Ordered and inline layers**: `inline-ssh` PC-1 → Web-1 TCP/22 (3 → 3.2 Accept; manual 2 no NAT); `inline-80` PC-1 → Web-1 TCP/80 (3 → 3.3 inline cleanup drops; rule 5 would accept but is never reached); `layer2` Web-1 → Internet TCP/80 (Network rule 6 accepts, Egress-Control rule 1 drops at `policy-2`: a drop in any layer drops); `dmz-lan` Web-1 → PC-1 443 (rule 4 Drop).
5. **Manual NAT: proxy ARP and the original address**: `manual-no-arp` (option `manualNat`: Web-1 loses automatic NAT, manual rules translate 203.0.113.10; no proxy ARP entry → never arrives); `manual-real` (`manualNat` + `proxyArpAdded`: arrives, but rule 3 names Web-1 (172.16.1.10) and the rule base sees 203.0.113.10: rule 7 cleanup drops, the detail says the rule must name Web-1-Public); `manual-public` (+ `publicInRule`: rules 3 and 3.1 name Web-1-Public; delivered, NAT by the manual rule).
6. **Connections, SecureXL, state and spoofing**: `reply` Web-1 replies (accelerated path, destination translation reversed by SecureXL); `hide-reply` Internet replies to PC-1 (sent to 203.0.113.1 on the hide port ≈, accelerated); `asymmetric` Internet → PC-1 ACK without connection (`conn` drop, out of state, before any rule); `spoof` PC-1's address on eth0 (`antispoof` drop); `template` second connection PC-1 → VPN partner (accept template hit, firewall kernel not consulted).
7. Test-only golden (like the SRX self case): Internet host → 203.0.113.1 ICMP (`ext`): implied "Accept control connections" does not match, rule 1 `Stealth` drops it; the text explains implied rules and that the rule base, not a separate host-inbound setting, decides traffic to the gateway.

## Non-goals

Threat Prevention (IPS, Anti-Bot, Anti-Virus, Threat Emulation), Application Control / URL Filtering and Content Awareness (the medium path, PXL, is explained in text only), HTTPS Inspection, Identity Awareness, VPN (the VPN partner is only routed; `e`/`E`/`oe`/`OE` inspection points named, not shown), ClusterXL and VRRP, VSX and Maestro, CoreXL instance selection (`fw_1` in fw monitor output is ≈), Dynamic Dispatcher, multi-queue, QoS (`OQ`), IPv6 and NAT64, NAT pools and NAT port allocation details, security zones and updatable objects, "possible match" column-based matching for application rules, policy installation and the management server itself, Gaia dynamic routing (static routes only), SAM, the `fw ctl chain` module list beyond the names used in the texts, Lite/Spark appliances.

## Anti-goals (what a CCSE / CCTE would call wrong)

Policy matched on post-NAT addresses; destination NAT shown after routing (server side) with the default Global Properties; source NAT before the rule base or before routing; hide NAT that can be opened from outside; automatic hide before automatic static, or automatic before manual (top) rules; a hide address other than the egress interface for "hide behind gateway"; proxy ARP shown as needed for automatic NAT with Automatic ARP configuration on, or as automatic for manual NAT; ordered layers treated as "any layer accepts"; the parent layer's later rules reached after an inline layer's cleanup; an out-of-state TCP drop attributed to a rule; anti-spoofing described as a reverse-path route lookup; replies shown as re-matching the rule base; `fw monitor` presented as missing accelerated packets on R80.20+; `fwaccel off` as a required troubleshooting step; any ASA, PAN-OS, FortiOS or Junos word.

## Approach

- **Chosen: own file, own section (the SRX/FortiOS pattern).** `tech/firewall/checkpoint.js` (`CheckpointLab {trace, validate, useCases, ui, policyLookup, natLookup, checkFor}`), reading `cfg.checkpoint` and the shared interfaces/routes/hosts; `pack.js` adds the `checkpoint` variant; `packs.js` `forDialect("checkpoint")`; `index.html` script tag after `srx.js`.
- **The four inspection points are step anchors, not steps.** `ingress` = i, `dnat` = I, `outbound` = o, `snat` = O; each of those steps carries a fact "fw monitor: i/I/o/O" and its `fw monitor` line. Rejected: one step per inspection point plus separate NAT steps (17+ blocks, and the points would carry no decision).
- **One step per ordered layer** (`policy`, `policy-2`, …): the scene's deny highlight and `app.js` outcome text key on `policy`; extra layers use `drop:true`. Inline layers are shown inside their parent layer's step (facts "Rule 3 → inline DMZ-Inline", "Rule 3.3 Inline cleanup: Drop"). Rejected: a step per inline layer (inline rules are part of the parent rule's match).
- **Two `check.on` values.** Policy and NAT rule lookups, and anti-spoofing settings, live in SmartConsole (as ACI's APIC); everything the gateway can show is on `CP-GW`. The dialect test accepts exactly these two.
- **Object matching with automatic NAT.** An object with automatic NAT matches, in the rule base, both its real and its valid (NAT) address (unverified, see below); an object without automatic NAT matches only its own address. This is what makes the common rule "Any → Web-1 → https" work for inbound automatic static NAT, and what makes `manual-real` fail.
- Rejected: a shared engine with the SRX (the order differs exactly on the points taught); Check Point as an option of `fortios.js` or `panos.js`.

### Config block `cfg.checkpoint` (schema)

```
checkpoint:{
  name:"CP-GW", platform:"Quantum · Gaia R81.20", management:"SMS-1",
  interfaces:{inside:"eth1", dmz:"eth2", outside:"eth0"},                 // every shared interface ID → Gaia name (eth\d+, bond\d+, ethN.VLAN)
  topology:{outside:{leadsTo:"external"}, inside:{leadsTo:"specific", objects:["LAN-NET"]}, dmz:{leadsTo:"this-network"}},
  antiSpoofing:{outside:"prevent", inside:"prevent", dmz:"prevent"},     // prevent | detect | off
  objects:[{id, type:"host"|"network"|"gateway", value?, nat?:{method:"static", address} | {method:"hide", behind:"gateway"|address}}],
  services:[{id, protocol:"tcp"|"udp"|"icmp", port?}],                    // predefined: http, https, ssh, telnet, domain-udp, echo-request, Any
  layers:[{id, type:"ordered", implicitCleanup:"drop"|"accept", rules:[{no, name, source:[], destination:[], service:[], action:"accept"|"drop"|"reject"|{inline:"<layerId>"}}]},
          {id, type:"inline", rules:[…]}],                                 // ordered layers in policy order; inline layers referenced by a rule
  implied:[{name:"Accept control connections", position:"first", services:["FW1","CPD"]}, {name:"Accept ICMP requests", position:"before-last", services:["echo-request"]}],
  nat:{manual:[{no, position:"top"|"bottom", original:{source, destination, service}, translated:{source:"original"|{object, method:"hide"|"static"}, destination:"original"|{object}, service:"original"}}],
       clientSide:true, automaticArp:true, mergeManualArp:true, bidirectional:true},
  proxyArp:[{address, interface, real}],                                   // Gaia manual proxy ARP entries
  secureXL:{enabled:true, acceptTemplates:true, natTemplates:true},
  stateful:{dropOutOfStateTcp:true},
  mistakes:{manualNat:{object:"Web-1", rules:[…manual static pair…], proxyArp:{address:"203.0.113.10", interface:"outside", real:"203.0.113.1"}},
            publicInRule:{layer:"Network", rules:["3","3.1"], add:"Web-1-Public"}}
}
```

Automatic NAT rules are derived (never stored) by `autoNat(cfg)`: per static object two rules (source, destination), per hide object two rules (`X → X = Original`, `X → Any hide`), statics first, then hides; within each kind hosts before networks (unverified finer order), then config order. Rule numbers follow SmartConsole: manual top, automatic, manual bottom.

## Word-cleanliness

- `NOT_CHECKPOINT` in `dialect.test.js`: the ASA list with `/xlate/i` narrowed to `/\bxlate\b/` (SmartConsole log fields really say "Xlate"), plus PAN-OS (`test security-policy-match`, `nat-policy-match`, `zone untrust`, `PAN-OS`, `Palo Alto`, `App-ID`, `interzone-default`, `intrazone-default`, `DIPP`, `show session all`), FortiOS (`diagnose`, `\bVIP\b`, `extintf`, `mappedip`, `iprope`, `central-snat`, `policy 0`, `FortiGate`, `FortiOS`, `Fortinet`, `port[1-3]\b`) and Junos words (`security-zone`, `match-policies`, `traceoptions`, `flow-trace`, `show security`, `\bJunos\b`, `\bSRX\b`, `inet\.0`, `ge-0\/`, `first pak not syn`, `default-policy`, `host-inbound`, `ip spoofing`, `security screen`).
- `CHECKPOINT_WORDS` (`fw monitor`, `fwaccel`, `fw ctl`, `fw tab`, `SecureXL`, `SmartConsole`, `Check Point`, `\bGaia\b`, `cpview`, `\bF2F\b`, `\bPXL\b`, `Leads To`, `implied rule`i, `inline layer`i, `cleanup rule`i, `Hide NAT`, `\beth[0-9]\b`, `stealth`i) must appear in none of ASA, PAN-OS, FortiOS and SRX texts: one new test per dialect, added beside the existing ones, so the existing lists and their count assertions stay untouched. A scan of today's texts (2026-12-01) found none of these words, so the tests pass without touching any baseline.
- Colon MACs: Gaia prints `00:50:56:00:01:10` (`arp -an`); every MAC goes through `Core.net.colonMac`. `core/mac-format.test.js` covers the new vendor automatically (Check Point is not in `DOTTED_VENDORS`); its header comment and the `colonMac` comment in `core/registry.js` add Check Point.

## Validation

Four baselines byte-identical (SRX pinned first); Check Point goldens in `tech/firewall/checkpoint.test.js` matching the README's Check Point table; `dialect.test.js`: five vendors, `NOT_CHECKPOINT` leak test, Check Point words absent from the four other dialects, every Check Point preset available on the sample with every step's `check.on` in {CP-GW, SmartConsole}, unavailable with "needs a checkpoint section in the configuration" without it; contract and MAC-format tests over five dialects; browser 1440/1024/390, 0 console errors; CCSE/CCTE review of every text and command; owner's go before push.

## README

New section "### Check Point" after "### Juniper SRX": how to open it (`?tech=firewall&vendor=checkpoint`), the lab in Check Point terms, the order of operations with i/I/o/O, the paths (accelerated, medium explained only, firewall), the commands, and a table "Source → destination | Input | Expected result in the sample" with one row per golden (20 rows: the presets above plus the gateway-ping row). Files table and Tests paragraph mention `checkpoint.js`, `checkpoint.test.js`, `srx-baseline.json`.

## Could not verify (must be checked on an R81.20 gateway or by a CCSE before goldens are frozen)

1. That an object with **automatic NAT** matches its valid address in the Access Control rule base (community sources agree the rule base sees the pre-NAT packet; the guide's "translated objects with the valid IP addresses" wording is ambiguous). If wrong, the sample's rule 3/3.1 need `Web-1-Public` and use case 5 changes.
2. ~~That out-of-state TCP is dropped at the connections lookup before the rule base~~: confirmed by the CCSM review (`fw_first_packet_state_checks`, before the rule base).
3. The exact `fw ctl zdebug + drop` reason text for anti-spoofing (seen as "Address spoofing" or "Monitored Spoofed"); shown ≈.
4. The finer order of automatic NAT rules (host before network before range) beyond "static before hide"; and default positions of implied rules.
5. Whether accept templates apply on rules below an inline layer and with NAT templates on R81.20 (`fwaccel stat` "disables template offloads from rule #N" wording); the template preset uses the no-NAT rule 2 to stay clear of it.
6. Gaia clish syntax `add arp proxy ipv4-address … interface … real-ipv4-address …` (then `save config`) and `show route`; the `fw monitor` line format on R81.20/R82 (fw instance tag, `len`).
7. `fw ctl chain` module names and positions (`SecureXL inbound (sxl_in)`, `fw VM inbound`, `fw VM outbound`, `SecureXL outbound (sxl_out)`, `SecureXL deliver (sxl_deliver)`) cited in the notes; shown ≈.

## Open questions for the owner (recommended default in bold)

1. Name in the dialect picker: "Check Point (Gaia R81)" or "Check Point Quantum"? **"Check Point (Gaia R81)"** (version visible, like "Juniper SRX (Junos)").
2. Target release: R81.20 only, or R81.20 with R82 notes? **R81.20 text, one note that R82 output is the same for everything modelled (≈)**.
3. Two `check.on` values (CP-GW and SmartConsole)? **Yes**: rule lookups really happen in SmartConsole, and the gateway commands are named for what they can show.
4. Medium path (PXL): an option ("Application Control on the layer") or text only? **Text only in v1**; the accelerated path and F2F carry the lesson.
5. Traffic to the gateway itself: walk it through the rule base (stealth rule) as a test-only golden, or a visible preset (needs `ext` in `available`)? **Test-only golden plus README row in v1**, like the SRX.
6. Two ordered layers in the sample (Egress-Control adds a 14th block on every first-packet walk)? **Yes**: "drop in any layer drops" is a core R80+ lesson; the extra block is small.
7. Ship before the "Could not verify" items are confirmed on a lab gateway? **No**: Task 0 confirms items 1 and 2 (they change goldens); items 3–7 may ship marked ≈.

## Owner decisions

The owner delegated every open question on 2026-12-01 at 22:45. The recommended default is taken for each: picker label "Check Point (Gaia R81)", target R81.20 with one ≈ note for R82, two places a command runs (CP-GW and SmartConsole), medium path as text only, ping to the gateway as a test-only golden, two ordered layers kept in the sample.

No lab gateway is available, so Task 0 is settled by ruling instead of a lab check. Both rulings are shown as ≈ in the walk, never as exact:
1. **Rule base and automatic NAT.** The rule base is matched on the original packet. An object with automatic NAT also matches traffic to its NAT address. This is the documented intent of automatic NAT: rules name the real object.
2. **Out-of-state TCP**, revised after the CCSM review: dropped in the first-packet state checks before the rule base. A TCP packet without SYN and with no connection is dropped at the `conn` step (zdebug `fw_log_drop_ex: Packet proto=6 <src>:<sport> -> <dst>:<dport> dropped by fw_first_packet_state_checks Reason: First packet isn't SYN;`, log "TCP packet out of state: First packet isn't SYN; tcp_flags: ACK"), with the global property Drop out of state TCP packets on (the default). No `policy` step follows; both asymmetric presets end there.

Other CCSM review decisions: the rulebase drop reason reads `Reason: Rulebase drop - on layer "<layer>" rule <n>`; accept templates are disabled from the first rule with an inline layer onward (`fwaccel stat`: Accept Templates : disabled by Firewall, Layer Network disables template offloads from rule #3), and a translation does not prevent a template (NAT templates enabled); with Allow bi-directional NAT up to two automatic rules apply, a manual rule one way only; the delivery check is the fw monitor O line; hide walks add the post-NAT reply filter; `show route` plus expert `ip route get`; `save config` after the proxy ARP add.
