# AWS hybrid networking (tab "Hybrid VPC"): design

Status: approved (2026-12-02)

## Intent and why

Most enterprise networks are now hybrid: a data centre or campus on one side, one or more VPCs on the other, joined by AWS Direct Connect and/or Site-to-Site VPN through a transit gateway (TGW) or a virtual private gateway (VGW). Walking one packet across that boundary is hard for an on-prem engineer for three reasons: half of the path is invisible (no `show` command on the VPC router), the routing decisions use AWS's own preference rules rather than BGP best path, and the filters (security groups, network ACLs) sit in places that have no exact on-prem twin. The result is the classic tickets: "works one way only" (asymmetric DX/VPN return through a stateful firewall), "works for small packets only" (MTU), "works from the VPC but not from on-prem" (NACL ephemeral ports, DNS answering a public address), "the route is there but traffic is dropped" (TGW route table association/propagation, blackhole).

This pack walks those packets hop by hop, in the language of the audience: enterprise network engineers (vExpertAI's audience), not exam candidates. Every AWS step carries an **On-prem equivalent** line (the VPC router at subnet .1 ≈ an invisible default gateway that answers on every subnet; a security group ≈ a stateful ACL on the switchport/vNIC; a NACL ≈ a stateless ACL on the subnet's SVI; a TGW route table ≈ a VRF on a routed core with explicit import/export; a Direct Connect gateway ≈ a control-plane-only eBGP route server with its own ASN, never on the data path), and the real AWS CLI command that shows the same decision on a live account. The on-prem side (core, stateful firewall, CE router) is a **generic modelled edge** with IOS XE-style commands, designed as a seam that a later composite pack can replace with a real Campus/ACI/firewall walk (approach C).

The product never calls AWS: it models documented AWS behaviour offline, like every other pack.

## Audience, goals, non-goals, anti-goals

**Audience:** enterprise network engineers running hybrid (on-prem + AWS) who know BGP, IPsec, stateful firewalls and VRFs, and who troubleshoot with `show` commands. Not AWS exam prep.

**Goals**

- New vendor **AWS** (ninth in the header, after Check Point), one technology `aws`, name **Hybrid VPC**, title "AWS hybrid packet walk", with four flavors (the MPLS pattern: `tech/aws/flavors.js` + one file per flavor):
  1. `hybrid` "Hybrid (DX · VPN · TGW)" (flagship, ships first),
  2. `vpc` "Inside the VPC",
  3. `multivpc` "Multi-VPC (peering · TGW)",
  4. `elb` "Load balancers · endpoints".
- One lab for all four flavors: the on-prem DC, the transports, the TGW, the VGW and the VPCs; flavors add optional keys.
- Every AWS step: an `On-prem equivalent` fact, a real AWS CLI `check.cmd` (`check.on:"AWS CLI"`), and on every drop a **VPC Flow Logs record** (default format, `REJECT`) or a **TGW flow log** record (with the `packets-lost-*` field) as a fact. The first AWS step of every walk carries the **Reachability Analyzer** commands (`aws ec2 create-network-insights-path` + `aws ec2 start-network-insights-analysis`), the AWS equivalent of `packet-tracer`.
- On-prem steps: IOS XE-style commands on `Core-1`, `FW-1` (zone-based firewall) and `CE-1`.
- The return walk is always available (option `reply`), because the hybrid lessons are about the return path.
- A precise **seam** between the on-prem segment and the AWS segment (section "The seam"), tested with a fake on-prem so the AWS side is proven independent of the generic edge.

**Non-goals (all flavors, v1):** IPv6; AWS Cloud WAN; inter-Region TGW peering and inter-Region VPC peering (named in text only); public VIFs; Direct Connect SiteLink; MACsec; BGP communities and local-preference tags on DX (text only); Accelerated VPN, Private IP VPN (named in the TGW preference list only), VPN Concentrator; Client VPN; Gateway Load Balancer and AWS Network Firewall; TGW Connect (GRE); multicast; AWS PrivateLink across accounts; Route 53 Resolver DNS Firewall; IPAM; ECMP across several VPN connections (one active tunnel is drawn; ECMP named in text); TTL (no TTL field in the x-ray: AWS does not document per-hop TTL handling inside a VPC); the AWS internal encapsulation between hypervisors (not visible to customers; shown as a `desc` line, never invented headers); NAT gateway port allocation details beyond "a port from 1024-65535" (≈); multi-account AWS RAM sharing.

**Anti-goals (what an AWS Advanced Networking Specialty / SA Pro reviewer would call wrong):**
- Treating the TGW route choice as BGP best path (AS path, MED) instead of longest prefix, then static > prefix list > DXGW propagated > VPN propagated.
- Letting a propagated route override the VPC `local` route.
- Drawing the Direct Connect gateway on the data path (it is a control-plane-only eBGP route server with its own ASN; toward on-prem it advertises the association's allowed prefixes; no VIF-to-VIF transit without SiteLink; never on the data path).
- Security groups that need a return rule; NACLs that do not; NACLs evaluated between two instances of the same subnet.
- An instance that ARPs for an on-prem host or broadcasts; a subnet whose .1/.2/.3/.0/last address is assignable.
- A NAT gateway that accepts inbound connections; an IGW that NATs an instance with no public IP.
- VPC peering that forwards transitively or edge-to-edge (to the peer's IGW, NAT gateway, VPN or DX).
- Jumbo frames through a VPN or an IGW; PMTUD "just working" over VPN/DX/peering attachments.
- An S3 gateway endpoint reachable from on-prem.
- Any on-prem vendor brand name (the edge is generic; only IOS XE-style syntax is used).

## Approaches

- **A. AWS only.** The walk starts at the DX VIF or the VPN tunnel with an "arrival" packet. Rejected: the asymmetric-return and DNS lessons happen on-prem; without an on-prem firewall the most common hybrid failure cannot be shown.
- **B. A composite pack now** (Campus or firewall pack + a new AWS pack, like `tech/e2e/`). Rejected for v1: it doubles the work, needs both sides' samples to agree, and delays the hybrid story; the generic edge teaches the same lessons.
- **C. (chosen)** One AWS pack whose Hybrid flavor contains a **generic modelled on-prem edge** (Core-1, FW-1, CE-1) behind a clean seam: the AWS segment consumes only an arrival packet stack, a route context (what on-prem advertises over each path) and a hand-off step contract; the on-prem segment consumes only the AWS exit packet and which path it left by. A later composite swaps `tech/aws/onprem.js` for a real Campus/ACI/firewall walk without touching the AWS files. The composite itself is a follow-up, not part of this plan.

## Verified AWS behaviour the model asserts

Each line is a rule the model implements, with the page it comes from (read 2026-12-02). Items that could not be verified are marked ≈ and repeated under "Unverified (≈)".

| # | Rule | Source |
| --- | --- | --- |
| R1 | VPC route table: longest prefix first; on a tie, static routes (IGW, VGW, ENI, instance, peering, NAT gateway, TGW, gateway endpoint) beat prefix-list routes, which beat propagated routes; among propagated routes: Direct Connect BGP, then VPN static, then VPN BGP. | https://docs.aws.amazon.com/vpc/latest/userguide/route-tables-priority.html |
| R2 | A propagated (VPN or DX) route that overlaps the VPC `local` route never wins, even if more specific. | https://docs.aws.amazon.com/vpn/latest/s2svpn/vpn-route-priority.html |
| R3 | TGW route table: most specific route first; same CIDR from different attachment types: static, then prefix-list referenced, then Direct Connect gateway propagated, then Private IP VPN, then Site-to-Site VPN. TGW shows only the preferred route. | https://repost.aws/knowledge-center/direct-connect-gateway-primary-connection and https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html |
| R4 | Each TGW attachment is associated with exactly one TGW route table and may propagate to one or more; a TGW route table can hold blackhole routes that drop matching traffic; a VPC needs a subnet route to the TGW. | https://docs.aws.amazon.com/vpc/latest/tgw/how-transit-gateways-work.html, https://docs.aws.amazon.com/vpc/latest/tgw/tgw-route-tables.html |
| R5 | TGW MTU 8500 between VPCs, DX, Connect and peering attachments; 1500 over VPN; TGW clamps MSS on all packets; TGW sends ICMP Fragmentation Needed (PMTUD) only for traffic entering on VPC and Connect attachments, not on VPN, DX or peering attachments. | https://docs.aws.amazon.com/vpc/latest/tgw/transit-gateway-quotas.html |
| R6 | DX private VIF MTU 1500 or 9001; transit VIF 1500 or 8500; 802.1Q tag on the VIF (frame 1522 or 9023 bytes); two private VIFs or a VPN advertising the same route with different MTUs → 1500. | https://docs.aws.amazon.com/directconnect/latest/UserGuide/WorkingWithVirtualInterfaces.html |
| R7 | Site-to-Site VPN: MTU 1446, MSS 1406 maximum (less with some algorithms); no jumbo frames; no PMTUD. | https://docs.aws.amazon.com/vpn/latest/s2svpn/vpn-limits.html |
| R8 | VPN tunnel inside CIDR: a /30 from 169.254.0.0/16, unique per VGW; reserved: 169.254.0.0/30 … 169.254.5.0/30 and 169.254.169.252/30. Two tunnels per connection. IKE versions ikev1/ikev2. | https://repost.aws/knowledge-center/vpn-custom-psk-inside-tunnel-ip, https://repost.aws/knowledge-center/vpn-configure-tunnel-options |
| R9 | Direct Connect gateway: a control-plane-only eBGP route server with its own ASN; toward on-prem it advertises the association's allowed prefixes; no VIF-to-VIF transit without SiteLink; never on the data path (an eBGP speaker, not an iBGP route reflector: the CE sees the DXGW's ASN in the AS path); associations on the same DXGW do not route to each other (supernet exception since Nov 2021 named only). Corrected after the AWS review (2026-12-02). | https://docs.aws.amazon.com/directconnect/latest/UserGuide/direct-connect-gateways-intro.html, https://docs.aws.amazon.com/directconnect/latest/UserGuide/WorkingWithVirtualInterfaces.html, https://repost.aws/knowledge-center/direct-connect-troubleshoot-sitelink |
| R10 | Allowed prefixes: for a TGW association only the allowed prefixes are advertised to on-prem (from the DXGW ASN); for a VGW association they are a filter (same or smaller CIDRs). | https://docs.aws.amazon.com/directconnect/latest/UserGuide/allowed-to-prefixes.html |
| R11 | TGW ASN and DXGW ASN must differ. | https://docs.aws.amazon.com/directconnect/latest/UserGuide/create-vif.html |
| R12 | Quotas: 100 routes per BGP session on a private or transit VIF from on-prem by default (exceeding → session idle/DOWN); 200 prefixes per TGW from AWS to on-prem on a transit VIF; 20 DXGWs per TGW; 6 TGWs per DXGW; 4 transit VIFs per dedicated connection. | https://docs.aws.amazon.com/directconnect/latest/UserGuide/limits.html, https://docs.aws.amazon.com/general/latest/gr/dc.html |
| R13 | NACL rules evaluated from the lowest number; the first match applies; stateless (responses need their own rule); ephemeral port ranges per OS (Linux 32768-61000, Windows 2008+ 49152-65535, NAT gateway and ELB 1024-65535). | https://docs.aws.amazon.com/vpc/latest/userguide/nacl-rules.html, https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html |
| R14 | NACLs do not filter traffic between instances in the same subnet: they "evaluate the rules when traffic enters and leaves the subnet, not as it is routed within a subnet". | https://aws.amazon.com/vpc/faqs/, https://docs.aws.amazon.com/vpc/latest/userguide/vpc-network-acls.html |
| R15 | NACLs with a TGW: the TGW ENI and the instance ENI are separate entities; in the TGW subnet, outbound rules evaluate traffic from the TGW to instances (by destination) and inbound rules evaluate traffic from instances to the TGW (by source). | https://docs.aws.amazon.com/vpc/latest/tgw/tgw-nacls.html |
| R16 | Security groups are stateful: responses to allowed traffic are allowed regardless of rules; flows allowed by 0.0.0.0/0 rules in both directions on all ports are untracked (named in notes, not modelled). | https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html, https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html |
| R17 | Flow log default format: `version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status` (version 2); example `2 123456789010 eni-… 172.31.16.139 203.0.113.12 0 0 1 4 336 1432917094 1432917142 REJECT OK`. A NACL-denied response shows as a REJECT record. | https://docs.aws.amazon.com/vpc/latest/userguide/flow-log-records.html, https://docs.aws.amazon.com/vpc/latest/userguide/flow-logs-records-examples.html |
| R18 | TGW flow logs carry `tgw-id`, `tgw-attachment-id`, `packets-lost-no-route`, `packets-lost-blackhole`, `packets-lost-mtu-exceeded`, `packets-loss-ttl`. | https://aws.amazon.com/blogs/networking-and-content-delivery/introducing-vpc-flow-logs-for-aws-transit-gateway/ |
| R19 | Subnet reserved addresses: network, .1 VPC router, .2 DNS (base of VPC + 2; base of each subnet + 2 also reserved), .3 future use, last address (no broadcast in a VPC). Subnet size /16 to /28. | https://docs.aws.amazon.com/vpc/latest/userguide/subnet-sizing.html |
| R20 | The IGW performs NAT for IPv4 (one-to-one between the instance's private address and its public/Elastic IP). | https://docs.aws.amazon.com/vpc/latest/userguide/VPC_Internet_Gateway.html, https://aws.amazon.com/blogs/architecture/one-to-many-evolving-vpc-design/ |
| R21 | NAT gateway: idle connections time out after 350 s, then the NAT gateway sends RST (not FIN) to the instance (IdleTimeoutCount counts connections that went idle; the RST is an ordinary packet in flow logs); source ports 1024-65535; it maps the source to its private address and the IGW maps that to the Elastic IP; it accepts no unsolicited inbound connection (flow logs may still show such traffic as ACCEPT on its interface when the NACL allows it). | https://docs.aws.amazon.com/vpc/latest/userguide/nat-gateway-troubleshooting.html, https://docs.aws.amazon.com/vpc/latest/userguide/custom-network-acl.html, https://docs.aws.amazon.com/vpc/latest/userguide/vpc-nat-gateway.html, https://docs.aws.amazon.com/vpc/latest/userguide/metrics-dimensions-nat-gateway.html, https://repost.aws/knowledge-center/vpc-analyze-inbound-traffic-nat-gateway |
| R22 | Source/destination check is on by default: an instance must be the source or destination of what it sends or receives. | https://docs.aws.amazon.com/vpc/latest/userguide/work-with-nat-instances.html |
| R23 | VPC peering: no transitive routing; no edge-to-edge routing (a peer cannot use the other VPC's IGW, NAT, VPN or DX); overlapping IPv4 CIDRs → the peering fails. | https://repost.aws/knowledge-center/vpc-peering-connectivity, https://docs.aws.amazon.com/vpc/latest/peering/create-vpc-peering-connection.html |
| R24 | Moving from peering to a TGW: MTU mismatch (peering in-Region 9001 vs TGW 8500) can drop jumbo packets; IGW and inter-Region peering 1500. | https://docs.aws.amazon.com/vpc/latest/tgw/transit-gateway-quotas.html, https://aws.amazon.com/blogs/networking-and-content-delivery/improving-performance-on-aws-and-hybrid-networks/ |
| R25 | S3 gateway endpoint: same Region only; route by the S3 prefix list; NACLs cannot reference prefix lists; source seen by S3 becomes the private address; "endpoint connections cannot be extended out of a VPC" (not from on-prem, peering or TGW). | https://docs.aws.amazon.com/vpc/latest/privatelink/vpc-endpoints-s3.html |
| R26 | Reachability Analyzer sources/destinations: instances, IGWs, ENIs, TGWs, TGW attachments, VGWs, VPC endpoints/services, peering connections; IP addresses as destinations; same Region. | https://docs.aws.amazon.com/vpc/latest/reachability/how-reachability-analyzer-works.html |
| R27 | ALB: `X-Forwarded-For` processing mode default `append`; cross-zone on by default. NLB: cross-zone off by default; client IP preservation enabled for instance targets, disabled by default for IP targets with TCP/TLS; not supported through a TGW. | https://docs.aws.amazon.com/elasticloadbalancing/latest/application/x-forwarded-headers.html, https://docs.aws.amazon.com/help-panel/elasticloadbalancing/latest/console/hp-alb-cross-zone-load-balancing.html, https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-target-group-attributes.html |
| R28 | TGW appliance mode keeps a flow on one AZ for a stateful appliance VPC (named in multi-VPC notes). | https://docs.aws.amazon.com/vpc/latest/tgw/tgw-vpc-attachments.html |
| R29 | Route 53 Resolver: inbound endpoints answer on-prem queries for private names (the Amazon DNS server answers only from inside the VPC CIDR); outbound endpoints + forwarding rules for on-prem names; the inbound endpoint ignores queries with RD=0. | https://repost.aws/knowledge-center/route-53-resolver-on-premises-dns, https://repost.aws/knowledge-center/route53-resolve-with-inbound-endpoint |
| R30 | ENI MAC addresses print in colon form (`"MacAddress": "02:2f:8f:b0:cf:75"`). | https://docs.aws.amazon.com/ec2/latest/devguide/example_ec2_DescribeNetworkInterfaces_section.html |

## The lab (sample, shared by every flavor)

Region `eu-central-1`, account `111122223333` (the AWS documentation account). AWS resource IDs in the sample (`vpc-0a10…`, `tgw-0c30…`) are config values, shown as they are; addresses use documentation ranges.

**On-prem (DC-1, AS 65010, 10.10.0.0/16):**
- Hosts: `srv1` App-Srv-1 10.10.20.15 (VLAN 20), `user1` User-PC 10.10.30.25 (VLAN 30), `lab1` Lab-Host 10.20.9.5 (VLAN 209, an old lab subnet that overlaps the VPC CIDR: the built-in overlap trap). On-prem DNS 10.10.0.53.
- `core1` Core-1: SVIs for VLANs 20/30/209; routes 10.20.0.0/16 and 10.50.0.0/16 learned over iBGP (via CE-1 preferred, local-pref 200; via FW-1 VPN, local-pref 100); 0.0.0.0/0 via FW-1 (Internet).
- `fw1` FW-1, a zone-based firewall: zones INSIDE (Gi0/0/0 10.10.0.2/24), AWS-DX (Gi0/0/1 10.255.0.1/30 to CE-1), INTERNET (Gi0/0/2 198.51.100.10/24, next hop 198.51.100.1, PAT for INSIDE → INTERNET), AWS-VPN (Tunnel1 169.254.10.2/30, Tunnel2 169.254.11.2/30 to the TGW VPN; Tunnel3/4 169.254.12.2/30, 169.254.13.2/30 to the legacy VGW VPN). FW-1 is the customer gateway (public 198.51.100.10). Zone-pair policies: INSIDE→AWS-DX and INSIDE→AWS-VPN inspect TCP/UDP/ICMP to 10.20.0.0/16 and 10.50.0.0/16; AWS-DX→INSIDE and AWS-VPN→INSIDE inspect TCP from 10.20.0.0/16, 10.50.0.0/16 to App-Srv-1:443; INSIDE→INTERNET inspect http/https; everything else class-default drop. Sessions are bound to the zone pair that created them (the reason asymmetric returns drop).
- `ce1` CE-1: Gi0/0/1.801 169.254.100.2/30 (transit VIF), Gi0/0/1.802 169.254.101.2/30 (private VIF); eBGP AS 65010 to Amazon 169.254.100.1/169.254.101.1; advertises 10.10.0.0/16 and 10.20.9.0/24 (the lab, a trap) over both VIFs.

**Transports:**
- `dxcon1` DX-FRA-1, a 10 Gbps dedicated connection at a Frankfurt location, jumbo-capable. VIFs: `vif-transit` (`dxvif-0f11…`, transit, VLAN 801, MTU 8500, to `dxgw1`), `vif-private` (`dxvif-0f22…`, private, VLAN 802, MTU 9001, to `dxgw2`).
- `dxgw1` DXGW-Hub (ASN 64600) associated with TGW-1, allowed prefixes 10.20.0.0/16. `dxgw2` DXGW-Legacy (ASN 64601) associated with VGW-Legacy, allowed prefixes 10.50.0.0/16. (Two DXGWs on purpose: see ≈ 3.)
- `vpn-tgw` (`vpn-0b44…`): BGP, attached to TGW-1, CGW 198.51.100.10 AS 65010, tunnels 192.0.2.10 (inside 169.254.10.0/30) and 192.0.2.20 (169.254.11.0/30), IKEv2, AES256-GCM-16, no NAT-T. On-prem advertises 10.10.0.0/16 over it.
- `vpn-legacy` (`vpn-0b55…`): static routing (10.10.0.0/16), attached to VGW-Legacy, tunnels 192.0.2.30 / 192.0.2.40.

**AWS:**
- `tgw1` TGW-1 (`tgw-0c30…`, ASN 64512). Attachments: `att-vpc-app` (VPC-App, subnets tgw-a/tgw-b, associated with `rt-vpc`, propagates to `rt-onprem`), `att-dxgw` (DXGW-Hub, associated with `rt-onprem`, propagates to `rt-vpc`), `att-vpn` (vpn-tgw, associated with `rt-onprem`, propagates to `rt-vpc`). Route tables `rt-vpc` and `rt-onprem` (the "VRF-like" split: on-prem never reaches on-prem through the TGW).
- `vgw1` VGW-Legacy (ASN 64513) on VPC-Legacy; route propagation on its route table.
- `vpc-app` VPC-App 10.20.0.0/16: subnets `sn-tgw-a` 10.20.0.0/28 (1a; TGW ENI 10.20.0.4 — the first usable address after the four reserved ones), `sn-tgw-b` 10.20.0.16/28 (1b), `sn-app-a` 10.20.1.0/24 (1a), `sn-app-b` 10.20.2.0/24 (1b), and for the Inside-VPC flavor `sn-pub-a` 10.20.10.0/24, `sn-db-a` 10.20.20.0/24. Route table `rtb-app`: local, 10.10.0.0/16 → tgw1, 0.0.0.0/0 → nat-a. NACL `acl-app`: inbound 100 allow TCP 443 from 10.10.0.0/16, 110 allow TCP 1024-65535 from 0.0.0.0/0, 120 allow ICMP from 10.10.0.0/16, `*` deny; outbound 100 allow all, `*` deny. NACL `acl-tgw` (TGW subnets): allow all both ways (the AWS recommendation, explained). Security group `sg-app`: inbound TCP 443 from 10.10.0.0/16, ICMP from 10.10.0.0/16; outbound all.
- Instances: `app1` App-1 10.20.1.10 (sn-app-a, `eni-0d61…`, MAC 02:1a:2b:3c:4d:61, MTU 9001), `app2` App-2 10.20.1.11 (same subnet).
- `vpc-legacy` VPC-Legacy 10.50.0.0/16, `sn-leg-a` 10.50.1.0/24, `rtb-legacy` (local, propagation from VGW-Legacy), `legacy1` Legacy-1 10.50.1.20, `sg-legacy` inbound TCP 443, 22 from 10.10.0.0/16.
- DNS: record `app.corp.example` → private 10.20.1.10 (private hosted zone) and public 203.0.113.30 (public zone, the public ALB); Route 53 Resolver inbound endpoint 10.20.1.53 and 10.20.2.53 (option `resolverForward`: the on-prem DNS forwards `corp.example` to them).
- `mistakes` (applied only when the matching option is set; the sample itself is healthy): `staticOverride` (rt-vpc static 10.10.0.0/16 → att-vpn, left from a migration), `specificOverVpn` (on-prem advertises 10.10.20.0/24 over vpn-tgw only), `noPropagation` (rt-vpc without the att-dxgw and att-vpn propagations), `blackhole` (rt-vpc static 10.10.20.0/24 blackhole), `strictNacl` (acl-app outbound: 100 allow TCP 443 to 10.10.0.0/16, `*` deny), `dnsPublic` (on-prem DNS forwards everything to the Internet).

Inside-VPC, multi-VPC and ELB additions are listed under their flavor.

### Config shape (`cfg`)

```
{version:1, region, account,
 onprem:{asn, dns, hosts:[{id,name,ip,vlan,mac,device}], devices:[{id,name,role:"core"|"firewall"|"ce", interfaces:[{id,name,ip,zone?,vlan?}]}],
         routes:[{prefix, via:"ce1"|"fw1"|…, pref}], firewall:{device, zones, policies:[{from,to,match:{src,dst,proto,ports},action:"inspect"|"pass"|"drop"}], pat:{from,to,interface}},
         advertise:[{prefix, path:"vif:<id>"|"vpn:<id>"}], mss?, tunnelMtu?},
 dx:{connections:[{id,awsId,name,location,bandwidth,jumbo}], vifs:[{id,awsId,type:"private"|"transit",connection,vlan,mtu,amazonIp,customerIp,customerAsn,ce,interface,dxgw}],
     gateways:[{id,awsId,name,asn,associations:[{to,allowed:[cidr]}]}]},
 vpn:{customerGateways:[{id,awsId,ip,asn,device}], connections:[{id,awsId,cgw,attach:{tgw}|{vgw},routing:"bgp"|"static",staticRoutes,tunnels:[{outside,inside,status}],ike,phase2,natT}]},
 tgws:[{id,awsId,name,asn,routeTables:[{id,awsId,name,static:[{prefix,attachment}|{prefix,blackhole:true}],prefixLists?}], attachments:[{id,awsId,type:"vpc"|"dxgw"|"vpn",resource,subnets?,routeTable,propagateTo:[rtId],applianceMode?}]}],
 vgws:[{id,awsId,name,asn,vpc}],
 vpcs:[{id,awsId,name,cidr}], subnets:[{id,awsId,vpc,name,cidr,az,routeTable,nacl}],
 routeTables:[{id,awsId,vpc,routes:[{prefix|prefixList,target}],propagate:[vgwId]}],
 nacls:[{id,awsId,vpc,inbound:[{rule,proto,ports,cidr,action}],outbound:[…]}],
 securityGroups:[{id,awsId,vpc,name,inbound:[{proto,ports,source:cidr|sgId}],outbound:[{proto,ports,dest}]}],
 instances:[{id,awsId,name,subnet,ip,publicIp?,eni,mac,sgs,srcDestCheck,mtu,os?}],
 igws?, natGateways?, peerings?, endpoints?, loadBalancers?, dns, internet:{hosts}, mistakes}
```

### Validation (`AwsConfig.validate`, errors name the path)

- Unique IDs per list and across `vpcs/subnets/instances/tgws/vgws/dx.*` (one ID space, so `find` and `applyValues` work).
- Subnets: inside their VPC CIDR, /16 to /28 (R19), no overlap inside a VPC; every `routeTable` and `nacl` exists in the same VPC.
- Instances: IP inside the subnet and not one of the five reserved addresses (error text names which: "10.20.1.1 is reserved for the VPC router", R19); unique per VPC; MAC colon form.
- VIFs: VLAN 1-4094 unique per connection; MTU ∈ {1500, 9001} for private and {1500, 8500} for transit (R6); `customerIp`/`amazonIp` in the same /30 (or /29); transit VIF only to a DXGW associated with a TGW, private VIF only to a DXGW associated with a VGW (≈ 3).
- DXGW ASN ≠ the associated TGW's ASN (R11); allowed prefixes of two TGWs on one DXGW do not overlap (R10).
- On-prem `advertise` per VIF ≤ 100 prefixes (R12; a test-only golden shows what happens above, see hybrid use case 9).
- VPN: inside CIDRs /30 in 169.254.0.0/16, not reserved, unique per VGW (R8); exactly two tunnels; `routing:"static"` needs `staticRoutes`.
- TGW: every attachment associated with exactly one route table of its TGW (R4); propagations name route tables of the same TGW; static routes name an attachment of the TGW or `blackhole:true`.
- Peerings (multi-VPC): CIDRs do not overlap (R23).
- NACL rule numbers 1-32766 and unique per direction (≈ 6); SG references exist in the same VPC (or a peered VPC in the Region for multi-VPC).
- Mistakes name existing objects.

## Node layout and scene hints

Positions are set by the pack (not `layout.fabric`), left to right, pinned by a layout test:

- On-prem block (left): `core1` (Router, `pipeline`), `fw1` (Firewall, `pipeline`, `size:"slim"`, `accent:"ember"`, tag "zone-based firewall"), `ce1` (Router, `pipeline`, tag "CE · AS 65010"). The on-prem host (`web` or `app`) in front of `core1`.
- Transports (middle): `dx` (DX location node "DX-FRA-1 · 10 Gbps", `pipeline`, the `transit` node for DX), raised `inet` (Internet, the `transit` node for VPN and Internet traffic).
- AWS (right): `dxgw1`/`dxgw2` raised above like SD-WAN's vSmart (type `Controller`, never a step: R9), `vpn` and `vpnl` (AWS VPN endpoints, slim), `tgw1` (`pipeline`, tag "ASN 64512"), `vgw1` (slim), `vpc-app` and `vpc-legacy` (the VPC router + NACL + SG pipeline, tag the CIDR; `accent:"steel"`), the AWS host in front of its VPC node. Inside-VPC adds `igw1`, `nat-a`; multi-VPC adds `vpc-shared`, `vpc-data`; ELB adds `alb1`, `nlb1`, `vpce-s3`, `vpce-sqs`.
- Nodes the run does not use are `compact:true` without `pipeline` (never a step on them).

Links (only the kinds `core/contract.test.js` accepts):

| Link | Kind | Label |
| --- | --- | --- |
| `ce1`–`dx` | `peer` | "Gi0/0/1.801 · VLAN 801 · MTU 8500" (and .802 for the private VIF) |
| `dx`–`tgw1`, `dx`–`vgw1` | plain | (data path) |
| `dx`–`dxgw1`, `dxgw1`–`tgw1`, `dx`–`dxgw2`, `dxgw2`–`vgw1` | `control` | BGP route server (the DXGW advertises routes, carries no packets) |
| `fw1`–`vpn` ×2 | `tunnel` | "Tunnel 1 · 169.254.10.0/30" and "Tunnel 2 · 169.254.11.0/30" (the packet moves by `transit` through `inet`) |
| a failed DX or tunnel | `down` | "DX-FRA-1 down" / "Tunnel 1 down" |
| `vpc-app`–`vpc-shared` (multi-VPC) | `peer` | "pcx-… · no transit" |
| endpoints | plain | `port` label: on-prem "VLAN 20 · 10.10.20.15"; AWS "eni-0d61… · 10.20.1.10 · sg-app" |

Legs (`run.legs`): 1 "On-prem" (cyan), 2 "Direct Connect" or "Site-to-Site VPN" or "Internet" (violet), 3 "AWS" (teal). Badges: `fw` (session/permit/drop), `handoff` ("→ VIF 801" / "→ Tunnel 1"), `tgw-route` ("DXGW wins over VPN", "blackhole"), `vgw-out`, `igw-nat`, `natgw` (translation).

## The seam (approach C)

The Hybrid flavor is two segments, stitched inside `tech/aws/hybrid.js`:

- `AwsOnprem` (`tech/aws/onprem.js`): the generic edge. The only file that reads `cfg.onprem`.
- `AwsCloud` (`tech/aws/cloud.js`): everything from the DX location or the AWS VPN endpoint to the instance and back. Never reads `cfg.onprem`.

**Control plane across the seam.** `AwsOnprem.advertise(cfg) → [{prefix, path:"vif:<vifId>"|"vpn:<vpnId>", asPath:[65010]}]` is the on-prem RIB as AWS learns it (R10: on-prem → AWS). `AwsCloud.advertised(cfg, index) → [{prefix, path, from:"dxgw:<id>"|"tgw:<id>"|"vgw:<id>"}]` is what AWS advertises back (allowed prefixes for a TGW association, the VPC CIDRs filtered by allowed prefixes for a VGW association, the TGW's propagated VPC CIDRs over VPN). `AwsOnprem` uses only this list to build its routes toward AWS; `AwsCloud` uses only `advertise` to fill the TGW/VGW/VPC propagated routes. A composite replaces `advertise` with routes read from its own pack (e.g. Campus BGP).

**Data plane, on-prem → AWS.** `AwsOnprem.outbound(cfg, index, flow) → {steps, exit}`; the last step has ID `handoff` (on `ce1` for DX, on `fw1` for VPN) with `badge`, and `exit = {path:"vif:<id>"|"vpn:<id>/tunnel<n>"|"internet", packet:<stack after handoff>, mtu, mss?}`. Its packet is exactly what is on the wire: DX `[eth, dot1q, ip, l4]`; VPN `[outer-ip, (outer-udp), esp, ip, l4, esp-trailer]`. If the walk does not reach AWS (firewall drop, Internet exit, overlap), there is no `exit` and the run ends in the on-prem segment.
`AwsCloud.inbound(cfg, index, {...flow, arrival:exit.packet, path:exit.path}) → {steps}` starts with `transit` (on `dx` or `inet`), strips the link layer (DX) or decrypts (VPN, step `vpn-in`), and never looks at how the arrival was produced.

**Data plane, AWS → on-prem.** `AwsCloud.outbound(cfg, index, flow) → {steps, exit}` ends with `transit` (on `dx` or `inet`) and `exit = {path, packet}`: DX `[eth (src "AWS VIF MAC" desc), dot1q, ip, l4]`; VPN `[outer-ip, esp, ip, l4, esp-trailer]`. `AwsOnprem.inbound(cfg, index, {...flow, arrival, path}) → {steps}` starts with `edge-in` (on `ce1` for DX, on `fw1` for VPN: decrypt), then `fw`, `core`, `deliver`.

**Step-ID contract at the seam.** On-prem → AWS: `… handoff` | `transit …`. AWS → on-prem: `… transit` | `edge-in …`. A composite keeps these IDs, prefixes its own pack's steps (as `wan-` in `tech/e2e/`), and passes the stack as `flow.arrival` exactly like `E2eLab`. **Session context:** the firewall decision on the return needs the session the request created: `AwsOnprem.outbound` returns `session:{zonePair, five-tuple}` on `run.onprem`, and `AwsOnprem.inbound(…, {session})` uses it; a composite with a real firewall pack passes its own run's connection instead (the firewall pack's `run.conn`).

**Proof.** `tech/aws/seam.test.js` runs `AwsCloud.inbound`/`outbound` with a fake on-prem (a hand-built arrival stack and a hand-written `advertise` list) and asserts the AWS steps, facts, checks and packets are identical to the ones inside the stitched Hybrid run. A follow-up composite (Campus or Firewall pack ↔ AWS) is listed in "Follow-ups" and not planned here.

## Flavor 1: Hybrid (DX · VPN · TGW) — ships first

### Paths and step IDs

All IDs unique per run; drops carry `drop:true` and a deny `badge`; `transit` steps sit on `run.spine` (`dx` or `inet`). The AWS segment always shows the VPC as `vpc-route → nacl-* → sg-*` in packet order.

| Path | Steps (node) |
| --- | --- |
| On-prem → VPC-App over DX | `ingress`(core1), `fw`(fw1), `handoff`(ce1), `transit`(dx), `tgw-in`(tgw1), `tgw-route`(tgw1), `vpc-route`(vpc-app), `nacl-in`(vpc-app), `sg-in`(vpc-app), `deliver`(vpc-app → app) |
| On-prem → VPC-App over VPN | `ingress`, `fw`, `handoff`(fw1: encrypt), `transit`(inet), `vpn-in`(vpn: decrypt), `tgw-in`, `tgw-route`, `vpc-route`, `nacl-in`, `sg-in`, `deliver` |
| VPC-App → on-prem (reply or new) over DX | `ingress`(vpc-app: ENI, source/dest check), `sg-out`, `nacl-out`, `vpc-route`, `tgw-in`, `tgw-route`, `transit`(dx), `edge-in`(ce1), `fw`(fw1), `core`(core1), `deliver`(core1 → app) |
| VPC-App → on-prem over VPN | `ingress`, `sg-out`, `nacl-out`, `vpc-route`, `tgw-in`, `tgw-route`, `vpn-out`(vpn: encrypt), `transit`(inet), `edge-in`(fw1: decrypt), `fw`, `core`, `deliver` |
| On-prem → VPC-Legacy over DX (private VIF) | `ingress`, `fw`, `handoff`(ce1 .802), `transit`(dx), `vgw-in`(vgw1), `vpc-route`(vpc-legacy), `nacl-in`, `sg-in`, `deliver` |
| VPC-Legacy → on-prem | `ingress`, `sg-out`, `nacl-out`, `vpc-route`, `vgw-out`(vgw1: DX BGP > VPN static > VPN BGP), `transit`(dx or inet), `edge-in`, `fw`, `core`, `deliver` (over VPN: `vgw-out` then `vpn-out`(vpnl)) |
| Stops | `stop` on the node that decides: `core1` (overlap: connected beats BGP), `fw1` (left via the Internet edge: DNS trap), `vpc-app` (`vpc-route`: local route wins over the more specific on-prem route, R2) |

Drops: `fw` (policy or asymmetric non-SYN), `handoff` (VPN MTU with DF), `tgw-in` (jumbo above 8500 from a VPC attachment: ICMP Fragmentation Needed returned, R5), `tgw-route` (no route / blackhole, R4), `nacl-in`/`nacl-out` (R13), `sg-in`/`sg-out` (R16).

### Decisions (the only places they are made, `tech/aws/lib.js`)

- `vpcRoute(index, rtb, dst) → {route, candidates, why}`: R1 + R2 (local wins over propagated; LPM; static > prefix list > propagated; DX BGP > VPN static > VPN BGP).
- `tgwRoute(index, rtId, dst, faults) → {route, candidates, blackhole, why}`: R3 + R4; routes come from static entries and propagations (`advertise` from the seam for DXGW/VPN attachments; VPC CIDRs for VPC attachments); a DX connection down withdraws the DXGW-propagated routes; a tunnel down moves to the other tunnel (both down withdraws).
- `vgwSelect(index, vgwId, dst, faults)`: the VGW's choice (R1 propagated sub-order).
- `nacl(index, naclId, dir, pkt) → {rule, action, evaluated:[rule…]}`: R13; `sameSubnet` → not evaluated (R14); TGW subnet NACL per R15 (shown as a fact, sample allows all).
- `sg(index, sgIds, dir, pkt, conn) → {permit, rule, tracked}`: R16 (a tracked connection allows the response without a rule).
- `pathMtu(index, path, size, df) → {mtu, verdict, icmp}`: R5, R6, R7, EC2 MTU 9001.
- `firewall(onprem, zonePair, pkt, session)` (in `onprem.js`, the seam's side): ZBFW inspect/pass/drop, sessions bound to the creating zone pair; a TCP segment without SYN and no session → drop.

### checkFor (one `case` per step ID)

| Step | `on` | Command |
| --- | --- | --- |
| `ingress` (on-prem) | Core-1 | `show ip route 10.20.1.10` |
| `fw` | FW-1 | `show policy-map type inspect zone-pair INSIDE-AWS-DX sessions` (≈ output); drop: `show platform hardware qfp active feature firewall drop all` (≈ 7) |
| `handoff` (DX) | CE-1 | `show bgp ipv4 unicast 10.20.1.10` |
| `handoff` (VPN) | FW-1 | `show crypto ipsec sa peer 192.0.2.10` (MTU drop: `show interfaces Tunnel1 \| include MTU`) |
| `transit` (DX) | AWS CLI | `aws directconnect describe-virtual-interfaces --virtual-interface-id dxvif-0f11…` (vlan, mtu, bgpPeers, virtualInterfaceState) |
| `transit` (VPN) | AWS CLI | `aws ec2 describe-vpn-connections --vpn-connection-ids vpn-0b44… --query "VpnConnections[0].VgwTelemetry"` (Status, AcceptedRouteCount per tunnel) |
| first AWS step (`tgw-in`, `vgw-in`, or `ingress` on an instance) | AWS CLI | `aws ec2 create-network-insights-path --source tgw-attach-0e01… --destination i-0a61… --protocol tcp --destination-port 443` then `aws ec2 start-network-insights-analysis --network-insights-path-id nip-…` (from an instance to on-prem: `--source i-0a61… --destination-ip 10.10.20.15`, ≈ 2). The `why` says Reachability Analyzer sees only the AWS side (R26). |
| `tgw-in` (otherwise) | AWS CLI | `aws ec2 describe-transit-gateway-attachments --transit-gateway-attachment-ids tgw-attach-…` (Association.TransitGatewayRouteTableId) |
| `tgw-route` | AWS CLI | `aws ec2 search-transit-gateway-routes --transit-gateway-route-table-id tgw-rtb-… --filters "Name=route-search.longest-prefix-match,Values=10.10.20.15/32"` (≈ 1) and, for propagation, `aws ec2 get-transit-gateway-route-table-propagations --transit-gateway-route-table-id tgw-rtb-…` |
| `vpn-in`, `vpn-out` | AWS CLI | `aws ec2 describe-vpn-connections --vpn-connection-ids vpn-0b44… --query "VpnConnections[0].Options.TunnelOptions"` |
| `vgw-in`, `vgw-out` | AWS CLI | `aws ec2 describe-route-tables --route-table-ids rtb-0l…` (propagated routes, `Origin: EnableVgwRoutePropagation`) · `aws ec2 describe-vpn-gateways --vpn-gateway-ids vgw-0…` |
| `vpc-route` | AWS CLI | `aws ec2 describe-route-tables --filters Name=association.subnet-id,Values=subnet-0a…` |
| `nacl-in`, `nacl-out` | AWS CLI | `aws ec2 describe-network-acls --filters Name=association.subnet-id,Values=subnet-0a…` |
| `sg-in`, `sg-out` | AWS CLI | `aws ec2 describe-security-group-rules --filters Name=group-id,Values=sg-0…` |
| `deliver` (AWS) | AWS CLI | `aws ec2 describe-network-interfaces --network-interface-ids eni-0d61…` (MacAddress, SourceDestCheck) |
| `edge-in` (DX) | CE-1 | `show ip route 10.10.20.15` |
| `edge-in` (VPN) | FW-1 | `show crypto ipsec sa peer 192.0.2.10` |
| `core`, `deliver` (on-prem) | Core-1 | `show ip route 10.10.20.15` · `show ip arp 10.10.20.15` |
| `stop` | the deciding node | Core-1 `show ip route 10.20.9.5`; FW-1 `show ip nat translations` (≈) ; VPC `describe-route-tables` |

Every drop adds a fact **Flow log**: VPC Flow Logs default record for NACL/SG drops (`2 111122223333 eni-0d61… 10.10.20.15 10.20.1.10 51000 443 6 1 60 <start> <end> REJECT OK`, `start`/`end`/`packets`/`bytes` ≈) or the TGW flow log fields (`tgw-id`, `tgw-attachment-id`, `packets-lost-no-route`/`packets-lost-blackhole`/`packets-lost-mtu-exceeded`) for TGW drops (R17, R18). On-prem drops show the firewall's drop reason (≈ 7).

Every AWS step carries the fact **On-prem equivalent**, e.g. `tgw-route` "A routed core with a VRF per route table: association = which VRF the ingress interface is in; propagation = which VRFs import its routes; blackhole = a route to Null0"; `nacl-in` "A stateless ACL on the subnet's SVI, first match by sequence number, implicit deny"; `sg-in` "A stateful ACL on the server's vNIC: return traffic is allowed by the connection table"; `vpc-route` "The default gateway at 10.20.1.1 that every subnet has; it is distributed, never a box you can ssh to"; `transit` (DX) "A dot1q sub-interface on a carrier-neutral cross-connect with eBGP to the provider"; `vpn-in` "The far end of a route-based IPsec VTI with BGP over the tunnel"; DXGW fact "A control-plane-only eBGP route server with its own ASN: advertises routes, never forwards packets".

### X-ray layers

| Where | Stack (outermost first) |
| --- | --- |
| Arrival at Core-1 | `eth` (src App-Srv-1 MAC, dst "Core-1 VLAN 20 MAC" desc), `ip`, `l4` |
| After `fw`, `handoff` (DX) | `eth` (CE-1 Gi0/0/1.801 MAC desc → "AWS VIF MAC" desc), `dot1q` (VLAN 801), `ip`, `l4` (TCP SYN with MSS) |
| After `handoff` (VPN) | `outer-ip` (198.51.100.10 → 192.0.2.10, protocol 50, length computed), `esp` (SPI ≈, seq ≈, `enc`), `ip`, `l4`, `esp-trailer` (pad, next header 4, ICV 16); `outer-udp` 4500 only with NAT-T. Sizes from `espSize` (AES-GCM: IV 8, ICV 16, padding to 4 bytes; tunnel mode, no GRE) |
| `transit` (DX) | `eth`/`dot1q` removed at the AWS side; inside AWS only `ip`, `l4` (`desc` note in facts: the VPC's own encapsulation is not visible) |
| `tgw-route` | `l4` MSS changed when TGW clamps (value ≈ 5) |
| `deliver` (AWS) | `eth` (src "VPC router" desc, dst ENI MAC 02:1a:2b:3c:4d:61), `ip`, `l4` |
| Return over DX | `eth` ("AWS VIF MAC" desc → CE-1 MAC desc), `dot1q` 801 added at `transit`; removed at `edge-in` |
| Return over VPN | ESP stack added at `vpn-out` (192.0.2.10 → 198.51.100.10), removed at `edge-in` |

Layer IDs reuse the shared ones (`eth`, `dot1q`, `ip`, `l4`, `outer-ip`, `outer-udp`, `esp`, `esp-trailer`); groups "Original packet", "Direct Connect VIF", "IPsec · Site-to-Site VPN". Every MAC in colon form (R30), including on-prem facts (the on-prem commands print no MAC).

### flowFacts

`Source`, `Destination`, `Path` ("Direct Connect · transit VIF 801" / "Site-to-Site VPN · Tunnel 1" / "Internet"), `Return path` when the walk is a reply ("same path" / "asymmetric: request DX, reply VPN"), `DNS` when the destination was a name.

### Options, failable, traffic

- Options (`flow[key]`): `reply` (reply in an existing connection), `staticOverride`, `specificOverVpn`, `noPropagation`, `blackhole`, `strictNacl`, `dnsPublic`, `resolverForward`.
- `failable`: "Unavailable link": `dx:dxcon1` (DX-FRA-1, withdraws both VIFs' BGP), `tunnel:vpn-tgw/1`, `tunnel:vpn-tgw/2`, `tunnel:vpn-legacy/1`.
- Traffic: `unicast` (TCP/UDP), `ping`, `ping-df` (`noPorts`), with `flow.size` (default 1400) for the MTU presets.

### Use cases and golden table (Hybrid)

| # | Preset | Source → destination | Input | Expected result |
| --- | --- | --- | --- | --- |
| 1 | `dx` | App-Srv-1 → App-1 | TCP/443 | Core-1 → FW-1 (INSIDE→AWS-DX inspect, session) → CE-1 eBGP best 10.20.0.0/16 via 169.254.100.1, VLAN 801 → DX → TGW-1: att-dxgw associated with rt-onprem, 10.20.0.0/16 → att-vpc-app (propagated) → VPC-App local → acl-app in rule 100 → sg-app 443 → delivered |
| 1 | `dx-reply` | App-1 → App-Srv-1 | TCP 443 → 51000, reply | sg-out tracked; acl-app out rule 100; rtb-app 10.10.0.0/16 → TGW; rt-vpc: 10.10.0.0/16 from DXGW and from VPN, DXGW wins (R3); DX; CE-1; FW-1 session hit (INSIDE-AWS-DX); delivered |
| 2 | `aws-new` | App-1 → App-Srv-1 | TCP/443 | Same path, FW-1 AWS-DX→INSIDE inspect permits a new session; delivered |
| 2 | `dx-down` | App-Srv-1 → App-1 | TCP/443, DX-FRA-1 unavailable | BGP over DX withdrawn: Core-1 uses FW-1 (local-pref 100); FW-1 encrypts on Tunnel 1; vpn-in; rt-onprem 10.20.0.0/16; delivered |
| 2 | `dx-down-reply` | App-1 → App-Srv-1 | reply, DX unavailable | rt-vpc: only the VPN route left; vpn-out Tunnel 1; FW-1 session hit on INSIDE-AWS-VPN; delivered |
| 3 | `static-wins` | App-1 → App-Srv-1 | reply, `staticOverride` | rt-vpc: static 10.10.0.0/16 → att-vpn beats DXGW propagated (R3); reply arrives on FW-1 Tunnel 1 (zone AWS-VPN), no session there; not a SYN → dropped on `fw` (asymmetric); outcome deny |
| 3 | `lpm-wins` | App-1 → App-Srv-1 | reply, `specificOverVpn` | 10.10.20.0/24 via VPN (longest prefix) beats 10.10.0.0/16 via DXGW before any preference; dropped on FW-1 (asymmetric) |
| 4 | `no-prop` | App-1 → App-Srv-1 | TCP/443, `noPropagation` | rtb-app sends it to TGW-1; rt-vpc has no route for 10.10.20.15 → dropped on `tgw-route` (TGW flow log `packets-lost-no-route`); outcome unreachable |
| 4 | `blackhole` | App-1 → App-Srv-1 | TCP/443, `blackhole` | rt-vpc 10.10.20.0/24 blackhole (static, more specific) → dropped (`packets-lost-blackhole`) |
| 5 | `jumbo` | App-1 → App-Srv-1 | ping-df, size 8600 | EC2 MTU 9001 lets it out; TGW-1 MTU 8500, entering on a VPC attachment → dropped on `tgw-in`, ICMP Fragmentation Needed (MTU 8500) returned to App-1 (R5) |
| 5 | `vpn-mtu` | App-Srv-1 → App-1 | ping-df, size 1500, DX unavailable | FW-1 Tunnel 1 IP MTU 1446 (R7): DF set → dropped on `handoff`, ICMP Fragmentation Needed to App-Srv-1 (on-prem behaviour) |
| 5 | `vpn-mss` | App-Srv-1 → App-1 | TCP/443 SYN, DX unavailable | MSS 1460 → 1379 on Tunnel 1 (`ip tcp adjust-mss`, ≈ 4); delivered |
| 6 | `nacl-ok` | App-Srv-1 → App-1 | TCP/443, `strictNacl` | Inbound rule 100 allows 443; delivered |
| 6 | `nacl-ephemeral` | App-1 → App-Srv-1 | reply 443 → 51000, `strictNacl` | SG allows (tracked); acl-app outbound has only 443 → `*` deny on `nacl-out`; Flow log REJECT record; outcome deny |
| 7 | `dns-public` | User-PC → app.corp.example | TCP/443, `dnsPublic` | Resolved to 203.0.113.30 (public): Core-1 0.0.0.0/0 → FW-1 INSIDE→INTERNET, PAT 198.51.100.10 → `stop` on FW-1 "Left via the Internet edge, not Direct Connect"; outcome unsupported |
| 7 | `dns-resolver` | User-PC → app.corp.example | TCP/443, `resolverForward` | On-prem DNS forwards corp.example to the Resolver inbound endpoint 10.20.1.53 → 10.20.1.10 → DX path; delivered |
| 8 | `overlap` | App-1 → Lab-Host | TCP/22 | rtb-app: 10.20.9.5 is inside 10.20.0.0/16 (local) → `stop` on `vpc-route`: the local route wins over any on-prem route (R2); outcome unreachable |
| 8 | `overlap-onprem` | App-Srv-1 → 10.20.9.5 (ext) | TCP/22 | Core-1: connected VLAN 209 beats the BGP route 10.20.0.0/16 → delivered to Lab-Host on-prem; the detail says AWS would never see it |
| 9 | `legacy` | App-Srv-1 → Legacy-1 | TCP/443 | CE-1 .802 private VIF (MTU 9001) → DX → VGW-Legacy (DXGW-Legacy advertises 10.50.0.0/16) → rtb-legacy local → delivered |
| 9 | `legacy-pref` | Legacy-1 → App-Srv-1 | TCP/443 | rtb-legacy propagated 10.10.0.0/16 from VGW-Legacy; VGW: DX BGP beats VPN static (R1) → DX; delivered |
| 9 | `legacy-dx-down` | Legacy-1 → App-Srv-1 | TCP/443, DX unavailable | VPN static route used; vpn-out on vpnl Tunnel 1; FW-1 AWS-VPN→INSIDE permits 443; delivered |
| test | (test-only) | — | on-prem `advertise` with 101 prefixes on vif-transit | `validate` reports that the transit VIF's BGP session would go idle (DOWN) above 100 prefixes (R12) |

## Flavor 2: Inside the VPC (phase 2)

Adds: `igw1` (`igw-0…`), `nat-a` (`nat-0…`, sn-pub-a, private 10.20.10.50, EIP 203.0.113.40), Web-1 10.20.10.20 (sn-pub-a, public IP 203.0.113.20, `sg-web` 443 from 0.0.0.0/0), App-3 10.20.2.30 (sn-app-b, route table `rtb-app-b` with 0.0.0.0/0 → igw1 but no public IP: the "public route, private address" trap), DB-1 10.20.20.10 (sn-db-a, `sg-db` 5432 from `sg-app` only), NVA-1 10.20.10.60 (an appliance, `srcDestCheck:true`) with `rtb-app` route 172.16.0.0/16 → its ENI, Internet client 192.0.2.7.

Steps: Internet → Web-1: `ingress`(inet), `igw-nat`(igw1: 203.0.113.20 → 10.20.10.20, R20), `vpc-route`, `nacl-in`, `sg-in`, `deliver`. Web-1 → Internet: `ingress`(vpc), `sg-out`, `nacl-out`, `vpc-route` (0/0 → igw1), `igw-nat` (source → 203.0.113.20), `deliver`(inet → client cloud). App-1 → Internet: … `vpc-route` (0/0 → nat-a), `natgw`(nat-a: source → 203.0.113.40, port ≈ from 1024-65535), `vpc-route-2` (sn-pub-a route table 0/0 → igw1), `igw-nat` (≈ 8), `deliver`. Same subnet: `ingress`, `arp` (the VPC answers ARP for the destination; no broadcast; ≈ 9), `sg-out`, `sg-in`, `deliver` — NACL not evaluated (R14). Appliance: `ingress`, `sg-out`, `nacl-out`, `vpc-route` (172.16.0.0/16 → eni of NVA-1), `srcdst`(vpc: source/destination check drops, R22) or, with option `srcDestOff`, `deliver` to NVA-1.

| Preset | Flow | Expected |
| --- | --- | --- |
| `igw-in` | Internet → 203.0.113.20 TCP/443 | IGW 1:1 NAT to 10.20.10.20; delivered |
| `igw-out` | Web-1 → Internet reply | source becomes 203.0.113.20 at the IGW; delivered |
| `natgw` | App-1 → 192.0.2.7 TCP/443 | NAT gateway SNAT to 203.0.113.40 (port ≈); IGW; delivered |
| `natgw-in` | Internet → 203.0.113.40 TCP/443 (new) | `stop` on the NAT gateway: no inbound connections (R21 text) |
| `natgw-idle` | App-1 → Internet, option `idle` (> 350 s) | NAT gateway sends RST to App-1 (R21); outcome deny |
| `no-public-ip` | App-3 → Internet | route 0/0 → IGW but no public IP: the IGW has no mapping → dropped on `igw-nat` (≈ 10) |
| `web-app` / `app-db` | Web-1 → App-1 TCP/8080; App-1 → DB-1 TCP/5432 | SG referencing SG; NACLs of both subnets; delivered |
| `web-db` | Web-1 → DB-1 TCP/5432 | dropped on `sg-in` (only sg-app allowed); Flow log REJECT |
| `nacl-deny-first` | Internet → Web-1 from 192.0.2.66 | NACL rule 90 deny beats rule 100 allow (first match, R13) |
| `same-subnet` | App-1 → App-2 TCP/443 | no NACL step (R14), SG only; delivered |
| `nva` / `nva-off` | App-1 → 172.16.5.5 | dropped by source/destination check on NVA-1 (R22) / delivered to NVA-1 with the check off |
| test | — | an instance at 10.20.1.1/.2/.3/.0/.255 fails validation with the reason (R19) |

## Flavor 3: Multi-VPC (peering · TGW) (phase 3)

Adds `vpc-shared` 10.30.0.0/16 (Shared-1 10.30.1.10) and `vpc-data` 10.40.0.0/16 (Data-1 10.40.1.10); peerings `pcx-app-shared` and `pcx-shared-data`; `att-vpc-data` on TGW-1 (rt-vpc ↔ rt-vpc-isolated split as a "VRF" lesson). Steps: `ingress`, `sg-out`, `nacl-out`, `vpc-route`, `peer`(the peering connection node: a `hop`, R23) then the peer VPC's `vpc-route-2`, `nacl-in`, `sg-in`, `deliver`; over the TGW as in Hybrid.

| Preset | Flow | Expected |
| --- | --- | --- |
| `peer` | App-1 → Shared-1 TCP/443 | pcx-app-shared; SG references the peer SG (same Region); delivered |
| `peer-transit` | App-1 → Data-1 via Shared (route 10.40.0.0/16 → pcx-app-shared) | `stop` at the peering: not transitive (R23); unreachable |
| `tgw` | App-1 → Data-1 via TGW-1 | delivered |
| `lpm-mix` | rtb-app 10.40.0.0/16 → tgw1 and 10.40.1.0/24 → pcx (to a peered Data VPC copy) | longest prefix wins regardless of target (R1) |
| `edge-to-edge` | Shared-1 → Internet via VPC-App's NAT gateway | `stop`: a peer cannot use the other VPC's NAT gateway/IGW/VPN/DX (R23) |
| `peer-mtu` | App-1 → Data-1 ping-df 8600, moved from peering to TGW | peering 9001 would pass; TGW 8500 drops and returns ICMP (R5, R24) |
| test | — | peering between overlapping CIDRs fails validation (R23) |

## Flavor 4: Load balancers · endpoints (phase 4)

Adds `alb1` (internet-facing, listener HTTPS 443, rule `/api/*` → `tg-api`, default → `tg-web`, cross-zone on), `nlb1` (internal, TCP 443 → `tg-nlb` instance targets, cross-zone off, client IP preservation on), `vpce-s3` (gateway endpoint, route `pl-…` → vpce in rtb-app), `vpce-sqs` (interface endpoint, ENI 10.20.1.80, private DNS). The ALB walk has two legs (client → ALB, ALB → target as a new connection; the ALB node's address is the source, `X-Forwarded-For` appended, R27). The NLB walk keeps the client source address (R27). Steps: `ingress`, … `lb`(alb1|nlb1: listener, rule, target group, target health, AZ), `ingress-2`… `deliver`.

| Preset | Flow | Expected |
| --- | --- | --- |
| `alb-path` | Internet → ALB /api/orders | rule 1 → tg-api, App-1; source 10.20.10.x (ALB node, ≈), XFF appended; delivered |
| `alb-default` | Internet → ALB / | default action → tg-web |
| `nlb-client-ip` | App-Srv-1 (on-prem) → NLB over DX | client IP preserved (instance targets in the NLB's own VPC, R27), so App-1 sees 10.10.20.15 and sg-app must allow 10.10.0.0/16; the detail notes that preservation is not supported when the *targets* sit behind a TGW |
| `nlb-zonal` | NLB node in 1a, only target in 1b, cross-zone off | no target in the node's AZ (R27): dropped/stop (≈ 11) |
| `s3-gw` | App-1 → S3 (prefix list) | rtb-app `pl-…` → vpce-s3; S3 sees the private source; delivered |
| `s3-onprem` | App-Srv-1 → S3 over DX | `stop`: a gateway endpoint cannot be reached from outside the VPC (R25) |
| `sqs-if` | App-Srv-1 → sqs.eu-central-1.amazonaws.com over DX, `resolverForward` | Resolver inbound endpoint answers 10.20.1.80 → DX → TGW → vpce-sqs ENI; delivered (≈ 12) |

## UI, header, vendor, trademarks

- `pack.js`: `Core.registerTech({id:"aws", vendor:"AWS", name:"Hybrid VPC", title:"AWS hybrid packet walk", flavors, forFlavor, …})`, registered after `tech/e2e/`, so AWS is the ninth vendor. The header must fit at 1440 px without `squeeze` (check `fitHeader()`); if it squeezes, the fix is in CSS spacing, never by dropping a vendor.
- `ui`: `endpoints` (on-prem hosts "· DC-1", instances "· VPC-App · 1a", `["ext", "Outside address…"]`), `summary` (cards: DC-1 · AS 65010; DX-FRA-1 · VIF 801/802; VPN · 2 tunnels; TGW-1 · 2 route tables; VPC-App · VPC-Legacy), `focusTargets`, `failable`, `options`, `traffic`/`noPorts`, `flowFacts`, `choices`, `notes` (model scope, the verified rules list in short, "On-prem equivalent" explained, the ≈ statement, not-modelled list), `links` (the AWS documentation pages R1–R30), `tagline` ("Walk a packet from your data centre into a VPC and back: Direct Connect, Site-to-Site VPN, Transit Gateway, route tables, NACLs and security groups, with the AWS CLI command for every step and the on-prem equivalent.").
- Use-case kit: `Core.useCaseKit({schema, typeLabels, packs, available, resolveFlow, entitiesFor})` per flavor (`AwsPacks.forFlavor(id)`); presets name endpoints by sample ID and ports through `permit:` style rules of the SG (`permit:"sg-app"` → its first port), so mapped labs keep working; mapper types: `instances`, `subnets`, `vpcs`, `securityGroups`, `nacls`, `routeTables`, `onprem/hosts`, `dx/vifs`, `vpn/connections`, `tgws`.
- `index.html` fine print and `NOTICE`: add "Amazon Web Services, AWS, Amazon VPC, AWS Direct Connect and AWS Transit Gateway are trademarks of Amazon.com, Inc. or its affiliates". Meta description unchanged.
- `?tech=aws&flavor=hybrid` and `?vendor=aws` open it.

## Tests to add

- `tech/aws/config.test.js`: sample validates; each validation rule rejects a mutated copy with its message (reserved address, subnet size, VIF MTU values, ASN clash, inside CIDR reserved, overlapping peering, >100 prefixes, unknown references).
- `tech/aws/lib.test.js`: `vpcRoute` (local beats a more specific propagated route; static beats propagated on a tie; DX BGP > VPN static > VPN BGP), `tgwRoute` (LPM before preference; static > prefix list > DXGW > VPN; blackhole; no route; DX down withdraws), `vgwSelect`, `nacl` (first match by number; `*` deny; same subnet skipped; TGW subnet directions R15), `sg` (tracked response allowed), `pathMtu` (8500/9001/1446/1500; PMTUD only on VPC attachments).
- `tech/aws/seam.test.js`: the AWS segment with a fake on-prem equals the stitched run's AWS steps; the on-prem segment never reads `cfg.vpcs`, the AWS segment never reads `cfg.onprem` (a Proxy that throws on access).
- `tech/aws/hybrid.test.js` (and later `vpc.test.js`, `multivpc.test.js`, `elb.test.js`): one test per golden row above.
- `tech/aws/packs.test.js`: the README tables row by row; every step of every preset has `check.on/cmd/why`; every AWS-node step has an `On-prem equivalent` fact; the first AWS step's command contains `start-network-insights-analysis`; every drop on an AWS node has a `Flow log` fact; `check.on` ∈ {Core-1, FW-1, CE-1, AWS CLI}.
- `tech/aws/words.test.js` (leak test): AWS-node texts and commands contain no IOS words (`show `, `router bgp`, `interface Gi`, `crypto`, `zone-pair`) except in the `On-prem equivalent` fact; no text anywhere names an on-prem vendor or product (`Cisco`, `IOS`, `ASA`, `Juniper`, `Junos`, `Arista`, `Fortinet`, `FortiGate`, `Palo Alto`, `PAN-OS`, `Check Point`, `Nokia`, `HPE`, `Aruba`); notes may say "IOS XE-style syntax" once (allow-listed).
- Free: `core/contract.test.js` (every preset of every flavor; link kinds), `core/mac-format.test.js` (AWS is not in `DOTTED_VENDORS`, so no dotted MAC anywhere, R30).

## README

New section "## AWS hybrid (Hybrid VPC)" after "## Firewall"'s subsections: how to open it, the lab in AWS terms with its on-prem equivalents, the verified rules in plain words (route preference lists, MTUs, stateful vs stateless), the seam in one paragraph, and one golden table per flavor (the tables above). Files table row for `tech/aws/`; Tests paragraph names the new tests.

## Unverified (≈)

1. Confirmed (Task 0): `route-search.longest-prefix-match` is a documented filter of `search-transit-gateway-routes`, beside `exact-match`, `subnet-of-match` and `supernet-of-match` (https://docs.aws.amazon.com/cli/latest/reference/ec2/search-transit-gateway-routes.html). No longer ≈.
2. Confirmed (Task 0): in `create-network-insights-path`, `--source` and `--protocol` are required, `--destination` is optional, and `--destination-ip` is its own option (https://docs.aws.amazon.com/cli/latest/reference/ec2/create-network-insights-path.html). No longer ≈.
3. Whether one Direct Connect gateway may hold a VGW association and a TGW association at the same time; the sample avoids the question with two DXGWs.
4. The MSS value AWS's generated customer gateway configuration sets (`ip tcp adjust-mss 1379`) and the tunnel `ip mtu`; only the limits 1446/1406 are verified (R7).
5. The MSS value the TGW clamps to (R5 states clamping, not the value).
6. NACL rule number range 1-32766.
7. Zone-based firewall command outputs and drop log strings on the generic on-prem firewall (IOS XE-style, shown ≈).
8. Resolved (phase 2): the NAT gateway maps the source to its private address and the IGW maps that to the Elastic IP (vpc-nat-gateway.html); the model shows 10.20.10.50 after `natgw` and the EIP after `igw-nat`. No longer ≈.
9. The VPC answering ARP for any address in the subnet ("mapping service"); documented only in talks.
10. Where traffic from an instance without a public IP is dropped when its subnet routes 0/0 to the IGW (the model drops at the IGW).
11. NLB behaviour when the node's AZ has no healthy target and cross-zone is off.
12. Interface endpoint private DNS answered to on-prem through a Resolver inbound endpoint (the standard pattern; exact record set ≈).
13. Which VPN tunnel AWS uses toward the customer when both are up with equal BGP attributes (the model draws Tunnel 1 and says so).
14. Whether a TGW drops or fragments a packet above 8500 bytes arriving on a DX attachment (no PMTUD there, R5); the model drops silently with `packets-lost-mtu-exceeded` and says ≈.
15. The upper bound for routes per BGP session with prefix controls (R12 shows "up to 1,…", truncated).

## Open questions for the owner (recommended default in bold)

1. Tab name under vendor AWS: "Hybrid VPC" or "AWS networking"? **"Hybrid VPC"** (the story is hybrid; the flavors cover the VPC).
2. Ship order: Hybrid alone first, or Hybrid + Inside the VPC together? **Hybrid alone first** (v=81), Inside the VPC next (it adds IGW/NAT only; the route/NACL/SG engine ships with Hybrid).
3. Include the VGW (VPC-Legacy) design in the first Hybrid release? **Yes, three presets**: the VGW preference list (DX BGP > VPN static > VPN BGP) is a different documented rule from the TGW's and is what most older hybrid estates run.
4. The generic on-prem firewall: IOS XE zone-based firewall wording and commands, or vendor-neutral prose with no commands? **IOS XE-style ZBFW**: every step keeps a command; the seam lets a later composite use the real firewall pack.
5. Where Reachability Analyzer appears: on the first AWS step (it cannot start on-prem), or only in notes? **First AWS step** of every walk, with a `why` saying it sees only the AWS side.
6. The DNS trap ends where the packet leaves for the Internet (`stop`, outcome unsupported), or continues through the IGW to a public ALB? **Stop at the Internet edge** in Hybrid; the ALB walk belongs to flavor 4.
7. Ship before the ≈ items 1–2 are confirmed? **No for 1–2** (they are printed commands; confirm against the CLI reference before freezing goldens, Task 0); 3–15 may ship marked ≈.

## Follow-ups (not in this plan)

- Composite pack(s) using the seam: Campus (Routing flavor) ↔ AWS, Firewall pack (ASA/PAN-OS/FortiOS/SRX/Check Point as the edge firewall) ↔ AWS.
- AWS Cloud WAN; inter-Region TGW peering; Gateway Load Balancer + AWS Network Firewall inspection VPC (appliance mode, R28); IPv6.

## Owner decisions

2026-12-02: the owner approved every recommended default ("approve all defaults, start the Hybrid build"):
1. Tab "Hybrid VPC" under vendor AWS.
2. Hybrid ships alone first (v=81); Inside the VPC, Multi-VPC, Load balancers · endpoints follow.
3. The VGW (VPC-Legacy) design is in the first Hybrid release, three presets.
4. The generic on-prem firewall uses IOS XE zone-based firewall wording and commands.
5. Reachability Analyzer is the first AWS step's command in every walk.
6. The DNS trap stops at the Internet edge in Hybrid.
7. ≈ items 1–2 confirmed before the build (Task 0, above); 3–15 may ship marked ≈.
