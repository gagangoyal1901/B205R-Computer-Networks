# Task 2: University Wireshark dump analysis

Status: **awaiting the supplied PCAP/PCAPNG file and confirmed internal CIDRs**.
The following is a reproducible workflow and report worksheet, not a claim
that suspicious activity was found. Do not create invented packet counts,
addresses, topology, screenshots or attack classifications.

## 1. Preparation
Install Wireshark including TShark. Obtain the authorized capture and keep
the original read-only. Do not commit it to GitHub. Confirm capture location
(before/after NAT; LAN or WAN links), time zone, internal subnets, and both
Internet interfaces. The capture might contain personal or sensitive data.

Run from the extracted project root (replace the sample filename and CIDR
with those actually confirmed by the network owner):

    python wireshark/analyze_capture.py "university.pcapng" --internal 10.0.0.0/24 --out wireshark/results

For Windows if TShark is not on PATH, append:
    --tshark "C:\Program Files\Wireshark\tshark.exe"

Use --internal more than once for multiple networks. The scanner reads only
frame metadata and produces CSV aggregates and a SHA-256 capture fingerprint.
TShark is not bundled. No actual capture-dependent run was performed.

## 2. Wireshark workflow and visualization evidence
Open the capture, then record the capture file properties and duration.
Use Statistics → Protocol Hierarchy, Endpoints, Conversations and I/O Graphs.
Export approved tables or screenshots. Chart protocols.csv (bar chart of
frame share), directions.csv (counts by direction) and
traffic_per_minute.csv (line chart over epoch minutes). Use the flows table
to compare inbound and outbound conversations. Protocol layer shares overlap;
endpoint occurrences count each source/destination appearance, not unique
users. Packet times do not establish when a user acted.

| Layer | Evidence | Interpretation and caveat |
|---|---|---|
| Data link | Ethernet/VLAN if present | Interfaces or broadcast domains may be inferred, not guaranteed |
| Network | IPv4/IPv6 addressing, IP direction | Compare confirmed CIDRs; NAT can obscure hosts |
| Transport | TCP/UDP ports and flow counts | Ports suggest services, not user identity or malicious intent |
| Application | Dissector-labeled protocol hierarchy | Encryption or nonstandard ports can obscure application identity |

Useful display filters for defensive review:
- ip or ipv6 — network-layer frames.
- tcp or udp — transport comparison.
- dns — visible DNS traffic.
- tls — encrypted session metadata.
- tcp.analysis.retransmission — retransmissions (not evidence of an attack).
- icmp or icmpv6 — network control traffic.
- tcp.flags.syn == 1 and tcp.flags.ack == 0 — connection initiation; correlate with authorized services.

## 3. Report worksheet (complete with actual capture)
| Required section | What to record |
|---|---|
| Evidence | Filename, hash, time range, capture point, interfaces |
| Traffic overview | Frame and byte counts, duration, top protocols and graphs |
| Endpoints | Internal vs external addresses with approved redactions |
| Topology | Confirmed and inferred links; show dual WAN only as an assignment assumption unless verified |
| Applications | Protocol evidence, authorized service inventory, uncertainties |
| Users | Use approved records if available; do not infer personal identity from an IP |
| Unusual traffic | Observed patterns with frame/flow references and normal baseline |
| Implications | Distinguish confirmed observations from hypotheses; alternative explanations |
| Firewall | Justified rule, direction, scope, evidence ID, expected action |
| Limitations | NAT, capture loss, encrypted payloads, asymmetric routing and absent baseline |

For each screenshot: include title, frame/time range, observed fact,
significance, and a plausible alternative interpretation. Unexpected traffic
is not automatically malicious: verify against authorized services and logs.

## 4. Dual-WAN firewall policy
See firewall_policy.csv for a proposed stateful default-deny rule order.
Apply the same intent to WAN1 and WAN2, with existing-state return traffic
handled correctly for failover and asymmetric routing. Do not assume both
connections use the same public addressing or NAT policy. Confirm service
allowlists, DHCP/PPPoE/management requirements, IPv6 policy and provider
routing before applying any rule. Use a lab or authorized maintenance
window; preserve rollback access. No rule is deployed by this project.

The provisional rules are not capture-derived. Replace placeholders with
approved values, attach specific evidence to any additional DROP rule, and
validate normal permitted traffic plus denied unauthorized inbound traffic
on both links. Avoid blanket blocking of diagnostic or IPv6 control traffic
without network-owner review. Test failover and return path handling.
