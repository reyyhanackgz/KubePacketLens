# KubePacketLens

[![KubePacketLens CI](https://github.com/reyyhanackgz/KubePacketLens/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/reyyhanackgz/KubePacketLens/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![Kubernetes](https://img.shields.io/badge/Kubernetes-326CE5?logo=kubernetes&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green)

**A Python CLI for diagnosing Kubernetes network connectivity problems through packet capture analysis.**

KubePacketLens analyzes packet captures collected from Kubernetes environments using Antrea PacketCapture. It groups traffic into bidirectional flows, examines TCP connection behavior, classifies ICMP errors and generates human-readable or JSON diagnostic reports.

The project includes a reproducible Kubernetes networking lab, real packet captures, Wireshark screenshots and automated tests.

## Why KubePacketLens?

A failed connection can have several causes. A network policy may silently drop packets, a destination port may be closed, or a network device may report an MTU-related problem.

Each scenario produces different packet-level evidence.

In the included Kubernetes lab, a client attempting to reach a blocked HTTP service sent seven SYN packets without receiving a response. Connecting to a closed TCP port produced a reset in approximately 1.47 ms.

KubePacketLens helps identify these patterns and suggests where to investigate next.

## Features

- Offline PCAP and PCAPNG analysis using Scapy
- Bidirectional IPv4 TCP and UDP flow grouping
- Per-flow TCP flag statistics
- TCP handshake and reset detection
- ICMP Destination Unreachable classification
- IPv6 skipped-packet reporting
- Human-readable and structured JSON output
- Input validation and error handling
- Reproducible Kubernetes networking experiments
- Automated testing with GitHub Actions

## Quick start

The sample captures are included in the repository. You can run the analyzer without a Kubernetes cluster.

### Requirements

- Python 3.12 (tested)
- Scapy 2.8.0
- pip

### Installation

```bash
git clone https://github.com/reyyhanackgz/KubePacketLens.git
cd KubePacketLens

python3 -m venv .venv
source .venv/bin/activate

python -m pip install -r requirements.txt
```

### Analyze a packet capture

```bash
python analyzer.py captures/blocked-http.pcapng
```

Expected diagnosis:

```text
=============================================
NETWORK DIAGNOSIS
=============================================
[!] Multiple unanswered TCP SYN packets
Possible cause: Network filtering or packet loss
=============================================
```

### Analyze all sample captures

```bash
for file in captures/*.pcapng; do
    echo "=== $file ==="
    python analyzer.py "$file"
done
```

### Generate a JSON report

```bash
python analyzer.py captures/closed-port.pcapng --json
```

Save the report to a file:

```bash
python analyzer.py captures/closed-port.pcapng --json > report.json
```

Extract the TCP reset count from the first flow:

```bash
python -c 'import json; print(json.load(open("report.json"))["flows"][0]["statistics"]["rst"])'
```

Expected result:

```text
1
```

## Architecture

The networking lab uses a three-node Kubernetes cluster created with kind. Antrea provides Pod networking, and its PacketCapture feature collects traffic between workloads running on different worker nodes.

```mermaid
flowchart TD
    subgraph cluster["Kubernetes Cluster · kind + Antrea"]
        C["Worker 1 · BusyBox Client"]
        S["Worker 2 · Nginx Server"]
        C <-->|TCP / UDP| S
        C -->|Source capture point| A["Antrea Agent"]
    end

    A -->|kubectl cp| P["PCAPNG Files"]

    P --> W["Wireshark Inspection"]
    P --> K["KubePacketLens · Scapy"]

    K --> F["Bidirectional Flow Grouping"]
    K --> I["ICMP Classification"]
    K --> V["IPv6 Skipped-Packet Count"]

    F --> T["TCP Connection Analysis"]

    T --> D["Network Diagnosis"]
    I --> D

    D --> R["Text / JSON Report"]
    V --> R
```

## Technology stack

| Technology | Purpose |
|---|---|
| Python | CLI and diagnostic logic |
| Scapy | Packet parsing and synthetic packet generation |
| Kubernetes | Container orchestration |
| Antrea | Pod networking and packet capture |
| Open vSwitch | Network data plane |
| Docker | Container runtime for kind nodes |
| kind | Local Kubernetes cluster |
| Wireshark | Packet-level inspection and validation |
| GitHub Actions | Continuous integration |
| unittest | Automated testing |

## Network diagnostics

### Bidirectional flow analysis

KubePacketLens groups IPv4 TCP and UDP packets using a normalized five-tuple consisting of:

- Source IP address
- Source port
- Destination IP address
- Destination port
- Transport protocol

Packets travelling in opposite directions are associated with the same flow.

For example:

```text
10.10.1.2:59388 -> 10.10.2.2:80
10.10.2.2:80    -> 10.10.1.2:59388
```

Both packets belong to a single bidirectional TCP flow.

Independent flows are analyzed separately, allowing different connection outcomes to be identified within the same capture.

### TCP connection analysis

The analyzer examines TCP flags and connection establishment patterns to identify common connectivity problems.

| Observed traffic | Diagnosis |
|---|---|
| SYN, SYN-ACK and FIN without RST | Consistent with a normal TCP connection |
| Multiple SYNs without SYN-ACK or RST | Possible filtering or packet loss |
| SYN and RST without SYN-ACK | Connection refused or active rejection |
| Completed handshake followed by RST | Connection established, then reset |
| Insufficient matching evidence | Inconclusive |

For post-handshake reset detection, the analyzer checks packet direction, sequence numbers and acknowledgment numbers during the TCP three-way handshake.

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: SYN
    S->>C: SYN-ACK
    C->>S: ACK
    Note over C,S: Connection established
    S->>C: RST
    Note over C,S: Connection reset
```

Example diagnosis:

```text
[!] TCP connection established, then reset
```

### ICMP error classification

KubePacketLens classifies IPv4 ICMP Destination Unreachable messages (Type 3) using their error codes.

| Type | Code | Meaning | Suggested investigation |
|---|---|---|---|
| 3 | 3 | Port Unreachable | Destination port and listening service |
| 3 | 4 | Fragmentation Needed | Path MTU and Don't Fragment flag |
| 3 | 13 | Communication Administratively Prohibited | Firewall rules and network policies |
| 3 | Other | Destination Unreachable | Network connectivity and routing |

Multiple ICMP error categories can be reported within a single capture.

Example diagnoses:

```text
[!] ICMP Communication Administratively Prohibited (code 13)
Check firewall rules and network policies
```

```text
[!] ICMP Fragmentation Needed (code 4)
Check path MTU and the Don't Fragment flag
```

### IPv6 visibility

IPv6 packets are counted separately and excluded from flow analysis.

When IPv6 traffic is present, the CLI displays a warning:

```text
[WARN] Skipped IPv6 packets: 5
```

The JSON report exposes this count through `skipped_ipv6`.

## Kubernetes lab results

The following experiments were performed using real Kubernetes workloads running on separate worker nodes.

### Lab environment

| Component | Configuration |
|---|---|
| Operating system | Ubuntu |
| Kubernetes | v1.37.0 |
| kind | v0.33.0 |
| Antrea | v2.8.0 |
| Cluster topology | 1 control-plane, 2 workers |
| Client | BusyBox |
| Server | Nginx |
| Capture format | PCAPNG |
| Capture mechanism | Antrea PacketCapture |

### Experimental results

| Scenario | Packets | Observed traffic | Interpretation |
|---|---:|---|---|
| [Healthy HTTP](captures/baseline-http.pcapng) | 13 | SYN, SYN-ACK, ACK, HTTP 200, FIN | Successful request |
| [Ingress denied](captures/blocked-http.pcapng) | 7 | One SYN and six retries | Consistent with a silent drop |
| [Closed TCP port](captures/closed-port.pcapng) | 2 | SYN followed by RST, ACK | Connection refused |
| [Closed UDP port](captures/icmp-unreachable.pcapng) | 1 | ICMP Type 3, Code 3 | Port unreachable |

The four sample captures contain 23 packets in total.

Wireshark was used to inspect the packet exchanges and verify the observed behavior. The UDP experiment captured only the returning ICMP error.

Additional diagnostic scenarios, including administrative filtering, fragmentation requirements and post-handshake resets, are covered by synthetic packet tests.

### Wireshark evidence

<details>
<summary><strong>1. Healthy HTTP connection — TCP port 80</strong></summary>

A successful TCP handshake followed by an HTTP GET request, HTTP 200 response and connection termination.

![Healthy TCP connection](docs/images/baseline-http.webp)

</details>

<details>
<summary><strong>2. Ingress blocked by Kubernetes NetworkPolicy</strong></summary>

The client repeatedly sends SYN packets without receiving a SYN-ACK or RST response.

![Blocked HTTP traffic](docs/images/blocked-http.webp)

</details>

<details>
<summary><strong>3. Closed TCP port — 8080</strong></summary>

The destination responds to the initial SYN with a TCP reset.

![TCP connection refused](docs/images/closed-port.webp)

</details>

<details>
<summary><strong>4. Closed UDP port — 9999</strong></summary>

The destination returns an ICMP Port Unreachable message.

![ICMP Port Unreachable](docs/images/icmp-unreachable.webp)

</details>

## JSON output

The `--json` option generates machine-readable diagnostic reports for further processing and integration with other tools.

| Field | Description |
|---|---|
| `total_packets` | Total number of packets in the capture |
| `total_flows` | Number of identified bidirectional flows |
| `skipped_ipv6` | Number of skipped IPv6 packets |
| `flows` | Individual flow statistics and diagnoses |
| `icmp` | Aggregated ICMP analysis, or null |

Each flow includes endpoint information, transport protocol, packet statistics and a diagnostic message.

Source and destination reflect the first observed packet in each flow.

## Error handling

The CLI handles common input errors, including:

- Missing files
- Empty files
- Unsupported capture formats
- Directory inputs
- Permission errors

Example:

```bash
python analyzer.py nonexistent.pcapng
```

```text
[ERROR] File not found: nonexistent.pcapng
```

Input processing errors are written to stderr and return exit code 1.

## Reproduce the Kubernetes experiments

These steps are optional. The bundled captures can be analyzed independently.

Use a dedicated Linux lab environment with Docker, kind, kubectl and the Open vSwitch kernel module.

### 1. Create the cluster

The [kind configuration](k8s/kind-config.yaml) disables the default CNI so Antrea can provide Pod networking.

```bash
sudo modprobe openvswitch

kind create cluster \
  --name antrea-lab \
  --config k8s/kind-config.yaml

kubectl config current-context
```

Confirm that the current context is `kind-antrea-lab` before continuing.

### 2. Install Antrea and enable PacketCapture

```bash
curl -fLO https://github.com/antrea-io/antrea/releases/download/v2.8.0/antrea.yml

sed -i 's/^    #  PacketCapture: false$/      PacketCapture: true/' antrea.yml

grep -n '^[[:space:]]*PacketCapture: true' antrea.yml
```

Confirm that PacketCapture is enabled in the agent configuration.

```bash
kubectl apply -f antrea.yml

kubectl rollout status \
  -n kube-system daemonset/antrea-agent \
  --timeout=5m

kubectl wait \
  --for=condition=Ready nodes --all \
  --timeout=5m
```

### 3. Deploy the workloads

```bash
kubectl create namespace network-lab

kubectl apply -f k8s/pods.yaml

kubectl wait -n network-lab \
  --for=condition=Ready pod/client pod/server \
  --timeout=3m

kubectl get pods -n network-lab -o wide
```

Retrieve the server Pod IP:

```bash
server_ip=$(kubectl get pod -n network-lab server -o jsonpath='{.status.podIP}')
```

### 4. Capture baseline HTTP traffic

```bash
kubectl apply -f k8s/packetcaptures/capture-baseline.yaml

kubectl wait \
  --for=condition=PacketCaptureStarted \
  packetcapture/baseline-http \
  --timeout=30s

kubectl exec -n network-lab client -- \
  wget -T 10 -O- "http://$server_ip"

kubectl wait \
  --for=condition=PacketCaptureComplete \
  packetcapture/baseline-http \
  --timeout=90s
```

Retrieve the capture file from the Antrea Agent:

```bash
mkdir -p local-captures

src=$(kubectl get packetcapture baseline-http -o jsonpath='{.status.filePath}')

kubectl cp -n kube-system -c antrea-agent \
  "$src" local-captures/baseline-http.pcapng
```

Analyze the capture:

```bash
python analyzer.py local-captures/baseline-http.pcapng
```

### 5. Reproduce failure scenarios

Repeat the capture workflow using the corresponding manifest, resource name, traffic generator and output filename.

| Manifest | Resource | Scenario |
|---|---|---|
| [capture-blocked.yaml](k8s/packetcaptures/capture-blocked.yaml) | `blocked-http` | Blocked HTTP traffic |
| [capture-rst.yaml](k8s/packetcaptures/capture-rst.yaml) | `closed-port` | Closed TCP port |
| [capture-icmp.yaml](k8s/packetcaptures/capture-icmp.yaml) | `icmp-unreachable` | Closed UDP port |

#### Blocked HTTP traffic

Apply the ingress policy before starting the capture.

```bash
kubectl apply -f k8s/policies/deny-ingress.yaml
```

During the capture window:

```bash
kubectl exec -n network-lab client -- \
  wget -T 10 -O- "http://$server_ip"
```

After the capture completes, remove the policy and verify connectivity.

```bash
kubectl delete -f k8s/policies/deny-ingress.yaml

kubectl exec -n network-lab client -- \
  wget -T 10 -O- "http://$server_ip"
```

#### Closed TCP port

During the `closed-port` capture:

```bash
kubectl exec -n network-lab client -- \
  wget -T 10 -O- "http://$server_ip:8080"
```

#### Closed UDP port

During the `icmp-unreachable` capture:

```bash
kubectl exec -n network-lab client -- \
  sh -c 'echo antrea-test | nc -u -w 2 "$1" 9999' sh "$server_ip"
```

Packet counts may vary between runs. Store newly generated captures in `local-captures/` to preserve the original test fixtures.

## Project structure

```text
KubePacketLens/
├── .github/
│   └── workflows/
│       └── tests.yml
├── captures/
│   ├── baseline-http.pcapng
│   ├── blocked-http.pcapng
│   ├── closed-port.pcapng
│   └── icmp-unreachable.pcapng
├── docs/
│   └── images/
├── k8s/
│   ├── packetcaptures/
│   ├── policies/
│   ├── kind-config.yaml
│   └── pods.yaml
├── tests/
│   ├── test_analyzer.py
│   ├── test_diagnostics.py
│   ├── test_errors.py
│   ├── test_flows.py
│   └── test_json.py
├── .gitignore
├── analyzer.py
├── flows.py
├── requirements.txt
├── LICENSE
└── README.md
```

## Testing

The project includes 27 automated tests covering real packet captures and synthetic traffic generated with Scapy.

```bash
python -m unittest discover -s tests -v
```

| Test module | Tests | Coverage |
|---|---:|---|
| [test_analyzer.py](tests/test_analyzer.py) | 4 | Real packet capture diagnosis |
| [test_flows.py](tests/test_flows.py) | 5 | Bidirectional and interleaved flows |
| [test_errors.py](tests/test_errors.py) | 6 | Input validation and error handling |
| [test_json.py](tests/test_json.py) | 6 | JSON reporting |
| [test_diagnostics.py](tests/test_diagnostics.py) | 6 | Advanced TCP, ICMP and IPv6 behavior |
| **Total** | **27** | |

GitHub Actions runs the test suite on Ubuntu with Python 3.12 for pushes and pull requests targeting the main branch.

See the [CI workflow](.github/workflows/tests.yml).

## Limitations

- TCP diagnoses use packet-level heuristics and may be affected by incomplete captures.
- Unanswered SYN packets can result from filtering, packet loss or routing problems.
- Post-handshake reset detection assumes SYN packets carry no application data.
- Full TCP stream reassembly and HTTP status verification are outside the current scope.
- Reuse of the same five-tuple can cause separate connections to be grouped together.
- IPv6 packets are counted but excluded from flow analysis.
- UDP flows are grouped without dedicated application-level diagnosis.
- ICMP messages are aggregated separately from transport flows.
- Capture files are loaded into memory, which may limit processing of large captures.

## Roadmap

- [x] Offline packet capture analysis
- [x] Bidirectional flow grouping
- [x] TCP connection diagnostics
- [x] ICMP error classification
- [x] JSON reporting
- [x] Automated testing and continuous integration
- [ ] Native IPv6 flow analysis
- [ ] ICMP error correlation with original flows
- [ ] TCP retransmission analysis using sequence numbers
- [ ] Streaming analysis for large capture files
- [ ] Extended UDP diagnostics
- [ ] Direct integration with the Antrea PacketCapture API

## Contributing

Contributions, bug reports and suggestions are welcome.

When contributing a new diagnostic rule, please include a test demonstrating the expected behavior. Synthetic packets or sanitized packet captures can be used for reproducibility.

Avoid submitting packet captures containing credentials, personal information or sensitive network traffic.

## References

- [Antrea](https://github.com/antrea-io/antrea)
- [Antrea Packet Capture Guide](https://antrea.io/docs/v2.8.0/docs/packetcapture-guide/)
- [Antrea on kind](https://antrea.io/docs/v2.8.0/docs/kind/)
- [Kubernetes Network Policies](https://kubernetes.io/docs/concepts/services-networking/network-policies/)
- [Scapy Documentation](https://scapy.readthedocs.io/)
- [Wireshark](https://www.wireshark.org/)
- [RFC 792 — Internet Control Message Protocol](https://www.rfc-editor.org/rfc/rfc792)
- [RFC 9293 — Transmission Control Protocol](https://www.rfc-editor.org/rfc/rfc9293)

## License

Released under the [MIT License](LICENSE).

Copyright (c) 2027 Reyhan Açıkgöz
