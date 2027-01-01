# KubePacketLens

[![KubePacketLens CI](https://github.com/reyyhanackgz/KubePacketLens/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/reyyhanackgz/KubePacketLens/actions/workflows/tests.yml)

KubePacketLens is a Python CLI for diagnosing connectivity problems from Kubernetes packet captures. It groups IPv4 TCP and UDP packets into bidirectional flows, counts TCP flags, and reports ICMP unreachable messages separately.

**What does a failed connection look like?** In this lab, a client trying to reach a blocked HTTP service sent seven SYN packets without a reply. The same client connecting to a closed TCP port received a reset in about 1.47 ms. The captures below let you reproduce both results offline.

## Quick start

Use Python 3.12 from the repository root. The sample captures are included, so you can run the analyzer without a Kubernetes cluster.

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
python analyzer.py captures/blocked-http.pcapng
```

Expected diagnosis:

```text
[!] Multiple unanswered TCP SYN packets
Possible cause: Network filtering or packet loss
```

For structured output, use `--json`. The following command prints the reset count for the first flow, which should be `1`.

```bash
python analyzer.py captures/closed-port.pcapng --json > report.json
python -c 'import json; print(json.load(open("report.json"))["flows"][0]["statistics"]["rst"])'
```

The JSON report includes `total_packets`, `total_flows`, `flows`, and `icmp`. Source and destination reflect the first observed packet in each flow. The CLI writes input errors to stderr and returns exit code 1.

## How the lab works

The lab ran on Ubuntu with Docker, kind v0.33.0, Kubernetes v1.37.0 and Antrea v2.8.0. One control-plane node and two workers formed the cluster. The client and server ran on different workers.

```mermaid
flowchart TD
    subgraph cluster["kind cluster with Antrea CNI"]
        C["Worker 1 · BusyBox client"] <-->|TCP and UDP tests| S["Worker 2 · Nginx server"]
        C -->|Source capture point| A["Antrea Agent"]
    end
    A -->|kubectl cp| P["PCAPNG files"]
    P --> W["Wireshark inspection"]
    P --> K["KubePacketLens · Scapy"]
    K --> F["Bidirectional IPv4 flows"]
    K --> I["ICMP summary"]
    F --> R["Text or JSON report"]
    I --> R
```

## Results from the lab

| Capture | Packets | Observed traffic | Interpretation |
|---|---:|---|---|
| [Baseline](captures/baseline-http.pcapng) | 13 | SYN, SYN-ACK, ACK, HTTP 200, FIN | Successful request |
| [Ingress denied](captures/blocked-http.pcapng) | 7 | One SYN and six retries, no TCP response | Consistent with a silent drop |
| [Closed TCP port](captures/closed-port.pcapng) | 2 | SYN followed by RST, ACK | Connection refused |
| [Closed UDP port](captures/icmp-unreachable.pcapng) | 1 | ICMP type 3, code 3 | Port unreachable |

The UDP experiment captured only the returning ICMP error. Wireshark confirmed the HTTP response and the SYN retransmissions. The CLI uses TCP flag counts and ICMP type and code to make its diagnoses.

<details>
<summary>Healthy HTTP request on TCP port 80</summary>

![Wireshark showing the handshake, HTTP GET, HTTP 200 and connection close](docs/images/baseline-http.webp)

</details>

<details>
<summary>Ingress denied by a Kubernetes NetworkPolicy</summary>

![Wireshark showing unanswered SYN packets from the client](docs/images/blocked-http.webp)

</details>

<details>
<summary>Closed TCP port 8080</summary>

![Wireshark showing a SYN followed by RST and ACK](docs/images/closed-port.webp)

</details>

<details>
<summary>Closed UDP port 9999</summary>

![Wireshark showing an ICMP destination unreachable response](docs/images/icmp-unreachable.webp)

</details>

## Reproduce the captures

These steps are optional. Use a dedicated Linux lab with Docker, kind, kubectl and the Open vSwitch kernel module. The commands create a cluster named `antrea-lab`. The [kind configuration](k8s/kind-config.yaml) disables the default CNI so Antrea can provide Pod networking.

```bash
sudo modprobe openvswitch
kind create cluster --name antrea-lab --config k8s/kind-config.yaml
kubectl config current-context
```

Check that the context is `kind-antrea-lab` before continuing. Download the release manifest and enable PacketCapture in the agent configuration.

```bash
curl -fLO https://github.com/antrea-io/antrea/releases/download/v2.8.0/antrea.yml
sed -i 's/^    #  PacketCapture: false$/      PacketCapture: true/' antrea.yml
grep -n '^[[:space:]]*PacketCapture: true' antrea.yml
```

Confirm the previous command prints the enabled setting. Then deploy Antrea and the two test Pods.

```bash
kubectl apply -f antrea.yml
kubectl rollout status -n kube-system daemonset/antrea-agent --timeout=5m
kubectl wait --for=condition=Ready nodes --all --timeout=5m
kubectl create namespace network-lab
kubectl apply -f k8s/pods.yaml
kubectl wait -n network-lab --for=condition=Ready pod/client pod/server --timeout=3m
server_ip=$(kubectl get pod -n network-lab server -o jsonpath='{.status.podIP}')
```

### Capture a baseline

Run the request as soon as the capture starts. The capture ends when it reaches its packet limit or the 60-second timeout.

```bash
kubectl apply -f k8s/packetcaptures/capture-baseline.yaml
kubectl wait --for=condition=PacketCaptureStarted packetcapture/baseline-http --timeout=30s
kubectl exec -n network-lab client -- wget -T 10 -O- "http://$server_ip"
kubectl wait --for=condition=PacketCaptureComplete packetcapture/baseline-http --timeout=90s
mkdir -p local-captures
src=$(kubectl get packetcapture baseline-http -o jsonpath='{.status.filePath}')
kubectl cp -n kube-system -c antrea-agent "$src" local-captures/baseline-http.pcapng
python analyzer.py local-captures/baseline-http.pcapng
```

### Compare failure scenarios

Repeat the baseline sequence with the manifest, resource name, request and output filename for each scenario. Keep the server IP variable in the same shell. The manifest paths below are relative to `k8s/packetcaptures/`.

| Manifest | Resource | Request from the client Pod |
|---|---|---|
| `capture-blocked.yaml` | `blocked-http` | HTTP request on port 80 with the deny policy applied |
| `capture-rst.yaml` | `closed-port` | HTTP request on port 8080 after removing the policy |
| `capture-icmp.yaml` | `icmp-unreachable` | UDP message to port 9999 |

Apply the ingress policy before starting the blocked capture. Remove it after that capture completes and verify that HTTP on port 80 works again.

```bash
kubectl apply -f k8s/policies/deny-ingress.yaml
# Run the blocked capture and request here.
kubectl delete -f k8s/policies/deny-ingress.yaml
kubectl exec -n network-lab client -- wget -T 10 -O- "http://$server_ip"
```

Use these commands during their respective capture windows:

```bash
kubectl exec -n network-lab client -- wget -T 10 -O- "http://$server_ip:8080"
kubectl exec -n network-lab client -- sh -c 'echo antrea-test | nc -u -w 2 "$1" 9999' sh "$server_ip"
```

Packet counts can vary between runs. Save new captures in `local-captures/` to preserve the original test fixtures.

## Tests

```bash
python -m unittest discover -s tests -v
```

The 21 tests cover the sample captures, bidirectional grouping, interleaved traffic, input errors and JSON output. [GitHub Actions](.github/workflows/tests.yml) runs the suite on Ubuntu with Python 3.12.

## Interpretation limits

- Unanswered SYNs can reflect filtering, packet loss or a routing problem. The controlled policy change and recovery test provide the evidence for this lab.
- The analyzer groups packets by protocol and two normalized IP/port pairs. Reusing the same five-tuple can merge separate connections.
- The TCP rules are heuristics. They do not reconstruct sequence numbers or verify HTTP status codes.
- Flow grouping covers IPv4 TCP and UDP. UDP has no dedicated diagnosis yet. ICMP messages are aggregated separately.

## References

- [Antrea Packet Capture guide](https://antrea.io/docs/v2.8.0/docs/packetcapture-guide/)
- [Antrea on kind](https://antrea.io/docs/v2.8.0/docs/kind/)
