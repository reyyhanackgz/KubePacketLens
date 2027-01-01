from scapy.all import IP, TCP, UDP


def get_flow_key(packet):
    if IP not in packet:
        return None

    ip = packet[IP]

    if isinstance(ip.payload, TCP):
        transport = ip.payload
        protocol = "TCP"

    elif isinstance(ip.payload, UDP):
        transport = ip.payload
        protocol = "UDP"

    else:
        return None

    source = (ip.src, transport.sport)
    destination = (ip.dst, transport.dport)

    endpoint_a, endpoint_b = sorted(
        [source, destination]
    )

    return (
        endpoint_a[0],
        endpoint_a[1],
        endpoint_b[0],
        endpoint_b[1],
        protocol,
    )
def group_flows(packets):
    flows = {}

    for packet in packets:
        key = get_flow_key(packet)

        if key is None:
            continue

        if key not in flows:
            flows[key] = []

        flows[key].append(packet)

    return flows
