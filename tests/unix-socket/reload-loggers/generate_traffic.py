# SPDX-License-Identifier: GPL-2.0-only

"""Build the checked-in protocol conversations for reload-loggers tests.

Run with ``python3 generate_traffic.py`` to regenerate all PCAP
fixtures. This script needs Scapy; the Verify test itself uses the
checked-in PCAPs and does not need Scapy installed at runtime.
"""

from pathlib import Path
import sys

from scapy.all import ARP, DNS, DNSQR, Ether, IP, Raw, TCP, UDP, rdpcap, wrpcap


def tcp_session(client_port, server_port, exchanges, timestamp):
    client = "192.0.2.10"
    server = "198.51.100.20"
    client_seq = 10000 + client_port
    server_seq = 20000 + server_port
    packets = []

    def add(src, dst, sport, dport, seq, ack, flags, payload=b""):
        nonlocal timestamp
        packet = Ether() / IP(src=src, dst=dst) / TCP(
            sport=sport, dport=dport, seq=seq, ack=ack, flags=flags
        )
        if payload:
            packet /= Raw(payload)
        packet.time = timestamp
        timestamp += 0.001
        packets.append(packet)

    add(client, server, client_port, server_port, client_seq, 0, "S")
    add(server, client, server_port, client_port, server_seq, client_seq + 1, "SA")
    client_seq += 1
    server_seq += 1
    add(client, server, client_port, server_port, client_seq, server_seq, "A")

    for request, response in exchanges:
        add(client, server, client_port, server_port, client_seq, server_seq, "PA", request)
        client_seq += len(request)
        add(server, client, server_port, client_port, server_seq, client_seq, "A")
        add(server, client, server_port, client_port, server_seq, client_seq, "PA", response)
        server_seq += len(response)
        add(client, server, client_port, server_port, client_seq, server_seq, "A")

    add(client, server, client_port, server_port, client_seq, server_seq, "FA")
    client_seq += 1
    add(server, client, server_port, client_port, server_seq, client_seq, "A")
    add(server, client, server_port, client_port, server_seq, client_seq, "FA")
    server_seq += 1
    return packets, timestamp


def make_capture(path, generation):
    """Write one complete FTP, HTTP, RDP and SSH TCP session to a PCAP."""
    packets = []
    timestamp = 1_700_000_000 + generation * 2
    offset = generation * 10
    sessions = [
        (21000 + offset, 21, [
            (b"USER test\r\n", b"331 Password required\r\n"),
            (b"PASS test\r\n", b"230 Login successful\r\n"),
            (b"QUIT\r\n", b"221 Goodbye\r\n"),
        ]),
        (22000 + offset, 80, [(
            b"GET /reload HTTP/1.1\r\nHost: example.test\r\nConnection: close\r\n\r\n",
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )]),
    ]
    for source_port, destination_port, exchanges in sessions:
        session, timestamp = tcp_session(
            source_port, destination_port, exchanges, timestamp
        )
        packets.extend(session)

    fixture_root = Path(__file__).parents[2]
    timestamp += 0.1
    for service, source_path, original_client_port in (
            (3389, fixture_root / "rdp-protocol" / "RDP-003.pcap", 13178),
            (22, fixture_root / "ssh-hassh" / "input.pcap", 54634)):
        source_packets = rdpcap(str(source_path))
        packet_index = 0
        client_port = (23000 if service == 3389 else 24000) + offset
        client_next = 0
        server_next = 0
        for packet in source_packets:
            if not packet.haslayer(TCP) or not packet.haslayer(IP):
                continue
            tcp = packet[TCP]
            if {tcp.sport, tcp.dport} != {original_client_port, service}:
                continue
            if tcp.sport == original_client_port:
                tcp.sport = client_port
            elif tcp.dport == original_client_port:
                tcp.dport = client_port
            packet[IP].src = "192.0.2.10" if tcp.sport != service else "198.51.100.20"
            packet[IP].dst = "192.0.2.10" if tcp.dport != service else "198.51.100.20"
            packet[IP].chksum = None
            tcp.chksum = None
            packet.time = timestamp + packet_index * 0.001
            packet_index += 1
            sequence_end = tcp.seq + len(bytes(tcp.payload)) + int("S" in tcp.flags) + int("F" in tcp.flags)
            if tcp.sport == client_port:
                client_next = max(client_next, sequence_end)
            else:
                server_next = max(server_next, sequence_end)
            packets.append(packet)
        close_packets = [
            Ether() / IP(src="192.0.2.10", dst="198.51.100.20") / TCP(
                sport=client_port, dport=service, seq=client_next, ack=server_next, flags="FA"
            ),
            Ether() / IP(src="198.51.100.20", dst="192.0.2.10") / TCP(
                sport=service, dport=client_port, seq=server_next,
                ack=client_next + 1, flags="A"
            ),
            Ether() / IP(src="198.51.100.20", dst="192.0.2.10") / TCP(
                sport=service, dport=client_port, seq=server_next,
                ack=client_next + 1, flags="FA"
            ),
        ]
        for close_packet in close_packets:
            close_packet.time = timestamp + packet_index * 0.001
            packet_index += 1
            packets.append(close_packet)
        timestamp += packet_index * 0.001 + 0.1
    clock_packet = Ether() / ARP(op=1, psrc="192.0.2.10", pdst="198.51.100.20")
    clock_packet.time = 1_700_000_001.9 + generation * 2
    packets.append(clock_packet)
    packets.sort(key=lambda packet: float(packet.time))
    wrpcap(str(path), packets)


def write_timed_frames(path, generation, packets):
    frames = []
    for index, packet in enumerate(packets):
        frame = Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02") / packet
        frame.time = 1_700_000_000 + generation + index * 0.01
        frames.append(frame)
    wrpcap(str(path), frames)


def make_flow_capture(path, generation):
    """Reuse a closed TCP tuple to emit one flow before the next reload."""
    packets = []
    port = 10000 + generation
    for seq in (100, 200):
        packets.extend([
            IP(src="192.0.2.1", dst="198.51.100.1") /
            TCP(sport=port, dport=80, flags="S", seq=seq),
            IP(src="198.51.100.1", dst="192.0.2.1") /
            TCP(sport=80, dport=port, flags="RA", ack=seq + 1),
        ])
    write_timed_frames(path, generation, packets)


def make_event_capture(path, generation):
    """Continue the preceding DNS transaction and dropped flow across toggles."""
    client = "192.0.2.1"
    server = "198.51.100.1"
    request = IP(src=client, dst=server)
    reply = IP(src=server, dst=client)
    query = DNSQR(qname="example.test")
    port = 12000 + generation
    packets = []
    if generation:
        packets.extend([
            request / UDP(sport=port - 1, dport=11999) / b"later",
            reply / UDP(sport=11999, dport=port - 1) / b"reverse",
            reply / UDP(sport=53, dport=port - 1) /
            DNS(id=generation, qr=1, opcode=9, qd=query),
        ])
    packets.extend([
        request / UDP(sport=port, dport=11999) / b"block",
        request / UDP(sport=port, dport=53) / DNS(id=generation + 1, opcode=9, qd=query),
        request / UDP(sport=port, dport=9000, len=7),
        request / TCP(sport=port, dport=80, flags="SF"),
    ])
    write_timed_frames(path, generation, packets)


def main():
    directory = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent
    for generation in range(3):
        make_event_capture(directory / f"events-{generation}.pcap", generation)
        make_flow_capture(directory / f"flow-{generation}.pcap", generation)
    for generation in range(5):
        make_capture(directory / f"traffic-{generation}.pcap", generation)


if __name__ == "__main__":
    main()
