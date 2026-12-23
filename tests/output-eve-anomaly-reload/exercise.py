import fcntl
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import termios
import time


def ip(protocol, payload, reverse=False):
    addresses = (b"\xc0\x00\x02\x01", b"\xc0\x00\x02\x02")
    if reverse:
        addresses = addresses[::-1]
    ethernet = bytes.fromhex("0200000000020200000000010800")
    return ethernet + struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 0, 0, 64, protocol, 0, *addresses
    ) + payload


class Traffic:
    def __init__(self, stream):
        self.stream = stream
        self.number = 0
        self.seq = [1000, 2000]
        self.stream.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        self.stream.flush()

    def header_consumed(self):
        # Wait until libpcap reads the header before sending packet bytes.
        # Suricata changes the stdio buffer after opening the pcap stream.
        unread = fcntl.ioctl(self.stream, termios.FIONREAD, bytes(4))
        return struct.unpack("i", unread)[0] == 0

    def packet(self, data):
        self.number += 1
        self.stream.write(
            struct.pack("<IIII", 1700000000, self.number, len(data), len(data)) + data
        )
        self.stream.flush()

    def tcp(self, sender, flags, payload=b""):
        ports = (12345, 80) if sender == 0 else (80, 12345)
        ack = self.seq[1 - sender] if flags & 0x10 else 0
        data = struct.pack(
            "!HHIIBBHHH", *ports, self.seq[sender], ack, 0x50, flags, 8192, 0, 0
        ) + payload
        self.packet(ip(6, data, reverse=sender == 1))
        self.seq[sender] += len(payload) + bool(flags & 0x02)

    def decode_anomaly(self):
        self.packet(ip(1, b"\xff\x00\x00\x00\x00\x00\x00\x00"))

    def marker(self):
        self.packet(ip(17, struct.pack("!HHHH", 12346 + self.number, 9999, 8, 0)))

    def request(self, path, bad=False):
        headers = b"Host: test\r\n" if not bad else b"Host: test\r\nMissingColon\r\n"
        self.tcp(0, 0x18, b"GET /" + path + b" HTTP/1.1\r\n" + headers + b"\r\n")
        self.tcp(1, 0x10)

    def response(self):
        self.tcp(1, 0x18, b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
        self.tcp(0, 0x10)


def run(binary, output, socket_path):
    config = output / "suricata.yaml"
    source = output / "eve.yaml"
    console = output / "engine.log"
    rules = output / "test.rules"
    etc = binary.parents[1] / "etc"
    rules.write_text(
        'alert udp any any -> any 9999 (msg:"barrier"; sid:1; rev:1;)\n'
        'alert http any any -> any any (msg:"HTTP anomaly rule"; flow:established,to_server; '
        'app-layer-event:http.request_field_missing_colon; sid:2; rev:1;)\n'
    )
    config.write_text(
        f"%YAML 1.1\n---\ninclude: eve.yaml\n"
        f"default-log-dir: {output}\ndefault-rule-path: {output}\nrule-files: [test.rules]\n"
        f"unix-command:\n  enabled: yes\n  filename: {socket_path}\n"
        f"classification-file: {etc / 'classification.config'}\n"
        f"reference-config-file: {etc / 'reference.config'}\n"
        f"threshold-file: {etc.parent / 'threshold.config'}\n"
        "stats:\n  enabled: no\n"
        "stream:\n  inline: yes\n  reassembly:\n    randomize-chunk-size: no\n"
        "    toserver-chunk-size: 1\n    toclient-chunk-size: 1\n"
        "app-layer:\n  protocols:\n    http:\n      enabled: yes\n"
    )

    def save(value):
        temporary = source.with_suffix(".new")
        temporary.write_text(f"""%YAML 1.1
---
outputs:
  - fast:
      enabled: yes
      filename: markers.log
  - eve-log:
      enabled: yes
      filename: http.json
      types: [http]
  - eve-log:
      enabled: yes
      filetype: regular
      buffer-size: 0
      filename: anomalies.json
      types:
        - anomaly:
            enabled: {value}
            types:
              decode: yes
              stream: yes
              applayer: yes
""")
        temporary.replace(source)

    client = binary.parents[1] / "rust/target/release/suricatasc"

    def command(text, expected="OK"):
        result = subprocess.run(
            [client, "-c", text, socket_path], capture_output=True, text=True, timeout=10
        )
        if not result.stdout:
            raise RuntimeError(f"{text}: {result.stderr}")
        reply = json.loads(result.stdout)
        assert reply["return"] == expected, reply
        return reply["message"]

    def wait(predicate, label):
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"engine exited while waiting for {label}")
            if predicate():
                return
            time.sleep(0.02)
        raise RuntimeError(f"timed out waiting for {label}")

    def events():
        path = output / "anomalies.json"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    def count(event):
        return sum(record["anomaly"]["event"] == event for record in events())

    def stage():
        nonlocal barriers
        barriers += 1
        traffic.marker()
        markers = output / "markers.log"
        wait(lambda: markers.exists() and markers.read_text().count("[1:1:1]") == barriers,
             f"stage {barriers}")

    def reload(enabled):
        reply = command("config-reload eve-anomaly")
        assert reply == {"group": "eve-anomaly", "enabled": enabled}, reply

    save("no")
    barriers = 0
    with console.open("wb") as stream:
        process = subprocess.Popen(
            [binary, "-c", config.name, "-l", output, "-r", "/dev/stdin", "--runmode", "single", "-k", "none"],
            cwd=output, stdin=subprocess.PIPE, stdout=stream, stderr=subprocess.STDOUT,
        )
        try:
            traffic = Traffic(process.stdin)
            wait(socket_path.exists, "control socket")
            wait(traffic.header_consumed, "PCAP header")
            traffic.decode_anomaly()
            stage()
            assert not events(), events()
            save("yes")
            reload(True)

            traffic.tcp(0, 0x02)
            traffic.tcp(1, 0x12)
            traffic.tcp(0, 0x10)
            traffic.request(b"initial", bad=True)
            traffic.response()
            traffic.decode_anomaly()
            stage()
            assert count("decoder.icmpv4.unknown_type") == 1, events()
            assert count("REQUEST_FIELD_MISSING_COLON") == 1, events()

            save("invalid")
            command("config-reload eve-anomaly", "NOK")
            source.write_text("%YAML 1.1\n---\noutputs: [\n")
            command("config-reload eve-anomaly", "NOK")
            traffic.decode_anomaly()
            stage()
            assert count("decoder.icmpv4.unknown_type") == 2, events()

            save("no")
            reload(False)
            traffic.request(b"paused", bad=True)
            traffic.decode_anomaly()
            stage()
            assert count("decoder.icmpv4.unknown_type") == 2, events()
            assert count("REQUEST_FIELD_MISSING_COLON") == 1, events()

            save("yes")
            reload(True)
            traffic.response()
            traffic.request(b"resumed", bad=True)
            traffic.response()
            traffic.decode_anomaly()
            stage()
            assert (output / "markers.log").read_text().count("[1:2:1]") == 3
            http_anomalies = [record for record in events()
                              if record["anomaly"]["event"] == "REQUEST_FIELD_MISSING_COLON"]
            assert [record["tx_id"] for record in http_anomalies] == [0, 2], events()
            assert http_anomalies[0]["flow_id"] == http_anomalies[1]["flow_id"], events()
            assert count("decoder.icmpv4.unknown_type") == 3, events()
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if sys.exc_info()[0] or process.returncode:
                print(console.read_text(), file=sys.stderr)
        assert process.returncode == 0


with tempfile.TemporaryDirectory(prefix="sv-anomaly-") as directory:
    run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(directory) / "socket")
