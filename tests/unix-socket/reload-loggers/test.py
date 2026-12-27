# SPDX-License-Identifier: GPL-2.0-only

import contextlib
import copy
import errno
import json
import os
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import tempfile
import time

import yaml


SOURCE = Path(os.environ["SRCDIR"])
OUTPUT = Path(os.environ["OUTPUT_DIR"])
RULES = Path(__file__).with_name("test.rules")
ENGINE = SOURCE / "src/suricata"
CLIENT = Path(os.environ["SURICATASC"])
LONG_ID = "a" + "0" * 31


def eve(**settings):
    return {"eve-log": settings}


def write_config(path, outputs, strict=True):
    config = {
        "engine": {"init-failure-fatal": strict},
        "outputs": [copy.deepcopy(output) for output in outputs],
        "pcap-file": {"delay": 1, "poll-interval": 1, "delete-when-done": True},
    }
    path.write_text("%YAML 1.1\n---\n" + yaml.safe_dump(config))


def engine_args(directory):
    return [
        ENGINE, "-c", directory / "suricata.yaml", "-S", RULES, "-l", directory,
        "--set", f"classification-file={SOURCE / 'etc/classification.config'}",
        "--set", f"reference-config-file={SOURCE / 'etc/reference.config'}",
    ]


def check_startup(directory, entries, strict):
    write_config(directory / "suricata.yaml", entries, strict)
    result = subprocess.run(
        [*engine_args(directory), "-T", "--set",
         f"engine.init-failure-fatal={str(strict).lower()}"],
        capture_output=True, text=True, timeout=20
    )
    logs = result.stdout + result.stderr
    (directory / f"strict-{strict}.log").write_text(logs)
    return result.returncode, logs


def exclusive_owners():
    for kind in ("anomaly", "drop"):
        ordinary = eve(enabled=True, filename="ordinary.json", types=[kind])
        dormant = eve(id="audit", enabled=False, reload=True, types=[kind])
        other = eve(id="other", enabled=False, reload=True, types=[kind])
        for index, entries in enumerate(([ordinary, dormant], [dormant, ordinary],
                                         [dormant, other])):
            directory = OUTPUT / f"owners-{kind}-{index}"
            directory.mkdir()
            for strict in (True, False):
                status, logs = check_startup(directory, entries, strict)
                assert status == 1 and f"only one '{kind}' logger" in logs, logs

    directory = OUTPUT / "owners-valid"
    directory.mkdir()
    entries = [
        eve(enabled=True, filename="ordinary.json",
            types=["alert", {"anomaly": {"enabled": False}}, {"drop": {"enabled": False}}]),
        eve(id="audit", enabled=False, reload=True, types=["anomaly", "drop"]),
    ]
    status, logs = check_startup(directory, entries, True)
    assert status == 0, logs


def startup_checks():
    ordinary = eve(enabled=True, filename="ordinary.json", types=["alert", "drop"])
    dormant = dict(id="audit", reload=True, enabled=False, filename="never/audit.json",
                   types=["alert"])
    invalid_outputs = [
        ([{"fast": {"enabled": "invalid"}}], "boolean value"),
        ([{"fast": {"enabled": False, "append": []}}], "boolean value"),
        ([eve(**(dormant | {"id": None}))], "requires an id"),
        ([eve(**(dormant | {"id": "audit\0tail"}))], "id"),
        ([eve(**(dormant | {"filename": ""}))], "filename"),
        ([eve(**(dormant | {"filename": "never/audit.json\0bad"}))], "filename"),
        ([eve(**(dormant | {"reload": "no\0bad"}))], "boolean value"),
        ([eve(**(dormant | {"enabled": "yes\0bad"}))], "boolean value"),
        ([eve(**(dormant | {"filetype": "regular\0bad"}))], "regular file"),
        ([eve(**(dormant | {"types": ["alert\0bad"]}))], "event type name"),
        ([eve(**(dormant | {"filename": ["audit.json"]}))], "filename"),
        ([eve(**(dormant | {"enabled": True})),
          eve(**(dormant | {"enabled": True}))], "duplicate output id audit"),
        ([eve(**dormant), eve(id="audit", enabled=True, filename="never/conflict.json",
                              types=["alert"])], "duplicate output id audit"),
        ([eve(**(dormant | {"filetype": "redis"}))], "regular file"),
        ([eve(**(dormant | {"type": "unix_stream"}))], "regular file"),
        ([eve(**(dormant | {"threaded": True}))], "regular file"),
        ([eve(**(dormant | {"append": "invalid"}))], "boolean value"),
        ([eve(**(dormant | {"sensor-id": 12}))], "sensor-id"),
        ([eve(**(dormant | {"ethernet": True}))], "ethernet"),
        ([eve(**(dormant | {"enabled": "\0"}))], "boolean value"),
        ([eve(**(dormant | {"types": ["alert", "files"]}))], "event type files"),
        ([eve(**(dormant | {"types": []}))], "enabled event type"),
    ]
    for index, (outputs, reason) in enumerate(invalid_outputs):
        directory = OUTPUT / f"startup-{index}"
        directory.mkdir()
        for strict in (True, False):
            entries = outputs + [ordinary] if strict else [ordinary] + outputs
            status, logs = check_startup(directory, entries, strict)
            assert reason in logs, logs
            assert status == int(strict), logs
            assert not (directory / "never").exists()
            if not strict:
                assert (directory / "ordinary.json").exists(), logs

    directory = OUTPUT / "startup-valid"
    directory.mkdir()
    write_config(
        directory / "suricata.yaml",
        [{"fast": {"enabled": False, "filename": "never/fast.log"}},
         eve(**dormant), eve(**(dormant | {"id": "a", "filetype": "file"})),
         # Explicit filetype takes precedence over the legacy type alias.
         eve(**(dormant | {"id": LONG_ID, "filetype": "regular", "type": "unix_stream"})),
         eve(**(dormant | {"id": "legacy", "type": "file"})), ordinary],
    )
    subprocess.run([*engine_args(directory), "-T"], check=True, timeout=20)
    assert not (directory / "never").exists()


def wait_for(predicate, description):
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.05)
    raise AssertionError(f"Timed out waiting for {description}")


class Engine:
    def __init__(self, directory, socket_path):
        self.directory = directory
        self.socket = socket_path
        self.yaml = directory / "suricata.yaml"
        self.capture = directory / "pcaps"
        self.capture.mkdir()
        self.log = directory / "engine.log"

    @contextlib.contextmanager
    def connection(self):
        with socket.socket(socket.AF_UNIX) as conn:
            conn.settimeout(3)
            conn.connect(str(self.socket))
            with conn.makefile("rb") as reader:
                conn.sendall(b'{"version":"0.2"}\n')
                assert json.loads(reader.readline())["return"] == "OK"
                yield conn, reader

    def request(self, command, status="OK", reason=None, **fields):
        with self.connection() as (conn, reader):
            conn.sendall(json.dumps({"command": command, **fields}).encode() + b"\n")
            line = reader.readline()
        if status is None:
            assert line == b"", line
            return
        reply = json.loads(line)
        assert reply["return"] == status, reply
        if reason is not None:
            assert reason in reply["message"], reply

    def reload(self, id, status="OK", reason=None):
        self.request("reload-loggers", status=status, reason=reason, arguments={"id": id})

    @contextlib.contextmanager
    def run(self, *args):
        with self.log.open("w") as log:
            process = subprocess.Popen(
                [*engine_args(self.directory), "-r", self.capture, "--runmode=single",
                 "--pcap-file-continuous", "--set", "unix-command.enabled=yes",
                 "--set", f"unix-command.filename={self.socket}", *args],
                stdout=log, stderr=subprocess.STDOUT,
            )
            try:
                def started():
                    assert process.poll() is None, self.log.read_text()
                    return "Engine started." in self.log.read_text()

                wait_for(started, "the running engine")
                yield process
                if process.poll() is None:
                    self.request("shutdown")
                assert process.wait(timeout=15) == 0, self.log.read_text()
                # 8.0.5 unlinks the socket at startup. Check that the old
                # listener has stopped before reusing the test path.
                with socket.socket(socket.AF_UNIX) as probe:
                    assert probe.connect_ex(str(self.socket)) in (errno.ENOENT, errno.ECONNREFUSED)
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()

    def send(self, port, expected_path=None):
        # One synthetic UDP packet. IPv4 uses a header checksum and allows a
        # zero UDP checksum. Age the completed PCAP before queueing it.
        udp = struct.pack("!HHHH", 10000, port, 9, 0) + b"x"
        ip = struct.pack(
            "!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), port, 0, 64, 17, 0,
            socket.inet_aton("192.0.2.1"), socket.inet_aton("198.51.100.1"),
        )
        checksum = sum(struct.unpack("!10H", ip))
        checksum = (checksum & 0xffff) + (checksum >> 16)
        checksum = (checksum & 0xffff) + (checksum >> 16)
        ip = ip[:10] + struct.pack("!H", checksum ^ 0xffff) + ip[12:]
        frame = bytes.fromhex("0200000000020200000000010800") + ip + udp
        pcap = struct.pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1)
        pcap += struct.pack("<IIII", int(time.time()), port, len(frame), len(frame)) + frame
        staging = self.directory / f"{port}.pcap"
        staging.write_bytes(pcap)
        self.queue_capture(staging)
        if expected_path is None:
            expected_path = self.directory / "always.json"
        wait_for(lambda: port in ports(expected_path), f"UDP alert {port} in {expected_path}")

    def queue_fixture(self, prefix, generation):
        path = self.directory / f"{prefix}-{generation}.pcap"
        shutil.copyfile(Path(__file__).with_name(path.name), path)
        self.queue_capture(path)

    def queue_capture(self, staging):
        # Preserve increasing mtime between captures while bypassing the
        # engine's delay for files that may still be in the process of writing.
        old = time.time() - 3
        os.utime(staging, (old, old))
        queued = staging.rename(self.capture / staging.name)
        wait_for(lambda: not queued.exists(), f"completed PCAP {staging.name}")

    def client(self, command):
        return subprocess.run(
            [CLIENT, str(self.socket), "-c", command],
            capture_output=True, text=True, timeout=5,
        )


def records(path):
    if not path.exists():
        return []
    lines = path.read_bytes().split(b"\n")
    return [json.loads(line) for line in lines[:-1]]


def ports(path):
    return [record["dest_port"] for record in records(path)]


def check_arguments(engine):
    for fields in ({}, {"arguments": []}):
        engine.request("reload-loggers", status=None, **fields)
    for args in ({}, {"id": 1}, {"id": "audit", "extra": False}):
        engine.request("reload-loggers", "NOK", "exactly one", arguments=args)
    invalid = ["", "a" * 33, "Audit", "1a", "a-", "a b", "a ", "aé"]
    for id in invalid:
        engine.reload(id, "NOK", "id must match")
    for args in ["reload-loggers", "reload-loggers audit extra"] + [
        f"reload-loggers {id}" for id in invalid
    ]:
        result = engine.client(args)
        assert result.returncode != 0 and "one id matching" in result.stderr, result
    engine.reload("missing", "NOK", "missing")
    engine.reload("always", "NOK", "always")


def rotate_into_directory(engine, audit, probe_port):
    audit.mkdir()
    error = f'Error opening file: "{audit}"'
    attempts = engine.log.read_text().count(error)
    engine.request("reopen-log-files")
    # Suricata 8.0.5 handles the rotation flag on the next write.
    engine.send(probe_port)
    wait_for(lambda: engine.log.read_text().count(error) > attempts, "rotation open failure")


def transitions(engine, *, reverse, append):
    id = LONG_ID if reverse else "a"
    active = eve(id="always", enabled=True, filename="always.json",
                 types=[{"alert": {"metadata": False}}])
    configured_filename = "subdir/audit.json" if reverse else "yaml-only.json"
    dormant = dict(id=id, reload=True, enabled=False, append=append, filename=configured_filename,
                   types=["alert"], **{"buffer-size": "64kb"})
    audit = engine.directory / "subdir/audit.json"
    original = engine.directory / "old.json"
    include = engine.directory / "extra.yaml"
    include.write_text("%YAML 1.1\n---\nextra-test-setting: true\n")

    def rewrite(target, reverse_order=reverse):
        entries = [active, eve(**target)]
        write_config(engine.yaml, entries[::-1] if reverse_order else entries)

    rewrite(dormant)
    overrides = [] if reverse else ["--set", "outputs.1.eve-log.filename=subdir/audit.json"]
    with engine.run("--include", include, *overrides):
        if not reverse:
            check_arguments(engine)
        engine.reload(id)
        engine.request("reopen-log-files")
        engine.send(10001)
        assert not audit.parent.exists()
        include.unlink()

        changed = dormant | {"enabled": True, "filename": "wrong.json", "append": False,
                             "types": ["drop"]}
        rewrite(changed, not reverse)
        audit.parent.mkdir()
        audit.mkdir()
        engine.reload(id, "NOK", "cannot open")
        audit.rmdir()
        os.mkfifo(audit)
        engine.reload(id, "NOK", "cannot open")
        with os.fdopen(os.open(audit, os.O_RDONLY | os.O_NONBLOCK), "rb"):
            engine.reload(id, "NOK", "cannot open")
        audit.unlink()
        seed = {"dest_port": 9000}
        audit.write_text(json.dumps(seed) + "\n")

        if reverse:
            engine.reload(id)
        else:
            result = engine.client(f"reload-loggers {id}")
            assert result.returncode == 0 and json.loads(result.stdout)["return"] == "OK", result
        engine.reload(id)
        assert "Failed to open configuration include file" in engine.log.read_text()
        engine.send(10002)
        assert ports(audit) == [9000], "audit records unexpectedly flushed before disable"

        if not reverse:
            original_yaml = engine.yaml.read_text()
            for config, reason in [
                ("malformed: [", "cannot load"),
                ("include: nonexistent.yaml\n", "cannot load"),
            ]:
                engine.yaml.write_text("%YAML 1.1\n---\n" + config)
                engine.reload(id, "NOK", reason)
            engine.yaml.write_text(original_yaml + 'outputs.0.eve-log.enabled: "no\\0bad"\n')
            engine.reload(id, "NOK", "valid enabled boolean")
            rewrite(changed | {"id": id + "\0tail"})
            engine.reload(id, "NOK", "no EVE entry")
            write_config(engine.yaml, [active])
            engine.reload(id, "NOK", "no EVE entry")
            write_config(engine.yaml, [active, eve(**changed), eve(**changed)])
            engine.reload(id, "NOK", "multiple EVE entries")
            rewrite(changed | {"enabled": "invalid"})
            engine.reload(id, "NOK", "valid enabled boolean")
            rewrite({key: value for key, value in changed.items() if key != "enabled"})
            engine.reload(id, "NOK", "valid enabled boolean")
            engine.yaml.write_text(original_yaml)
            engine.send(10003)

        rewrite(changed | {"enabled": False}, not reverse)
        engine.reload(id)
        engine.reload(id)
        first = [9000, 10002] if reverse else [9000, 10002, 10003]
        assert ports(audit) == first
        engine.request("reopen-log-files")
        engine.send(10004)
        assert ports(audit) == first

        rewrite(changed)
        engine.reload(id)
        engine.send(10005)
        # Disable before reading the buffered record, then enable and force
        # an asynchronous rotation failure by blocking the original path.
        rewrite(changed | {"enabled": False})
        engine.reload(id)
        assert ports(audit) == first + [10005]
        rewrite(changed)
        engine.reload(id)
        audit.rename(original)
        rotate_into_directory(engine, audit, 10105)
        engine.reload(id, "NOK", "cannot open")
        audit.rmdir()
        original.rename(audit)
        engine.reload(id)
        engine.send(10006)

        if not reverse:
            audit.rename(original)
            rotate_into_directory(engine, audit, 10106)
            rewrite(changed | {"enabled": False})
            engine.reload(id)
            audit.rmdir()
            engine.request("reopen-log-files")
            engine.send(10007)
            assert not audit.exists()
            original.rename(audit)

        assert not (engine.directory / "wrong.json").exists()
        assert not (engine.directory / "yaml-only.json").exists()
    expected = first + [10005, 10006]
    assert ports(audit) == expected
    for alert in records(audit)[1:]:
        assert alert["alert"]["metadata"]["purpose"] == ["reload_test"], alert
    ordinary = records(engine.directory / "always.json")
    expected_ordinary = [10001, 10002]
    if not reverse:
        expected_ordinary.append(10003)
    expected_ordinary.extend([10004, 10005, 10105, 10006])
    if not reverse:
        expected_ordinary.extend([10106, 10007])
    assert [row["dest_port"] for row in ordinary] == expected_ordinary
    assert all("metadata" not in row["alert"] for row in ordinary)


def included_target(engine):
    include = engine.directory / "outputs.yaml"
    target = dict(id="audit", reload=True, enabled=False, filename="audit.json", types=["alert"])
    write_config(engine.yaml, [])
    write_config(include, [eve(**target)])
    audit = engine.directory / "audit.json"
    with engine.run("--include", include):
        target["enabled"] = True
        write_config(include, [eve(**target)])
        engine.reload("audit")
        engine.send(10401, audit)
        include.unlink()
        engine.reload("audit", "NOK", "no EVE entry")
        engine.send(10402, audit)
    assert ports(audit) == [10401, 10402]


def two_reloadable_instances(engine):
    first_id, second_id = "north", "south"
    first_path = engine.directory / "north.json"
    second_path = engine.directory / "south.json"
    first = dict(id=first_id, reload=True, enabled=True, filename=first_path.name,
                 types=["alert"])
    second = dict(id=second_id, reload=True, enabled=False, filename=second_path.name,
                  types=["alert"])
    write_config(engine.yaml, [eve(**first), eve(**second)])

    with engine.run():
        engine.send(10301, first_path)
        assert ports(first_path) == [10301]
        assert not second_path.exists()

        # Reordering the entries must not retarget an ID.
        write_config(engine.yaml, [eve(**(second | {"enabled": True})), eve(**first)])
        engine.reload(second_id)
        engine.send(10302, first_path)
        wait_for(lambda: ports(second_path) == [10302], "south alert 10302")
        assert ports(first_path) == [10301, 10302]

        write_config(engine.yaml, [eve(**(first | {"enabled": False})),
                                   eve(**(second | {"enabled": True}))])
        engine.reload(first_id)
        engine.send(10303, second_path)
        assert ports(first_path) == [10301, 10302]

    assert ports(first_path) == [10301, 10302]
    assert ports(second_path) == [10302, 10303]


def pinned_enabled(engine, enabled):
    active = eve(enabled=True, filename="always.json", types=["alert"])
    target = dict(id="audit", reload=True, enabled=not enabled, filename="audit.json",
                  types=["alert"])
    audit = engine.directory / target["filename"]
    write_config(engine.yaml, [active, eve(**target)])
    with engine.run("--set", f"outputs.1.eve-log.enabled={'yes' if enabled else 'no'}",
                    "--set", "heartbeat.output-flush-interval=1"):
        write_config(engine.yaml, [eve(**target), active])
        engine.reload("audit")
        engine.send(10101)
        engine.reload("audit")
        engine.send(10102)
    assert ports(audit) == ([10101, 10102] if enabled else [])
    assert audit.exists() == enabled


def shutdown_during_reload(engine):
    active = eve(enabled=True, filename="always.json", types=["alert"])
    target = dict(id="audit", reload=True, enabled=False, filename="audit.json", types=["alert"])
    write_config(engine.yaml, [active, eve(**target)])
    with engine.run() as process:
        engine.send(10201)
        write_config(engine.yaml, [active, eve(**(target | {"enabled": True}))])
        config = engine.yaml.read_bytes()
        engine.yaml.unlink()
        os.mkfifo(engine.yaml)

        # A FIFO lets the test hold the command inside the YAML read until
        # the engine has begun handling SIGTERM.
        with engine.connection() as (conn, reader):
            conn.sendall(b'{"command":"reload-loggers","arguments":{"id":"audit"}}\n')
            writer = None

            def open_writer():
                nonlocal writer
                try:
                    writer = os.open(engine.yaml, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as error:
                    if error.errno != errno.ENXIO:
                        raise
                return writer is not None

            wait_for(open_writer, "reload to open the startup YAML")
            with os.fdopen(writer, "wb") as stream:
                process.terminate()
                wait_for(lambda: "Stopping engine." in engine.log.read_text(), "shutdown")
                stream.write(config)
            assert json.loads(reader.readline())["return"] == "OK"
            assert process.wait(timeout=15) == 0, engine.log.read_text()
    assert (engine.directory / "audit.json").exists()


def event_count(path, event_type):
    return sum(row.get("event_type") == event_type for row in records(path))


def reload_event_types(engine):
    event_types = ("ftp", "http", "rdp", "ssh")
    paths = {kind: engine.directory / f"{kind}.json" for kind in event_types}
    configs = {
        kind: dict(id=kind, reload=True, enabled=False, filename=paths[kind].name,
                   types=[kind])
        for kind in event_types
    }

    def write_state(enabled):
        outputs = [eve(**(configs[kind] | {"enabled": kind in enabled}))
                   for kind in event_types]
        write_config(engine.yaml, outputs)

    def set_enabled(old, new):
        write_state(new)
        for kind in old ^ new:
            engine.reload(kind)

    def capture(generation, expected):
        engine.queue_fixture("traffic", generation)
        for kind, count in expected.items():
            wait_for(lambda kind=kind, count=count: event_count(paths[kind], kind) == count,
                     f"{count} {kind} events after capture {generation}")

    active = set()
    write_state(active)
    with engine.run("--set", "stream.bypass=yes",
                    "--set", "app-layer.protocols.ssh.encryption-handling=bypass"):
        capture(0, {})
        assert all(not path.exists() for path in paths.values())

        next_active = {"ftp", "http"}
        set_enabled(active, next_active)
        capture(1, {"ftp": 3, "http": 1})
        active = next_active

        next_active = {"http", "rdp", "ssh"}
        set_enabled(active, next_active)
        capture(2, {"ftp": 3, "http": 2, "rdp": 4, "ssh": 1})
        active = next_active

        next_active = {"ftp", "rdp", "ssh"}
        set_enabled(active, next_active)
        capture(3, {"ftp": 6, "http": 2, "rdp": 8, "ssh": 2})
        active = next_active

        next_active = {"ftp", "http"}
        set_enabled(active, next_active)
        capture(4, {"ftp": 9, "http": 3, "rdp": 8, "ssh": 2})

    for kind, expected in {"ftp": 9, "http": 3, "rdp": 8, "ssh": 2}.items():
        assert event_count(paths[kind], kind) == expected, kind


def set_enabled(engine, outputs, logger_id, enabled):
    target, = (entry["eve-log"] for entry in outputs
               if entry["eve-log"].get("id") == logger_id)
    target["enabled"] = enabled
    write_config(engine.yaml, outputs)
    engine.reload(logger_id)


def replay_toggles(engine, outputs, logger_id, fixture, check_stage=None):
    for generation, enabled in enumerate((True, False, True)):
        set_enabled(engine, outputs, logger_id, enabled)
        engine.queue_fixture(fixture, generation)
        if check_stage:
            check_stage(generation, enabled)


def reload_single_event_type(engine, kind, event_type, fixture, per_capture, options=()):
    path = engine.directory / f"{kind}.json"
    event_config = {"stream": {"all": True}} if kind == "stream" else kind
    output = dict(id=kind, reload=True, enabled=False, append=True,
                  filename=path.name, types=[event_config])
    outputs = [eve(**output)]
    write_config(engine.yaml, outputs)
    expected = 0

    def check_stage(generation, enabled):
        nonlocal expected
        if enabled:
            expected += per_capture
        wait_for(lambda: event_count(path, event_type) == expected,
                 f"{expected} {event_type} events after capture {generation}")

    with engine.run(*options):
        replay_toggles(engine, outputs, kind, fixture, check_stage)
        # Exclude replacement flows and synthetic stream events emitted at shutdown.
        set_enabled(engine, outputs, kind, False)
    assert event_count(path, event_type) == expected


def reload_flow_events(engine):
    reload_single_event_type(engine, "flow", "flow", "flow", 1)
    flows = records(engine.directory / "flow.json")
    assert [row["src_port"] for row in flows] == [10000, 10002], flows


def reload_stream_events(engine):
    reload_single_event_type(engine, "stream", "stream_tcp", "traffic", 483,
                             ("--set", "stream.bypass=yes"))


def startup_truncation(engine):
    outputs = []
    for name, append in (("fresh", False), ("history", True), ("late", False)):
        path = engine.directory / f"{name}.json"
        path.write_text('{"dest_port":9000}\n')
        outputs.append(eve(id=name, enabled=name != "late", reload=True, append=append,
                           filename=path.name, types=["alert"]))
    fresh = engine.directory / "fresh.json"
    history = engine.directory / "history.json"
    late = engine.directory / "late.json"
    write_config(engine.yaml, outputs)
    with engine.run():
        assert fresh.read_bytes() == b""
        assert ports(history) == [9000]
        assert ports(late) == [9000]
        engine.send(10501, fresh)
        set_enabled(engine, outputs, "late", True)
        engine.reload("fresh")
        engine.request("reopen-log-files")
        engine.send(10502, fresh)
        for enabled in (False, True):
            set_enabled(engine, outputs, "fresh", enabled)
        engine.send(10503, fresh)
    assert ports(fresh) == [10501, 10502, 10503]
    assert ports(history) == [9000, 10501, 10502, 10503]
    assert ports(late) == [9000, 10502, 10503]


def exclusive_events(engine, *, flows, ips, verdict, expected_drops, dns=True):
    peer = eve(enabled=True, filename="peer.json", types=["alert", "dns"] if dns else ["alert"])
    target = dict(id="audit", enabled=True, reload=True, filename="audit.json", types=[
        {"anomaly": {"types": {"decode": True, "stream": True, "applayer": True}}},
        {"drop": {"flows": flows}},
    ])
    outputs = [peer, eve(**target)]
    write_config(engine.yaml, outputs)
    args = ["--simulate-ips"] if ips else []
    with engine.run(*args):
        replay_toggles(engine, outputs, "audit", "events")

    # The DNS response and reverse-direction packet in stage 2 belong to
    # transactions and flows started while the logger was dormant.
    rows = records(engine.directory / "audit.json")
    anomalies = [(r["anomaly"]["event"], r["src_port"], r["dest_port"])
                 for r in rows if r["event_type"] == "anomaly"]
    expected_anomalies = [
        ("invalid_opcode", 12000, 53),
        ("decoder.udp.len_invalid", 0, 0),
        ("stream.fin_but_no_session", 12000, 80),
        ("invalid_opcode", 53, 12001),
        ("invalid_opcode", 12002, 53),
        ("decoder.udp.len_invalid", 0, 0),
        ("stream.fin_but_no_session", 12002, 80),
    ]
    # Wildcard transaction logging requires a registered protocol logger.
    if not dns:
        expected_anomalies = [row for row in expected_anomalies if row[0] != "invalid_opcode"]
    assert anomalies == expected_anomalies, anomalies
    drops = [(r["src_port"], r["dest_port"]) for r in rows
             if r["event_type"] == "drop" and r["proto"] == "UDP"]
    if not ips:
        assert not any(r["event_type"] == "drop" for r in rows)
    assert drops == expected_drops, drops

    peer_rows = records(engine.directory / "peer.json")
    alerts = [(r["src_port"], r["alert"]["action"]) for r in peer_rows
              if r["event_type"] == "alert" and r["alert"]["signature_id"] == 2]
    assert alerts == [(port, verdict) for port in (12000, 12001, 12002)], alerts
    assert sum(r["event_type"] == "dns" for r in peer_rows) == (5 if dns else 0)


def main():
    startup_checks()
    exclusive_owners()
    with tempfile.TemporaryDirectory(prefix="sv-reload-") as tmp:
        sock = Path(tmp) / "socket"
        for name, check, options in [
            ("startup-truncation", startup_truncation, {}),
            ("drop-start", exclusive_events, dict(
                flows="start", ips=True, verdict="blocked",
                expected_drops=[(12000, 11999), (11999, 12001), (12002, 11999)])),
            ("drop-all", exclusive_events, dict(
                flows="all", ips=True, verdict="blocked",
                expected_drops=[(12000, 11999), (12001, 11999), (11999, 12001), (12002, 11999)])),
            ("anomaly-ids", exclusive_events, dict(
                flows="start", ips=False, verdict="allowed", expected_drops=[])),
            ("anomaly-no-dns", exclusive_events, dict(
                flows="start", ips=False, verdict="allowed", expected_drops=[], dns=False)),
            ("included-target", included_target, {}),
            ("forward", transitions, dict(reverse=False, append=True)),
            ("reverse", transitions, dict(reverse=True, append=False)),
            ("pinned-off", pinned_enabled, dict(enabled=False)),
            ("pinned-on", pinned_enabled, dict(enabled=True)),
            ("two-reloadable", two_reloadable_instances, {}),
            ("protocol-events", reload_event_types, {}),
            ("flow-events", reload_flow_events, {}),
            ("stream-events", reload_stream_events, {}),
            ("shutdown", shutdown_during_reload, {}),
        ]:
            directory = OUTPUT / name
            directory.mkdir()
            check(Engine(directory, sock), **options)


if __name__ == "__main__":
    main()
