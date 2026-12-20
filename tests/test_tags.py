import os
import struct
import sys
from unittest.mock import patch

import pytest

from ot_recon import main as main_module
from ot_recon.core import tags
from ot_recon.core.protocols import s7


class _StreamSock:
    def __init__(self, data):
        self._data = bytes(data)

    def settimeout(self, timeout):
        pass

    def sendall(self, data):
        pass

    def recv(self, n):
        chunk, self._data = self._data[:n], self._data[n:]
        return chunk

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


_S7_COTP_DT = bytes([0x02, 0xF0, 0x80])


def _s7_frame(payload):
    return struct.pack(">BBH", 0x03, 0x00, 4 + len(payload)) + payload


def _s7_conn():
    return _s7_frame(bytes([0x02, 0xD0, 0x00]))


def _s7_setup_ack():
    header = (b"\x32\x03" + b"\x00\x00" + struct.pack(">H", 1)
              + struct.pack(">HH", 8, 0) + b"\x00\x00")
    params = struct.pack(">BBHHH", 0xF0, 0x00, 1, 1, 480)
    return _s7_frame(_S7_COTP_DT + header + params)


def _s7_userdata_reply(group, subfunction, payload, sequence=0, last=0):
    param = bytes([0, 1, 0x12, 0x08, 0x12, 0x40 | group, subfunction,
                   sequence, 0, last, 0, 0])
    data = b"\xff\x09" + struct.pack(">H", len(payload)) + payload
    header = b"\x32\x07\x00\x00" + struct.pack(">HHH", 2, len(param), len(data))
    return _s7_frame(_S7_COTP_DT + header + param + data)


def _s7_read_byte_reply(value=0x41):
    header = b"\x32\x03\x00\x00" + struct.pack(">HHH", 1, 2, 5) + b"\x00\x00"
    params = b"\x04\x01"
    data = b"\xff\x04\x00\x08" + bytes([value])
    return _s7_frame(_S7_COTP_DT + header + params + data)


def _block_counts_payload(counts):
    entries = []
    for block_type in (0x38, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46):
        entries.append(bytes([0x30, block_type]) + struct.pack(">H", counts.get(block_type, 0)))
    return b"".join(entries)


def test_s7_list_blocks_parses_counts_and_numbers():
    counts = _block_counts_payload({0x41: 2})
    numbers = struct.pack(">HBB", 1, 0, 0) + struct.pack(">HBB", 10, 0, 0)
    stream = (
        _s7_conn() + _s7_setup_ack()
        + _s7_userdata_reply(3, 1, counts)
        + _s7_userdata_reply(3, 2, numbers)
    )
    with patch("socket.create_connection", return_value=_StreamSock(stream)):
        result = s7.list_blocks("10.0.0.1")

    assert result["status"] == "ok"
    assert result["counts"]["DB"] == 2
    assert result["blocks"]["DB"] == [1, 10]
    assert result["requests"] == 4


def test_s7_probe_read_db_extracts_bytes():
    stream = _s7_conn() + _s7_setup_ack() + _s7_read_byte_reply(0x41)
    with patch("socket.create_connection", return_value=_StreamSock(stream)):
        result = s7.probe_read_db("10.0.0.1", 1, 0, 1)

    assert result["status"] == "ok"
    assert result["data_hex"] == "41"
    assert result["bytes_read"] == 1


def test_s7_probe_read_db_rejects_bad_spec():
    with pytest.raises(ValueError):
        s7.probe_read_db("10.0.0.1", 0, 0, 1)


def test_parse_db_spec():
    assert tags.parse_db_spec("1:0:16") == (1, 0, 16)
    with pytest.raises(ValueError):
        tags.parse_db_spec("DB1:0:16")
    with pytest.raises(ValueError):
        tags.parse_db_spec("1:0:99999")


class _FakeTagResult:
    def __init__(self, value, data_type="DINT", error=None):
        self.value = value
        self.type = data_type
        self.error = error


class _FakeLogixDriver:
    instances = []

    def __init__(self, path, init_tags=True, init_program_tags=True, timeout=5.0):
        self.path = path
        self.init_tags = init_tags
        self.init_program_tags = init_program_tags
        self.timeout = timeout
        self.program = None
        self.read_calls = []
        self.write_called = False
        self.info = {
            "vendor": "Rockwell Automation/Allen-Bradley",
            "product_type": "Programmable Logic Controller",
            "product_code": 166,
            "revision": {"major": 32, "minor": 11},
            "serial": "12345678",
            "product_name": "1756-L83E/B",
            "keyswitch": "REMOTE RUN",
            "name": "PLCA",
        }
        self.data_types = {
            "Motor": {
                "name": "Motor",
                "attributes": ["speed"],
                "internal_tags": {
                    "speed": {"data_type_name": "REAL", "tag_type": "atomic", "offset": 0}
                },
            }
        }
        _FakeLogixDriver.instances.append(self)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def get_tag_list(self, program=None, cache=True):
        self.program = program
        return [
            {"tag_name": "Start", "tag_type": "atomic", "data_type": "DINT",
             "data_type_name": "DINT", "dim": 0, "dimensions": [0, 0, 0],
             "external_access": "Read/Write", "alias": False, "instance_id": 1},
            {"tag_name": "Levels", "tag_type": "atomic", "data_type": "REAL",
             "data_type_name": "REAL", "dim": 1, "dimensions": [3, 0, 0],
             "external_access": "Read Only", "alias": False, "instance_id": 2},
            {"tag_name": "Program:Main.MotorSpeed", "tag_type": "atomic",
             "data_type": "REAL", "data_type_name": "REAL", "dim": 0,
             "dimensions": [0, 0, 0], "external_access": "Read/Write",
             "alias": False, "instance_id": 3},
        ]

    def read(self, *specs):
        self.read_calls.append(specs)
        return [_FakeTagResult({"Start": 7, "Levels{3}": [1, 2, 3],
                                "Program:Main.MotorSpeed": 12.5}[spec],
                               "REAL") for spec in specs]

    def write(self, *args, **kwargs):
        self.write_called = True
        raise AssertionError("tags feature must never write")


def test_rockwell_read_lists_tags_and_reads_values():
    _FakeLogixDriver.instances.clear()
    with patch.object(tags, "_load_logix_driver", return_value=_FakeLogixDriver):
        result = tags.read_rockwell("10.0.0.5", slot=0, values=True)

    driver = _FakeLogixDriver.instances[0]
    assert driver.path == "10.0.0.5/0"
    assert driver.init_tags is False and driver.init_program_tags is False
    assert driver.program == "*"
    assert driver.write_called is False
    assert result["controller"]["keyswitch"] == "REMOTE RUN"
    assert result["controller"]["firmware"] == "32.11"
    assert result["summary"]["tag_count"] == 3
    assert result["summary"]["program_scope_tags"] == 1
    assert result["summary"]["data_type_count"] == 1
    assert result["values"][1]["read_spec"] == "Levels{3}"
    assert result["values"][1]["value"] == [1, 2, 3]


def test_rockwell_metadata_only_does_not_read_values():
    _FakeLogixDriver.instances.clear()
    with patch.object(tags, "_load_logix_driver", return_value=_FakeLogixDriver):
        result = tags.read_rockwell("10.0.0.5")

    driver = _FakeLogixDriver.instances[0]
    assert driver.read_calls == []
    assert result["values_requested"] is False
    assert result["values"] == []


def test_siemens_read_reports_blocks_and_db_reads():
    info = {
        "vendor": "Siemens", "model": "6ES7 512-1AK02-0AB0",
        "model_family": "S7-1500", "firmware": "V2.9.0",
        "cpu_state": "RUN", "keyswitch_mode": None,
        "protection_level": None, "rack": 0, "slot": 1,
    }
    blocks = {"status": "ok", "counts": {"DB": 1}, "blocks": {"DB": [1]},
              "requests": 3, "duration_s": 0.1}
    db = {"db": 1, "start": 0, "length": 4, "status": "ok",
          "data_hex": "01020304", "bytes_read": 4}
    with patch.object(s7, "query_s7_info", return_value=info), \
         patch.object(s7, "list_blocks", return_value=blocks), \
         patch.object(s7, "probe_read_db", return_value=db):
        result = tags.read_siemens("10.0.0.5", db_reads=[(1, 0, 4)])

    assert result["summary"]["cpu_state"] == "RUN"
    assert result["summary"]["db_reads_ok"] == 1
    assert result["db_reads"][0]["data_hex"] == "01020304"
    assert any("no symbolic tag name service" in w for w in result["warnings"])
    text = tags.format_result(result)
    assert "DB1 @ 0 len 4: ok" in text
    csv_text = tags.result_to_csv(result)
    assert "db_read,DB1" in csv_text


def test_tags_command_rejects_subnet_target(capsys):
    with patch.object(sys, "argv", ["ot-recon", "tags", "10.0.0.0/24"]):
        with pytest.raises(SystemExit) as e:
            main_module.main()
    assert e.value.code == 2
    assert "one IPv4 address" in capsys.readouterr().out


class _SimpleArgs:
    def __init__(self, **overrides):
        self.target = "10.0.0.5"
        self.config = None
        self.scope = None
        self.force = False
        self.vendor = "siemens"
        self.port = None
        self.slot = None
        self.program = "*"
        self.values = False
        self.max_value_tags = 200
        self.db = []
        self.no_blocks = False
        self.timeout = 3.0
        self.format = "table"
        self.out = None
        for key, value in overrides.items():
            setattr(self, key, value)


def _siemens_result():
    return {
        "vendor": "siemens",
        "target": "10.0.0.5",
        "controller": {"model": "6ES7 512-1AK02-0AB0"},
        "summary": {"cpu_state": "RUN"},
        "warnings": [],
        "db_reads": [],
        "blocks": {"blocks": {}},
    }


def test_tags_job_returns_result_and_emits_artifacts(tmp_path):
    from ot_recon.core import engine, jobs

    args = _SimpleArgs(format="all", out=str(tmp_path / "tags_out"))
    job = jobs.ConsoleJob("tags")
    with patch.object(engine, "open_audit", return_value=None), \
         patch.object(engine.tags, "read_siemens", return_value=_siemens_result()):
        result = engine.tags_job(args, job)

    assert result.command == "tags"
    assert result.output_format == "all"
    assert result.data["vendor"] == "siemens"
    kinds = [e.data["kind"] for e in job.events() if e.type == "artifact"]
    assert kinds == ["json", "csv"]
    assert all(a["path"] and os.path.exists(a["path"]) for a in result.artifacts)
    assert any(e.type == "log" and "[+] Wrote" in e.data["text"] for e in job.events())
    assert job.status == "queued"  # engine does not change job state; the runner does


def test_run_tags_wrapper_keeps_cli_output(capsys, tmp_path):
    from ot_recon.core import engine

    args = _SimpleArgs(format="all", out=str(tmp_path / "tags_out"))
    with patch.object(engine, "open_audit", return_value=None), \
         patch.object(engine.tags, "read_siemens", return_value=_siemens_result()):
        main_module.run_tags(args)

    out = capsys.readouterr().out
    json_path = tmp_path / "tags_out.json"
    csv_path = tmp_path / "tags_out.csv"
    assert f"[+] Wrote {json_path}" in out
    assert f"[+] Wrote {csv_path}" in out
    assert tags.format_result(_siemens_result()) in out
    assert out.index("[+] Wrote") < out.index(tags.format_result(_siemens_result()))


def test_job_manager_runs_job_and_emits_result():
    import time as _time
    from ot_recon.core import jobs

    def work(job):
        job.log("hello")
        return jobs.JobResult(command="tags", data={"ok": True})

    manager = jobs.JobManager()
    job = manager.submit("tags", {}, work)
    deadline = _time.time() + 2
    while job.status not in ("done", "failed") and _time.time() < deadline:
        _time.sleep(0.01)

    assert job.status == "done"
    assert job.result.data == {"ok": True}
    types = [e.type for e in job.events()]
    assert "log" in types and "result" in types
    assert manager.get(job.id) is job
