#!/usr/bin/env python3
"""Self-checks for the pure parsers and the scan-target guard.

No third-party deps (matches the project): run with `python3 tests/test_parsers.py`
from the repo root. Exits non-zero on the first failed assert.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import socket  # noqa: E402
import struct  # noqa: E402
import threading  # noqa: E402

from app.scanner import (  # noqa: E402
    _parse_hosts, _parse_smb_shares, _valid_target, _parse_subnets,
    _snmp_get, _collect_octets, _ber_parse_len, _ber_tlv, _ber_int,
    _SNMP_SYSDESCR, _probe_mqtt, _probe_adb,
)


def test_parse_hosts_picks_ipv4_and_open_ports():
    xml = """<nmaprun><host>
      <status state="up"/>
      <address addr="AA:BB:CC:DD:EE:FF" addrtype="mac" vendor="Acme"/>
      <address addr="192.168.0.10" addrtype="ipv4"/>
      <hostnames><hostname name="nas.local"/></hostnames>
      <ports>
        <port portid="445"><state state="open"/><service name="microsoft-ds"/></port>
        <port portid="23"><state state="closed"/><service name="telnet"/></port>
      </ports>
    </host></nmaprun>"""
    hosts = _parse_hosts(xml)
    assert len(hosts) == 1, hosts
    h = hosts[0]
    assert h["ip"] == "192.168.0.10", h
    assert h["mac"] == "AA:BB:CC:DD:EE:FF" and h["vendor"] == "Acme", h
    assert h["hostname"] == "nas.local", h
    ports = [s["port"] for s in h["services"]]
    assert ports == [445], ports            # closed port dropped


def test_parse_hosts_bad_xml_is_empty():
    assert _parse_hosts("") == []
    assert _parse_hosts("<not-xml") == []


def test_parse_smb_shares_ipv4_and_skips_admin():
    xml = (
        '<nmaprun><host>'
        '<address addr="AA:BB:CC:DD:EE:FF" addrtype="mac"/>'       # mac first
        '<address addr="192.168.0.69" addrtype="ipv4"/>'
        '<ports><port portid="445"><script id="smb-enum-shares" '
        'output="\\\\192.168.0.69\\Public:&#10;  Anonymous access: READ/WRITE&#10;'
        '\\\\192.168.0.69\\IPC$:&#10;  Anonymous access: READ"/></port></ports>'
        '</host></nmaprun>'
    )
    assert _parse_smb_shares(xml) == [("192.168.0.69", "Public", "READ/WRITE")]


def test_valid_target_blocks_option_injection():
    assert _valid_target("192.168.0.1")
    assert _valid_target("192.168.0.0/24")
    assert _valid_target("nas.local")
    assert not _valid_target("-oN=/etc/passwd")      # leading dash → nmap option
    assert not _valid_target("--script=evil")
    assert not _valid_target("1.2.3.4 --flag")       # space / odd char
    assert not _valid_target("")
    assert not _valid_target("x" * 256)              # absurdly long


def test_parse_subnets_filters_and_caps():
    assert _parse_subnets("") == []
    assert _parse_subnets(None) == []
    assert _parse_subnets("10.0.0.0/24, 192.168.1.5") == ["10.0.0.0/24", "192.168.1.5/32"]
    assert _parse_subnets("junk!!, 10.0.0.0/8") == ["10.0.0.0/8"]   # bad token dropped
    assert len(_parse_subnets(" ".join(["10.0.0.0/24"] * 9))) == 5  # capped at 5


def test_snmp_get_is_wellformed_and_carries_community():
    pkt = _snmp_get("public", 42, 1)          # v2c GET of sysDescr.0
    assert pkt[0] == 0x30                      # top-level SEQUENCE
    octs = []
    ln, j = _ber_parse_len(pkt, 1)
    _collect_octets(pkt, j, j + ln, octs)
    assert b"public" in octs


def test_snmp_response_sysdescr_extracted():
    # Craft a v2c GetResponse carrying sysDescr = "Acme Switch v1.2".
    varbind = _ber_tlv(0x30, _ber_tlv(0x06, _SNMP_SYSDESCR)
                       + _ber_tlv(0x04, b"Acme Switch v1.2"))
    pdu = _ber_tlv(0xA2, _ber_int(42) + _ber_int(0) + _ber_int(0)
                   + _ber_tlv(0x30, varbind))
    resp = _ber_tlv(0x30, _ber_int(1) + _ber_tlv(0x04, b"public") + pdu)
    octs = []
    ln, j = _ber_parse_len(resp, 1)
    _collect_octets(resp, j, j + ln, octs)
    decoded = [o.decode() for o in octs]
    assert "public" in decoded                 # community echoed
    assert "Acme Switch v1.2" in decoded        # the model string we report


def _one_shot_server(reply: bytes) -> int:
    """Start a TCP server on an ephemeral port that sends `reply` once, then
    closes. Returns the port. Used to test the MQTT/ADB probes without a device."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]

    def serve():
        try:
            conn, _ = srv.accept()
            conn.recv(64)          # read the probe packet
            if reply:
                conn.sendall(reply)
            conn.close()
        except OSError:
            pass
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return port


def test_probe_mqtt_classifies_connack():
    # CONNACK accepted (rc 0) → anonymous; refused (rc 5) → auth; nothing → None.
    assert _probe_mqtt("127.0.0.1", _one_shot_server(b"\x20\x02\x00\x00"), False) == "anon"
    assert _probe_mqtt("127.0.0.1", _one_shot_server(b"\x20\x02\x00\x05"), False) == "auth"
    assert _probe_mqtt("127.0.0.1", _one_shot_server(b"garbage!"), False) is None


def test_probe_adb_classifies_response():
    cnxn = struct.pack("<6I", 0x4e584e43, 0x01000000, 0x00100000, 0, 0, 0x4e584e43 ^ 0xffffffff)
    auth = struct.pack("<6I", 0x48545541, 0x01000000, 0x00100000, 0, 0, 0x48545541 ^ 0xffffffff)
    assert _probe_adb("127.0.0.1", _one_shot_server(cnxn)) == "open"
    assert _probe_adb("127.0.0.1", _one_shot_server(auth)) == "auth"
    assert _probe_adb("127.0.0.1", _one_shot_server(b"\x00\x00\x00\x00")) is None


def test_risk_review_keys_smb_by_port_not_name():
    # Regression guard: nmap -sV reports a NAS's Samba on 445 with the service
    # NAME "netbios-ssn". The risk review must key 139/445 by PORT, so 445 is
    # flagged as SMB (medium) and 139 as NetBIOS (low) — not the other way round.
    import os
    import tempfile

    from app import db, scanner

    fd, path = tempfile.mkstemp(suffix=".sqlite")
    os.close(fd)
    try:
        db.init_db(path)
        db.upsert_service("192.168.0.69", 445, "tcp", "netbios-ssn")
        db.upsert_service("192.168.0.69", 139, "tcp", "netbios-ssn")
        scanner._risk_review()
        sev = {f["title"]: f["severity"] for f in db.list_findings()}
        assert any("SMB" in t and s == "medium" for t, s in sev.items()), sev
        assert any("NetBIOS" in t and s == "low" for t, s in sev.items()), sev
    finally:
        for p in (path, path + "-wal", path + "-shm"):
            try:
                os.unlink(p)
            except OSError:
                pass


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok", t.__name__)
    print(f"\n{len(tests)} passed")


if __name__ == "__main__":
    main()
