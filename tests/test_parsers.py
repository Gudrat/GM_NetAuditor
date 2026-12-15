#!/usr/bin/env python3
"""Self-checks for the pure parsers and the scan-target guard.

No third-party deps (matches the project): run with `python3 tests/test_parsers.py`
from the repo root. Exits non-zero on the first failed assert.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.scanner import _parse_hosts, _parse_smb_shares, _valid_target  # noqa: E402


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


def main():
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for t in tests:
        t()
        print("ok", t.__name__)
    print(f"\n{len(tests)} passed")


if __name__ == "__main__":
    main()
