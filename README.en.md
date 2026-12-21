<!-- Author: Gudrat Mehdiev · Project version: see app/__init__.py -->

<p align="right">
  <a href="README.md">Русский</a> · <b>English</b>
</p>

<p align="center">
  <img src="docs/header.png" alt="GM NetAuditor" width="100%">
</p>

<h1 align="center">GM NetAuditor</h1>

<p align="center">
  <b>Portable defensive network security auditor.</b><br>
  Scans your network, finds weak spots and shows clear
  results and recommendations right on the screen.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/platform-Raspberry%20Pi%20Zero%202%20W-c51a4a?logo=raspberrypi&logoColor=white" alt="platform">
  <img src="https://img.shields.io/badge/backend-Python%20stdlib-3776ab?logo=python&logoColor=white" alt="python">
  <img src="https://img.shields.io/badge/dependencies-0-2ea44f" alt="deps">
  <img src="https://img.shields.io/badge/engine-nmap%20%2B%20NSE-0a7bbb" alt="engine">
  <img src="https://img.shields.io/badge/focus-defensive-5a2a82" alt="defensive">
  <img src="https://img.shields.io/badge/UI-touch%20800%C3%97480-444" alt="ui">
</p>

---

## What it is

**GM NetAuditor** is a standalone device built on a **Raspberry Pi Zero 2 W** with a touch screen
(Waveshare 5″ HDMI LCD, 800×480). It scans your network with a real `nmap` + NSE engine and shows
findings with a risk level and concrete steps to fix them. The same interface is
available from a phone or PC at `http://<ip>:8080`.

The whole backend runs on the **Python standard library**, with no third-party
dependencies, and the scans are deliberately kept light for 512 MB of RAM — the device never swaps.

### Principles

| | |
|---|---|
| 🛡️ **Defense only** | The goal is to *find* holes so you can close them. No attacks, deauth/jamming, data exfiltration. |
| 🏠 **Your network only** | For a network you own or have explicit permission to audit. |
| 🔒 **Data stays with you** | Findings are stored locally in SQLite. Nothing leaves the device until you enable notifications and set your own channel. |
| 🪶 **No dependencies** | Python standard library only. Easy to read, install and trust. |

---

## Features

Each module is a large tile on the touch interface. Tapping opens the module page
with the **latest results**; start or restart the analysis with a button
inside. A running scan can be **stopped** on the "Overview". All findings are collected
on the "Report" screen, grouped by module, with a severity level and a
recommendation.

| Module | What it checks |
|---|---|
| 🔎 **Device discovery** | Who is on the network: IP, MAC, vendor (offline via OUI), type (router/camera/printer/PC/NAS/media), online/offline, custom names and a "mine" mark. Names even for silent devices — passively via DHCP, plus SSDP/UPnP, NetBIOS and mDNS. |
| 🔌 **Ports and services** | Open ports and service versions for each device. |
| 🐛 **Vulnerabilities** | Safe detection NSE scripts: weak TLS/SSL, SMBv1 and MS17-010, anonymous FTP, outdated SSH, weak RDP, dangerous HTTP methods, VNC, TLS certificate hygiene. Detection only. |
| ⚠️ **Dangerous services** | Flags risky ones: Telnet, FTP, SMB, NetBIOS, RDP, UPnP, RTSP. |
| 🔁 **Changes** | Comparison against a baseline: a new device or a new open port is a signal (intruder / backdoor). |
| 📡 **Router** | Gateway hygiene: Telnet/FTP/HTTP admin panel, UPnP, factory web-panel password, weak TLS, SNMP strings, port forwarding. |
| 📶 **Wi-Fi** | Encryption of your network (open/WEP/WPA2/WPA3) and SSID twins; the device tells your router/repeater apart from a rogue fake access point (evil twin); WPS; passive deauth/disassoc detector. **Never transmits** deauth frames. |
| 📊 **Wi-Fi channels** | 2.4 GHz airtime load by channel with a free-channel hint. |
| 🕵️ **MITM protection** | "Man in the middle" on the LAN: gateway ARP spoofing, rogue DHCP server, DNS spoofing. |
| 📁 **Network shares** | Open SMB/NFS shares with passwordless access. |
| 📷 **Open cameras** | Video streams without a password (RTSP/snapshots). |
| 🌐 **DNS hygiene** | DNS trust, DNSSEC, encryption (DoT/DoH). |
| 🛰️ **External exposure** | What is visible from the internet: public IP (via an external STUN) and reachability of ports from outside. |
| 🔓 **SNMP "public"** | Open SNMP with factory community strings (`public`/`private`). |
| 🤖 **IoT: MQTT/ADB** | Open MQTT broker and the ADB debug port. |
| 🖨️ **Network printers** | Passwordless printing (ports 9100/LPD/IPP). |
| 🔑 **Passwords** *(manual)* | Factory accounts of web panels (Basic auth, HTML forms, TP-Link encrypted login). No dictionary brute-force, with lockout protection. Passwords are not printed. |
| ⚡ **Internet speed** *(manual)* | Ping/jitter/loss + download/upload. |

On the "Overview" there is an **overall security score 0–100** with a trend and an **"Export
report"** button (printable HTML, can be saved **straight to a USB stick** in the device).

<details>
<summary><b>Detail on each module</b></summary>

1. **Device discovery** — who is on the network: IP, MAC, vendor (offline via
   OUI), device type (router/camera/printer/PC/NAS/media), online/offline,
   plus custom names and a "mine" mark for trusted devices. The "Scan
   network" button on the "Overview" does exactly discovery and shows how many devices
   were found.
2. **Ports and services** — a separate page: open ports and service versions
   for each found device, with its own start button.
3. **Vulnerabilities** — a set of safe detection NSE scripts: weak
   TLS/SSL, SMBv1 and MS17-010 (EternalBlue — detection only), anonymous FTP,
   outdated SSH algorithms, weak RDP encryption, dangerous HTTP methods, VNC.
   Detection only — no exploitation and no brute-force.
4. **Dangerous services** — flags risky ones: Telnet, FTP, SMB, NetBIOS, RDP,
   UPnP, RTSP.
5. **Changes** — comparison against a saved baseline: a new device or
   a new open port = a signal (intruder on the network / backdoor). The first run saves
   the baseline, after that it shows the delta.
6. **Router** — gateway hygiene: Telnet/FTP/HTTP admin panel, UPnP, factory web-panel
   password, weak TLS.
7. **Passwords** — a check of factory web-panel accounts (`http-default-accounts`):
   *enabled manually, with a warning about the lockout risk*. Only the device's documented factory logins
   are tried, without dictionary brute-force; what is found is stored locally and never
   leaves the device. In addition, "Settings" has an **editable table of your own
   factory passwords** (device / login / password): the device also tries these
   pairs on web panels — with HTTP Basic auth, with a **normal HTML login form**
   (routers/cameras/NAS) and with **TP-Link encrypted login** (AX/Archer: the device
   reproduces the router's RSA+AES handshake). Success is
   determined from the panel's response (one attempt per pair, with pauses; for
   TP-Link — with lockout protection: no more than 3 attempts and an early stop).
   Other panels with non-standard JavaScript login are honestly marked in the log
   as "cannot be checked" — no false results. The password is never printed anywhere.
   This way you can add defaults for new devices without changing code.
8. **Wi-Fi** — airtime audit (`nmcli`): encryption of your network
   (open/WEP/WPA/WPA2-without-WPA3/WPA3) and SSID twins. For an access point with the same name
   it shows the BSSID, vendor (OUI), channel and signal level (to help
   locate the source), and the device itself tells **your router/repeater** apart (same
   physical router — a virtual BSSID — or your vendor) from a **rogue
   fake access point** (a possible evil twin). The finding includes defensive steps
   (WPA3 + PMF, "forget" open duplicates, find and power off the source);
   the device does not jam a rogue access point over the air (deauth) — that is an attack, often
   illegal and does not protect you.
9. **Deauth protection** — defense only, no attack. (a) **PMF/WPA3 exposure:**
   via `iw` the device reads whether your network protects management
   frames (802.11w/PMF) and whether there is WPA3 (SAE). WPA2 without PMF → a finding "network vulnerable to deauth" with
   an explanation of what it is and why WPA3 closes the hole. (b) **passive attack
   detector:** the device only *listens* to the air and counts deauth/disassoc frames — a spike
   means someone is kicking devices off the Wi-Fi (neither an antivirus
   nor a PC firewall sees this, because it is L2 Wi-Fi). Capture needs a Wi-Fi adapter with
   monitor mode; the Pi's built-in radio does not support it and is busy with the
   device's own link, so without a USB adapter this item honestly reports it is unavailable.
   The device **never transmits** deauth frames.
10. **MITM protection** — defense only, no attack. Catches a "man in the middle"
    on the local network (an antivirus and a PC firewall do not see this): (a) **ARP/gateway:**
    it remembers the gateway MAC and warns about its change (ARP spoofing), catches one MAC
    on several addresses; (b) **rogue DHCP:** a standard `DHCPDISCOVER` (without
    `REQUEST` — no lease is taken) + a passive check of which server gave the address
    to the device itself; a flag on any DHCP server other than the gateway; (c) **DNS spoofing:**
    which DNS the network hands out and whether a public domain points to a local address.
    Reset the MAC reference with the "Clear history" button in the module.
11. **Wi-Fi channels** — 2.4 GHz airtime load: how many access points on each channel
    accounting for overlap, and a hint on which of the non-overlapping channels (1/6/11)
    to move to so neighbors interfere less.
12. **Network shares** — SMB/NFS resources open to everyone: a share without
    a password is a common path for file leaks.
13. **Open cameras** — video streams without a password (RTSP and HTTP snapshots): a camera
    reachable without login is visible to anyone on the network.
14. **DNS hygiene** — who the network trusts for name resolution: third-party/suspicious
    DNS, the presence of DNSSEC and query encryption (DoT/DoH).
15. **External exposure** — what is visible from the other side of the router: it determines your
    public IP via an external STUN server (only an address request leaves,
    with no name or data) and checks reachability of ports from the internet.
16. **SNMP "public"** — devices with open SNMP and factory community strings
    (`public`/`private`): this is reading, and sometimes writing, settings without a password.
17. **IoT: MQTT/ADB** — an open MQTT broker (smart-home control without a password)
    and the ADB debug port (full access to an Android device).
18. **Network printers** — passwordless printing (ports 9100/LPD/IPP): a stranger can
    print, and sometimes read the printer's memory.

Additionally: "Vulnerabilities" has **TLS certificate hygiene** (expiry,
self-signing); the router shows a list of **ports forwarded outward (UPnP IGD)**.
"Settings" has a **"Sound"** panel (click on tap, scan finish, boot)
for the buzzer and a **"Scanner parameters (nmap)"** panel (`--max-parallelism`,
`--max-retries`, per-host timeout). In the status bar next to the clock — a **battery
indicator** (MAX17043) and **device health** (CPU temperature, free RAM,
uptime); at the bottom of the screen — a **graceful shutdown** button with confirmation.
Scheduled auto-scanning counts the
interval from the moment settings are saved and from the device power-on.

</details>

### Wi-Fi connection and on-screen keyboard

The device connects to Wi-Fi **from its own interface**, not through the Raspberry
Pi OS settings. In "Settings" → "Connect to Wi-Fi": the current network, a list of
available networks (signal level, a lock on protected ones), network choice and password entry
(`nmcli`, a service under root). Since there is no physical keyboard, an **on-screen
keyboard** pops up for **any** text field (Wi-Fi password, Telegram token, device names,
your own password table) with EN/RU layouts, numbers and symbols.

### Auto-scanning and notifications

The device can scan the network **on a schedule** and send an alert when it
finds something important — via your **Telegram bot** or a **webhook**. Everything
is configured on the **"Settings"** tab (enable, interval, scan type, channel,
severity threshold) and is off by default. Scan history is stored in SQLite and
available via the API.

---

## Hardware

| Component | Specification |
|---|---|
| **Board** | Raspberry Pi Zero 2 W (clean Raspberry Pi OS) |
| **Screen** | Waveshare 5″ HDMI LCD v2, 800×480 |
| **Touch** | XPT2046, libinput matrix calibration |
| **Fuel gauge** | MAX17043 (LiPo fuel gauge) over I²C, address `0x36` |
| **Buzzer** | Active, `GPIO18` |

<p align="center">
  <img src="docs/shematic.png" alt="GM NetAuditor wiring diagram: Raspberry Pi Zero 2 W, DC-DC step-up, active buzzer, USB, MAX17043 fuel gauge, charger" width="100%">
</p>

---

## Quick start

Locally (no dependencies, Python standard library only):

```bash
python3 run.py --port 8080
# open http://<device-ip>:8080
```

On the Pi — on a clean Raspberry Pi OS everything installs with one command: cloning,
install, system setup (I2C for the battery, splash, kiosk) and a reboot
into the ready state. Substitute your own repository address:

```bash
sudo apt-get update && sudo apt-get install -y git \
  && git clone https://github.com/Gudrat/GM_NetAuditor.git ~/NetAuditor \
  && sudo bash ~/NetAuditor/scripts/install.sh
```

The installer reboots the device at the end itself (cancel with: `SKIP_REBOOT=1`). If
the project is already cloned — just `sudo bash scripts/install.sh` from its directory.

The installer also disables background services unnecessary for the device (printing, NFS,
Bluetooth, avahi, VNC, cloud-init, apt auto-updates) and the desktop panel —
for boot speed and RAM savings. To leave the system "as is":
`sudo SKIP_TRIM=1 bash scripts/install.sh`.

---

## Architecture

- **Backend:** Python, **standard library only** (`http.server`,
  `sqlite3`) — no third-party dependencies; scans as background tasks, results
  in SQLite.
- **Engine:** `nmap` + a set of NSE scripts (with a demo mode if `nmap` is not
  installed). Scans are kept light for 512 MB: low-intensity version detection
  with per-host timeouts, change tracking — a fast port scan without `-sV`.
- **Frontend:** responsive HTML/CSS/JS for 800×480, large finger-friendly buttons,
  finger scrolling, a built-in touch calibration wizard.
- **Display on the device:** `cog` (WPE WebKit) in a full-screen kiosk (labwc
  autostart) — a lightweight browser that fits in 512 MB.
- **Scheduler and notifications:** a background thread inside the service sends alerts
  via Telegram or a webhook (`urllib`, also standard library only).
- **Service:** systemd, autostart on power-on.
- The same interface is available from a phone/PC on the network at `http://<ip>:8080`.

---

<p align="center"><sub>Author: Gudrat Mehdiev · current version — in <code>app/__init__.py</code></sub></p>
