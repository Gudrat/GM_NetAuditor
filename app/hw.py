"""Optional on-board hardware: a MAX17043 LiPo fuel gauge (battery %) over I2C
and an *active* buzzer on a GPIO pin for audible feedback.

Everything here degrades gracefully: if the I2C bus isn't enabled, the gauge
isn't wired, or pinctrl/the pin is missing, the functions simply report "not
present" / do nothing instead of raising. Pure standard library — the battery
is read straight off /dev/i2c-N via fcntl ioctl (no smbus dependency), and the
buzzer is driven with the `pinctrl` CLI (which holds the pin level after it
exits), consistent with how the rest of the project shells out to system tools.

Hardware wiring (set by the appliance builder):
  * Buzzer: active buzzer driven through an NPN transistor whose base sits on
    GPIO18 (BCM, physical pin 12) via a ~1k resistor. GPIO high -> buzzer on.
  * MAX17043: I2C (SDA=GPIO2, SCL=GPIO3 -> bus 1) at address 0x36. Needs
    `dtparam=i2c_arm=on` in config.txt + a reboot before it can be read.

The active buzzer has a single fixed tone, so the three sounds are told apart
by *rhythm* (number and length of pulses), not pitch.
"""

import fcntl
import os
import shutil
import subprocess
import threading
import time

# ---- buzzer ---------------------------------------------------------------

BUZZER_GPIO = 18                       # BCM numbering (physical pin 12)
PINCTRL = shutil.which("pinctrl")

# on-durations in ms for each pulse; a fixed 70 ms gap separates pulses
_PATTERNS = {
    "click": [18],                     # one tiny tick — "button pressed"
    "done":  [70, 70, 180],            # beep-beep-beeep — "analysis finished"
    "boot":  [220, 110, 220, 110, 340],  # long jingle — "system is up"
}
_GAP_S = 0.07
_beep_lock = threading.Lock()


def _pin(level: str) -> None:
    # `pinctrl set 18 op dh|dl` — output, drive high/low; the level is held
    # after the process exits.
    subprocess.run([PINCTRL, "set", str(BUZZER_GPIO), "op", level],
                   capture_output=True, timeout=2)


def _play(pattern: list) -> None:
    with _beep_lock:
        try:
            _pin("dl")
            for i, on in enumerate(pattern):
                _pin("dh")
                time.sleep(on / 1000.0)
                _pin("dl")
                if i < len(pattern) - 1:
                    time.sleep(_GAP_S)
        except (OSError, subprocess.SubprocessError):
            pass


def beep(kind: str) -> bool:
    """Play one of the named patterns on the buzzer, in a background thread so
    the caller never blocks. Returns False if buzzer control is unavailable."""
    pattern = _PATTERNS.get(kind)
    if not pattern or not PINCTRL:
        return False
    threading.Thread(target=_play, args=(pattern,), daemon=True).start()
    return True


def buzzer_available() -> bool:
    return bool(PINCTRL)


# ---- battery (MAX17043 fuel gauge over I2C) --------------------------------

_I2C_BUS = 1
_MAX17043_ADDR = 0x36
_I2C_SLAVE = 0x0703                    # linux/i2c-dev.h ioctl
_REG_VCELL = 0x02
_REG_SOC = 0x04

_batt_lock = threading.Lock()
_batt_cache = {"t": 0.0, "v": {"present": False}}
_BATT_TTL = 5.0                        # seconds; the charge changes slowly


def _read_reg(fd: int, reg: int):
    try:
        os.write(fd, bytes([reg]))
        data = os.read(fd, 2)
    except OSError:
        return None
    if len(data) != 2:
        return None
    return (data[0] << 8) | data[1]


def _read_max17043() -> dict:
    dev = "/dev/i2c-%d" % _I2C_BUS
    if not os.path.exists(dev):
        return {"present": False}
    try:
        fd = os.open(dev, os.O_RDWR)
    except OSError:
        return {"present": False}
    try:
        fcntl.ioctl(fd, _I2C_SLAVE, _MAX17043_ADDR)
        soc = _read_reg(fd, _REG_SOC)
        vcell = _read_reg(fd, _REG_VCELL)
    except OSError:
        return {"present": False}
    finally:
        os.close(fd)
    if soc is None or vcell is None:
        return {"present": False}
    pct = (soc >> 8) + ((soc & 0xFF) / 256.0)
    pct = int(max(0, min(100, round(pct))))
    volts = round((vcell >> 4) * 1.25 / 1000.0, 2)   # 1.25 mV/LSB, 12-bit
    return {"present": True, "percent": pct, "volts": volts}


def battery() -> dict:
    """{present, percent, volts} — cached briefly. present=False when the bus
    is off or the gauge isn't wired."""
    now = time.monotonic()
    with _batt_lock:
        if now - _batt_cache["t"] < _BATT_TTL:
            return dict(_batt_cache["v"])
    v = _read_max17043()
    with _batt_lock:
        _batt_cache["t"] = now
        _batt_cache["v"] = v
    return dict(v)
