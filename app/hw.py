# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Опциональное бортовое железо: датчик заряда LiPo-аккумулятора MAX17043 (%)
по шине I2C и *активный* зуммер на выводе GPIO для звуковой обратной связи.

Всё здесь деградирует мягко: если шина I2C выключена, датчик не подключён или
отсутствует pinctrl/вывод — функции просто сообщают «нет устройства» / ничего
не делают, а не падают. Только стандартная библиотека: заряд читается прямо из
/dev/i2c-N через fcntl ioctl (без зависимости smbus), а зуммер управляется через
CLI `pinctrl` (он удерживает уровень вывода после выхода) — так же, как остальной
проект обращается к системным утилитам.

Подключение железа (задаётся сборщиком прибора):
  * Зуммер: активный зуммер через NPN-транзистор, база которого на GPIO18
    (BCM, физический вывод 12) через резистор ~1 кОм. GPIO high -> зуммер вкл.
  * MAX17043: I2C (SDA=GPIO2, SCL=GPIO3 -> шина 1) по адресу 0x36. Требует
    `dtparam=i2c_arm=on` в config.txt и перезагрузки перед первым чтением.

У активного зуммера один фиксированный тон, поэтому три сигнала различаются
*ритмом* (число и длина импульсов), а не высотой тона.
"""

import fcntl
import os
import shutil
import subprocess
import threading
import time

# ---- зуммер ---------------------------------------------------------------

BUZZER_GPIO = 18                       # нумерация BCM (физический вывод 12)
PINCTRL = shutil.which("pinctrl")

# длительности включения (мс) для каждого импульса; импульсы разделяет пауза 70 мс
_PATTERNS = {
    "click": [18],                     # один короткий тик — «кнопка нажата»
    "done":  [70, 70, 180],            # бип-бип-бииип — «анализ завершён»
    "boot":  [220, 110, 220, 110, 340],  # длинный джингл — «система запущена»
}
_GAP_S = 0.07
_beep_lock = threading.Lock()


def _pin(level: str) -> None:
    """Выставить уровень вывода зуммера (`pinctrl set 18 op dh|dl`); уровень держится после выхода."""
    subprocess.run([PINCTRL, "set", str(BUZZER_GPIO), "op", level],
                   capture_output=True, timeout=2)


def _play(pattern: list) -> None:
    """Проиграть последовательность импульсов (в мс) на зуммере, разделяя их паузой _GAP_S."""
    with _beep_lock:
        try:
            _pin("dl")
            for i, on in enumerate(pattern):
                _pin("dh")
                time.sleep(on / 1000.0)
                _pin("dl")
                if i < len(pattern) - 1:   # паузу вставляем между импульсами, но не после последнего
                    time.sleep(_GAP_S)
        except (OSError, subprocess.SubprocessError):
            pass


def beep(kind: str) -> bool:
    """Проиграть один из именованных сигналов в фоновом потоке, чтобы вызывающий
    код не блокировался. Возвращает False, если управление зуммером недоступно."""
    pattern = _PATTERNS.get(kind)
    if not pattern or not PINCTRL:         # неизвестный сигнал или нет pinctrl — тихо выходим
        return False
    threading.Thread(target=_play, args=(pattern,), daemon=True).start()
    return True


def buzzer_available() -> bool:
    """True, если в системе есть утилита pinctrl (значит, зуммером можно управлять)."""
    return bool(PINCTRL)


# ---- аккумулятор (датчик заряда MAX17043 по I2C) ---------------------------

_I2C_BUS = 1
_MAX17043_ADDR = 0x36
_I2C_SLAVE = 0x0703                    # ioctl из linux/i2c-dev.h
_REG_VCELL = 0x02
_REG_SOC = 0x04

_batt_lock = threading.Lock()
_batt_cache = {"t": 0.0, "v": {"present": False}}
_BATT_TTL = 5.0                        # секунды; заряд меняется медленно


def _read_reg(fd: int, reg: int):
    """Прочитать 16-битный регистр датчика по открытому дескриптору I2C; None при ошибке."""
    try:
        os.write(fd, bytes([reg]))
        data = os.read(fd, 2)
    except OSError:
        return None
    if len(data) != 2:                     # пришло меньше двух байт — чтение не удалось
        return None
    return (data[0] << 8) | data[1]


def _read_max17043() -> dict:
    """Прочитать заряд (%) и напряжение с датчика MAX17043; {'present': False}, если его нет."""
    dev = "/dev/i2c-%d" % _I2C_BUS
    if not os.path.exists(dev):            # шина I2C не включена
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
    if soc is None or vcell is None:       # регистр не прочитался — датчика фактически нет
        return {"present": False}
    pct = (soc >> 8) + ((soc & 0xFF) / 256.0)
    pct = int(max(0, min(100, round(pct))))   # ограничиваем диапазоном 0..100
    volts = round((vcell >> 4) * 1.25 / 1000.0, 2)   # 1.25 мВ/младший разряд, 12 бит
    return {"present": True, "percent": pct, "volts": volts}


def health() -> dict:
    """Состояние самого прибора: {cpu_temp °C, mem_free_mb, mem_total_mb, uptime сек}.
    Читает /sys и /proc; любое недоступное значение остаётся None (на не-Linux тоже)."""
    out = {"cpu_temp": None, "mem_free_mb": None, "mem_total_mb": None, "uptime": None}
    try:
        with open("/sys/class/thermal/thermal_zone0/temp") as f:
            out["cpu_temp"] = round(int(f.read().strip()) / 1000)
    except (OSError, ValueError):
        pass
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                info[k] = int(v.split()[0])            # значения в кБ
        out["mem_total_mb"] = round(info["MemTotal"] / 1024)
        out["mem_free_mb"] = round(info.get("MemAvailable", info.get("MemFree", 0)) / 1024)
    except (OSError, ValueError, KeyError, IndexError):
        pass
    try:
        with open("/proc/uptime") as f:
            out["uptime"] = int(float(f.read().split()[0]))
    except (OSError, ValueError, IndexError):
        pass
    return out


def battery() -> dict:
    """{present, percent, volts} — с коротким кэшем. present=False, когда шина
    выключена или датчик не подключён."""
    now = time.monotonic()
    with _batt_lock:
        if now - _batt_cache["t"] < _BATT_TTL:   # отдаём кэш, пока он свежий
            return dict(_batt_cache["v"])
    v = _read_max17043()
    with _batt_lock:
        _batt_cache["t"] = now
        _batt_cache["v"] = v
    return dict(v)
