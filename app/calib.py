"""Touchscreen calibration.

Computes a libinput calibration matrix from on-screen taps and writes it to a
udev rule, so the user can recalibrate from the device itself.

Math: the browser reports where libinput *thinks* each tap landed. We show a
crosshair at a known target and the user touches it physically; the reported
(measured) point is offset. A least-squares affine fit maps measured->target
in normalized [0,1] coordinates. If a calibration already exists, the new fit
is composed on top of it so corrections stack correctly.
"""

import os
import re
import subprocess

RULE_PATH = "/etc/udev/rules.d/99-touch-calibration.rules"
DEVICE_NAME = "ADS7846 Touchscreen"
IDENTITY = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]


# ---- linear algebra (pure python, no numpy) --------------------------------

def _solve3(a, bx, by):
    """Solve the 3x3 system a·X = bx and a·Y = by (two right-hand sides)."""
    m = [row[:] + [bx[i], by[i]] for i, row in enumerate(a)]
    for col in range(3):
        piv = max(range(col, 3), key=lambda r: abs(m[r][col]))
        if abs(m[piv][col]) < 1e-12:
            raise ValueError("Точки калибровки вырождены (на одной линии?)")
        m[col], m[piv] = m[piv], m[col]
        pv = m[col][col]
        m[col] = [v / pv for v in m[col]]
        for r in range(3):
            if r != col:
                f = m[r][col]
                m[r] = [m[r][k] - f * m[col][k] for k in range(5)]
    x = [m[0][3], m[1][3], m[2][3]]
    y = [m[0][4], m[1][4], m[2][4]]
    return x, y


def fit_affine(points, w, h):
    """points: [{'measured':[mx,my], 'target':[tx,ty]}], w/h screen size.

    Returns a 6-float affine [a,b,c,d,e,f] mapping measured_norm -> target_norm.
    """
    if len(points) < 3:
        raise ValueError("Нужно минимум 3 точки калибровки")
    sxx = sxy = sx = syy = sy = n = 0.0
    tbx = [0.0, 0.0, 0.0]  # RHS for x: sum(m·tx)
    tby = [0.0, 0.0, 0.0]  # RHS for y: sum(m·ty)
    for p in points:
        mx, my = p["measured"][0] / w, p["measured"][1] / h
        tx, ty = p["target"][0] / w, p["target"][1] / h
        sxx += mx * mx; sxy += mx * my; sx += mx
        syy += my * my; sy += my; n += 1
        tbx[0] += mx * tx; tbx[1] += my * tx; tbx[2] += tx
        tby[0] += mx * ty; tby[1] += my * ty; tby[2] += ty
    a = [[sxx, sxy, sx], [sxy, syy, sy], [sx, sy, n]]
    cx, cy = _solve3(a, tbx, tby)
    return [cx[0], cx[1], cx[2], cy[0], cy[1], cy[2]]


def _compose(fit, cur):
    """fit ∘ cur (apply current calibration first, then the new fit)."""
    F = [[fit[0], fit[1], fit[2]], [fit[3], fit[4], fit[5]], [0, 0, 1]]
    C = [[cur[0], cur[1], cur[2]], [cur[3], cur[4], cur[5]], [0, 0, 1]]
    R = [[sum(F[i][k] * C[k][j] for k in range(3)) for j in range(3)] for i in range(3)]
    return [R[0][0], R[0][1], R[0][2], R[1][0], R[1][1], R[1][2]]


# ---- rule file -------------------------------------------------------------

def read_current():
    try:
        with open(RULE_PATH) as f:
            txt = f.read()
        m = re.search(r'LIBINPUT_CALIBRATION_MATRIX="([^"]+)"', txt)
        if m:
            vals = [float(x) for x in m.group(1).split()]
            if len(vals) == 6:
                return vals
    except FileNotFoundError:
        pass
    except (ValueError, OSError):
        pass
    return list(IDENTITY)


def _fmt(matrix):
    return " ".join(f"{v:.6g}" for v in matrix)


def write_rule(matrix):
    line = (f'SUBSYSTEM=="input", ATTRS{{name}}=="{DEVICE_NAME}", '
            f'ENV{{LIBINPUT_CALIBRATION_MATRIX}}="{_fmt(matrix)}"\n')
    os.makedirs(os.path.dirname(RULE_PATH), exist_ok=True)
    with open(RULE_PATH, "w") as f:
        f.write(line)


def _reload_udev():
    for cmd in (["udevadm", "control", "--reload-rules"], ["udevadm", "trigger"]):
        try:
            subprocess.run(cmd, check=False, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass


def apply(points, w, h):
    """Full flow: fit, compose with current, write rule. Returns a summary."""
    fit = fit_affine(points, w, h)
    cur = read_current()
    matrix = _compose(fit, cur)
    result = {"matrix": matrix, "fit": fit, "previous": cur}
    try:
        write_rule(matrix)
        _reload_udev()
        result["applied"] = True
        result["note"] = "Правило записано. Перезагрузите прибор, чтобы применить."
    except PermissionError:
        result["applied"] = False
        result["note"] = "Нет прав на запись правила (нужен root)."
    except OSError as e:
        result["applied"] = False
        result["note"] = f"Не удалось записать правило: {e}"
    return result


def reset():
    try:
        os.remove(RULE_PATH)
        _reload_udev()
        return {"ok": True}
    except FileNotFoundError:
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "note": str(e)}
