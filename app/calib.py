# Автор: Гудрат Мехдиев
# Версия проекта: см. app/__init__.py
"""Калибровка сенсорного экрана.

Вычисляет матрицу калибровки libinput по касаниям экрана и записывает её в
правило udev, чтобы пользователь мог откалибровать экран прямо с прибора.

Математика: браузер сообщает, куда libinput *думает*, что пришлось касание.
Мы показываем перекрестие в известной цели, пользователь физически касается её;
измеренная (сообщённая) точка смещена. Аффинная подгонка методом наименьших
квадратов отображает измеренное -> цель в нормированных координатах [0,1]. Если
калибровка уже есть, новая подгонка накладывается поверх неё, чтобы поправки
складывались корректно.
"""

import os
import re
import subprocess

RULE_PATH = "/etc/udev/rules.d/99-touch-calibration.rules"
DEVICE_NAME = "ADS7846 Touchscreen"
IDENTITY = [1.0, 0.0, 0.0, 0.0, 1.0, 0.0]


# ---- линейная алгебра (чистый python, без numpy) ---------------------------

def _solve3(a, bx, by):
    """Решить систему 3x3 a·X = bx и a·Y = by (две правые части) методом Гаусса."""
    m = [row[:] + [bx[i], by[i]] for i, row in enumerate(a)]
    for col in range(3):
        piv = max(range(col, 3), key=lambda r: abs(m[r][col]))   # выбор ведущего элемента
        if abs(m[piv][col]) < 1e-12:       # ведущий элемент ~0 — точки вырождены
            raise ValueError("Точки калибровки вырождены (на одной линии?)")
        m[col], m[piv] = m[piv], m[col]
        pv = m[col][col]
        m[col] = [v / pv for v in m[col]]
        for r in range(3):
            if r != col:                   # обнуляем столбец во всех строках, кроме ведущей
                f = m[r][col]
                m[r] = [m[r][k] - f * m[col][k] for k in range(5)]
    x = [m[0][3], m[1][3], m[2][3]]
    y = [m[0][4], m[1][4], m[2][4]]
    return x, y


def fit_affine(points, w, h):
    """points: [{'measured':[mx,my], 'target':[tx,ty]}], w/h — размер экрана.

    Возвращает 6 чисел аффинного преобразования [a,b,c,d,e,f], отображающего
    измеренные_норм -> целевые_норм.
    """
    if len(points) < 3:                    # для аффинной подгонки нужно минимум 3 точки
        raise ValueError("Нужно минимум 3 точки калибровки")
    sxx = sxy = sx = syy = sy = n = 0.0
    tbx = [0.0, 0.0, 0.0]  # правая часть для x: сумма(m·tx)
    tby = [0.0, 0.0, 0.0]  # правая часть для y: сумма(m·ty)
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
    """fit ∘ cur — сначала применяется текущая калибровка, затем новая подгонка."""
    F = [[fit[0], fit[1], fit[2]], [fit[3], fit[4], fit[5]], [0, 0, 1]]
    C = [[cur[0], cur[1], cur[2]], [cur[3], cur[4], cur[5]], [0, 0, 1]]
    R = [[sum(F[i][k] * C[k][j] for k in range(3)) for j in range(3)] for i in range(3)]
    return [R[0][0], R[0][1], R[0][2], R[1][0], R[1][1], R[1][2]]


# ---- файл правила udev -----------------------------------------------------

def read_current():
    """Прочитать текущую матрицу калибровки из правила udev; матрица-единица, если правила нет."""
    try:
        with open(RULE_PATH) as f:
            txt = f.read()
        m = re.search(r'LIBINPUT_CALIBRATION_MATRIX="([^"]+)"', txt)
        if m:                              # в правиле нашлась строка матрицы
            vals = [float(x) for x in m.group(1).split()]
            if len(vals) == 6:             # корректная матрица из 6 чисел
                return vals
    except FileNotFoundError:
        pass
    except (ValueError, OSError):
        pass
    return list(IDENTITY)


def _fmt(matrix):
    """Отформатировать 6 чисел матрицы в строку для правила udev."""
    return " ".join(f"{v:.6g}" for v in matrix)


def write_rule(matrix):
    """Записать правило udev с заданной матрицей калибровки (создав каталог при необходимости)."""
    line = (f'SUBSYSTEM=="input", ATTRS{{name}}=="{DEVICE_NAME}", '
            f'ENV{{LIBINPUT_CALIBRATION_MATRIX}}="{_fmt(matrix)}"\n')
    os.makedirs(os.path.dirname(RULE_PATH), exist_ok=True)
    with open(RULE_PATH, "w") as f:
        f.write(line)


def _reload_udev():
    """Перечитать правила udev и применить их, чтобы новая калибровка вступила в силу."""
    for cmd in (["udevadm", "control", "--reload-rules"], ["udevadm", "trigger"]):
        try:
            subprocess.run(cmd, check=False, timeout=15)
        except (OSError, subprocess.SubprocessError):
            pass


def apply(points, w, h):
    """Полный цикл: подгонка, наложение на текущую калибровку, запись правила. Возвращает сводку."""
    fit = fit_affine(points, w, h)
    cur = read_current()
    matrix = _compose(fit, cur)
    result = {"matrix": matrix, "fit": fit, "previous": cur}
    try:
        write_rule(matrix)
        _reload_udev()
        result["applied"] = True
        result["note"] = "Правило записано. Перезагрузите прибор, чтобы применить."
    except PermissionError:                # нет прав на запись в /etc (нужен root)
        result["applied"] = False
        result["note"] = "Нет прав на запись правила (нужен root)."
    except OSError as e:
        result["applied"] = False
        result["note"] = f"Не удалось записать правило: {e}"
    return result


def reset():
    """Удалить правило калибровки и перечитать udev (сброс к заводской калибровке)."""
    try:
        os.remove(RULE_PATH)
        _reload_udev()
        return {"ok": True}
    except FileNotFoundError:              # правила и так нет — считаем успехом
        return {"ok": True}
    except OSError as e:
        return {"ok": False, "note": str(e)}
