"""Точка восстановления Windows перед лечением (System Restore: SRSetRestorePointW, список — WMI root\\default).

Результат всегда честный: создана / Windows не стала создавать новую (есть точка моложе суток) / не создана и
почему. Решение, продолжать ли без точки, принимает пользователь — модуль только сообщает.
"""
import ctypes
from ctypes import wintypes
from datetime import datetime, timedelta, timezone

from .i18n import Texts, tr
from .winapi import is_admin

BEGIN_SYSTEM_CHANGE, END_SYSTEM_CHANGE = 100, 101
MODIFY_SETTINGS = 12
REASONS = Texts({
    1058: ("восстановление системы отключено: «Защита системы» выключена для системного диска или запрещена политикой",
           "System Restore is off: \"System Protection\" is turned off for the system drive or blocked by a policy"),
    1060: ("служба восстановления системы не установлена", "the System Restore service is not installed"),
    1460: ("служба восстановления системы не ответила вовремя", "the System Restore service did not respond in time"),
    112: ("на диске не хватает места для точки восстановления", "not enough disk space for a restore point"),
})


class _Info(ctypes.Structure):          # RESTOREPOINTINFOW, srrestoreptapi.h: #pragma pack(1)
    _pack_ = 1
    _fields_ = [("event", wintypes.DWORD), ("type", wintypes.DWORD), ("seq", ctypes.c_int64),
                ("desc", ctypes.c_wchar * 256)]


class _Status(ctypes.Structure):        # STATEMGRSTATUS
    _pack_ = 1
    _fields_ = [("status", wintypes.UINT), ("seq", ctypes.c_int64)]


def _call(event: int, seq: int = 0, desc: str = "") -> tuple[bool, int, int]:
    """SRSetRestorePointW → (успех, код ошибки, номер точки). OSError — нет srclient.dll."""
    info, st = _Info(event, MODIFY_SETTINGS, seq, desc[:255]), _Status()
    ok = ctypes.WinDLL("srclient").SRSetRestorePointW(ctypes.byref(info), ctypes.byref(st))
    return bool(ok), st.status, st.seq


def _wmi_time(s: str) -> datetime:
    """«20261204103000.123456-000» (CIM_DATETIME, смещение в минутах) → время UTC."""
    t = datetime.strptime(s[:14], "%Y%m%d%H%M%S")
    return (t - timedelta(minutes=int(s[21:] or 0))).replace(tzinfo=timezone.utc)


def points() -> list[tuple[int, datetime, str]]:
    """[(номер, время UTC, описание)] по возрастанию номера. Нужен администратор."""
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()
    w = win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\default")
    return sorted((int(p.SequenceNumber), _wmi_time(str(p.CreationTime)), str(p.Description))
                  for p in w.InstancesOf("SystemRestore"))


def _list() -> list | None:
    try:
        return points()
    except Exception:       # noqa: BLE001 — WMI без службы/прав: список просто неизвестен
        return None


def _local(t: datetime) -> str:
    return t.astimezone().strftime("%d.%m.%Y %H:%M")


def create(description: str) -> tuple[bool, str]:
    """Создать точку восстановления → (есть ли точка, к которой можно откатиться, объяснение)."""
    if not is_admin():
        return False, tr("точку восстановления создаёт только администратор — запустите программу от администратора",
                         "only an administrator can create a restore point — run the program as administrator")
    before = _list()
    try:
        ok, code, seq = _call(BEGIN_SYSTEM_CHANGE, 0, description)
    except OSError as e:
        return False, tr(f"восстановление системы недоступно (srclient.dll: {e})",
                         f"System Restore is not available (srclient.dll: {e})")
    if not ok:
        return False, REASONS.get(code) or tr(f"Windows вернула ошибку {code}: {ctypes.FormatError(code).strip()}",
                                              f"Windows returned error {code}: {ctypes.FormatError(code).strip()}")
    _call(END_SYSTEM_CHANGE, seq)
    after = _list()
    if after is None:
        return True, tr(f"точка восстановления №{seq} создана (список точек проверить не удалось)",
                        f"restore point #{seq} created (could not check the list of restore points)")
    now = datetime.now(timezone.utc)
    if before is not None:
        new = [p for p in after if p[0] not in {q[0] for q in before}]
    else:
        new = [p for p in after if p[2] == description[:255] and now - p[1] < timedelta(minutes=10)]
    if new:
        return True, tr(f"создана точка восстановления №{new[-1][0]} «{new[-1][2]}», {_local(new[-1][1])}",
                        f"restore point #{new[-1][0]} \"{new[-1][2]}\" created, {_local(new[-1][1])}")
    if after:
        num, when, desc = after[-1]
        if now - when < timedelta(hours=24):
            return True, tr(f"Windows не создала новую точку: последняя (№{num} «{desc}», {_local(when)}) моложе суток — "
                            f"чаще раза в сутки Windows их не создаёт. Откатиться можно к ней",
                            f"Windows did not create a new restore point: the last one (#{num} \"{desc}\", {_local(when)}) "
                            f"is less than a day old — Windows creates at most one a day. You can roll back to it")
    return False, tr("Windows сообщила об успехе, но точки восстановления нет — проверьте, включена ли «Защита системы» "
                     "для диска C: (Панель управления → Система → Защита системы)",
                     "Windows reported success, but there is no restore point — check that \"System Protection\" is on "
                     "for drive C: (Control Panel → System → System Protection)")
