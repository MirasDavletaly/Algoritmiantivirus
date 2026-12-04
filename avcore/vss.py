"""Теневые копии томов (VSS) — чтение файлов, занятых другими процессами (кусты реестра, базы, журналы).

Копия создаётся лениво, при первом занятом файле на томе, одна на том и на весь скан, и удаляется в close().
Удаляются только копии, созданные этим процессом (по ID) — точки восстановления пользователя не трогаются.
Нужны права администратора и служба «Теневое копирование тома» (запускается по требованию).
"""
import logging
import re
import threading

from .winapi import volume_guid, volume_root

log = logging.getLogger(__name__)

GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")
CREATE_ERRORS = {
    1: "отказано в доступе (нужны права администратора)", 2: "неверный аргумент", 3: "том не найден",
    4: "том не поддерживает теневые копии", 5: "контекст не поддерживается", 6: "недостаточно места",
    7: "том используется", 8: "достигнут лимит теневых копий", 9: "уже идёт другая операция VSS",
    10: "поставщик VSS отказал", 11: "поставщик VSS не зарегистрирован", 12: "сбой поставщика VSS",
}


class VssError(Exception):
    pass


def _wmi():
    import pythoncom
    import win32com.client
    pythoncom.CoInitialize()   # в каждом потоке свой COM; повторный вызов безопасен
    return win32com.client.GetObject(r"winmgmts:{impersonationLevel=impersonate}!\\.\root\cimv2")


def _provider_installed() -> bool:
    """Есть ли служба программного поставщика VSS. Её удаляют «оптимизаторы» Windows и некоторые ВПО;
    тогда Create отвечает невнятным «том не поддерживается»."""
    import winreg
    try:
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services\swprv").Close()
        return True
    except OSError:
        return False


def create(volume: str) -> tuple[str, str]:
    """Создать теневую копию тома ('C:\\'). Возвращает (ID, устройство копии)."""
    try:
        wmi = _wmi()
        cls = wmi.Get("Win32_ShadowCopy")
        params = cls.Methods_("Create").InParameters.SpawnInstance_()
        params.Properties_.Item("Volume").Value = volume
        params.Properties_.Item("Context").Value = "ClientAccessible"
        out = cls.ExecMethod_("Create", params)
        rc = out.Properties_.Item("ReturnValue").Value
        if rc and not _provider_installed():
            raise VssError("служба swprv («Программный поставщик теневого копирования») удалена из системы — "
                           "теневые копии и точки восстановления на этом компьютере не работают")
        if rc:
            raise VssError(f"теневая копия не создана: {CREATE_ERRORS.get(rc, f'код {rc}')}")
        sid = out.Properties_.Item("ShadowID").Value
        if not GUID_RE.fullmatch(sid or ""):
            raise VssError(f"WMI вернул некорректный ID теневой копии: {sid!r}")
        return sid, wmi.Get(f"Win32_ShadowCopy.ID='{sid}'").DeviceObject
    except ImportError:
        raise VssError("нет pywin32 (pip install pywin32)") from None
    except VssError:
        raise
    except Exception as e:   # pywintypes.com_error: служба VSS отключена, нет WMI (WinPE) и т.п.
        raise VssError(f"ошибка WMI/VSS: {e}") from None


def delete(sid: str) -> None:
    if not GUID_RE.fullmatch(sid):
        raise ValueError(sid)
    _wmi().Get(f"Win32_ShadowCopy.ID='{sid}'").Delete_()


class Snapshots:
    """Пути внутри теневых копий. Потокобезопасно: копия тома создаётся один раз, ошибка тоже запоминается."""

    def __init__(self):
        self._lock = threading.Lock()
        # GUID тома → (ID, устройство) | текст ошибки. Строка, а не исключение: трассировка держала бы
        # COM-объекты до выхода из Python, и они освобождались бы уже после завершения COM.
        self._vols: dict[str, tuple[str, str] | str] = {}
        self.errors: list[str] = []   # для отчёта: почему копия не создалась

    def translate(self, path: str) -> str:
        """'\\\\?\\C:\\dir\\f' → '\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopyN\\dir\\f'. Бросает VssError."""
        try:
            root = volume_root(path)
            guid = volume_guid(root)
        except OSError as e:
            raise VssError(f"не удалось определить том: {e}") from None
        with self._lock:
            snap = self._vols.get(guid)
            if snap is None:
                try:
                    # в документации WMI том задаётся как 'C:\'; GUID — только ключ, общий для буквы и папки подключения
                    snap = create(root[4:] if root.startswith('\\\\?\\') else root)
                    log.warning("Создана временная теневая копия %s тома %s (удалится после проверки; если "
                                "проверка прервётся аварийно: vssadmin delete shadows /shadow=%s)", snap[0], root, snap[0])
                except VssError as e:
                    snap = str(e)
                    shown = root[4:] if root.startswith('\\\\?\\') else root
                    self.errors.append(f"том {shown}: {snap}")
                    log.info("Теневая копия тома %s недоступна: %s", shown, snap)
                self._vols[guid] = snap
        if isinstance(snap, str):
            raise VssError(snap)
        return snap[1] + "\\" + path[len(root):]

    def close(self) -> None:
        with self._lock:
            for snap in self._vols.values():
                if isinstance(snap, tuple):
                    try:
                        delete(snap[0])
                        log.info("Теневая копия %s удалена", snap[0])
                    except Exception as e:
                        log.error("Не удалось удалить теневую копию %s: %s. Удалите вручную: "
                                  "vssadmin delete shadows /shadow=%s", snap[0], e, snap[0])
            self._vols.clear()
