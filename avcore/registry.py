"""Чтение реестра по строковым путям 'HKLM\\…' и 'HKU\\<SID>\\…'.

Сейчас источник один — живой реестр (winreg). На этапе 7 рядом появится второй — кусты с диска (regipy)
с тем же интерфейсом: одинаковые проверки на двух источниках и сравнение результатов (cross-view).
Отсутствующий ключ — пустой результат; ключ без доступа — тоже пустой, а путь записывается в denied
(вызывающий покажет его в «не удалось проверить»).
"""
import os
import re
import winreg

ROOTS = {"HKLM": winreg.HKEY_LOCAL_MACHINE, "HKU": winreg.HKEY_USERS}
USER_SID = re.compile(r"S-1-(5-21|12-1)-[\d-]+")   # локальные/доменные и Entra ID (Azure AD) учётные записи
PROFILE_LIST = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList"


class LiveRegistry:
    def __init__(self):
        self.denied: list[str] = []

    def _open(self, path: str):
        root, _, sub = path.partition("\\")
        return winreg.OpenKey(ROOTS[root], sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)

    def _read(self, path: str, fn, default):
        try:
            with self._open(path) as k:
                return fn(k)
        except FileNotFoundError:
            return default
        except PermissionError:
            self.denied.append(path)
            return default

    def subkeys(self, path: str) -> list[str]:
        return self._read(path, lambda k: [winreg.EnumKey(k, i) for i in range(winreg.QueryInfoKey(k)[0])], [])

    def values(self, path: str) -> list[tuple[str, object]]:
        """[(имя, данные)]. REG_EXPAND_SZ не раскрывается, REG_MULTI_SZ — список строк."""
        return self._read(path, lambda k: [winreg.EnumValue(k, i)[:2] for i in range(winreg.QueryInfoKey(k)[1])], [])

    def value(self, path: str, name: str = ""):
        return self._read(path, lambda k: winreg.QueryValueEx(k, name)[0], None)

    def exists(self, path: str) -> bool:
        return self._read(path, lambda k: True, False)

    def profiles(self) -> list[tuple[str, str]]:
        """Все профили компьютера (и вышедших пользователей): [(SID, папка профиля)]."""
        out = []
        for sid in self.subkeys(PROFILE_LIST):
            if USER_SID.fullmatch(sid):
                out.append((sid, self.value(f"{PROFILE_LIST}\\{sid}", "ProfileImagePath") or ""))
        return out

    def users(self) -> list[tuple[str, str, str]]:
        """Загруженные кусты пользователей: [(SID, имя, папка профиля)]. Кусты вышедших пользователей
        не загружены — их автозапуск этот источник не видит (офлайн-проверка читает NTUSER.DAT с диска)."""
        loaded = set(self.subkeys("HKU"))
        return [(sid, prof.rsplit("\\", 1)[-1] or sid, prof) for sid, prof in self.profiles() if sid in loaded]
