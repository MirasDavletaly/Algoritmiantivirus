"""Разбор командных строк (автозапуск и процессы).

parse() возвращает исполняемый файл, «настоящую нагрузку» и признаки. Для системных посредников
(rundll32, regsvr32, mshta, wscript/cscript, powershell, cmd) подписанный бинарник Microsoft ничего не говорит —
оценивается аргумент: какую DLL/скрипт он запускает и что написано в команде.
"""
import base64
import binascii
import ctypes
import os
import re
from dataclasses import dataclass, field

from .i18n import Texts, tr

# Пути системы, которую проверяем. Обычно это работающая Windows; в офлайн-режиме (use_target) — другая
# установка Windows, чей системный диск подключён папкой ROOT (флешка WinPE, диск другого компьютера).
# ponytail: состояние модуля — одна цель на процесс (avscan offline); тесты возвращают use_live()
ROOT = WINDIR = SYSTEM32 = USERS_DIR = ""
SEARCH_DIRS: list[str] = []
PROGRAM_DIRS: tuple = ()
TARGET = None        # офлайн: (регулярка «C:\» целевой системы, на что её менять, переменные окружения цели)


def _set(windir: str, users: str, programs: tuple, root: str) -> None:
    global ROOT, WINDIR, SYSTEM32, USERS_DIR, SEARCH_DIRS, PROGRAM_DIRS
    ROOT, WINDIR, USERS_DIR = root, windir, users
    SYSTEM32 = os.path.join(windir, "System32")
    SEARCH_DIRS = [SYSTEM32, windir, os.path.join(SYSTEM32, "Wbem"), os.path.join(SYSTEM32, r"WindowsPowerShell\v1.0")]
    PROGRAM_DIRS = tuple(os.path.normcase(p + "\\") for p in programs if p)


def use_live() -> None:
    global TARGET
    TARGET = None
    e = os.environ.get
    _set(e("SystemRoot", r"C:\Windows"), os.path.dirname(e("PUBLIC", r"C:\Users\Public")),
         (e("ProgramFiles", r"C:\Program Files"), e("ProgramFiles(x86)", r"C:\Program Files (x86)")),
         e("SystemDrive", "C:") + "\\")


def use_target(drive: str, root: str, env: dict[str, str]) -> None:
    """Офлайн: пути целевой системы с диска drive ('C:') лежат в папке root ('E:\\' или любая папка).
    env — её переменные окружения (как записаны в её реестре, пути от drive)."""
    global TARGET
    drive, root = drive.rstrip("\\").upper() + "\\", root.rstrip("\\") + "\\"
    if root.lower() == drive.lower():
        rx = None                                  # цель на той же букве — пути совпадают
    else:                                          # повторная замена не должна портить уже заменённое
        tail = root[3:] if root[:3].lower() == drive.lower() else ""
        rx = re.compile(r"(?<![\w\\])" + re.escape(drive) + (f"(?!{re.escape(tail)})" if tail else ""), re.I)
    TARGET = (rx, root, {})
    env = {k.upper(): host(v) for k, v in env.items()}
    TARGET = (rx, root, env)
    _set(env["SYSTEMROOT"], env.get("PROFILESDIRECTORY", root + "Users"),
         (env.get("PROGRAMFILES", ""), env.get("PROGRAMFILES(X86)", "")), root)


def host(text: str) -> str:
    """Пути целевой системы в тексте → пути на этом компьютере (офлайн); иначе без изменений.
    Меняется только системный диск цели: пути на других её дисках не сопоставить."""
    if TARGET is None or TARGET[0] is None:
        return text
    return TARGET[0].sub(lambda _: TARGET[1], text)


LOLBINS_NET = frozenset({"mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "wscript.exe", "cscript.exe"})
CMD_BUILTINS = frozenset("""assoc break cd chdir cls color copy date del dir echo endlocal erase exit for ftype goto
if md mkdir mklink move path pause popd prompt pushd rd rem ren rename rmdir set setlocal shift time title type ver
verify vol""".split())
SCRIPT_EXT = frozenset({".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".bat", ".cmd", ".hta"})

# Признаки в тексте команды: (регулярное выражение, баллы, объяснение[, слабый]). Баллы не снижаются подписью —
# речь о том, ЧТО запускается, а не о файле. Слабые признаки обычны у инструментов разработчика и установщиков
# (Claude Code, VS Code, npm): в команде, которую запустила подписанная программа, они не считаются
# (processes.trusted_launcher). Сильные — загрузка, -EncodedCommand, certutil, mshta… — считаются всегда.
# Объяснения — в REASON по ключу правила (на текущем языке).
REASON = Texts({
    "encoded": ("PowerShell с закодированной командой (-EncodedCommand) — так прячут содержимое",
                "PowerShell with an encoded command (-EncodedCommand), a way to hide what it does"),
    "download": ("команда скачивает данные из интернета", "the command downloads data from the internet"),
    "iex": ("строка выполняется как код (Invoke-Expression)", "a string is run as code (Invoke-Expression)"),
    "base64": ("в команде декодируется base64", "the command decodes base64"),
    "hidden": ("окно PowerShell скрыто", "the PowerShell window is hidden"),
    "bypass": ("отключена политика выполнения PowerShell", "the PowerShell execution policy is turned off"),
    "url": ("в команде — адрес в интернете (загрузка при запуске)",
            "the command contains an internet address (download at launch)"),
    "script": ("скрипт записан прямо в командной строке (javascript:/vbscript:)",
               "a script is written right in the command line (javascript:/vbscript:)"),
    "squiblydoo": ("regsvr32 загружает скриптлет — техника Squiblydoo, обход контроля приложений",
                   "regsvr32 loads a scriptlet: the Squiblydoo technique, a way around application control"),
    "mshtml": ("rundll32 выполняет HTML-приложение (скрипт) через mshtml",
               "rundll32 runs an HTML application (a script) through mshtml"),
    "certutil": ("certutil скачивает или декодирует файл — частый приём загрузчиков",
                 "certutil downloads or decodes a file, a common downloader trick"),
    "bitsadmin": ("bitsadmin скачивает файл", "bitsadmin downloads a file"),
    "headless": ("conhost --headless — запуск без окна", "conhost --headless: runs without a window"),
    # Раскодированная команда оценивается по содержимому (правила ниже применяются и к нему) — сама кодировка тогда
    # слабый признак: так передают скрипты Claude Code, VS Code и установщики. Не раскодированная — сильный.
    "encoded_read": ("PowerShell с закодированной командой (-EncodedCommand); раскодирована, содержимое проверено",
                     "PowerShell with an encoded command (-EncodedCommand); decoded, contents checked"),
})
RULES = [
    (r"(^|\s)-(e|ec|en|enc|enco|encodedcommand)\s+[a-z0-9+/=]{16,}", 40, "encoded"),
    (r"downloadstring|downloadfile|downloaddata|invoke-webrequest|\biwr\b|invoke-restmethod|\birm\b|net\.webclient"
     r"|start-bitstransfer|\bwget\b|\bcurl\b", 35, "download"),
    (r"\biex\b|invoke-expression", 30, "iex", True),
    (r"frombase64string", 20, "base64", True),
    (r"(^|\s)-w(i|in|ind|indo|indow|indows|indowst|indowsty|indowstyl|indowstyle)?\s+(hidden|1)\b", 15, "hidden", True),
    (r"(^|\s)-(ep|exec|executionpolicy)\s+bypass", 10, "bypass", True),
    (r"https?://|\\\\[^\\\s]+@ssl\\|\\\\[^\\\s]+\\davwwwroot", 25, "url"),
    (r"javascript:|vbscript:", 50, "script"),
    (r"scrobj\.dll|/i:\s*https?:", 50, "squiblydoo"),
    (r"mshtml,\s*#?runhtmlapplication", 50, "mshtml"),
    (r"certutil[^|&]*(-urlcache|-decode|-decodehex)", 40, "certutil"),
    (r"bitsadmin[^|&]*/(transfer|addfile)", 30, "bitsadmin"),
    (r"--headless", 20, "headless", True),      # так же работают терминалы VS Code
]
# Тексты слабых признаков на обоих языках: processes сравнивает с ними объяснения из parse() (t in WEAK)
WEAK = frozenset(text for k in [k for _, _, k, *weak in RULES if weak] + ["encoded_read"]
                 for text in REASON.pairs()[k])
RULES = [(re.compile(r, re.I), p, k) for r, p, k, *_ in RULES]

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
kernel32.ExpandEnvironmentStringsW.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint]
use_live()


@dataclass
class Parsed:
    image: str = ""          # исполняемый файл (полный путь, если найден)
    args: str = ""
    target: str = ""         # файл, который реально выполняется: image, а для посредников — DLL/скрипт
    rules: list = field(default_factory=list)    # [(баллы, объяснение)]
    decoded: str = ""        # раскодированный -EncodedCommand PowerShell


def expand(s: str, profile: str = "") -> str:
    """Раскрыть %ПЕРЕМЕННЫЕ%. profile — папка профиля другого пользователя (для его HKCU)."""
    if profile:
        for var, sub in (("USERPROFILE", ""), ("APPDATA", r"\AppData\Roaming"), ("LOCALAPPDATA", r"\AppData\Local"),
                         ("TEMP", r"\AppData\Local\Temp"), ("TMP", r"\AppData\Local\Temp")):
            s = re.sub(f"%{var}%", lambda _: profile + sub, s, flags=re.I)
    if TARGET is not None:      # офлайн: переменные целевой системы, а не этого компьютера
        return host(re.sub(r"%([^%\s]+)%", lambda m: TARGET[2].get(m[1].upper(), m[0]), s))
    buf = ctypes.create_unicode_buffer(32768)
    return buf.value if kernel32.ExpandEnvironmentStringsW(s, buf, len(buf)) else s


def normalize(path: str) -> str:
    """Пути из реестра служб и драйверов → обычный путь Win32."""
    p = path.strip().strip('"')
    low = p.lower()
    if low.startswith("\\systemroot\\"):
        p = WINDIR + p[11:]
    elif low.startswith("\\??\\") or low.startswith("\\\\?\\"):
        p = p[4:]
    elif low.startswith(("system32\\", "syswow64\\")):
        p = os.path.join(WINDIR, p)
    return host(p)


def find_file(name: str, extra_dirs: tuple = ()) -> str:
    """Полный путь к файлу: как есть (если путь), иначе поиск как у Windows. Не найден — исходное имя."""
    name = normalize(name)
    cands = [name] if os.path.splitext(name)[1] else [name + ".exe", name]
    if os.path.isabs(name):
        return next((c for c in cands if os.path.isfile(c)), name)
    path = TARGET[2].get("PATH", "") if TARGET is not None else os.environ.get("PATH", "")
    for d in (*extra_dirs, *SEARCH_DIRS, *path.split(os.pathsep)):
        for c in cands:
            full = os.path.join(d, c)
            if d and os.path.isfile(full):
                return full
    return name


def system_twin(path: str) -> bool:
    """Файл назван как файл из System32/SysWOW64, но лежит вне папки Windows и вне Program Files
    (маскировка, подмена DLL). В Program Files без прав администратора не записать, а программы там законно
    носят свои find.exe/sort.exe/version.dll (Git, MSYS2, игры) — их не считаем."""
    base = os.path.basename(path)
    low = os.path.normcase(path)
    return bool(base) and os.path.isabs(path) and \
        not low.startswith((os.path.normcase(WINDIR + "\\"),) + PROGRAM_DIRS) and \
        any(os.path.isfile(os.path.join(d, base)) for d in (SYSTEM32, os.path.join(WINDIR, "SysWOW64")))


def split(cmd: str) -> tuple[str, str]:
    """(исполняемый файл, аргументы). Путь без кавычек с пробелами разбирается как в CreateProcess:
    'C:\\Program Files\\A\\a.exe -x' — пробуется по одному слову, пока не найдётся существующий файл."""
    cmd = cmd.strip()
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        if end < 0:
            return cmd[1:], ""
        return cmd[1:end], cmd[end + 1:].strip()
    words = cmd.split(" ")
    if re.match(r"[a-z]:\\|\\\\|\\systemroot\\|\\\?\?\\", cmd, re.I):
        for i in range(1, len(words) + 1):
            cand = normalize(" ".join(words[:i]))
            if os.path.isfile(cand) or (not os.path.splitext(cand)[1] and os.path.isfile(cand + ".exe")):
                return " ".join(words[:i]), " ".join(words[i:]).strip()
        for i, w in enumerate(words):   # файла нет: путь — до первого слова с расширением исполняемого файла
            if re.search(r"\.(exe|com|bat|cmd|dll|sys|scr|cpl|ps1|vbs|js|hta)$", w, re.I):
                return " ".join(words[:i + 1]), " ".join(words[i + 1:]).strip()
    return words[0], " ".join(words[1:]).strip()


def tokens(args: str) -> list[str]:
    """Аргументы с учётом кавычек (упрощённо, без экранирования \\")."""
    return [a or b for a, b in re.findall(r'"([^"]*)"|(\S+)', args)]


def _first_plain(toks: list[str]) -> str:
    return next((t for t in toks if not t.startswith(("/", "-"))), "")


def _decode_ps(b64: str) -> str:
    try:
        return base64.b64decode(b64 + "=" * (-len(b64) % 4)).decode("utf-16-le", "replace")
    except (binascii.Error, ValueError):
        return ""


def parse(cmd: str, profile: str = "", depth: int = 0) -> Parsed:
    text = expand(cmd, profile)
    image, args = split(text)
    p = Parsed(image=find_file(image), args=args)
    p.target = p.image
    name = os.path.basename(p.image).lower()
    toks = tokens(args)
    low = [t.lower() for t in toks]

    if name == "rundll32.exe" and toks:
        dll = _first_plain(toks).split(",")[0]          # «rundll32 /d acproxy.dll,Функция»
        if dll and not dll.lower().startswith(("javascript:", "vbscript:")):
            p.target = find_file(dll if os.path.splitext(dll)[1] else dll + ".dll")
    elif name == "regsvr32.exe":
        dll = _first_plain(toks)
        if dll:
            p.target = find_file(dll)
    elif name in ("mshta.exe", "wscript.exe", "cscript.exe"):
        script = _first_plain(toks)
        if script and not re.match(r"(https?|javascript|vbscript|about):", script, re.I):
            p.target = find_file(script)
    elif name in ("powershell.exe", "pwsh.exe"):
        for i, t in enumerate(low[:-1]):
            if t in ("-file", "-f"):
                p.target = find_file(toks[i + 1])
            elif re.fullmatch(r"-(e|ec|en|enc|enco|encodedcommand)", t):
                p.decoded = _decode_ps(toks[i + 1])
    elif name in ("cmd.exe", "conhost.exe") and depth == 0:
        m = re.search(r"(?:^|\s)(?:/c|/k|--headless)\s+(.*)", args, re.I)
        if m:   # cmd /c "скрипт или программа" — оцениваем внутреннюю команду
            inner_cmd = m.group(1).strip()
            # start ["заголовок"] [/ключи] программа, call скрипт — запускают следующий аргумент
            inner_cmd = re.sub(r'^(?:start\s+(?:"[^"]*"\s+)?(?:/\w+\s+)*|call\s+)', "", inner_cmd, flags=re.I)
            inner = parse(inner_cmd, profile, depth + 1)
            p.decoded, p.rules = inner.decoded, inner.rules
            first = split(inner_cmd)[0].lower() if inner_cmd else ""
            # «cmd /c echo …» — встроенная команда cmd (важнее одноимённых exe в PATH): остаётся cmd.exe
            if first not in CMD_BUILTINS and os.path.isabs(inner.target):
                p.target = inner.target

    if name in LOLBINS_NET and re.search(r'https?://|(^|\s|")\\\\[^\\]', args):   # URL или UNC \\сервер\
        p.rules.append((50, tr(f"{name} загружает и выполняет код по сети (адрес в аргументах) — системная программа "
                               "используется как загрузчик",
                               f"{name} downloads and runs code over the network (address in the arguments): a system "
                               "program is used as a downloader")))
    seen = {r for _, r in p.rules}
    p.rules += [r for r in text_rules(text, p.decoded) if r[1] not in seen]
    if p.decoded and sum(" " <= c <= "~" or c in "\r\n\t" for c in p.decoded) >= 0.9 * len(p.decoded):
        encoded = REASON.pairs()["encoded"]                                             # текст скрипта, не мусор
        p.rules = [(pts, REASON["encoded_read"] if r in encoded else r) for pts, r in p.rules]
    return p


def text_rules(*texts: str) -> list[tuple[int, str]]:
    """Признаки RULES в тексте команды/скрипта (каждое правило — не больше одного раза)."""
    return [(points, REASON[key]) for rx, points, key in RULES if any(t and rx.search(t) for t in texts)]
