"""Статическая эвристика. Каждый признак — (баллы, объяснение по-русски).

Три группы:
  content_rules(features) — по содержимому PE (кэшируется вместе с хешем);
  path_rules(path, is_pe)  — по имени и расположению (считается при каждом вердикте);
  trust_rules(trust)       — по состоянию подписи.
Пороги и снижение баллов для подписанных файлов — в verdict.py.
"""
import math
import os
import re
from collections import Counter

import pefile

from . import cmdline

ENTROPY_SAMPLE = 2 * 2**20          # энтропию секции считаем по первым 2 МБ — дальше ничего не меняется
HIGH_ENTROPY = 7.2                  # из максимума 8.0; сжатое/зашифрованное ≈ 7.5–8.0, обычный код ≈ 5.5–6.8
OVERLAY_MIN = 1 * 2**20

PACKER_SECTIONS = {
    "upx0": "UPX", "upx1": "UPX", "upx2": "UPX", ".aspack": "ASPack", ".adata": "ASPack",
    ".nsp0": "NsPack", ".nsp1": "NsPack", ".petite": "Petite", ".mpress1": "MPRESS", ".mpress2": "MPRESS",
    ".themida": "Themida", ".winlice": "WinLicense", ".vmp0": "VMProtect", ".vmp1": "VMProtect",
    ".vmp2": "VMProtect", ".enigma1": "Enigma", ".enigma2": "Enigma", "pec2": "PECompact", "pec2to": "PECompact",
    ".perplex": "Perplex", ".yp": "Yoda", "kkrunchy": "kkrunchy", ".mew": "MEW", ".rlpack": "RLPack",
}
STUB_IMPORTS = frozenset({"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw", "getprocaddress",
                          "virtualalloc", "virtualprotect", "virtualfree", "exitprocess",
                          "getmodulehandlea", "getmodulehandlew"})

# (баллы, объяснение, группы API — нужно хотя бы по одному из каждой группы)
API_COMBOS = [
    (30, "набор API для внедрения кода в другой процесс (выделить память → записать → запустить поток)", [
        {"virtualallocex", "virtualalloc2", "ntallocatevirtualmemory", "zwallocatevirtualmemory", "ntmapviewofsection"},
        {"writeprocessmemory", "ntwritevirtualmemory", "zwwritevirtualmemory"},
        {"createremotethread", "createremotethreadex", "ntcreatethreadex", "rtlcreateuserthread",
         "queueuserapc", "ntqueueapcthread", "setthreadcontext"}]),
    (30, "набор API для подмены образа процесса (process hollowing)", [
        {"ntunmapviewofsection", "zwunmapviewofsection"},
        {"setthreadcontext", "wow64setthreadcontext", "ntsetcontextthread"},
        {"resumethread", "ntresumethread"}]),
    (15, "перехват клавиатуры (глобальный хук + опрос клавиш)", [
        {"setwindowshookexa", "setwindowshookexw"},
        {"getasynckeystate", "getkeystate", "getkeyboardstate"}]),
    (20, "создание дампа памяти процесса (частый способ кражи паролей из lsass)", [{"minidumpwritedump"}]),
    (20, "скачивание файла из интернета и его запуск", [
        {"urldownloadtofilea", "urldownloadtofilew"},
        {"winexec", "shellexecutea", "shellexecutew", "shellexecuteexa", "shellexecuteexw",
         "createprocessa", "createprocessw"}]),
    (10, "шифрование + перебор и замена файлов (так устроены шифровальщики)", [
        {"cryptencrypt", "bcryptencrypt"},
        {"findfirstfilea", "findfirstfilew", "findfirstfileexa", "findfirstfileexw"},
        {"movefilea", "movefilew", "movefileexa", "movefileexw", "deletefilea", "deletefilew"}]),
]

SYSTEM_NAMES = frozenset({
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "smss.exe", "services.exe", "explorer.exe",
    "spoolsv.exe", "taskhostw.exe", "dllhost.exe", "conhost.exe", "rundll32.exe", "wininit.exe", "sihost.exe",
    "ctfmon.exe", "regsvr32.exe", "taskmgr.exe", "searchindexer.exe", "lsaiso.exe", "fontdrvhost.exe",
})
DECEPTIVE_EXT = frozenset({".jpg", ".jpeg", ".png", ".gif", ".bmp", ".pdf", ".doc", ".docx", ".xls", ".xlsx",
                           ".ppt", ".pptx", ".txt", ".rtf", ".mp3", ".mp4", ".avi", ".mkv", ".wav", ".csv",
                           ".htm", ".html", ".log", ".ini", ".xml", ".json"})
_DOC = r"pdf|docx?|xlsx?|pptx?|txt|rtf|jpe?g|png|gif|bmp|mp[34]|avi|mkv|zip|rar|html?"
_RUN = r"exe|scr|com|pif|bat|cmd|js|jse|vbs|vbe|wsf|hta|lnk|ps1|msi|cpl|jar"
DOUBLE_EXT = re.compile(rf"\.({_DOC})[\s_]*\.({_RUN})$", re.I)
# «es.iterator.zip.js», «template.html.js» — обычные имена JS-модулей, а не приманка
DEV_JS_NAMES = frozenset({"zip", "rar", "htm", "html"})
PADDED_EXT = re.compile(r"[\s_]{5,}\.\w{2,4}$")
# Имена устройств DOS. В Windows 10 файл «nul.txt» нельзя открыть/удалить обычным путём; в Windows 11 — уже можно,
# но многие программы всё ещё спотыкаются, поэтому балл меньше, чем за точку в конце.
RESERVED_NAME = re.compile(r"(con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$)(\..*)?", re.I)
ADS_PE_POINTS = 60


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def extract(pe: pefile.PE, data, size: int) -> dict:
    """Признаки PE в сериализуемом виде (их же видно в отчёте)."""
    sections = []
    for s in pe.sections:
        start = s.PointerToRawData
        raw = min(s.SizeOfRawData, max(0, size - start))
        sections.append({
            "name": s.Name.rstrip(b"\0").decode("latin-1"),
            "entropy": round(entropy(data[start:start + min(raw, ENTROPY_SAMPLE)]), 2) if raw else 0.0,
            "exec": bool(s.Characteristics & 0x20000000),          # IMAGE_SCN_MEM_EXECUTE
            "write": bool(s.Characteristics & 0x80000000),         # IMAGE_SCN_MEM_WRITE
            "va": s.VirtualAddress, "vsize": s.Misc_VirtualSize, "raw": s.SizeOfRawData,
        })
    ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
    ep_index = next((i for i, s in enumerate(sections) if s["va"] <= ep < s["va"] + max(s["vsize"], s["raw"])), None)

    imports = set()
    for attr in ("DIRECTORY_ENTRY_IMPORT", "DIRECTORY_ENTRY_DELAY_IMPORT"):
        for entry in getattr(pe, attr, []):
            for imp in entry.imports:
                if imp.name:
                    imports.add(imp.name.decode("latin-1").lower())

    dirs = pe.OPTIONAL_HEADER.DATA_DIRECTORY
    security = dirs[4] if len(dirs) > 4 else None         # IMAGE_DIRECTORY_ENTRY_SECURITY (смещение в файле)
    overlay_start = pe.get_overlay_data_start_offset()
    overlay_size, overlay_entropy = 0, 0.0
    if overlay_start:
        end = size
        if security and security.VirtualAddress >= overlay_start:   # подпись лежит в overlay — её не считаем
            end = min(end, security.VirtualAddress)
        overlay_size = max(0, end - overlay_start)
        if overlay_size:
            overlay_entropy = round(entropy(data[overlay_start:overlay_start + min(overlay_size, ENTROPY_SAMPLE)]), 2)

    return {
        "sections": sections,
        "ep": ep,
        "ep_section": ep_index,
        "imports": sorted(imports),
        "dll": pe.is_dll(),
        "driver": pe.OPTIONAL_HEADER.Subsystem == 1,             # IMAGE_SUBSYSTEM_NATIVE
        "dotnet": len(dirs) > 14 and dirs[14].VirtualAddress != 0,
        "x64": pe.FILE_HEADER.Machine == 0x8664,
        "overlay_size": overlay_size,
        "overlay_entropy": overlay_entropy,
    }


def content_rules(f: dict) -> list[tuple[int, str]]:
    rules = []
    sections = f["sections"]
    names = [s["name"] for s in sections]
    packers = sorted({PACKER_SECTIONS[n.lower()] for n in names if n.lower() in PACKER_SECTIONS})
    if packers:
        rules.append((10, f"секции упаковщика {', '.join(packers)}: {', '.join(names)}"))
    hot = next((s for s in sections if s["exec"] and s["entropy"] > HIGH_ENTROPY), None)
    if hot:
        rules.append((15, f"исполняемая секция «{hot['name']}» с энтропией {hot['entropy']} из 8 — код сжат или зашифрован"))
    wx = next((s["name"] for s in sections if s["exec"] and s["write"]), None)
    if wx is not None:
        rules.append((15, f"секция «{wx}» одновременно исполняемая и записываемая — так распаковывают или подменяют код"))

    if f["ep"]:      # у DLL без DllMain точка входа 0 — это норма
        i = f["ep_section"]
        if i is None:
            rules.append((25, f"точка входа 0x{f['ep']:x} вне всех секций"))
        elif not sections[i]["exec"]:
            rules.append((20, f"точка входа в неисполняемой секции «{sections[i]['name']}»"))
        elif i == len(sections) - 1 and len(sections) > 1 and sections[i]["name"].lower() not in (".text", "code", ".code"):
            rules.append((10, f"точка входа в последней секции «{sections[i]['name']}» — типично для упаковщиков"))

    imports = set(f["imports"])
    has_code = any(s["exec"] for s in sections)
    if has_code and not f["dotnet"] and not f["driver"]:
        if not imports:
            rules.append((10, "нет таблицы импорта — функции Windows ищутся вручную (упакованный код, шеллкод)"))
        elif imports <= STUB_IMPORTS:
            rules.append((10, f"импортируются только функции для загрузки других функций ({', '.join(sorted(imports))}) — типично для упакованных файлов"))

    for points, text, groups in API_COMBOS:
        matched = [sorted(imports & g) for g in groups]
        if all(matched):
            rules.append((points, f"{text}: {', '.join(m[0] for m in matched)}"))

    if f["overlay_size"] >= OVERLAY_MIN and f["overlay_entropy"] > 7.5:
        rules.append((10, f"в конце файла {f['overlay_size'] // 2**20} МБ сжатых/зашифрованных данных "
                          f"(overlay, энтропия {f['overlay_entropy']}) — так хранят встроенную нагрузку дропперы и установщики"))
    return rules


def analyze(data, size: int) -> dict:
    """data — bytes/mmap файла, начинающегося с MZ. Никогда не бросает исключений."""
    try:
        pe = pefile.PE(data=data, fast_load=True)
        pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"],
                                               pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT"]])
        features = extract(pe, data, size)
    except pefile.PEFormatError as e:
        return {"valid": False, "rules": [[10, f"заголовок MZ есть, но структура PE некорректна ({e})"]], "features": {}}
    except Exception as e:  # pefile на «битых» файлах иногда падает не PEFormatError
        return {"valid": False, "rules": [[10, f"структуру PE не удалось разобрать ({type(e).__name__})"]], "features": {}}
    return {"valid": True, "rules": [list(r) for r in content_rules(features)], "features": features}


def _distance1(a: str, b: str) -> bool:
    """Ровно одна правка (замена/вставка/удаление) между строками."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        return sum(x != y for x, y in zip(a, b)) == 1
    short, long_ = sorted((a, b), key=len)
    return any(long_[:i] + long_[i + 1:] == short for i in range(len(long_)))


def path_rules(path: str, is_pe: bool, windir: str | None = None) -> list[tuple[int, str]]:
    windir = (windir or cmdline.WINDIR).lower().rstrip("\\")        # в офлайн-режиме — папка целевой системы
    progdata = cmdline.expand("%ProgramData%").lower().rstrip("\\")
    name = os.path.basename(path)
    low = name.lower()
    folder = os.path.dirname(path).lower().rstrip("\\") + "\\"
    rules = []

    if "\u202e" in name:
        rules.append((40, "в имени символ RLO (U+202E): он разворачивает текст, и «exe» читается как «gpj»"))
    m = DOUBLE_EXT.search(low)
    if m and not (m.group(2) == "js" and m.group(1) in DEV_JS_NAMES):
        rules.append((30, f"двойное расширение «.{m.group(1)}.{m.group(2)}»: снаружи документ/картинка, на деле — запускаемый файл"))
    elif PADDED_EXT.search(name):
        rules.append((20, "много пробелов/подчёркиваний перед расширением — настоящее расширение прячется за краем окна"))
    if name != name.rstrip(" ."):
        rules.append((25, "имя заканчивается точкой или пробелом: Windows отрезает их при обычном открытии, "
                          "поэтому Проводник и большинство программ не могут открыть или удалить такой файл"))
    elif RESERVED_NAME.fullmatch(name):
        rules.append((20, f"имя «{name}» совпадает с зарезервированным именем устройства Windows — в Windows 10 "
                          "и многих программах такой файл не открыть и не удалить обычным способом"))
    if any(ord(c) < 32 for c in name):
        rules.append((25, "в имени управляющие символы — средствами Windows такое имя не создать, только в обход"))
    if not is_pe:
        return rules

    ext = os.path.splitext(low)[1]
    # В кэш логотипов плиток Windows копирует источник значка ярлыка — бывает и .exe с ресурсами значков
    # (например _IsIcoRes.exe от InstallShield), сохранённый как .png. Это делает сама система.
    if ext in DECEPTIVE_EXT and "\\placeholdertilelogofolder\\" not in folder:
        rules.append((30, f"исполняемый файл с расширением {ext} — маскировка под документ/картинку"))

    system_dirs = [f"{windir}\\system32\\", f"{windir}\\syswow64\\", f"{windir}\\winsxs\\", f"{windir}\\servicing\\"]
    in_system = any(folder.startswith(d) for d in system_dirs) or "\\windows.old\\" in folder \
        or (low == "explorer.exe" and folder == windir + "\\")
    if low in SYSTEM_NAMES and not in_system:
        rules.append((40, f"имя системного процесса {name} вне системной папки — классическая маскировка ВПО"))
    elif low not in SYSTEM_NAMES:
        twin = next((s for s in SYSTEM_NAMES if _distance1(low, s)), None)
        if twin:
            rules.append((20, f"имя {name} отличается от системного {twin} одной буквой"))

    if re.fullmatch(r"[a-z]:\\", folder) or folder == cmdline.ROOT.lower():
        rules.append((15, "исполняемый файл в корне диска"))
    elif "\\$recycle.bin\\" in folder:
        rules.append((20, "исполняемый файл в Корзине — нетипичное место"))
    elif "\\appdata\\local\\temp\\" in folder or folder.startswith(windir + "\\temp\\"):
        rules.append((10, "исполняемый файл во временной папке"))
    elif "\\start menu\\programs\\startup\\" in folder:
        rules.append((15, "исполняемый файл в папке автозагрузки"))
    elif "\\users\\public\\" in folder:
        rules.append((10, "исполняемый файл в общей папке Public"))
    elif re.search(r"\\appdata\\(roaming|local)\\$", folder) or folder == progdata + "\\":
        rules.append((10, "исполняемый файл прямо в корне AppData/ProgramData — программы ставятся в свою подпапку"))
    return rules


def stream_rules(stream: str, is_pe: bool) -> list[tuple[int, str]]:
    """Признаки содержимого альтернативного потока NTFS (путь 'файл:поток')."""
    if not is_pe:
        return []
    return [(ADS_PE_POINTS, f"исполняемый код спрятан в альтернативном потоке NTFS «{stream}» — Проводник, dir "
                            "и большинство программ такие потоки не показывают, а запустить код из них можно")]


def trust_rules(t: dict) -> list[tuple[int, str]]:
    s, signer = t["status"], t.get("signer") or "неизвестен"
    return {
        "unsigned": [(5, "файл не подписан")],
        "bad_digest": [(40, f"подпись повреждена: файл изменён после подписания (подписант в подписи: {signer})")],
        "untrusted_root": [(15, f"цепочка сертификатов ведёт к недоверенному корню «{t.get('root') or '?'}» — самоподписанный или поддельный сертификат")],
        "chain_error": [(15, "цепочку сертификатов не удалось построить до доверенного корня")],
        "expired": [(5, f"сертификат {signer} истёк, а метки времени в подписи нет")],
        "distrusted": [(50, f"сертификат {signer} явно помечен в Windows как недоверенный")],
        "revoked": [(50, f"сертификат {signer} отозван")],
    }.get(s, [])


def trust_text(t: dict) -> str:
    s = t["status"]
    if s == "valid":
        via = ", через каталог Windows" if t.get("catalog") else ""
        who = " — это код Microsoft (белый список)" if t.get("ms") else ""
        return f"Подпись действительна: {t.get('signer')} (корень «{t.get('root')}»{via}){who}"
    if s == "unsigned":
        return "Цифровой подписи нет ни в файле, ни в каталогах Windows"
    if s == "unsupported":
        return "Формат файла не поддерживает подпись Authenticode"
    if s == "unchecked":
        return "Подпись не проверялась: файл занят и прочитан с диска напрямую через MFT"
    return f"Подпись недействительна: {s} (код 0x{t.get('code', 0):08X})"
