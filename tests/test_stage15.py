"""Тесты этапа 15: свой драйвер ядра avkm.sys (только ВМ).

Здесь драйвер не загружается (это не ВМ и нет тестового режима подписи), поэтому проверяется всё вокруг него:
протокол совпадает с driver/avkm.h, разбор ответов, сверка на подставных данных ядра (и что законное — не находка),
отказы загрузки до любых изменений в системе, собранный avkm.sys (если есть — driver\\build.ps1): импорты есть в
ядре этой Windows, секции, подпись.
"""
import os
import re
import struct
from pathlib import Path

import pefile
import pytest

import cli
from avcore import crossview, drivers, kernel, memory, trust, winapi

HEADER_H = Path(__file__).resolve().parent.parent / "driver" / "avkm.h"
BUILT = Path(os.environ.get("AV_DRIVER") or Path.home() / "AntivirusBuild" / "driver" / "avkm.sys")
SYSROOT = r"\SystemRoot\System32\drivers"


def test_protocol_matches_header():
    text = HEADER_H.read_text(encoding="utf-8")
    sizes = dict(re.findall(r"C_ASSERT\(sizeof\((AVKM_\w+)\) == (\d+)\)", text))
    consts = dict(re.findall(r"#define (AVKM_\w+)\s+(\d+)", text))
    assert {k: int(v) for k, v in sizes.items()} == {
        "AVKM_HEADER": kernel.HEADER.size, "AVKM_MODULE": kernel.MODULE.size, "AVKM_DRIVER": kernel.DRIVER.size,
        "AVKM_CALLBACK": kernel.CALLBACK.size, "AVKM_PROCESS": kernel.PROCESS.size}
    assert int(consts["AVKM_VERSION"]) == kernel.VERSION and int(consts["AVKM_MAJORS"]) == len(kernel.MAJORS)
    assert (int(consts["AVKM_CB_PROCESS"]), int(consts["AVKM_CB_THREAD"]), int(consts["AVKM_CB_IMAGE"])) == \
        (kernel.CB_PROCESS, kernel.CB_THREAD, kernel.CB_IMAGE)
    assert int(consts["AVKM_PROC_EXITED"]) == kernel.PROC_EXITED
    ctl = lambda fn: (0x22 << 16) | (1 << 14) | (fn << 2)             # CTL_CODE(UNKNOWN, fn, BUFFERED, READ)
    assert [kernel.IOCTL_MODULES, kernel.IOCTL_DRIVERS, kernel.IOCTL_CALLBACKS, kernel.IOCTL_PROCESSES] == \
        [ctl(0x801), ctl(0x802), ctl(0x803), ctl(0x804)] and kernel.IOCTL_MODULES == 0x226004


def _reply(rec, rows, total=None, flags=0, version=kernel.VERSION):
    return kernel.HEADER.pack(version, len(rows), len(rows) if total is None else total, flags) + \
        b"".join(rec.pack(*r) for r in rows)


def test_parse_replies():
    raw = _reply(kernel.MODULE, [(0xfffff800_00000000, 0x1000, 21, 0, rb"\SystemRoot\system32\ntoskrnl.exe")])
    recs, total, _ = kernel.parse(raw, kernel.MODULE)
    assert kernel.to_modules(recs) == [kernel.Module(0xfffff800_00000000, 0x1000, r"\SystemRoot\system32\ntoskrnl.exe")]
    majors = tuple(range(100, 128))
    raw = _reply(kernel.DRIVER, [("\\Driver\\Disk".encode("utf-16-le"), 1, 2, 3, 4, 5, 0, *majors)])
    d, = kernel.to_drivers(kernel.parse(raw, kernel.DRIVER)[0])
    assert (d.name, d.start, d.init, d.unload, d.fastio, d.size, d.majors) == ("\\Driver\\Disk", 1, 2, 3, 4, 5, majors)
    raw = _reply(kernel.PROCESS, [(8, kernel.PROC_EXITED, 1234, "\\Device\\X\\a.exe".encode("utf-16-le"))])
    assert kernel.to_processes(kernel.parse(raw, kernel.PROCESS)[0]) == [kernel.KProcess(8, True, 1234, "\\Device\\X\\a.exe")]
    raw = _reply(kernel.CALLBACK, [(1, 0, 0xAA), (3, 5, 0)], flags=1 << kernel.CB_PROCESS | 1 << kernel.CB_IMAGE)
    recs, total, flags = kernel.parse(raw, kernel.CALLBACK)
    assert kernel.to_callbacks(recs) == [kernel.Callback(1, 0, 0xAA), kernel.Callback(3, 5, 0)] and flags == 0b1010
    recs, total, _ = kernel.parse(raw[:-kernel.CALLBACK.size], kernel.CALLBACK)    # Count больше, чем пришло
    assert len(recs) == 1 and total == 2
    with pytest.raises(RuntimeError, match="пересоберите"):
        kernel.parse(_reply(kernel.CALLBACK, [], version=99), kernel.CALLBACK)


NT = kernel.Module(0x10000, 0x10000, r"\SystemRoot\system32\ntoskrnl.exe")
DISK = kernel.Module(0x40000, 0x1000, SYSROOT + r"\disk.sys")
WDF = kernel.Module(0x50000, 0x1000, SYSROOT + r"\Wdf01000.sys")
EVIL = kernel.Module(0x60000, 0x1000, SYSROOT + r"\evilhook.sys")
MODS = [NT, DISK, WDF, EVIL]


def _drv(name, start, size, majors):
    return kernel.DriverObject(name, start, size, start, 0, 0, tuple(majors) + (0,) * (28 - len(majors)))


def test_driver_issues_and_legit_cases():
    mm = kernel.ModuleMap(MODS)
    legit = lambda foreign, own: foreign.lower().endswith("wdf01000.sys")           # «подписан Microsoft»
    objs = [_drv("\\Driver\\Disk", DISK.base, DISK.size, [DISK.base + 0x10, NT.base + 0x500, WDF.base + 8]),
            _drv("\\Driver\\PnpManager", 0, 0, [NT.base + 0x600] * 28),          # IoCreateDriver: образа нет
            _drv("\\Driver\\Ghost", 0x90000, 0x800, [0x90010, 0x90020]),           # спрятан, обработчики — свои
            _drv("\\Driver\\Hooked", DISK.base, DISK.size, [DISK.base + 1, 0xA0000, EVIL.base + 4, 0, EVIL.base])]
    issues = {i["driver"].name: i for i in kernel.driver_issues(objs, mm, legit)}
    assert set(issues) == {"\\Driver\\Ghost", "\\Driver\\Hooked"}
    assert issues["\\Driver\\Ghost"]["hidden"] and not issues["\\Driver\\Ghost"]["outside"]
    hooked = issues["\\Driver\\Hooked"]
    assert not hooked["hidden"] and hooked["outside"] == ["CREATE_NAMED_PIPE"]
    assert hooked["foreign"] == {EVIL.path: ["CLOSE", "WRITE"]}


def test_callbacks_and_hidden_processes():
    mm = kernel.ModuleMap(MODS)
    out, unread = kernel.callback_issues([kernel.Callback(1, 0, DISK.base + 4), kernel.Callback(1, 1, 0xB0000),
                                          kernel.Callback(3, 2, 0)], mm)
    assert out == [kernel.Callback(1, 1, 0xB0000)] and unread == 1
    p = lambda pid, exited=False: kernel.KProcess(pid, exited, 0, "")
    calls = []

    def again():
        calls.append(1)
        return [p(4), p(100), p(104), p(108, True)], {4, 104}            # 104 успел появиться в списке
    assert kernel.hidden_processes([p(4), p(100), p(104), p(108, True)], {4}, again) == [p(100)]
    assert kernel.hidden_processes([p(4), p(108, True)], {4}, again) == [] and len(calls) == 1   # без повтора


def test_vm_detection(monkeypatch):
    for maker, model, vm in (("Microsoft Corporation", "Virtual Machine", True), ("VMware, Inc.", "VMware20,1", True),
                             ("innotek GmbH", "VirtualBox", True), ("QEMU", "Standard PC (Q35 + ICH9, 2009)", True),
                             ("ASUSTeK COMPUTER INC.", "ASUS TUF Gaming F15", False), ("Dell Inc.", "XPS 15", False)):
        monkeypatch.setattr(kernel, "machine", lambda: (maker, model))
        assert kernel.in_vm() is vm, (maker, model)


class _NoReg:
    denied = []

    def subkeys(self, key):
        return []

    def value(self, key, name):
        return None


def test_check_kernel_without_driver(monkeypatch):
    monkeypatch.setattr(kernel, "open_device", lambda: None)
    findings, rows, skipped = crossview.check_kernel(None, _NoReg(), [])
    assert not findings and not skipped and "не загружен" in rows[0]["status"]
    monkeypatch.setattr(kernel, "open_device", lambda: (_ for _ in ()).throw(PermissionError("x")))
    assert crossview.check_kernel(None, _NoReg(), [])[1][0]["status"] == crossview.NEED_ADMIN


def test_check_kernel_with_fake_driver(monkeypatch):
    """Данные «ядра» подставлены; подписи модулей — настоящие файлы этой Windows (disk.sys, Wdf01000.sys)."""
    closed = []
    monkeypatch.setattr(kernel, "open_device", lambda: type("H", (), {"Close": lambda self: closed.append(1)})())
    monkeypatch.setattr(kernel, "modules", lambda h: MODS)
    monkeypatch.setattr(kernel, "driver_objects", lambda h: [
        _drv("\\Driver\\Disk", DISK.base, DISK.size, [DISK.base + 1, WDF.base + 2, NT.base + 3]),     # законно
        _drv("\\Driver\\Ghost", 0x90000, 0x800, [0x90010]),
        _drv("\\Driver\\Hooked", DISK.base, DISK.size, [0xA0000, EVIL.base + 4])])
    monkeypatch.setattr(kernel, "callbacks", lambda h: ([kernel.Callback(1, 0, WDF.base + 9),
                                                         kernel.Callback(1, 3, 0xB0000), kernel.Callback(2, 0, 0)],
                                                        {kernel.CB_PROCESS, kernel.CB_THREAD}))
    me = os.getpid()
    monkeypatch.setattr(kernel, "processes", lambda h: [kernel.KProcess(me, False, 0, ""),
                                                        kernel.KProcess(0x7FFFF0, False, 0, "\\Device\\X\\hid.exe")])
    findings, rows, skipped = crossview.check_kernel(None, _NoReg(), [])
    assert closed == [1]
    titles = sorted(f.title for f in findings)
    assert titles == ["Callback ядра вне модулей (уведомление о запуске и завершении процессов)",
                      "Перехват IRP драйвера Hooked", "Скрытый драйвер Ghost",
                      "Скрытый процесс hid.exe (PID 8388592) — виден только ядру"], titles
    hooked = next(f for f in findings if "Hooked" in f.title)
    assert any("вне любого модуля" in r for r in hooked.reasons) and any("evilhook.sys" in r for r in hooked.reasons)
    assert all(f.action == "review" for f in findings)                      # из ядра ничего не удаляется
    assert [s.path for s in skipped] == ["callbacks ядра: 1", "callbacks ядра: загрузке образов"]
    assert [r["hidden"] for r in rows] == [2, 1, 1]


def test_load_refuses_before_changing_anything(monkeypatch, tmp_path):
    monkeypatch.setattr(kernel, "installed_path", lambda: tmp_path / "avkm.sys")
    monkeypatch.setattr(kernel.shutil, "copyfile", lambda *a: pytest.fail("файл скопирован до проверок"))
    monkeypatch.setattr(kernel, "_scm", lambda: pytest.fail("служба тронута до проверок"))
    monkeypatch.setattr(winapi, "is_admin", lambda: False)
    with pytest.raises(PermissionError):
        kernel.load(str(tmp_path / "x.sys"))
    with pytest.raises(PermissionError):
        kernel.unload()
    monkeypatch.setattr(winapi, "is_admin", lambda: True)
    monkeypatch.setattr(kernel, "machine", lambda: ("ASUSTeK COMPUTER INC.", "ASUS TUF Gaming F15"))
    with pytest.raises(RuntimeError, match="только в виртуальной машине"):
        kernel.load(str(tmp_path / "x.sys"))
    monkeypatch.setattr(kernel, "machine", lambda: ("Microsoft Corporation", "Virtual Machine"))
    monkeypatch.setattr(drivers, "code_integrity", lambda: drivers.CI_ENABLED)
    with pytest.raises(RuntimeError, match="тестовый режим"):
        kernel.load(str(tmp_path / "x.sys"))
    monkeypatch.setattr(drivers, "code_integrity", lambda: drivers.CI_ENABLED | drivers.CI_TESTSIGN)
    with pytest.raises(FileNotFoundError):
        kernel.load(str(tmp_path / "x.sys"))
    (tmp_path / "x.sys").write_bytes(b"MZ not a driver")
    with pytest.raises(RuntimeError, match="не драйвер"):
        kernel.load(str(tmp_path / "x.sys"))
    with pytest.raises(RuntimeError, match="не драйвер"):                    # PE, но обычная программа
        kernel.load(os.path.join(os.environ["SystemRoot"], "System32", "notepad.exe"))
    assert not (tmp_path / "avkm.sys").exists()


def test_cli_driver(capsys, tmp_path, monkeypatch):
    monkeypatch.setenv("AV_DATA_DIR", str(tmp_path))
    with pytest.raises(SystemExit):
        cli.main(["driver", "load"])
    monkeypatch.setattr(winapi, "is_admin", lambda: False)
    assert cli.main(["driver", "load", str(tmp_path / "x.sys")]) == 2
    assert "только от имени администратора" in capsys.readouterr().err
    assert cli.main(["driver", "status"]) == 0
    assert "Служба драйвера" in capsys.readouterr().out


@pytest.mark.skipif(not BUILT.is_file(), reason="нет сборки драйвера: driver\\build.ps1")
def test_built_driver():
    pe = pefile.PE(str(BUILT))
    assert pe.OPTIONAL_HEADER.Subsystem == 1 and pe.FILE_HEADER.Machine == 0x8664
    assert pe.OPTIONAL_HEADER.CheckSum == pe.generate_checksum()
    assert pe.OPTIONAL_HEADER.DllCharacteristics & 0x140 == 0x140                  # DYNAMIC_BASE | NX_COMPAT
    for s in pe.sections:                                                        # HVCI: нет секций W+X
        assert not (s.Characteristics & 0x20000000 and s.Characteristics & 0x80000000), s.Name
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode()
        k = pefile.PE(os.path.join(os.environ["SystemRoot"], "System32", dll), fast_load=True)
        k.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_EXPORT"]])
        exported = {e.name.decode() for e in k.DIRECTORY_ENTRY_EXPORT.symbols if e.name}
        missing = [i.name.decode() for i in entry.imports if i.name.decode() not in exported]
        assert not missing, f"{dll} этой Windows не экспортирует {missing}"
    import msvcrt
    with winapi.open_shared(str(BUILT)) as f:
        sig = trust.verify(str(BUILT), msvcrt.get_osfhandle(f.fileno()))
    assert sig["status"] != "unsigned" and "avkm test" in sig["signer"].lower(), sig   # тестовая подпись есть
    assert struct.unpack_from("<H", BUILT.read_bytes(), 0)[0] == 0x5A4D
    assert memory.system_processes()                                             # ядро этой Windows доступно
