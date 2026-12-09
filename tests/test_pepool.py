"""Разбор PE в процессах-разборщиках (avcore.pepool): тот же результат, что в процессе программы; разборщик не
запустился или упал — разбор в процессе программы, проверка не меняется."""
import mmap
import msvcrt
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from avcore import files, i18n, pe_heuristics, pepool
from avcore.config import BUNDLED_RULES
from avcore.db import Database
from avcore.signatures import YaraEngine
from avcore.winapi import open_shared

ROOT = Path(__file__).resolve().parent.parent
SYS32 = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
SAMPLES = [Path(sys.executable), Path(sys.executable).parent / "pytest.exe", SYS32 / "notepad.exe",
           SYS32 / "kernel32.dll"]


def broken_mz(tmp_path: Path) -> Path:
    p = tmp_path / "broken.exe"
    p.write_bytes(b"MZ" + os.urandom(4000))              # MZ есть, PE нет: признак с текстом на языке программы
    return p


def both(pool: pepool.Pool, path: Path) -> tuple[dict | None, dict]:
    """(разборщик, в этом процессе) для одного файла."""
    with open_shared(str(path)) as f:
        size = os.fstat(f.fileno()).st_size
        worker = pool.analyze(msvcrt.get_osfhandle(f.fileno()), size)
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as mm:
            here = pe_heuristics.analyze(mm, size)
    return worker, here


@pytest.mark.parametrize("lang", ["ru", "en"])
def test_worker_result_equals_in_process(tmp_path, lang):
    i18n.set_lang(lang)
    with pepool.Pool(2) as pool:
        for path in SAMPLES + [broken_mz(tmp_path)]:
            worker, here = both(pool, path)
            assert worker == here, path
    assert not here["valid"] and here["rules"]                 # битый MZ — с текстом признака


def test_files_scan_same_with_and_without_workers(tmp_path):
    db = Database(tmp_path / "av.db")
    engine = YaraEngine([BUNDLED_RULES], tmp_path / "rules.compiled")
    target = tmp_path / "target"
    target.mkdir()
    shutil.copy(SAMPLES[1], target / "photo.jpg")         # исполняемый под видом картинки — находка
    shutil.copy(SAMPLES[2], target / "notepad.exe")
    broken_mz(target)

    def run(pe_workers):
        r = files.scan([files.Target(str(target))], db=db, yara_engine=engine, profile="test", quick_filter=False,
                       max_size=50 * 2**20, workers=4, use_cache=False, pe_workers=pe_workers)
        return sorted((f.path, f.severity, tuple(f.reasons)) for f in r.findings), r.stats["scanned"]

    here = run(0)
    assert here[1] == 3 and any(p.endswith("photo.jpg") for p, *_ in here[0])
    assert run(2) == here
    db.close()


def test_crashed_worker_parsed_here_and_replaced(tmp_path, monkeypatch):
    real = pepool.command()
    cmds = [[sys.executable, "-c", "import sys; sys.stdin.buffer.read(16); sys.exit(3)"]]   # падает на запросе
    monkeypatch.setattr(pepool, "command", lambda: cmds.pop(0) if cmds else real)
    with pepool.Pool(1) as pool:
        assert both(pool, SAMPLES[0])[0] is None                 # упал — файл разбирается в процессе программы
        worker, here = both(pool, SAMPLES[0])                    # следующий файл — новый разборщик
        assert worker == here and pool._failures == 1


def test_unavailable_worker_gives_up(tmp_path, monkeypatch):
    monkeypatch.setattr(pepool, "command", lambda: [str(tmp_path / "missing-avpe.exe")])
    with pepool.Pool(2) as pool:
        assert both(pool, SAMPLES[0])[0] is None
        assert pool._failures == pepool.MAX_FAILURES and not pool._all
        assert both(pool, SAMPLES[0])[0] is None                 # больше не пытается запускать


def test_worker_refuses_to_run_by_hand():
    p = subprocess.run([sys.executable, str(ROOT / "pework.py")], capture_output=True, text=True, encoding="utf-8",
                       stdin=subprocess.DEVNULL)
    assert p.returncode == 2 and "avpe.exe" in p.stderr


def test_workers_for():
    assert pepool.workers_for(3) == 0                            # мало потоков — разбор в процессе программы
    assert pepool.workers_for(24) == min(os.cpu_count(), 6)
