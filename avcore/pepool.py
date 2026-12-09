"""Разбор PE в отдельных процессах — для проверки файлов (files.scan).

Разбор PE (pe_heuristics.analyze: pefile и подсчёт энтропии) — чистый Python и держит GIL: остальное (чтение,
хеши, YARA, проверка подписи) идёт в потоках параллельно, а разбор — по одному, и проверка папки с exe/dll не
ускоряется больше чем в ~2 раза на любом числе ядер. Здесь он идёт в процессах-разборщиках: avpe.exe рядом с
программой, из исходников — pework.py.

Файл передаётся дескриптором: разборщик копирует себе уже открытый родителем дескриптор (DuplicateHandle из
процесса родителя — так не важно, какой процесс разбирает: python.exe из venv лишь запускает настоящий) — тот же
объект файла (теневая копия, поток ADS, файл, открытый с SeBackupPrivilege), без повторного открытия по пути и без
копирования содержимого; разборщик отображает в память те же size байт, что и родитель. Родитель держит файл
открытым, пока ждёт ответ. Ответ — JSON, только данные (так же анализ лежит в кэше). Разборщик не запустился, упал
или ответил ошибкой — разбор идёт в этом процессе, как раньше; результат тот же.
"""
import _winapi
import json
import logging
import mmap
import msvcrt
import os
import queue
import struct
import subprocess
import sys
import threading
from pathlib import Path

from . import i18n, pe_heuristics

log = logging.getLogger(__name__)

REQUEST = struct.Struct("<QQ")          # дескриптор файла в процессе родителя, размер файла
LENGTH = struct.Struct("<I")            # длина ответа (JSON)
CREATE_NO_WINDOW = 0x08000000
MAX_FAILURES = 3                        # столько раз разборщик упал или не запустился — дальше разбор в этом процессе


def workers_for(threads: int) -> int:
    """Разборщиков на проверку: четверть потоков (по умолчанию потоков 2 на ядро — половина ядер), не больше ядер;
    0 (меньше 4 потоков) — разбор в этом процессе. Каждый — отдельный процесс, ≈20 МБ памяти; больше разборщиков
    почти не ускоряет: дальше упирается в диск и в потоки родителя."""
    return min(os.cpu_count() or 1, threads // 4)


def command() -> list[str]:
    args = [i18n.lang(), str(os.getpid())]
    if getattr(sys, "frozen", False):
        return [str(Path(sys.executable).with_name("avpe.exe")), *args]
    exe = Path(sys.executable)
    if exe.name.lower() == "pythonw.exe":           # окно из исходников: разборщику нужны stdin/stdout
        exe = exe.with_name("python.exe")
    return [str(exe), str(Path(__file__).resolve().parent.parent / "pework.py"), *args]


class _Worker:
    def __init__(self, cmd: list[str]):
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                  creationflags=CREATE_NO_WINDOW)
        self.closed = False

    def analyze(self, handle: int, size: int) -> dict:
        """OSError — разборщик завершился; ValueError — ответ не JSON."""
        self.p.stdin.write(REQUEST.pack(handle, size))
        self.p.stdin.flush()
        n, = LENGTH.unpack(self._read(LENGTH.size))
        return json.loads(self._read(n))

    def _read(self, n: int) -> bytes:
        data = self.p.stdout.read(n)
        if len(data) != n:
            raise OSError(f"PE worker {self.p.pid} exited (code {self.p.poll()})")
        return data

    def close(self) -> None:
        """Конец stdin — разборщик выходит сам; не вышел за 2 с (завис на файле) — завершается."""
        if self.closed:
            return
        self.closed = True
        try:
            self.p.stdin.close()
        except OSError:
            pass
        try:
            self.p.wait(2)
        except subprocess.TimeoutExpired:
            self.p.kill()
            self.p.wait()
        self.p.stdout.close()


class Pool:
    """Разборщики запускаются по мере надобности (быстрая проверка без exe их почти не запускает), до size штук.
    Потокобезопасен: поток берёт свободный разборщик или ждёт его."""

    def __init__(self, size: int):
        self.size = size
        self._idle: queue.Queue[_Worker] = queue.Queue()
        self._all: list[_Worker] = []
        self._lock = threading.Lock()
        self._failures = 0
        self._closed = False

    def analyze(self, handle: int, size: int) -> dict | None:
        """Анализ как pe_heuristics.analyze(файл, size); None — разбирать в этом процессе."""
        w = self._take()
        if w is None:
            return None
        try:
            res = w.analyze(handle, size)
        except (OSError, ValueError) as e:
            self._drop(w, e)
            return None
        self._idle.put(w)
        return None if "error" in res else res

    def _usable(self) -> bool:
        return not self._closed and self._failures < MAX_FAILURES

    def _take(self) -> _Worker | None:
        try:
            return self._idle.get_nowait()
        except queue.Empty:
            pass
        with self._lock:
            if not self._usable():
                return None
            if len(self._all) < self.size:
                try:
                    w = _Worker(command())
                except OSError as e:
                    self._failures = MAX_FAILURES   # не запускается — и не запустится: дальше разбор здесь
                    log.warning("pepool: PE worker unavailable, parsing in this process: %s", e)
                    return None
                self._all.append(w)
                return w
        while True:                                 # все заняты — ждать свободного (пул могут закрыть)
            try:
                return self._idle.get(timeout=0.5)
            except queue.Empty:
                if not self._usable():
                    return None

    def _drop(self, w: _Worker, e: Exception) -> None:
        with self._lock:
            if w in self._all:
                self._all.remove(w)
            if not self._closed:
                self._failures += 1
                log.warning("pepool: PE worker failed (%d of %d), the file is parsed in this process: %s",
                            self._failures, MAX_FAILURES, e)
        w.p.kill()
        w.close()

    def close(self) -> None:
        with self._lock:
            self._closed = True
            workers, self._all = self._all, []
        for w in workers:
            w.close()

    def __enter__(self) -> "Pool":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


def serve(argv: list[str]) -> int:
    """Процесс-разборщик: аргументы — язык и PID родителя; запрос (дескриптор, размер) → ответ (длина, JSON)."""
    if len(argv) != 2 or not argv[1].isdigit() or sys.stdin is None or sys.stdin.isatty():
        print(i18n.tr("avpe.exe — служебный процесс проверки файлов, его запускает сама программа",
                      "avpe.exe is a helper process of the file scan, started by the program itself"), file=sys.stderr)
        return 2
    i18n.set_lang(argv[0])                          # тексты признаков — на языке программы, как при разборе в ней
    parent = _winapi.OpenProcess(_winapi.PROCESS_DUP_HANDLE, False, int(argv[1]))
    inp, out = sys.stdin.buffer, sys.stdout.buffer
    while True:
        req = inp.read(REQUEST.size)
        if len(req) != REQUEST.size:
            return 0
        handle, size = REQUEST.unpack(req)
        fd = None
        try:
            own = _winapi.DuplicateHandle(parent, handle, _winapi.GetCurrentProcess(), 0, False,
                                          _winapi.DUPLICATE_SAME_ACCESS)
            try:
                fd = msvcrt.open_osfhandle(own, os.O_RDONLY)
            except OSError:
                _winapi.CloseHandle(own)
                raise
        except OSError as e:
            res = {"error": str(e)}
        if fd is not None:
            try:
                with mmap.mmap(fd, size, access=mmap.ACCESS_READ) as mm:
                    res = pe_heuristics.analyze(mm, size)
            except (OSError, ValueError) as e:      # файл стал короче, чем у родителя, и т. п.
                res = {"error": str(e)}
            finally:
                os.close(fd)
        data = json.dumps(res).encode()
        out.write(LENGTH.pack(len(data)) + data)
        out.flush()
