"""Безвредный имитатор шифровальщика — проверка монитора реального времени (этап 13).

Создаёт свою папку с документами-заглушками (с правильными заголовками .docx, .xlsx, .pdf, .jpg, .txt), затем
«шифрует» их: заменяет содержимое случайными байтами. Трогает ТОЛЬКО свою папку (в ней файл-метка .avransomsim);
чужие файлы не читает и не меняет. --cleanup удаляет папку.

    python testkit\\ransomsim.py [ПАПКА] [--files 30] [--mode rename|inplace|copy] [--delay 0.05] [--hold 60]
    python testkit\\ransomsim.py [ПАПКА] --cleanup

Режимы — три приёма настоящих шифровальщиков:
    rename  — переписать содержимое и переименовать в «имя.avlocked» (самый частый);
    inplace — переписать содержимое, имя оставить;
    copy    — записать зашифрованную копию «имя.avlocked», оригинал удалить.
ПАПКА по умолчанию — «Документы»\\AvRansomTest (за ней монитор следит сам; другую папку добавьте в настройках
монитора). После «шифрования» процесс ждёт --hold секунд, чтобы монитор успел найти и приостановить его.
"""
import argparse
import os
import shutil
import sys
import time

MARK = ".avransomsim"
TEXT = ("Это тестовый документ имитатора шифровальщика. В нём нет ничего ценного: его можно испортить и удалить. "
        "Строка повторяется, чтобы файл был похож на обычный текст с низкой энтропией.\n").encode("utf-8")
KINDS = [(".docx", b"PK\x03\x04\x14\x00\x06\x00"), (".xlsx", b"PK\x03\x04\x14\x00\x06\x00"), (".pdf", b"%PDF-1.7\n"),
         (".jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF\x00"), (".txt", b"")]


def default_folder() -> str:
    try:
        from win32com.shell import shell, shellcon
        docs = shell.SHGetKnownFolderPath(shellcon.FOLDERID_Documents, 0, None)
    except Exception:
        docs = os.path.join(os.path.expanduser("~"), "Documents")
    return os.path.join(docs, "AvRansomTest")


def main() -> int:
    ap = argparse.ArgumentParser(description="безвредный имитатор шифровальщика (только своя папка)")
    ap.add_argument("folder", nargs="?", default=default_folder())
    ap.add_argument("--files", type=int, default=30)
    ap.add_argument("--mode", choices=("rename", "inplace", "copy"), default="rename")
    ap.add_argument("--delay", type=float, default=0.05, help="пауза между файлами, с")
    ap.add_argument("--pause", type=float, default=2.0, help="пауза между созданием документов и «шифрованием», с")
    ap.add_argument("--hold", type=float, default=60.0, help="сколько ждать после «шифрования», с")
    ap.add_argument("--cleanup", action="store_true", help="удалить папку имитатора")
    a = ap.parse_args()
    folder = os.path.abspath(a.folder)
    mark = os.path.join(folder, MARK)
    if os.path.isdir(folder) and os.listdir(folder) and not os.path.exists(mark):
        print(f"Отказ: папка {folder} не пуста и создана не имитатором — укажите новую папку.", file=sys.stderr)
        return 2
    if a.cleanup:
        if os.path.exists(mark):
            shutil.rmtree(folder)
            print(f"Удалено: {folder}")
        return 0
    os.makedirs(folder, exist_ok=True)
    open(mark, "w").close()
    print(f"PID {os.getpid()}", flush=True)
    docs = []
    for i in range(a.files):
        ext, head = KINDS[i % len(KINDS)]
        path = os.path.join(folder, f"документ-{i:03}{ext}")
        with open(path, "wb") as f:
            f.write(head + TEXT * (60 + i * 7))
        docs.append(path)
    print(f"Создано документов: {len(docs)} в {folder}", flush=True)
    time.sleep(a.pause)
    for path in docs:
        size = os.path.getsize(path)
        if a.mode == "copy":
            with open(path + ".avlocked", "wb") as f:
                f.write(os.urandom(size))
            os.remove(path)
        else:
            with open(path, "r+b") as f:
                f.write(os.urandom(size))
            if a.mode == "rename":
                os.replace(path, path + ".avlocked")
        time.sleep(a.delay)
    print(f"«Зашифровано»: {len(docs)} (режим {a.mode}); жду {a.hold:.0f} с", flush=True)
    time.sleep(a.hold)
    return 0


if __name__ == "__main__":
    sys.exit(main())
