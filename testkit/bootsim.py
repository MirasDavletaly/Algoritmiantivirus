"""Безвредный имитатор буткита для этапа 8 — только на файле виртуального диска (VHD), настоящие диски не трогает.

    python testkit\\bootsim.py create   # от администратора: %TEMP%\\avtest-boot.vhd, 16 МБ, MBR + NTFS
    python testkit\\bootsim.py remove   # отключить и удалить VHD

create делает диск штатным diskpart (код MBR и VBR пишет сама Windows), отключает его и правит сам файл:
  * код MBR (440 байт) заменяется текстом-маркером — «неизвестный код загрузки»;
  * в неразмеченную область перед разделом (сектор 5) пишется маркер — «данные перед первым разделом»;
  * в продолжение загрузчика NTFS (IPL, сектор 1 тома) — маркер: сектор 0 тома цел, IPL изменён (приём Rovnix).
Потом диск подключается только для чтения, и его видит `python cli.py boot`. С такого диска ничего не загрузится:
маркеры — текст, а не код; диск не загрузочный и подключён как файл.
"""
import os
import struct
import subprocess
import sys
import tempfile

VHD = os.path.join(tempfile.gettempdir(), "avtest-boot.vhd")
MARKER = b"AVTEST: harmless bootkit simulation, not code. "


def patch(path: str, ss: int = 512) -> int:
    """Правит образ диска MBR с первым разделом NTFS. → LBA начала раздела."""
    with open(path, "r+b") as f:
        mbr = f.read(ss)
        lba = struct.unpack_from("<I", mbr, 446 + 8)[0]
        if mbr[510:512] != b"\x55\xaa" or not lba:
            raise SystemExit("в образе нет таблицы разделов MBR")
        f.seek(0)
        f.write((MARKER * 10)[:440])                       # код MBR; таблица разделов (446…) не тронута
        f.seek(5 * ss)
        f.write(MARKER.ljust(ss, b"\0"))                    # неразмеченная область до раздела
        f.seek(lba * ss + 3)
        if f.read(8) != b"NTFS    ":
            raise SystemExit("первый раздел не NTFS")
        f.seek(lba * ss + 0x300)
        f.write(MARKER)                                     # IPL: секторы 1–15 тома
    return lba


def diskpart(*lines: str) -> None:
    script = os.path.join(tempfile.gettempdir(), "avtest-boot.txt")
    with open(script, "w", encoding="ascii") as f:
        f.write("\n".join(lines) + "\n")
    try:
        r = subprocess.run(["diskpart", "/s", script], capture_output=True, text=True, encoding="cp866", errors="replace")
    finally:
        os.remove(script)
    if r.returncode:
        raise SystemExit(f"diskpart: код {r.returncode}\n{r.stdout}")


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else ""
    if mode == "create":
        if os.path.exists(VHD):
            raise SystemExit(f"{VHD} уже есть — сначала: python testkit\\bootsim.py remove")
        diskpart(f'create vdisk file="{VHD}" maximum=16 type=fixed', f'select vdisk file="{VHD}"', "attach vdisk",
                 "convert mbr", "create partition primary", "format fs=ntfs quick label=AVTEST", "active",
                 "detach vdisk")
        lba = patch(VHD)
        diskpart(f'select vdisk file="{VHD}"', "attach vdisk readonly")
        print(f"Готово: {VHD} подключён только для чтения (раздел с сектора {lba}).\n"
              "Теперь: python cli.py boot  (от администратора). Удалить: python testkit\\bootsim.py remove")
    elif mode == "remove":
        if os.path.exists(VHD):
            try:
                diskpart(f'select vdisk file="{VHD}"', "detach vdisk")
            except SystemExit:
                pass                                         # уже отключён
            os.remove(VHD)
        print("Удалено.")
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
