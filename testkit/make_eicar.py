"""Создаёт безвредный тестовый файл EICAR для ручной проверки сканера.

Запуск:  python testkit\\make_eicar.py C:\\avtest
Defender удалит файл сразу после создания, если для папки нет исключения
(Безопасность Windows → Защита от вирусов и угроз → Исключения). Делайте это в ВМ.
"""
import sys
from pathlib import Path

# Строка собирается из частей, чтобы сам этот скрипт не детектировался.
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    folder = Path(sys.argv[1])
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "eicar.com").write_bytes(EICAR)
    (folder / "eicar_renamed.txt").write_bytes(EICAR)       # другое расширение — детект по содержимому
    print(f"Создано: {folder / 'eicar.com'}, {folder / 'eicar_renamed.txt'}")
    print(f"Проверка: python cli.py scan {folder}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
