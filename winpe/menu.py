"""Меню носителя для офлайн-проверки (avscan.cmd без аргументов): проверка без ввода команд."""
import os
import subprocess
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "app"))
import cli  # noqa: E402
from avcore import offline  # noqa: E402

MENU = """
1 — быстрая проверка: типичные места заражения, автозапуск, драйверы, загрузочные области
2 — полная проверка: весь диск (долго)
3 — разблокировать диск BitLocker (нужен ключ восстановления, 48 цифр)
4 — командная строка (вернуться в меню: avscan)
5 — перезагрузить компьютер
6 — выключить компьютер"""


def pick(roots: list[str]) -> str | None:
    if len(roots) == 1:
        return roots[0]
    for i, root in enumerate(roots, 1):
        print(f"  {i} — {root}")
    n = input("Какую систему проверить (номер): ").strip()
    return roots[int(n) - 1] if n.isdigit() and 0 < int(n) <= len(roots) else None


def main() -> None:
    print("Антивирус — офлайн-проверка. Проверяемая Windows не запущена: её руткит не работает и ничего не скрывает.")
    while True:
        try:
            print()
            cli.main(["offline", "--list"])
            print(MENU)
            choice = input("Выбор: ").strip()
            if choice in ("1", "2"):
                roots, _ = offline.find_targets()
                root = pick(roots) if roots else None
                if not root:
                    print("Нечего проверять: установка Windows не найдена или не выбрана (зашифрованный диск — пункт 3).")
                    continue
                cli.main(["offline", "--target", root] + (["--quick"] if choice == "1" else []))
                if os.environ.get("AV_RAM"):
                    print(f"Носитель только для чтения: отчёт — в памяти ({os.environ['AV_DATA_DIR']}\\reports) и пропадёт "
                          "при перезагрузке. Скопируйте его на флешку или другой диск (пункт 4, команда copy).")
            elif choice == "3":
                letter = input("Буква зашифрованного диска (например D): ").strip().rstrip(":\\")
                key = input("Ключ восстановления: ").strip()
                subprocess.run(["manage-bde", "-unlock", f"{letter}:", "-RecoveryPassword", key])
            elif choice == "4":
                return
            elif choice == "5":
                subprocess.run(["wpeutil", "reboot"])
            elif choice == "6":
                subprocess.run(["wpeutil", "shutdown"])
        except KeyboardInterrupt:       # Ctrl+C — назад в меню, а не выход в командную строку
            print("\nПрервано.")
        except EOFError:                # ввод закрыт (запуск не из консоли)
            return


if __name__ == "__main__":
    main()
