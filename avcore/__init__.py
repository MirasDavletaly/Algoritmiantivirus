"""avcore — движок антивируса (без GUI): общий для CLI, GUI и офлайн-режима."""
__version__ = "0.2.3"
# Имя на экране — окно, трей, ярлыки, «Приложения и возможности», установщик (build.ps1 читает его отсюда); на всех
# языках одно. Папки (Program Files\Antivirus, %ProgramData%\Antivirus), задачи и запись реестра — прежние: по ним
# обновление находит установленную программу
APP_NAME = "Algoritmi Antivirus"
PUBLISHER = "Algoritmi"
SETUP_FILE = APP_NAME.replace(" ", "-") + "-Setup.exe"
