"""avpe.exe — процесс-разборщик PE для проверки файлов (avcore.pepool). Сам по себе не запускается."""
import sys

from avcore.pepool import serve

if __name__ == "__main__":
    sys.exit(serve(sys.argv[1:]))
