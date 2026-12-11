"""Build a one-file ``dist/profiler`` (``profiler.exe`` on Windows).

PyInstaller cannot cross-compile, so run this on every target OS and, on
macOS, on each CPU architecture. Run it in a venv that has requirements.txt,
the package itself and pyinstaller installed.
"""

from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parent.parent


def main() -> None:
    build = ROOT / "build"
    PyInstaller.__main__.run(
        [
            "--noconfirm",
            "--clean",
            "--onefile",
            "--console",
            "--name",
            "profiler",
            "--distpath",
            str(ROOT / "dist"),
            "--workpath",
            str(build),
            "--specpath",
            str(build),
            "--collect-submodules",
            "scapy.layers",
            "--collect-all",
            "manuf2",
            "--collect-data",
            "fpdf",
            str(ROOT / "packaging" / "launcher.py"),
        ]
    )


if __name__ == "__main__":
    main()
