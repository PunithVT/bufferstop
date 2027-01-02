# Builds dist/bufferstop, a folder with a program that needs no Python. It is not one file, because
# that has to be unpacked at each start, and the hook starts twice per tool call:
#   uv run --isolated --managed-python --group binary pyinstaller binary/bufferstop.spec
# The Python that uv manages also runs on older Linux systems. The system's own may not.
from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

API = Path(SPECPATH).parent / "src/bufferstop/api"
if not (API / "page/index.html").is_file():
    raise SystemExit("Build the web page first: (cd frontend && npm ci && npm run build)")

analysis = Analysis(
    ["program.py"],
    datas=[
        *collect_data_files("bufferstop"),  # Everything but code, such as the page.
        # Alembic reads the migrations as source files.
        (str(API / "migrations/*.py"), "bufferstop/api/migrations"),
        (str(API / "migrations/versions/*.py"), "bufferstop/api/migrations/versions"),
        # Versions, and the licenses of everything in the file.
        *copy_metadata("bufferstop", recursive=True),
    ],
    hiddenimports=collect_submodules("bufferstop", lambda name: ".migrations" not in name),
    excludes=["setuptools"],
)
# Every Linux system has this one, and a copy from a new system fails on an older one.
binaries = [entry for entry in analysis.binaries if not entry[0].startswith("libgcc_s.")]
program = EXE(
    PYZ(analysis.pure), analysis.scripts, exclude_binaries=True, name="bufferstop", upx=False
)
COLLECT(program, binaries, analysis.datas, name="bufferstop", upx=False)
