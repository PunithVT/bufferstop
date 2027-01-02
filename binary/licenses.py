"""Prints the licenses of what the packaged program contains, for the release."""

import sys
import sysconfig
from importlib.metadata import distributions
from pathlib import Path

ROOT = Path(__file__).parents[1]


def main() -> None:
    # Windows keeps it one folder higher.
    folder = Path(sysconfig.get_path("stdlib"))
    found = [("Python", next(folder.parent.glob("LICENSE.txt"), folder / "LICENSE.txt"))]
    for package in sorted(distributions(), key=lambda package: package.name.lower()):
        found += [
            (f"{package.name} {package.version}", Path(str(package.locate_file(file))))
            for file in package.files or []
            if ".dist-info" in str(file) and file.name.upper().startswith(("LICEN", "COPYING"))
        ]
    for name in ("react", "react-dom", "scheduler"):  # In the web page.
        found.append((name, ROOT / "frontend/node_modules" / name / "LICENSE"))
    for title, path in found:
        sys.stdout.write(f"{'=' * 80}\n{title}\n{'=' * 80}\n{path.read_text('utf-8')}\n")


main()
