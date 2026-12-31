#!/usr/bin/env python3
"""Build password-manager and put it on PATH."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

NAME = "password-manager"
ROOT = Path(__file__).resolve().parent
BIN_DIR = Path.home() / ".local" / "bin"

RC_FILES = {
    "zsh": ".zshrc",
    "bash": ".bashrc",
}


def main() -> int:
    subprocess.run(["cargo", "build", "--release"], cwd=ROOT, check=True)

    BIN_DIR.mkdir(parents=True, exist_ok=True)
    target = BIN_DIR / NAME
    shutil.copy2(ROOT / "target" / "release" / NAME, target)
    target.chmod(0o755)

    print(f"installed {target}")

    if str(BIN_DIR) in os.environ.get("PATH", "").split(os.pathsep):
        print(f"run it with: {NAME}")

        return 0

    rc = Path.home() / RC_FILES.get(Path(os.environ.get("SHELL", "")).name, ".profile")
    line = f'\nexport PATH="{BIN_DIR}:$PATH"\n'

    if rc.exists() and str(BIN_DIR) in rc.read_text():
        print(f"{rc} already extends PATH; open a new shell")

        return 0

    with rc.open("a") as handle:
        handle.write(line)

    print(f"added {BIN_DIR} to PATH in {rc}; open a new shell or run:")
    print(f"  source {rc}")

    return 0


if __name__ == "__main__":
    sys.exit(main())
