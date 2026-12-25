"""Build the EPAN adapter against the local host and this installed SDK."""

import argparse
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(prog="wirebridge")
    build = parser.add_subparsers(required=True).add_parser("build", help=__doc__)
    build.add_argument("-o", "--output", type=Path, default=Path("wirebridge_py.so"))
    output = parser.parse_args().output.absolute()
    if output.suffix != ".so":
        parser.error("output must be a .so file")
    source = Path(__file__).resolve().parent / "_adapter"
    try:
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(["cmake", "-S", source, "-B", tmp, "-DCMAKE_BUILD_TYPE=Release",
                            f"-DPython3_EXECUTABLE={sys.executable}"], check=True)
            subprocess.run(["cmake", "--build", tmp], check=True)
            # Never truncate an inode mapped into a running Wireshark process.
            with tempfile.TemporaryDirectory(dir=output.parent) as staging:
                built = Path(staging) / output.name
                shutil.copy(Path(tmp) / "wirebridge_py.so", built)
                built.replace(output)
    except (OSError, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"wirebridge: build failed: {exc}\n")
    print(output)
    return 0
