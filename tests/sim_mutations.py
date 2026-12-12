"""Confirm that the stream replay detects specific planted faults in isolated copies."""

from pathlib import Path
from shutil import copytree
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
SEED = 101
# A compiler failure, crash or unrelated assertion must never count as detection.
MUTATIONS = (
    ("corrupt byte", "self.bytes_read += n;", "self.bytes_read += n;\n            out[0] ^= 1;", "ByteMismatch"),
    ("premature EOF", "self.bytes_read += n;", "self.bytes_read += n;\n            if (n > 0) return 0;", "EarlyEof"),
    ("missing EOF", "if (self.peer_fin_delivered) return 0;", "if (self.peer_fin_delivered) return error.WouldBlock;", "StepLimit"),
)


def check(directory, name, expected=None):
    exe = directory / "sim-replay"
    subprocess.run([
        "zig", "build-exe", "--dep", "core_io",
        f"-Mroot={ROOT / 'tools/sim_replay.zig'}",
        f"-Mcore_io={directory / 'core-io/root.zig'}",
        f"-femit-bin={exe}",
    ], cwd=directory, check=True, timeout=180)
    result = subprocess.run([exe, "--seed", str(SEED)], capture_output=True, text=True, timeout=30)
    if expected is None:
        if result.returncode != 0 or f"first={SEED} count=1 " not in result.stderr:
            raise RuntimeError(f"unmodified replay failed\n{result.stderr}")
    elif (
        result.returncode != 1
        or f"seed={SEED} failed with {expected}" not in result.stderr.splitlines()
        or f"replay: zig build sim-check -Dprofile=core -- --seed {SEED}" not in result.stderr.splitlines()
    ):
        raise RuntimeError(f"{name}: expected {expected}, got exit {result.returncode}\n{result.stderr}")
    print(f"{name}: {expected or 'passed'}", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="sim-mutations-") as tmp:
        directory = Path(tmp)
        copytree(ROOT / "packages/core-io", directory / "core-io")
        source = directory / "core-io/sim_stream_net.zig"
        original = source.read_text()
        check(directory, "control")
        for name, before, after, expected in MUTATIONS:
            if original.count(before) != 1:
                raise RuntimeError(f"{name}: update the mutation site, expected exactly one match")
            source.write_text(original.replace(before, after))
            check(directory, name, expected)


if __name__ == "__main__":
    main()
