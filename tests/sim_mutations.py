"""Confirm that the stream replay detects specific planted faults in isolated copies."""

from pathlib import Path
from shutil import copytree
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
STREAM = "sim_stream_net.zig"
FIN = "if (self.peer_fin_delivered) return 0;"
# A compiler failure, crash or unrelated assertion must never count as detection.
MUTATIONS = (
    ("corrupt byte", 101, STREAM, "self.bytes_read += n;", "self.bytes_read += n; out[0] ^= 1;", "ByteMismatch"),
    ("premature EOF", 101, STREAM, "self.bytes_read += n;", "self.bytes_read += n; if (n > 0) return 0;", "EarlyEof"),
    ("missing EOF", 101, STREAM, FIN, "if (self.peer_fin_delivered) return error.WouldBlock;", "StepLimit"),
    ("empty before FIN", 23, STREAM, FIN, "if (now_ns == 8) return 0; " + FIN, "EofBeforeFin"),
    (
        "balanced overcount", 101, "root.zig",
        "fn dropSend(self: *Self) void {",
        "fn dropSend(self: *Self) void { self.packets_sent += 1; self.packets_dropped += 1;",
        "PacketAccounting",
    ),
)


def check(directory, name, seed, expected=None):
    exe = directory / "sim-replay"
    subprocess.run([
        "zig", "build-exe", "--dep", "core_io",
        f"-Mroot={ROOT / 'tools/sim_replay.zig'}",
        f"-Mcore_io={directory / 'core-io/root.zig'}",
        f"-femit-bin={exe}",
    ], cwd=directory, check=True, timeout=180)
    result = subprocess.run([exe, "--seed", str(seed)], capture_output=True, text=True, timeout=30)
    if expected is None:
        if result.returncode != 0 or f"first={seed} count=1 " not in result.stderr:
            raise RuntimeError(f"unmodified replay failed\n{result.stderr}")
    elif (
        result.returncode != 1
        or f"seed={seed} failed with {expected}" not in result.stderr.splitlines()
        or f"replay: zig build sim-check -Dprofile=core -- --seed {seed}" not in result.stderr.splitlines()
    ):
        raise RuntimeError(f"{name}: expected {expected}, got exit {result.returncode}\n{result.stderr}")
    print(f"{name}: {expected or 'passed'}", flush=True)


def main():
    with tempfile.TemporaryDirectory(prefix="sim-mutations-") as tmp:
        directory = Path(tmp)
        copytree(ROOT / "packages/core-io", directory / "core-io")
        for seed in sorted({case[1] for case in MUTATIONS}):
            check(directory, f"control {seed}", seed)
        for name, seed, path, before, after, expected in MUTATIONS:
            source = directory / "core-io" / path
            original = source.read_text()
            if original.count(before) != 1:
                raise RuntimeError(f"{name}: update the mutation site, expected exactly one match")
            source.write_text(original.replace(before, after))
            check(directory, name, seed, expected)
            source.write_text(original)


if __name__ == "__main__":
    main()
