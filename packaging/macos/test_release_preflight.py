# Chibitek macOS release preflight regression checks.
# Author: Chibitek. Date: 2026-12-04.
# Run: python3 packaging/macos/test_release_preflight.py
import os
from pathlib import Path
import subprocess
import tempfile

root = Path(__file__).resolve().parents[2]
with tempfile.TemporaryDirectory() as scratch:
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"],
           "DIST": scratch, "CARGO_TARGET_DIR": scratch}
    for script in ("package.sh", "verify.sh"):
        result = subprocess.run(
            ["bash", str(root / "packaging/macos" / script), "--arch", "aarch64"],
            env=env, capture_output=True, text=True,
        )
        assert result.returncode != 0, script
        assert "Developer ID signing identity required" in result.stderr, result.stderr
    # A zip is not a signed bundle. Check mode must never report it verified.
    archive = Path(scratch) / "unsigned.zip"
    archive.write_bytes(b"")
    result = subprocess.run(
        ["node", str(root / "packaging/macos/notarize.mjs"), str(archive), "--check"],
        env=env, capture_output=True, text=True,
    )
    assert result.returncode != 0
    assert "verified" not in result.stdout.lower()
print("PASS: unsigned release rejected; ZIP cannot claim signature verification")
