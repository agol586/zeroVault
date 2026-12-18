#!/usr/bin/env python3
"""Prepare pinned C sources outside the checkout before Xcode or SwiftPM scans targets."""
import hashlib
from pathlib import Path
import subprocess
import tarfile
import tempfile

ROOT = Path(__file__).resolve().parents[1]
CACHE = Path.home() / "Library/Caches/ZeroVault"
PINS = ROOT / "scripts/dependencies"


def tree_digest(folder):
    digest = hashlib.sha256()
    for path in sorted(folder.rglob("*")):
        if path.is_symlink():
            raise SystemExit(f"Unexpected link in dependency cache: {path}")
        if path.is_file():
            digest.update(path.relative_to(folder).as_posix().encode() + b"\0")
            digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def extract(archive, folder, name):
    # Only read allowlisted regular files. Never extract archive paths or symlinks.
    with tarfile.open(archive, "r:gz") as source:
        prefix = source.next().name.split("/")[0]
        for rel in (PINS / f"{name}.files").read_text().splitlines():
            if Path(rel).is_absolute() or ".." in Path(rel).parts:
                raise SystemExit(f"Invalid dependency path: {rel}")
            if name == "trezor":
                member = "crypto/" + rel
            else:
                member = rel if rel.startswith("include/") or rel == "LICENSE" else "src/" + rel
            item = source.getmember(f"{prefix}/{member}")
            if not item.isfile():
                raise SystemExit(f"Expected regular file: {member}")
            dest = folder / rel
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest.write_bytes(source.extractfile(item).read())
    patch = PINS / f"{name}.patch"
    if patch.exists():
        subprocess.run(["patch", "-s", "-F", "0", "-p1", "-i", patch], cwd=folder, check=True)


def prepare(name, url, archive_hash, source_hash, link):
    parent = CACHE / name
    path = parent / source_hash
    if not path.exists():
        parent.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=parent) as tmp:
            archive = Path(tmp) / "source.tar.gz"
            subprocess.run(["curl", "--proto", "=https", "--proto-redir", "=https", "-fsSL",
                            "--connect-timeout", "15", "--max-time", "240", "--retry", "2",
                            "-o", archive, url], check=True)
            if hashlib.sha256(archive.read_bytes()).hexdigest() != archive_hash:
                raise SystemExit(f"{name} archive checksum mismatch")
            folder = Path(tmp) / "prepared"
            extract(archive, folder, name)
            if tree_digest(folder) != source_hash:
                raise SystemExit(f"{name} prepared sources do not match the pin")
            folder.rename(path)
    if path.is_symlink() or tree_digest(path) != source_hash:
        raise SystemExit(f"Incorrect dependency cache. Move {path} aside and retry.")
    link.parent.mkdir(parents=True, exist_ok=True)
    if link.is_symlink() and link.resolve() != path.resolve():
        link.unlink()
    if not link.is_symlink():
        link.symlink_to(path, target_is_directory=True)
    print(f"Verified {name} sources")


if __name__ == "__main__":
    subprocess.run([ROOT / "scripts/prepare-libcrux.sh"], check=True)
    prepare("argon2", "https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/62358ba2123abd17fccf2a108a301d4b52c01a7c",
            "d177732879114c07a5ab7e6533e61d2c9dff204044335537c89ed16e7d3e4e2f",
            "ea7323a8f18e763f5fd748b590880e701e818083028e076e5095c751e17473fb",
            ROOT / "Core/.external/argon2")
    prepare("trezor", "https://codeload.github.com/trezor/trezor-firmware/tar.gz/refs/tags/core/v2.9.4",
            "a3c9837875d95bffbe2a031c46aa2dad8103fd31fde862bd12204e078e538bcb",
            "4dffe84e2031b165df9cd5fb68e98c79d663b8a9c7133b836ade9ad515ece318",
            ROOT / "Core/Sources/CWallet/upstream")
