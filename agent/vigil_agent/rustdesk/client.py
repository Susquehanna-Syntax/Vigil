"""The RustDesk client on disk: which one, and that it is the right one."""

import contextlib
import hashlib
import logging
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

import psutil
import requests

from ..procenv import clean_env

logger = logging.getLogger("vigil.rustdesk")

VERSION = "1.5.5"
_RELEASE = f"https://github.com/rustdesk/rustdesk/releases/download/{VERSION}/"
#: The portable builds, which run without being installed. The digests are the ones
#: GitHub lists for the release. ``helper.py`` reads this version's log lines and
#: writes its configuration files: check both when changing the version.
_PACKAGES = {
    ("linux", "x86_64"): (
        f"rustdesk-{VERSION}-x86_64.AppImage",
        "9ba9e4f84956ddbe72199876d2b14380eadef4c604a0e6d203367c0a91a46df3"),
    ("linux", "aarch64"): (
        f"rustdesk-{VERSION}-aarch64.AppImage",
        "41f31ea10069d0dc86a8bf12014d59525508ff4af98706ccf24785c37e0a6555"),
    ("win32", "amd64"): (
        f"rustdesk-{VERSION}-x86_64.exe",
        "24102101febd3cecd44a31b015c36221bb21bd5369a580435252b43353888cd9"),
    ("win32", "arm64"): (
        f"rustdesk-{VERSION}-aarch64.exe",
        "3fd8478ef23f6f017ebdd96cb1f3914f63c3330b5ea608f0f8649b64f0568166"),
    ("darwin", "x86_64"): (
        f"rustdesk-{VERSION}-x86_64.dmg",
        "394f9951c073bc5c6e26a99fe91da84f97287fb4ba933f626bd1afeb90a0120c"),
    ("darwin", "arm64"): (
        f"rustdesk-{VERSION}-aarch64.dmg",
        "9ba7e31579d205f8e45aa2701f476f0bd42800f816a98167adec51202c98eb0a"),
}
_MAX_BYTES = 300 * 1024 * 1024
_SHA256 = re.compile(r"[0-9a-f]{64}")


def package() -> tuple[str, str] | None:
    """``(url, sha256)`` of the client for this machine, or None."""
    system = "linux" if sys.platform.startswith("linux") else sys.platform
    found = _PACKAGES.get((system, platform.machine().lower()))
    return (_RELEASE + found[0], found[1]) if found else None


def install_dir() -> Path:
    """Where everyone may read and only administrators may write: the client runs as
    the person at the screen, who must not be able to swap it for someone else's
    session."""
    if sys.platform == "win32":
        return Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "VigilRustDesk"
    if sys.platform == "darwin":
        return Path("/Library/Application Support/VigilRustDesk")
    return Path("/opt/vigil-rustdesk")


def ensure(settings, *, folder: Path | None = None) -> Path:
    """The path of the program to start. Downloads it only when *settings* allow
    that. Raises RuntimeError with a reason the technician can act on."""
    url, digest = (settings.client_url, settings.client_sha256) if settings.client_url \
        else package() or ("", "")
    if not url:
        raise RuntimeError("there is no RustDesk client for this kind of machine")
    folder = folder or install_dir()
    target = folder / f"{digest[:16]}{Path(urlsplit(url).path).suffix}"
    if not (target.is_file() and _sha256(target) == digest):
        if not settings.install:
            raise RuntimeError("the RustDesk client is not on this host, and its agent.yml "
                               "does not allow installing it")
        _make_folder(folder)
        _download(url, digest, target)
        _drop_others(folder, target)
        logger.info("Downloaded the RustDesk client to %s", target)
    if target.suffix == ".dmg":
        return _unpacked(target, ".app", "Contents/MacOS/RustDesk", _copy_from_dmg)
    if target.suffix == ".AppImage":
        return _unpacked(target, ".dir", "AppRun", _extract_appimage)
    return target


def _make_folder(folder: Path) -> None:
    folder.mkdir(mode=0o755, parents=True, exist_ok=True)
    if os.name != "posix":
        return
    st = folder.lstat()
    if folder.is_symlink() or st.st_uid != os.geteuid() or st.st_mode & 0o022:
        raise RuntimeError(f"{folder} can be changed by others, so nothing is installed there")


def _download(url: str, digest: str, target: Path) -> None:
    if urlsplit(url).scheme != "https":
        raise RuntimeError("the RustDesk client is only downloaded over https")
    fd, name = tempfile.mkstemp(dir=target.parent, prefix=".download-")
    try:
        with os.fdopen(fd, "wb") as out, \
                requests.get(url, stream=True, timeout=(10, 60)) as resp:
            resp.raise_for_status()
            size = 0
            for piece in resp.iter_content(1024 * 1024):
                size += len(piece)
                if size > _MAX_BYTES:
                    raise RuntimeError("the RustDesk download is larger than any known client")
                out.write(piece)
        if _sha256(Path(name)) != digest:
            raise RuntimeError("the RustDesk download does not match its checksum")
        if os.name == "posix":
            os.chmod(name, 0o755)
        os.replace(name, target)
    except requests.RequestException as exc:
        raise RuntimeError(f"could not download the RustDesk client: {exc}") from exc
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(name)


def _drop_others(folder: Path, target: Path) -> None:
    """Remove the clients earlier versions left."""
    for path in folder.iterdir():
        if _SHA256.match(path.stem.ljust(64, "0")) and path.stem != target.stem:
            with contextlib.suppress(OSError):
                shutil.rmtree(path) if path.is_dir() else path.unlink()


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for piece in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(piece)
    return digest.hexdigest()


def _unpacked(package: Path, suffix: str, program: str, unpack) -> Path:
    """*program* from inside *package*, unpacked beside it once. A disk image cannot
    be run, and an AppImage would need FUSE or unpack itself at every start."""
    folder = package.with_suffix(suffix)
    if not (folder / program).is_file():
        work = Path(tempfile.mkdtemp(prefix=".unpack-", dir=package.parent))
        try:
            made = unpack(package, work)
            _only_ours_to_write(made)
            os.replace(made, folder)
        except (OSError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"could not unpack the RustDesk client: {exc}") from exc
        finally:
            shutil.rmtree(work, ignore_errors=True)
    return folder / program


def _extract_appimage(package: Path, work: Path) -> Path:
    subprocess.run([str(package), "--appimage-extract"], cwd=work, env=clean_env(), check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=300)
    return work / "squashfs-root"


def _copy_from_dmg(package: Path, work: Path) -> Path:
    mount, copy = work / "mount", work / "RustDesk.app"
    mount.mkdir()
    subprocess.run(["hdiutil", "attach", "-nobrowse", "-readonly", "-mountpoint", str(mount),
                    str(package)], check=True, capture_output=True, timeout=120)
    try:
        subprocess.run(["ditto", str(mount / "RustDesk.app"), str(copy)],
                       check=True, capture_output=True, timeout=300)
    finally:
        subprocess.run(["hdiutil", "detach", "-force", str(mount)],
                       capture_output=True, timeout=60)
    return copy


def _only_ours_to_write(root: Path) -> None:
    """Readable by all and writable by the owner, whatever the package said."""
    for folder, _, files in os.walk(root):
        os.chmod(folder, 0o755)
        for path in (Path(folder, name) for name in files):
            if not path.is_symlink():
                os.chmod(path, 0o755 if path.stat().st_mode & 0o100 else 0o644)


def kill_running() -> None:
    """Stop every program that runs from our folder, whoever started it."""
    ours = str(install_dir()) + os.sep
    for process in psutil.process_iter(["exe"]):
        if (process.info["exe"] or "").startswith(ours):
            with contextlib.suppress(psutil.Error):
                process.kill()
