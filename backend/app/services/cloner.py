import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

MAX_REPO_SIZE_MB = 50
CLONE_TIMEOUT_SECONDS = 60

GITHUB_URL_PATTERN = re.compile(
    r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?(\.git)?/?$"
)


class CloneError(Exception):
    pass


def validate_github_url(url: str) -> str:
    url = url.strip()
    if not GITHUB_URL_PATTERN.match(url):
        raise CloneError("Only https://github.com/owner/repo URLs are allowed.")
    return url


def folder_size_mb(path: Path) -> float:
    total = sum(f.stat().st_size for f in path.rglob("*") if f.is_file())
    return total / (1024 * 1024)


def _force_remove(func, path, _exc):
    Path(path).chmod(stat.S_IWRITE)
    func(path)


def delete_folder(path: Path) -> None:
    shutil.rmtree(path, onerror=_force_remove)


def clone_repo(url: str) -> Path:
    url = validate_github_url(url)
    target = Path(tempfile.mkdtemp(prefix="sentinelai_"))
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch", url, str(target)],
            check=True,
            capture_output=True,
            text=True,
            timeout=CLONE_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        delete_folder(target)
        raise CloneError("Download took too long and was cancelled.")
    except subprocess.CalledProcessError as e:
        delete_folder(target)
        raise CloneError(f"git clone failed: {e.stderr.strip()}")

    if folder_size_mb(target) > MAX_REPO_SIZE_MB:
        delete_folder(target)
        raise CloneError(f"Repository is larger than {MAX_REPO_SIZE_MB} MB.")

    return target