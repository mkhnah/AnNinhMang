"""Descriptor-relative storage; never follow symlinks, reparse points, or replace existing files."""
import os
import re
import stat
import subprocess
import uuid
from pathlib import Path
from typing import BinaryIO

REPOSITORY = Path(__file__).resolve().parents[3]
KEY = re.compile(r"([0-9a-f-]{36})/(v[1-9][0-9]*_[0-9a-f-]{36}\.pdf)\Z")
_USE_POSIX_FD = hasattr(os, "O_DIRECTORY") and hasattr(os, "O_NOFOLLOW")


def _is_reparse_or_symlink(path: Path) -> bool:
    if path.is_symlink():
        return True
    if os.name == "nt":
        try:
            attrs = getattr(os.lstat(path), "st_file_attributes", 0)
            return bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))
        except FileNotFoundError:
            return False
    return False


def _assert_safe_windows_path(base: Path, target: Path) -> None:
    """Walk every existing component from base through target rejecting symlinks/junctions."""
    rel = target.relative_to(base)
    cur = base
    if cur.exists() and _is_reparse_or_symlink(cur):
        raise OSError("Unsafe reparse point in storage path")
    for part in rel.parts:
        cur = cur / part
        if cur.exists() and _is_reparse_or_symlink(cur):
            raise OSError("Unsafe reparse point in storage path")
    if target.exists() and not target.resolve().is_relative_to(base.resolve()):
        raise ValueError("Path escapes storage root")


def _restrict_windows_acl(path: Path, is_dir: bool) -> None:
    """Apply restrictive NTFS ACL (current user, SYSTEM, Administrators only; strip Users/Everyone)."""
    if os.name != "nt":
        return
    username = os.environ.get("USERNAME", "").strip()
    if not username:
        return
    perm = "(OI)(CI)F" if is_dir else "F"
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{username}:{perm}", f"*S-1-5-18:{perm}", f"*S-1-5-32-544:{perm}"],
        capture_output=True,
        check=False,
    )


class LocalStorageService:
    def __init__(self, root: str | Path):
        path = Path(os.path.abspath(root))
        if not path.resolve().is_relative_to(REPOSITORY.resolve()):
            raise ValueError("Storage must be inside repository")
        if _USE_POSIX_FD:
            fd = os.open(REPOSITORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                for part in path.relative_to(REPOSITORY).parts:
                    try:
                        os.mkdir(part, mode=0o700, dir_fd=fd)
                    except FileExistsError:
                        pass
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    os.close(fd)
                    fd = next_fd
            except OSError as error:
                raise ValueError('Unsafe or inaccessible storage root') from error
            finally:
                os.close(fd)
        else:
            try:
                _assert_safe_windows_path(REPOSITORY, path)
            except OSError as error:
                raise ValueError('Unsafe or inaccessible storage root') from error
            path.mkdir(mode=0o700, parents=True, exist_ok=True)
            _restrict_windows_acl(path, is_dir=True)
        self.root = path

    def _directory(self, key: str, create=False):
        match = KEY.fullmatch(key)
        if not match:
            raise ValueError("Invalid storage key")
        document, name = match.groups()
        uuid.UUID(document)
        uuid.UUID(name.split('_', 1)[1][:-4])
        if _USE_POSIX_FD:
            # Walk from the repository fd so ancestor replacement cannot escape the root.
            fd = os.open(REPOSITORY, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                for part in (*self.root.relative_to(REPOSITORY).parts, document):
                    if create:
                        try:
                            os.mkdir(part, mode=0o700, dir_fd=fd)
                        except FileExistsError:
                            pass
                    next_fd = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
                    os.close(fd)
                    fd = next_fd
                return fd, name
            except BaseException:
                os.close(fd)
                raise
        else:
            doc_dir = self.root / document
            _assert_safe_windows_path(self.root, doc_dir)
            if create:
                existed = doc_dir.exists()
                doc_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
                if not existed:
                    _restrict_windows_acl(doc_dir, is_dir=True)
            _assert_safe_windows_path(self.root, doc_dir)
            return doc_dir, name

    def save_file(self, key: str, stream: BinaryIO) -> None:
        directory, name = self._directory(key, create=True)
        temporary = f'.upload-{uuid.uuid4()}.tmp'
        published = False
        if _USE_POSIX_FD:
            try:
                fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
                with os.fdopen(fd, 'wb') as output:
                    while chunk := stream.read(65536):
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                # link is atomic and fails if destination exists, unlike os.replace/rename.
                os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
                published = True
                os.fsync(directory)
            except BaseException:
                if published:
                    os.unlink(name, dir_fd=directory)
                raise
            finally:
                try:
                    os.unlink(temporary, dir_fd=directory)
                except FileNotFoundError:
                    pass
                finally:
                    os.close(directory)
        else:
            target_path = directory / name
            temp_path = directory / temporary
            _assert_safe_windows_path(self.root, target_path)
            if target_path.exists():
                raise FileExistsError(f"File {name} already exists")
            try:
                fd = os.open(str(temp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, 'wb') as output:
                    while chunk := stream.read(65536):
                        output.write(chunk)
                    output.flush()
                    os.fsync(output.fileno())
                os.link(str(temp_path), str(target_path))
                published = True
                _restrict_windows_acl(target_path, is_dir=False)
            except BaseException:
                if published and target_path.exists():
                    target_path.unlink()
                raise
            finally:
                if temp_path.exists():
                    try:
                        temp_path.unlink()
                    except OSError:
                        pass

    def get_file(self, key: str) -> BinaryIO:
        directory, name = self._directory(key)
        if _USE_POSIX_FD:
            try:
                fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
                if not stat.S_ISREG(os.fstat(fd).st_mode):
                    os.close(fd)
                    raise ValueError('Storage object is not a regular file')
                return os.fdopen(fd, 'rb')
            finally:
                os.close(directory)
        else:
            target_path = directory / name
            _assert_safe_windows_path(self.root, target_path)
            if not target_path.exists():
                raise FileNotFoundError(f"Storage object not found: {key}")
            if not stat.S_ISREG(os.lstat(target_path).st_mode):
                raise ValueError('Storage object is not a regular file')
            return open(target_path, 'rb')

    def exists(self, key: str) -> bool:
        try:
            with self.get_file(key):
                return True
        except FileNotFoundError:
            return False

    def delete_file(self, key: str) -> None:
        directory, name = self._directory(key)
        if _USE_POSIX_FD:
            try:
                os.unlink(name, dir_fd=directory)
                os.fsync(directory)
            finally:
                os.close(directory)
        else:
            target_path = directory / name
            _assert_safe_windows_path(self.root, target_path)
            if target_path.exists():
                target_path.unlink()
