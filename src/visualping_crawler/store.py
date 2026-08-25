import contextlib
import os
import stat
from pathlib import Path

from visualping_crawler.scanner import is_token_bytes


class PersistenceError(RuntimeError):
    """A protected artifact could not be committed."""


def _validate_results(tokens: object) -> tuple[str, ...]:
    if not isinstance(tokens, (list, tuple)):
        raise PersistenceError("results must be a sequence")
    values = tuple(value for value in tokens if isinstance(value, str))
    if len(values) != 8 or len(set(values)) != 8:
        raise PersistenceError("results must contain exactly eight unique values")
    try:
        encoded = tuple(value.encode("ascii") for value in values)
    except UnicodeEncodeError as error:
        raise PersistenceError("result value is invalid") from error
    if any(not is_token_bytes(value) for value in encoded):
        raise PersistenceError("result value is invalid")
    return tuple(sorted(values))


def _verify_directory(directory: Path) -> int:
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    if directory.is_symlink() or not directory.is_dir():
        raise PersistenceError("result directory is unsafe")
    if directory.stat(follow_symlinks=False).st_uid != os.getuid():
        raise PersistenceError("result directory ownership is unsafe")
    os.chmod(directory, 0o700)
    if stat.S_IMODE(directory.stat().st_mode) != 0o700:
        raise PersistenceError("result directory permissions are unsafe")
    flags = os.O_RDONLY
    if hasattr(os, "O_DIRECTORY"):
        flags |= os.O_DIRECTORY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(directory, flags)
    details = os.fstat(descriptor)
    if details.st_uid != os.getuid() or stat.S_IMODE(details.st_mode) != 0o700:
        os.close(descriptor)
        raise PersistenceError("result directory descriptor is unsafe")
    return descriptor


def write_results(path: Path, tokens: object) -> None:
    values = _validate_results(tokens)
    directory = path.parent
    directory_descriptor: int | None = None
    try:
        directory_descriptor = _verify_directory(directory)
    except PersistenceError:
        raise
    except Exception as error:
        raise PersistenceError("result directory validation failed") from error
    try:
        os.stat(path.name, dir_fd=directory_descriptor, follow_symlinks=False)
    except FileNotFoundError:
        pass
    else:
        os.close(directory_descriptor)
        raise PersistenceError("result destination already exists")
    temporary_name = f".{path.name}.tmp-{os.getpid()}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor: int | None = None
    committed = False
    try:
        descriptor = os.open(temporary_name, flags, 0o600, dir_fd=directory_descriptor)
        payload = ("\n".join(values) + "\n").encode("ascii")
        with os.fdopen(descriptor, "wb", closefd=True) as handle:
            descriptor = None
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(
            temporary_name,
            0o600,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        temporary_details = os.stat(
            temporary_name,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if stat.S_IMODE(temporary_details.st_mode) != 0o600:
            raise PersistenceError("result temporary permissions are unsafe")
        os.link(
            temporary_name,
            path.name,
            src_dir_fd=directory_descriptor,
            dst_dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        os.unlink(temporary_name, dir_fd=directory_descriptor)
        committed = True
        os.fsync(directory_descriptor)
        final_details = os.stat(
            path.name,
            dir_fd=directory_descriptor,
            follow_symlinks=False,
        )
        if stat.S_IMODE(final_details.st_mode) != 0o600:
            raise PersistenceError("result file permissions are unsafe")
    except PersistenceError:
        raise
    except Exception as error:
        raise PersistenceError("result persistence failed") from error
    finally:
        if descriptor is not None:
            os.close(descriptor)
        if not committed and directory_descriptor is not None:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(temporary_name, dir_fd=directory_descriptor)
        if directory_descriptor is not None:
            os.close(directory_descriptor)
