import stat
from pathlib import Path

import pytest

from visualping_crawler.store import PersistenceError, write_results


def _results() -> list[str]:
    return [f"VISUALPING{{{index:016x}}}" for index in range(8)]


def test_unit_art_001_writes_only_owner_readable_password_lines(tmp_path: Path) -> None:
    destination = tmp_path / "results" / "results.txt"
    write_results(destination, _results())
    assert stat.S_IMODE(destination.parent.stat().st_mode) == 0o700
    assert stat.S_IMODE(destination.stat().st_mode) == 0o600
    assert destination.read_text(encoding="ascii").splitlines() == _results()
    with pytest.raises(PersistenceError):
        write_results(destination, _results())


def test_unit_art_002_rejects_symlink_destination(tmp_path: Path) -> None:
    directory = tmp_path / "results"
    directory.mkdir()
    target = tmp_path / "target"
    target.write_text("safe")
    destination = directory / "results.txt"
    destination.symlink_to(target)
    with pytest.raises(PersistenceError):
        write_results(destination, _results())
    assert target.read_text() == "safe"


@pytest.mark.parametrize(
    "values",
    [
        [],
        ["VISUALPING{0000000000000000}"] * 8,
        [*_results()[:7], "not-a-result"],
        [*_results()[:7], "VISUALPING{0000000000000007}\N{SNOWMAN}"],
        {"tokens": _results()},
    ],
)
def test_unit_art_003_rejects_invalid_result_sets(tmp_path: Path, values: object) -> None:
    with pytest.raises(PersistenceError):
        write_results(tmp_path / "results/results.txt", values)


def test_unit_art_004_failed_commit_removes_temporary_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    destination = tmp_path / "results/results.txt"

    def fail_link(*args: object, **kwargs: object) -> None:
        raise OSError("synthetic commit failure")

    monkeypatch.setattr("visualping_crawler.store.os.link", fail_link)
    with pytest.raises(PersistenceError):
        write_results(destination, _results())
    assert not destination.exists()
    assert list(destination.parent.iterdir()) == []
