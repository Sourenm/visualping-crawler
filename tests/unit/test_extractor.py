import base64
import subprocess
from io import BytesIO
from types import SimpleNamespace

import pytest
from PIL import Image, PngImagePlugin

from visualping_crawler import extractor
from visualping_crawler.extractor import ExtractionIncompleteError, ResponseExtractor


def _synthetic_match(index: int) -> bytes:
    return b"VISUAL" + b"PING{" + f"{index:016x}".encode() + b"}"


def _png(*, metadata: bytes | None = None) -> bytes:
    image = Image.new("RGB", (16, 16), "white")
    info = PngImagePlugin.PngInfo()
    if metadata is not None:
        info.add_text("Description", base64.b64encode(metadata).decode("ascii"))
    stream = BytesIO()
    image.save(stream, format="PNG", pnginfo=info)
    return stream.getvalue()


def test_unit_extract_001_reassembles_structured_javascript() -> None:
    value = _synthetic_match(1)
    body = b"const parts=['" + value[:10] + b"','" + value[10:] + b"'];"
    analyzer = ResponseExtractor(enable_ocr=False)
    assert analyzer.extract(body, "application/javascript") == frozenset({value})


def test_unit_extract_001b_decodes_javascript_byte_arrays() -> None:
    value = _synthetic_match(4)
    body = b"const encoded=[" + b",".join(str(byte).encode() for byte in value) + b"];"
    analyzer = ResponseExtractor(enable_ocr=False)
    assert analyzer.extract(body, "application/javascript") == frozenset({value})


def test_unit_extract_002_decodes_image_metadata() -> None:
    value = _synthetic_match(2)
    analyzer = ResponseExtractor(enable_ocr=False)
    assert analyzer.extract(_png(metadata=value), "image/png") == frozenset({value})


def test_unit_extract_003_enhanced_ocr_is_bounded_and_cached(
    monkeypatch,
) -> None:
    value = _synthetic_match(3)
    calls = 0

    def fake_ocr(images: object, executable: str, deadline: float) -> tuple[bytes, ...]:
        nonlocal calls
        calls += 1
        assert executable == "synthetic-tesseract"
        assert list(images)
        assert deadline > 0
        return (value,)

    monkeypatch.setattr(extractor, "_ocr_surfaces", fake_ocr)
    analyzer = ResponseExtractor(ocr_executable="synthetic-tesseract")
    body = _png()
    assert analyzer.extract(body, "image/png") == frozenset({value})
    assert analyzer.extract(body, "image/png") == frozenset({value})
    assert calls == 1


def test_unit_extract_004_ocr_uses_every_bounded_page_mode(monkeypatch) -> None:
    value = _synthetic_match(5)
    calls = 0

    def fake_run(command: list[str], **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        assert command[0] == "synthetic-tesseract"
        assert kwargs["input"] == b"image"
        return SimpleNamespace(returncode=0, stdout=value)

    monkeypatch.setattr(subprocess, "run", fake_run)
    surfaces = extractor._ocr_surfaces((b"image",), "synthetic-tesseract", float("inf"))
    assert value in surfaces
    assert calls == 5


def test_unit_extract_005_ocr_handles_timeouts(monkeypatch) -> None:
    value = _synthetic_match(6)
    calls = 0

    def known_run(command: list[str], **kwargs: object) -> object:
        nonlocal calls
        calls += 1
        return SimpleNamespace(returncode=0, stdout=value)

    monkeypatch.setattr(subprocess, "run", known_run)
    surfaces = extractor._ocr_surfaces((b"image",), "synthetic-tesseract", float("inf"))
    assert value in surfaces
    assert calls == 5

    def timeout_run(command: list[str], **kwargs: object) -> object:
        raise subprocess.TimeoutExpired(command, 15)

    monkeypatch.setattr(subprocess, "run", timeout_run)
    with pytest.raises(ExtractionIncompleteError):
        extractor._ocr_surfaces((b"image",), "synthetic-tesseract", float("inf"))

    def failed_run(command: list[str], **kwargs: object) -> object:
        return SimpleNamespace(returncode=1, stdout=b"")

    monkeypatch.setattr(subprocess, "run", failed_run)
    with pytest.raises(ExtractionIncompleteError):
        extractor._ocr_surfaces((b"image",), "synthetic-tesseract", float("inf"))


def test_unit_extract_006_cache_includes_content_type() -> None:
    value = _synthetic_match(7)
    body = b"const encoded=[" + b",".join(str(byte).encode() for byte in value) + b"];"
    analyzer = ResponseExtractor(enable_ocr=False)
    assert analyzer.extract(body, "application/octet-stream") == frozenset()
    assert analyzer.extract(body, "application/javascript") == frozenset({value})


def test_unit_extract_007_out_of_range_escape_is_ignored() -> None:
    analyzer = ResponseExtractor(enable_ocr=False)
    assert (
        analyzer.extract(
            b"const values=['\\ffffff','\\uD800','\\dfff'];",
            "application/javascript",
        )
        == frozenset()
    )


def test_unit_extract_008_pixel_limit_rejects_image(monkeypatch) -> None:
    monkeypatch.setattr(extractor, "_MAX_IMAGE_PIXELS", 1)
    analyzer = ResponseExtractor(enable_ocr=False)
    with pytest.raises(ExtractionIncompleteError):
        analyzer.extract(_png(), "image/png")


def test_unit_extract_009_missing_ocr_fails_closed() -> None:
    analyzer = ResponseExtractor(enable_ocr=True)
    analyzer._ocr_executable = None
    with pytest.raises(ExtractionIncompleteError):
        analyzer.extract(_png(), "image/png")


def test_unit_extract_010_vector_image_is_scanned_without_raster_ocr() -> None:
    value = _synthetic_match(8)
    analyzer = ResponseExtractor(enable_ocr=True)
    analyzer._ocr_executable = None
    assert analyzer.extract(b"<svg><metadata>" + value + b"</metadata></svg>", "image/svg+xml") == {
        value
    }
