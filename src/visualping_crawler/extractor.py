import base64
import binascii
import contextlib
import hashlib
import html
import re
import shutil
import subprocess
import warnings
from collections.abc import Iterable
from io import BytesIO
from time import monotonic
from urllib.parse import unquote_to_bytes

from PIL import ExifTags, Image, ImageEnhance, ImageFilter, ImageOps, UnidentifiedImageError

from visualping_crawler.scanner import scan_surfaces

_MAX_SURFACE_BYTES = 8 * 1024 * 1024
_MAX_IMAGE_PIXELS = 4_000_000
_MAX_OCR_INPUT_BYTES = 16 * 1024 * 1024
_MAX_OCR_OUTPUT_BYTES = 1024 * 1024
_OCR_BUDGET_SECONDS = 300
_OCR_CHARACTERS = "VISUALPING{}0123456789abcdefABCDEF"
_RASTER_IMAGE_TYPES = frozenset(
    {
        "image/bmp",
        "image/gif",
        "image/jpeg",
        "image/png",
        "image/tiff",
        "image/vnd.microsoft.icon",
        "image/webp",
        "image/x-icon",
    }
)
_LITERAL_PATTERN = re.compile(rb'"((?:\\.|[^"\\])*)"|\'((?:\\.|[^\'\\])*)\'|`((?:\\.|[^`\\])*)`')


class ExtractionIncompleteError(RuntimeError):
    """A bounded extraction surface could not be inspected completely."""


def _decode_backslash_escapes(value: bytes) -> bytes:
    def decode_codepoint(match: re.Match[bytes]) -> bytes:
        codepoint = int(match.group(1), 16)
        if codepoint > 0x10FFFF or 0xD800 <= codepoint <= 0xDFFF:
            return match.group(0)
        return chr(codepoint).encode("utf-8")

    value = re.sub(
        rb"\\x([0-9A-Fa-f]{2})",
        lambda match: bytes([int(match.group(1), 16)]),
        value,
    )
    value = re.sub(
        rb"\\u([0-9A-Fa-f]{4})",
        decode_codepoint,
        value,
    )
    return re.sub(
        rb"\\([0-9A-Fa-f]{1,6})\s?",
        decode_codepoint,
        value,
    )


def _decoded_text_surfaces(body: bytes) -> tuple[bytes, ...]:
    surfaces: list[bytes] = [
        body.replace(b"\x00", b""),
        unquote_to_bytes(body.decode("latin-1")),
        html.unescape(body.decode("utf-8", errors="ignore")).encode("utf-8"),
        _decode_backslash_escapes(body),
    ]
    for candidate in re.findall(rb"[A-Za-z0-9+/]{32,}={0,2}", body):
        if len(candidate) <= _MAX_SURFACE_BYTES:
            with contextlib.suppress(ValueError, binascii.Error):
                surfaces.append(base64.b64decode(candidate, validate=True))
    for candidate in re.findall(rb"[0-9A-Fa-f]{56,}", body):
        if len(candidate) % 2 == 0 and len(candidate) <= _MAX_SURFACE_BYTES * 2:
            with contextlib.suppress(ValueError):
                surfaces.append(bytes.fromhex(candidate.decode("ascii")))
    return tuple(surfaces)


def _structured_code_surfaces(body: bytes) -> tuple[bytes, ...]:
    literals = [
        _decode_backslash_escapes(next(value for value in match.groups() if value is not None))
        for match in _LITERAL_PATTERN.finditer(body)
    ]
    surfaces: list[bytes] = []
    used = 0
    for index, literal in enumerate(literals):
        for candidate in (literal, literal[::-1], b"".join(literals[index : index + 8])):
            remaining = _MAX_SURFACE_BYTES - used
            if remaining <= 0:
                return tuple(surfaces)
            value = candidate[:remaining]
            surfaces.append(value)
            used += len(value)
    for match in re.finditer(rb"String\.fromCharCode\(([^)]{1,4096})\)", body):
        numbers = re.findall(rb"0x[0-9A-Fa-f]+|\d+", match.group(1))
        with contextlib.suppress(ValueError):
            surfaces.append(bytes(int(number, 0) for number in numbers if int(number, 0) <= 255))
    for match in re.finditer(
        rb"(?:(?:0x[0-9A-Fa-f]{2}|\d{1,3})\s*,\s*){20,}"
        rb"(?:0x[0-9A-Fa-f]{2}|\d{1,3})",
        body,
    ):
        numbers = re.findall(rb"0x[0-9A-Fa-f]{2}|\d{1,3}", match.group(0))
        with contextlib.suppress(ValueError):
            surfaces.append(bytes(int(number, 0) for number in numbers))
    return tuple(surfaces)


def _metadata_surfaces(value: object, *, depth: int = 0) -> tuple[bytes, ...]:
    if depth > 8:
        return ()
    if isinstance(value, bytes):
        return (*_decoded_text_surfaces(value), value)
    if isinstance(value, str):
        return (value.encode("utf-8"),)
    if isinstance(value, dict):
        return tuple(
            surface
            for item in value.items()
            for component in item
            for surface in _metadata_surfaces(component, depth=depth + 1)
        )
    if isinstance(value, (tuple, list)):
        return tuple(
            surface
            for component in value
            for surface in _metadata_surfaces(component, depth=depth + 1)
        )
    return (str(value).encode("utf-8"),)


def _open_grayscale(body: bytes) -> tuple[Image.Image, list[object]]:
    with warnings.catch_warnings():
        warnings.simplefilter("error", Image.DecompressionBombWarning)
        with Image.open(BytesIO(body)) as source:
            if source.width * source.height > _MAX_IMAGE_PIXELS:
                raise ValueError("image pixel limit exceeded")
            source.load()
            metadata: list[object] = [dict(source.info)]
            exif = source.getexif()
            metadata.append({ExifTags.TAGS.get(tag, tag): value for tag, value in exif.items()})
            gray = ImageOps.grayscale(source)
    return gray, metadata


def _image_metadata_surfaces(body: bytes) -> tuple[bytes, ...]:
    _, metadata = _open_grayscale(body)
    return tuple(surface for value in metadata for surface in _metadata_surfaces(value))


def _ocr_variants(body: bytes) -> Iterable[bytes]:
    gray, _ = _open_grayscale(body)
    base = ImageOps.autocontrast(gray)
    variants = [gray, base, ImageOps.invert(base), ImageEnhance.Contrast(base).enhance(2.5)]
    variants.extend(
        base.point(lambda value, threshold=threshold: 255 if value > threshold else 0)
        for threshold in (64, 96, 128, 160, 192)
    )
    for image in variants:
        for scale in (2, 4):
            resized = image.resize(
                (max(1, image.width * scale), max(1, image.height * scale)),
                Image.Resampling.LANCZOS,
            ).filter(ImageFilter.SHARPEN)
            stream = BytesIO()
            resized.save(stream, format="PNG")
            encoded = stream.getvalue()
            if len(encoded) > _MAX_OCR_INPUT_BYTES:
                raise ExtractionIncompleteError("OCR input limit exceeded")
            yield encoded


def _ocr_surfaces(images: Iterable[bytes], executable: str, deadline: float) -> tuple[bytes, ...]:
    surfaces: list[bytes] = []
    for image in images:
        for page_mode in (6, 7, 11, 12, 13):
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise ExtractionIncompleteError("OCR budget exhausted")
            try:
                completed = subprocess.run(
                    [
                        executable,
                        "stdin",
                        "stdout",
                        "--psm",
                        str(page_mode),
                        "-c",
                        f"tessedit_char_whitelist={_OCR_CHARACTERS}",
                    ],
                    input=image,
                    capture_output=True,
                    check=False,
                    timeout=min(2.0, remaining),
                )
            except (OSError, subprocess.TimeoutExpired) as error:
                raise ExtractionIncompleteError("OCR execution incomplete") from error
            if completed.returncode != 0:
                raise ExtractionIncompleteError("OCR process failed")
            if len(completed.stdout) > _MAX_OCR_OUTPUT_BYTES:
                raise ExtractionIncompleteError("OCR output limit exceeded")
            output = completed.stdout
            surfaces.extend((output, b"".join(output.split())))
    return tuple(surfaces)


class ResponseExtractor:
    """Extract exact matches from each unique complete response without persistence."""

    def __init__(self, *, ocr_executable: str | None = None, enable_ocr: bool = True) -> None:
        self._ocr_enabled = enable_ocr
        self._ocr_executable = (ocr_executable or shutil.which("tesseract")) if enable_ocr else None
        self._cache: dict[tuple[bytes, str], frozenset[bytes]] = {}
        self._ocr_deadline: float | None = None

    def extract(self, body: bytes, content_type: str) -> frozenset[bytes]:
        digest = hashlib.sha256(body).digest()
        normalized_type = content_type.lower()
        cache_key = (digest, normalized_type)
        cached = self._cache.get(cache_key)
        if cached is not None:
            return cached
        surfaces: list[bytes] = [body]
        if "javascript" in normalized_type or "ecmascript" in normalized_type:
            surfaces.extend(_decoded_text_surfaces(body))
            surfaces.extend(_structured_code_surfaces(body))
        if normalized_type.startswith("image/"):
            surfaces.extend(_decoded_text_surfaces(body))
        media_type = normalized_type.partition(";")[0].strip()
        if media_type in _RASTER_IMAGE_TYPES:
            image_decoded = False
            try:
                metadata = _image_metadata_surfaces(body)
                image_decoded = True
            except (
                OSError,
                ValueError,
                UnidentifiedImageError,
                Image.DecompressionBombError,
            ) as error:
                raise ExtractionIncompleteError("image inspection incomplete") from error
            surfaces.extend(metadata)
            if image_decoded and self._ocr_enabled:
                if self._ocr_executable is None:
                    raise ExtractionIncompleteError("OCR executable unavailable")
                if self._ocr_deadline is None:
                    self._ocr_deadline = monotonic() + _OCR_BUDGET_SECONDS
                surfaces.extend(
                    _ocr_surfaces(
                        _ocr_variants(body),
                        self._ocr_executable,
                        self._ocr_deadline,
                    )
                )
        matches = scan_surfaces(surfaces)
        self._cache[cache_key] = matches
        return matches
