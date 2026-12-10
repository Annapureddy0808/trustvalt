"""Private filesystem storage service isolated outside the public web root."""

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from fastapi import HTTPException, UploadFile, status

from app.core.config import Settings

STORAGE_KEY_PATTERN = re.compile(r"^[0-9a-f]{32}$")
SAFE_FILENAME_CHARS = re.compile(r"[^A-Za-z0-9._ -]")

ALLOWED_MIME_TYPES = frozenset(
    {
        "application/pdf",
        "image/png",
        "image/jpeg",
        "image/webp",
        "text/plain",
        "text/csv",
        "application/json",
    }
)

EXT_TO_MIME = {
    ".pdf": "application/pdf",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".txt": "text/plain",
    ".md": "text/plain",
    ".log": "text/plain",
    ".csv": "text/csv",
    ".json": "application/json",
}

CHUNK_SIZE = 64 * 1024


@dataclass(frozen=True)
class StoredFileResult:
    """Metadata produced after validating and persisting an uploaded file."""

    storage_key: str
    sanitized_filename: str
    mime_type: str
    size_bytes: int
    sha256_fingerprint: str


def sanitize_display_filename(raw_filename: str | None) -> str:
    """
    Strip directory traversal components and unsafe characters from a client filename.
    Used strictly for display metadata, never for constructing filesystem paths.
    """
    if not raw_filename:
        return "document"

    cleaned = raw_filename.replace("\x00", "").strip()
    # Extract basename across both Windows and POSIX separators
    cleaned = PureWindowsPath(cleaned).name
    cleaned = PurePosixPath(cleaned).name
    cleaned = SAFE_FILENAME_CHARS.sub("_", cleaned).strip(" .")

    if not cleaned or cleaned in {".", ".."}:
        return "document"
    return cleaned[:255]


def _detect_and_verify_content(
    sample_bytes: bytes,
    declared_mime: str | None,
    sanitized_filename: str,
) -> str:
    """
    Verify file magic bytes / UTF-8 text integrity against an explicit allowlist.
    Client-supplied Content-Type alone is never trusted.
    """
    ext = Path(sanitized_filename).suffix.lower()
    normalized_declared = (declared_mime or "").split(";")[0].strip().lower()

    # Check binary signatures first
    if sample_bytes.startswith(b"%PDF-"):
        if normalized_declared and normalized_declared not in {
            "application/pdf",
            "application/octet-stream",
        }:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Declared content type does not match PDF file signature.",
            )
        return "application/pdf"

    if sample_bytes.startswith(b"\x89PNG\r\n\x1a\n"):
        if normalized_declared and normalized_declared not in {
            "image/png",
            "application/octet-stream",
        }:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Declared content type does not match PNG file signature.",
            )
        return "image/png"

    if sample_bytes.startswith(b"\xff\xd8\xff"):
        if normalized_declared and normalized_declared not in {
            "image/jpeg",
            "image/jpg",
            "application/octet-stream",
        }:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Declared content type does not match JPEG file signature.",
            )
        return "image/jpeg"

    if (
        len(sample_bytes) >= 12
        and sample_bytes[:4] == b"RIFF"
        and sample_bytes[8:12] == b"WEBP"
    ):
        if normalized_declared and normalized_declared not in {
            "image/webp",
            "application/octet-stream",
        }:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Declared content type does not match WebP file signature.",
            )
        return "image/webp"

    # Reject binary payloads claiming to be text or unsupported binary formats
    candidate_mime = normalized_declared or EXT_TO_MIME.get(ext, "")
    if candidate_mime not in {"text/plain", "text/csv", "application/json"}:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported or unrecognized file type. Allowed types: PDF, PNG, JPEG, WebP, TXT, CSV, JSON.",
        )

    if b"\x00" in sample_bytes:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Binary content is not allowed in text uploads.",
        )

    try:
        decoded = sample_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Text documents must be valid UTF-8.",
        ) from exc

    # Reject HTML/script smuggling disguised as text/plain when obvious markup starts payload
    lowered_start = decoded.lstrip().lower()
    if lowered_start.startswith(("<!doctype html", "<html", "<script", "<svg")):
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Active HTML/SVG markup is not permitted.",
        )

    if candidate_mime == "application/json":
        try:
            json.loads(decoded)
        except json.JSONDecodeError as exc:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail="Invalid JSON document payload.",
            ) from exc

    return candidate_mime


class PrivateStorageService:
    """Manages private document storage outside any public web root."""

    def __init__(self, settings: Settings) -> None:
        self.root_dir = settings.PRIVATE_STORAGE_DIR.resolve()
        self.max_upload_size_bytes = settings.MAX_UPLOAD_SIZE_BYTES

    def _ensure_root(self) -> None:
        self.root_dir.mkdir(parents=True, exist_ok=True)

    def resolve_safe_path(self, storage_key: str) -> Path:
        """Validate opaque storage key and verify strict directory containment."""
        if not STORAGE_KEY_PATTERN.fullmatch(storage_key):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid storage identifier.",
            )
        candidate = (self.root_dir / storage_key).resolve()
        if not candidate.is_relative_to(self.root_dir) or candidate.parent != self.root_dir:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid storage path boundary.",
            )
        return candidate

    def save_upload(self, upload_file: UploadFile) -> StoredFileResult:
        """
        Stream upload to private storage under an opaque UUID key, enforcing size
        limits, SHA-256 fingerprinting, and magic-byte/content verification.
        """
        self._ensure_root()
        sanitized_filename = sanitize_display_filename(upload_file.filename)
        storage_key = uuid.uuid4().hex
        temp_key = f".tmp_{storage_key}"
        temp_path = (self.root_dir / temp_key).resolve()
        final_path = self.resolve_safe_path(storage_key)

        if temp_path.parent != self.root_dir:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Storage configuration error.",
            )

        sha256 = hashlib.sha256()
        total_bytes = 0
        sample_buffer = bytearray()

        try:
            with open(temp_path, "wb") as out_file:
                while True:
                    chunk = upload_file.file.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    total_bytes += len(chunk)
                    if total_bytes > self.max_upload_size_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                            detail=f"File exceeds maximum allowed size of {self.max_upload_size_bytes} bytes.",
                        )
                    sha256.update(chunk)
                    if len(sample_buffer) < 1_048_576:
                        need = 1_048_576 - len(sample_buffer)
                        sample_buffer.extend(chunk[:need])
                    out_file.write(chunk)

            if total_bytes == 0:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Uploaded file cannot be empty.",
                )

            detected_mime = _detect_and_verify_content(
                bytes(sample_buffer),
                upload_file.content_type,
                sanitized_filename,
            )

            # For UTF-8 text uploads exceeding 1MB sample buffer, validate complete file UTF-8/no-null
            if detected_mime in {"text/plain", "text/csv", "application/json"} and total_bytes > len(sample_buffer):
                raw_all = temp_path.read_bytes()
                if b"\x00" in raw_all:
                    raise HTTPException(
                        status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                        detail="Binary content is not allowed in text uploads.",
                    )
                try:
                    decoded_all = raw_all.decode("utf-8")
                except UnicodeDecodeError as exc:
                    raise HTTPException(
                        status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                        detail="Text documents must be valid UTF-8.",
                    ) from exc
                if detected_mime == "application/json":
                    try:
                        json.loads(decoded_all)
                    except json.JSONDecodeError as exc:
                        raise HTTPException(
                            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                            detail="Invalid JSON document payload.",
                        ) from exc

            os.replace(temp_path, final_path)
        except Exception:
            if temp_path.exists():
                temp_path.unlink(missing_ok=True)
            raise

        return StoredFileResult(
            storage_key=storage_key,
            sanitized_filename=sanitized_filename,
            mime_type=detected_mime,
            size_bytes=total_bytes,
            sha256_fingerprint=sha256.hexdigest(),
        )

    def delete_file(self, storage_key: str) -> None:
        """Delete a stored object by validated storage key."""
        target = self.resolve_safe_path(storage_key)
        try:
            target.unlink(missing_ok=True)
        except OSError as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Document storage cleanup failed.",
            ) from exc
