"""Authenticated document streaming, HTTP Range parsing, and optional dynamic preview watermarking."""

import io
import re
from collections.abc import Generator
from datetime import datetime, timezone
from pathlib import Path

from fastapi import HTTPException, status
from fastapi.responses import Response, StreamingResponse
from PIL import Image, ImageDraw, ImageFont
from pypdf import PdfReader, PdfWriter
from reportlab.lib.colors import Color
from reportlab.pdfgen import canvas

from app.models.document import Document
from app.models.user import User

RANGE_HEADER_RE = re.compile(r"^bytes=(\d*)-(\d*)$")
STREAM_CHUNK_SIZE = 64 * 1024


def _safe_header_filename(filename: str) -> str:
    """Prevent header injection via quotes/newlines in Content-Disposition."""
    return filename.replace('"', "").replace("\r", "").replace("\n", "")[:200] or "document"


def _parse_byte_range(range_header: str, total_size: int) -> tuple[int, int]:
    """Parse single HTTP Range header (`bytes=start-end`) or raise 416."""
    match = RANGE_HEADER_RE.fullmatch(range_header.strip())
    if not match:
        raise HTTPException(
            status_code=status.HTTP_416_RANGE_NOT_SATISFIABLE,
            detail="Invalid Range header.",
            headers={"Content-Range": f"bytes */{total_size}"},
        )

    start_raw, end_raw = match.groups()
    if not start_raw and not end_raw:
        raise HTTPException(
            status_code=status.HTTP_416_RANGE_NOT_SATISFIABLE,
            detail="Empty byte range.",
            headers={"Content-Range": f"bytes */{total_size}"},
        )

    if start_raw and end_raw:
        start = int(start_raw)
        end = min(int(end_raw), total_size - 1)
    elif start_raw:
        start = int(start_raw)
        end = total_size - 1
    else:
        suffix_len = int(end_raw)
        if suffix_len <= 0:
            raise HTTPException(
                status_code=status.HTTP_416_RANGE_NOT_SATISFIABLE,
                detail="Invalid suffix range.",
                headers={"Content-Range": f"bytes */{total_size}"},
            )
        start = max(0, total_size - suffix_len)
        end = total_size - 1

    if start < 0 or start >= total_size or end < start:
        raise HTTPException(
            status_code=status.HTTP_416_RANGE_NOT_SATISFIABLE,
            detail="Requested range not satisfiable.",
            headers={"Content-Range": f"bytes */{total_size}"},
        )
    return start, end


def _iter_file_slice(
    file_path: Path, start: int, length: int
) -> Generator[bytes, None, None]:
    """Stream `[start, start + length)` from private storage without loading whole file."""
    with open(file_path, "rb") as fh:
        fh.seek(start)
        remaining = length
        while remaining > 0:
            chunk = fh.read(min(STREAM_CHUNK_SIZE, remaining))
            if not chunk:
                break
            remaining -= len(chunk)
            yield chunk


def _iter_bytes_slice(
    data: bytes, start: int, length: int
) -> Generator[bytes, None, None]:
    end = start + length
    pos = start
    while pos < end:
        nxt = min(pos + STREAM_CHUNK_SIZE, end)
        yield data[pos:nxt]
        pos = nxt


def _render_watermarked_bytes(
    file_path: Path,
    mime_type: str,
    viewer: User,
) -> tuple[bytes, str]:
    """
    Apply a visible viewer-identity + UTC timestamp watermark for supported preview formats.
    Note: Watermarking is a visual attribution deterrent only, never an access-control boundary.
    """
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    watermark_text = f"TrustVault | {viewer.email} | {ts}"
    raw_bytes = file_path.read_bytes()

    if mime_type in {"text/plain", "text/csv", "application/json"}:
        banner = f"# [TRUSTVAULT WATERMARK: {watermark_text}]\n".encode("utf-8")
        return banner + raw_bytes, "text/plain; charset=utf-8"

    if mime_type in {"image/png", "image/jpeg", "image/webp"}:
        try:
            with Image.open(io.BytesIO(raw_bytes)) as img:
                rgba = img.convert("RGBA")
                overlay = Image.new("RGBA", rgba.size, (255, 255, 255, 0))
                draw = ImageDraw.Draw(overlay)
                font = ImageFont.load_default()
                w, h = rgba.size
                step_y = max(80, h // 4)
                step_x = max(240, w // 2)
                for y in range(20, max(h, 40), step_y):
                    for x in range(10, max(w, 40), step_x):
                        draw.text(
                            (x, y),
                            watermark_text,
                            fill=(30, 64, 175, 110),
                            font=font,
                        )
                combined = Image.alpha_composite(rgba, overlay)
                out = io.BytesIO()
                if mime_type == "image/jpeg":
                    combined.convert("RGB").save(out, format="JPEG", quality=90)
                elif mime_type == "image/webp":
                    combined.save(out, format="WEBP")
                else:
                    combined.save(out, format="PNG")
                return out.getvalue(), mime_type
        except Exception:
            return raw_bytes, mime_type

    if mime_type == "application/pdf":
        try:
            reader = PdfReader(io.BytesIO(raw_bytes))
            writer = PdfWriter()
            for page in reader.pages:
                pw = float(page.mediabox.width)
                ph = float(page.mediabox.height)
                stamp_buf = io.BytesIO()
                c = canvas.Canvas(stamp_buf, pagesize=(pw, ph))
                c.saveState()
                c.setFillColor(Color(0.12, 0.25, 0.68, alpha=0.28))
                c.setFont("Helvetica-Bold", 14)
                c.translate(pw * 0.15, ph * 0.45)
                c.rotate(30)
                c.drawString(0, 0, watermark_text)
                c.restoreState()
                c.save()
                stamp_buf.seek(0)
                stamp_page = PdfReader(stamp_buf).pages[0]
                page.merge_page(stamp_page)
                writer.add_page(page)
            out = io.BytesIO()
            writer.write(out)
            return out.getvalue(), "application/pdf"
        except Exception:
            return raw_bytes, mime_type

    return raw_bytes, mime_type


def build_document_stream_response(
    *,
    document: Document,
    file_path: Path,
    disposition: str,
    range_header: str | None = None,
    watermark: bool = False,
    viewer: User | None = None,
) -> Response:
    """
    Stream authorized document bytes with strict headers, no caching, and HTTP Range support.
    """
    safe_name = _safe_header_filename(document.original_filename)
    headers = {
        "Content-Disposition": f'{disposition}; filename="{safe_name}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "no-store, no-cache, must-revalidate, private",
        "Pragma": "no-cache",
        "Accept-Ranges": "bytes",
    }

    try:
        if watermark and viewer is not None and disposition == "inline":
            wm_bytes, media_type = _render_watermarked_bytes(
                file_path, document.mime_type, viewer
            )
            total_size = len(wm_bytes)
            headers["X-TrustVault-Watermarked"] = "true"
            if range_header:
                start, end = _parse_byte_range(range_header, total_size)
                length = end - start + 1
                headers["Content-Range"] = f"bytes {start}-{end}/{total_size}"
                headers["Content-Length"] = str(length)
                return StreamingResponse(
                    _iter_bytes_slice(wm_bytes, start, length),
                    status_code=status.HTTP_206_PARTIAL_CONTENT,
                    media_type=media_type,
                    headers=headers,
                )
            headers["Content-Length"] = str(total_size)
            return StreamingResponse(
                _iter_bytes_slice(wm_bytes, 0, total_size),
                status_code=status.HTTP_200_OK,
                media_type=media_type,
                headers=headers,
            )

        total_size = file_path.stat().st_size
    except OSError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Document content is unavailable.",
        ) from exc

    if range_header:
        start, end = _parse_byte_range(range_header, total_size)
        length = end - start + 1
        headers["Content-Range"] = f"bytes {start}-{end}/{total_size}"
        headers["Content-Length"] = str(length)
        return StreamingResponse(
            _iter_file_slice(file_path, start, length),
            status_code=status.HTTP_206_PARTIAL_CONTENT,
            media_type=document.mime_type,
            headers=headers,
        )

    headers["Content-Length"] = str(total_size)
    return StreamingResponse(
        _iter_file_slice(file_path, 0, total_size),
        status_code=status.HTTP_200_OK,
        media_type=document.mime_type,
        headers=headers,
    )
