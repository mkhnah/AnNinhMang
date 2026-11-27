"""Secure PDF Visual Signature Stamp Renderer and Finalization Service."""
import hashlib
import io
import os
import tempfile
import uuid
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

import qrcode
from fastapi import HTTPException
from pypdf import PdfReader, PdfWriter
from reportlab.lib import colors
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.app.core.config import settings
from backend.app.models.document import Document, DocumentVersion, VersionState
from backend.app.models.visual_stamp import QrReservation
from backend.app.schemas.visual_stamp import FinalizeStampRequest, StampPlacement
from backend.app.services.audit_service import append_audit
from backend.app.services.document_service import owned_document, owned_version, verified_file
from backend.app.services.pdf_validator import validate_pdf
from backend.app.storage.base import IStorageService

_FONT_REGISTERED = False
_FONT_NAME = "Helvetica"
_FONT_BOLD = "Helvetica-Bold"


def _ensure_font() -> tuple[str, str]:
    global _FONT_REGISTERED, _FONT_NAME, _FONT_BOLD
    if _FONT_REGISTERED:
        return _FONT_NAME, _FONT_BOLD
    candidates = [
        (r"C:\Windows\Fonts\arial.ttf", r"C:\Windows\Fonts\arialbd.ttf"),
        ("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"),
    ]
    for regular, bold in candidates:
        if os.path.isfile(regular):
            try:
                pdfmetrics.registerFont(TTFont("DocSignSans", regular))
                _FONT_NAME = "DocSignSans"
                if os.path.isfile(bold):
                    pdfmetrics.registerFont(TTFont("DocSignSans-Bold", bold))
                    _FONT_BOLD = "DocSignSans-Bold"
                else:
                    _FONT_BOLD = "DocSignSans"
                break
            except Exception:
                continue
    _FONT_REGISTERED = True
    return _FONT_NAME, _FONT_BOLD


def _safe_text(value: str, font_name: str) -> str:
    cleaned = "".join(ch for ch in (value or "") if ch >= " " and ch != "\x7f").strip()
    if font_name != "Helvetica":
        return cleaned
    # Helvetica Type1 cannot render Vietnamese diacritics; fold only on fallback.
    nfkd = unicodedata.normalize("NFKD", cleaned.replace("đ", "d").replace("Đ", "D"))
    return "".join(c for c in nfkd if not unicodedata.combining(c))


def _draw_qr(c: canvas.Canvas, url: str, x: float, y: float, size: float) -> None:
    qr = qrcode.QRCode(
        version=None,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=1,
        border=1,
    )
    qr.add_data(url)
    qr.make(fit=True)
    matrix = qr.get_matrix()
    n = len(matrix)
    cell = size / n
    c.saveState()
    c.setFillColor(colors.white)
    c.rect(x, y, size, size, stroke=0, fill=1)
    c.setFillColor(colors.HexColor("#0f172a"))
    for row_idx, row in enumerate(matrix):
        for col_idx, val in enumerate(row):
            if val:
                c.rect(
                    x + col_idx * cell,
                    y + (n - 1 - row_idx) * cell,
                    cell + 0.05,
                    cell + 0.05,
                    stroke=0,
                    fill=1,
                )
    c.restoreState()


def _draw_stamp_box(
    c: canvas.Canvas,
    stamp: StampPlacement,
    page_width: float,
    page_height: float,
    box_x0: float,
    box_y0: float,
    qr_url: str | None,
) -> None:
    font_reg, font_bold = _ensure_font()
    w = stamp.width_ratio * page_width
    h = stamp.height_ratio * page_height
    x = box_x0 + stamp.x_ratio * page_width
    # y_ratio=0 is top of page; PDF y=0 is bottom of page.
    y = box_y0 + page_height - (stamp.y_ratio * page_height) - h

    c.saveState()
    # Background & border
    if stamp.template == "CERTIFICATE":
        bg = colors.HexColor("#f0f9ff")
        border = colors.HexColor("#0284c7")
        accent = colors.HexColor("#0369a1")
    elif stamp.template == "QR_VERIFICATION":
        bg = colors.HexColor("#f8fafc")
        border = colors.HexColor("#334155")
        accent = colors.HexColor("#0f172a")
    else:
        bg = colors.HexColor("#f8fafc")
        border = colors.HexColor("#1e40af")
        accent = colors.HexColor("#1e3a8a")

    c.setFillColor(bg)
    c.setStrokeColor(border)
    c.setLineWidth(1.0)
    c.roundRect(x, y, w, h, 4, stroke=1, fill=1)

    # Top accent bar
    bar_h = min(4.0, h * 0.12)
    c.setFillColor(accent)
    c.rect(x, y + h - bar_h, w, bar_h, stroke=0, fill=1)

    qr_size = 0.0
    if (stamp.include_qr or stamp.template == "QR_VERIFICATION") and qr_url:
        qr_size = min(h - 10, w * 0.34, 72.0)
        if qr_size >= 24.0:
            _draw_qr(c, qr_url, x + w - qr_size - 5, y + (h - qr_size) / 2, qr_size)

    text_max_w = w - (qr_size + 14 if qr_size > 0 else 10)
    tx = x + 6
    ty = y + h - bar_h - 11

    if stamp.template == "QR_VERIFICATION":
        c.setFillColor(accent)
        c.setFont(font_bold, 7.5)
        c.drawString(tx, ty, _safe_text("XAC MINH QR DOCSIGN", font_bold)[:32])
        c.setFillColor(colors.HexColor("#334155"))
        c.setFont(font_reg, 6.5)
        c.drawString(tx, ty - 10, _safe_text("Quet QR de kiem tra", font_reg)[:36])
        c.drawString(tx, ty - 19, _safe_text("toan ven & chu ky so", font_reg)[:36])
    else:
        c.setFillColor(accent)
        c.setFont(font_bold, 7.5)
        role_txt = _safe_text(f"[{stamp.signer_role}]", font_bold)
        c.drawString(tx, ty, role_txt[:40])

        c.setFillColor(colors.HexColor("#0f172a"))
        c.setFont(font_bold, 8.5)
        name_txt = _safe_text(stamp.signer_name, font_bold)
        max_chars = max(12, int(text_max_w / 4.5))
        c.drawString(tx, ty - 11, name_txt[:max_chars])

        c.setFillColor(colors.HexColor("#475569"))
        c.setFont(font_reg, 6.5)
        if stamp.template == "CERTIFICATE" and stamp.certificate_serial:
            c.drawString(tx, ty - 20, _safe_text(f"Cert: {stamp.certificate_serial}", font_reg)[:max_chars + 6])
            c.drawString(tx, ty - 28, _safe_text("Vi tri ky du kien - Xac minh qua QR", font_reg)[:max_chars + 6])
        else:
            c.drawString(tx, ty - 20, _safe_text(stamp.organization, font_reg)[:max_chars + 6])
            c.drawString(tx, ty - 28, _safe_text("Vi tri ky du kien - Xac minh qua QR", font_reg)[:max_chars + 6])

    c.restoreState()


def render_stamped_pdf_bytes(
    source_bytes: bytes,
    stamps: list[StampPlacement],
    qr_url: str | None = None,
) -> bytes:
    """Render visual stamps and optional local QR onto a copy of source PDF bytes."""
    reader = PdfReader(io.BytesIO(source_bytes), strict=False)
    total_pages = len(reader.pages)
    if total_pages == 0:
        raise HTTPException(422, "PDF không có trang nào")

    by_page: dict[int, list[StampPlacement]] = {}
    for stamp in stamps:
        if stamp.page_number > total_pages:
            raise HTTPException(422, f"Trang {stamp.page_number} vượt quá tổng số trang ({total_pages})")
        by_page.setdefault(stamp.page_number, []).append(stamp)

    writer = PdfWriter()
    for page_idx, page in enumerate(reader.pages, start=1):
        added_page = writer.add_page(page)
        page_stamps = by_page.get(page_idx)
        if page_stamps:
            box = added_page.cropbox if added_page.cropbox is not None else added_page.mediabox
            x0 = float(box.left)
            y0 = float(box.bottom)
            w = float(box.width)
            h = float(box.height)
            if w <= 0 or h <= 0:
                raise HTTPException(422, "Kích thước trang PDF không hợp lệ")

            overlay_buf = io.BytesIO()
            c = canvas.Canvas(overlay_buf, pagesize=(float(added_page.mediabox.width), float(added_page.mediabox.height)))
            for s in page_stamps:
                _draw_stamp_box(c, s, w, h, x0, y0, qr_url)
            c.save()
            overlay_buf.seek(0)
            overlay_reader = PdfReader(overlay_buf)
            added_page.merge_page(overlay_reader.pages[0])

    out_buf = io.BytesIO()
    writer.write(out_buf)
    return out_buf.getvalue()


def finalize_visual_stamp(
    db: Session,
    storage: IStorageService,
    user_id: str,
    document_id: str,
    req: FinalizeStampRequest,
) -> DocumentVersion:
    """
    Create a new immutable DocumentVersion containing visual signature stamps and optional reserved QR.
    Never modifies existing PDF versions or already-signed bytes.
    """
    doc = owned_document(db, document_id, user_id)
    source_version = owned_version(db, document_id, req.source_version_id, user_id)

    reservation = None
    qr_url = None
    if req.qr_reservation_id:
        reservation = db.get(QrReservation, req.qr_reservation_id)
        if (
            reservation is None
            or reservation.document_id != str(doc.id)
            or reservation.owner_id != user_id
            or reservation.status != "RESERVED"
        ):
            raise HTTPException(404, "Mã đặt chỗ QR không hợp lệ hoặc đã sử dụng")
        if not req.reserved_qr_url:
            raise HTTPException(422, "Thiếu đường dẫn QR đã đặt chỗ")
        base_prefix = settings.PUBLIC_APP_BASE_URL.rstrip("/") + "/verify/share/"
        if not req.reserved_qr_url.startswith(base_prefix):
            raise HTTPException(422, "Đường dẫn QR không thuộc miền DocSign hợp lệ")
        raw_token = req.reserved_qr_url[len(base_prefix):]
        if hashlib.sha256(raw_token.encode("utf-8")).hexdigest() != reservation.token_hash:
            raise HTTPException(422, "Đường dẫn QR không khớp với mã đặt chỗ")
        qr_url = req.reserved_qr_url
    elif any(s.include_qr or s.template == "QR_VERIFICATION" for s in req.stamps):
        raise HTTPException(422, "Cần tạo đặt chỗ QR (QR Reservation) trước khi nhúng QR vào PDF")

    with verified_file(storage, source_version) as stream:
        source_bytes = stream.read()

    rendered_bytes = render_stamped_pdf_bytes(source_bytes, req.stamps, qr_url=qr_url)
    if len(rendered_bytes) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Tệp PDF sau khi đóng dấu vượt quá giới hạn dung lượng")

    out_filename = f"stamped_{source_version.original_filename}"
    with tempfile.TemporaryFile() as tmp_pdf:
        tmp_pdf.write(rendered_bytes)
        tmp_pdf.seek(0)
        size = validate_pdf(tmp_pdf, out_filename, "application/pdf")

    new_sha256 = hashlib.sha256(rendered_bytes).hexdigest()
    new_version_id = str(uuid.uuid4())
    max_ver = db.scalar(
        select(func.coalesce(func.max(DocumentVersion.version_no), 0)).where(
            DocumentVersion.document_id == str(doc.id)
        )
    )
    next_ver_no = int(max_ver) + 1
    storage_key = f"{doc.id}/v{next_ver_no}_{new_version_id}.pdf"
    storage.save_file(storage_key, io.BytesIO(rendered_bytes))

    now = datetime.now(timezone.utc)
    try:
        new_version = DocumentVersion(
            id=new_version_id,
            document_id=str(doc.id),
            version_no=next_ver_no,
            original_filename=out_filename,
            file_sha256=new_sha256,
            storage_key=storage_key,
            file_size_bytes=size,
            state=VersionState.READY_TO_SIGN if req.lock_ready_to_sign else VersionState.DRAFT,
            locked_at=now if req.lock_ready_to_sign else None,
        )
        db.add(new_version)
        doc.updated_at = now
        if reservation is not None:
            reservation.target_version_id = new_version_id
        db.flush()
        append_audit(
            db,
            "VISUAL_STAMP_FINALIZED",
            actor_id=user_id,
            target_type="VERSION",
            target_id=new_version_id,
            details={
                "document_id": str(doc.id),
                "version_no": next_ver_no,
                "file_sha256": new_sha256,
            },
        )
        db.commit()
        db.refresh(new_version)
        return new_version
    except Exception:
        db.rollback()
        try:
            storage.delete_file(storage_key)
        except Exception:
            pass
        raise
