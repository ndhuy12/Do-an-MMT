"""Chuyển đổi file báo cáo PDF sang Microsoft Word (.docx) giữ nguyên bảng, hình và font tiếng Việt."""

from __future__ import annotations

import subprocess
import sys
import time
import zipfile
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
DOCS_DIR = Path(__file__).resolve().parent

# Đường dẫn file mmt_(1).pdf bạn vừa đính kèm trong cuộc trò chuyện
DEFAULT_UPLOADED_PDF = Path(
    r"C:\Users\USER\.gemini\antigravity\brain\b141f388-b560-46bc-a11e-841e9aeb1ebc\.user_uploaded\media_1798483755992_43f6daa5.pdf"
)


def _configure_stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _patch_pymupdf_for_pdf2docx() -> None:
    """Tránh lỗi CMYK/colorspace khi PyMuPDF 1.24–1.26+ xuất ảnh PNG trong pdf2docx."""
    import fitz

    orig_tobytes = fitz.Pixmap.tobytes

    def _safe_tobytes(self, output="png", *args, **kwargs):
        try:
            if (
                isinstance(output, str)
                and output.lower() == "png"
                and self.colorspace is not None
                and (self.n - self.alpha) > 3
            ):
                rgb = fitz.Pixmap(fitz.csRGB, self)
                return orig_tobytes(rgb, output, *args, **kwargs)
            return orig_tobytes(self, output, *args, **kwargs)
        except Exception:
            try:
                rgb = fitz.Pixmap(fitz.csRGB, self)
                return orig_tobytes(rgb, output, *args, **kwargs)
            except Exception:
                no_alpha = fitz.Pixmap(self, 0) if self.alpha else self
                rgb = fitz.Pixmap(fitz.csRGB, no_alpha)
                return orig_tobytes(rgb, "png")

    fitz.Pixmap.tobytes = _safe_tobytes


def _pick_pdf_via_dialog() -> Path | None:
    import tkinter as tk
    from tkinter import filedialog

    root = tk.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except Exception:
        pass

    downloads = Path.home() / "Downloads"
    initial_dir = str(downloads if downloads.is_dir() else ROOT_DIR)

    selected = filedialog.askopenfilename(
        title="Chọn file báo cáo PDF cần chuyển sang Word (.docx)",
        initialdir=initial_dir,
        filetypes=[("PDF files", "*.pdf"), ("All files", "*.*")],
    )
    root.destroy()
    return Path(selected) if selected else None


def _find_candidate_pdfs() -> list[tuple[str, Path]]:
    candidates: list[tuple[str, Path]] = []
    seen: set[str] = set()

    def _add(label: str, path: Path) -> None:
        if path.is_file():
            key = str(path.resolve()).lower()
            if key not in seen:
                seen.add(key)
                candidates.append((label, path))

    _add("File mmt_(1).pdf bạn vừa gửi trong chat", DEFAULT_UPLOADED_PDF)
    downloads = Path.home() / "Downloads"
    for name in ("mmt (1).pdf", "mmt_(1).pdf", "mmt (1) (1).pdf", "BaoCao_OGK.pdf"):
        _add(f"Downloads\\{name}", downloads / name)
    _add("docs\\BaoCao_OGK.pdf", DOCS_DIR / "BaoCao_OGK.pdf")
    return candidates


def _resolve_paths(argv: list[str]) -> tuple[Path, Path] | None:
    if len(argv) >= 2:
        pdf_path = Path(argv[1]).expanduser().resolve()
        if not pdf_path.is_file():
            print(f"[LOI] Không tìm thấy file PDF: {pdf_path}")
            return None
        if len(argv) >= 3:
            docx_path = Path(argv[2]).expanduser().resolve()
        else:
            docx_path = pdf_path.with_suffix(".docx")
        return pdf_path, docx_path

    candidates = _find_candidate_pdfs()
    if candidates:
        print("Tìm thấy file PDF báo cáo sẵn có:")
        for idx, (label, path) in enumerate(candidates, start=1):
            print(f"  [{idx}] {label}")
            print(f"      -> {path}")
        print(f"  [{len(candidates) + 1}] Chọn file PDF khác từ máy tính...")
        print()
        choice = input(
            f"Chọn số [mặc định 1 - nhấn Enter để chuyển ngay]: "
        ).strip()

        if choice == "":
            chosen_idx = 1
        elif choice.isdigit():
            chosen_idx = int(choice)
        else:
            chosen_idx = -1

        if 1 <= chosen_idx <= len(candidates):
            pdf_path = candidates[chosen_idx - 1][1]
            if pdf_path == DEFAULT_UPLOADED_PDF:
                docx_path = DOCS_DIR / "BaoCao_OGK.docx"
            else:
                docx_path = pdf_path.with_suffix(".docx")
            return pdf_path, docx_path
        if chosen_idx != len(candidates) + 1:
            print("Lựa chọn không hợp lệ, sẽ mở cửa sổ chọn file PDF...")

    pdf_path = _pick_pdf_via_dialog()
    if not pdf_path:
        print("Đã hủy chọn file.")
        return None
    return pdf_path, pdf_path.with_suffix(".docx")


def _safe_output_path(desired: Path) -> Path:
    desired.parent.mkdir(parents=True, exist_ok=True)
    if not desired.exists():
        return desired
    try:
        with desired.open("ab"):
            return desired
    except PermissionError:
        alt = desired.with_name(f"{desired.stem}_converted{desired.suffix}")
        print(
            f"[Luu y] File {desired.name} đang được mở ở ứng dụng khác -> lưu sang: {alt.name}"
        )
        return alt


def _verify_docx(path: Path) -> bool:
    if not path.is_file() or path.stat().st_size == 0:
        return False
    try:
        with zipfile.ZipFile(path, "r") as zf:
            return "word/document.xml" in zf.namelist()
    except zipfile.BadZipFile:
        return False


def main() -> int:
    _configure_stdio()
    resolved = _resolve_paths(sys.argv)
    if not resolved:
        return 1

    pdf_path, raw_docx_path = resolved
    docx_path = _safe_output_path(raw_docx_path)

    print()
    print(f"File PDF đầu vào : {pdf_path}")
    print(f"File Word đầu ra : {docx_path}")
    print("Đang chuyển đổi (file 48 trang sẽ mất khoảng 20-60 giây, vui lòng chờ)...")
    print()

    _patch_pymupdf_for_pdf2docx()
    from pdf2docx import Converter

    t0 = time.perf_counter()
    cv = Converter(str(pdf_path))
    try:
        cv.convert(str(docx_path), start=0, end=None)
    finally:
        cv.close()
    elapsed = time.perf_counter() - t0

    if not _verify_docx(docx_path):
        print("[LOI] File .docx tạo ra không hợp lệ hoặc bị rỗng.")
        return 1

    size_mb = docx_path.stat().st_size / (1024 * 1024)
    print()
    print("=" * 60)
    print(f"THANH CONG! (Thoi gian: {elapsed:.1f}s | Dung luong: {size_mb:.2f} MB)")
    print(f"File Word da luu tai: {docx_path}")
    print("=" * 60)

    # Nếu chuyển file ở thư mục khác (ví dụ Downloads), tự chép thêm 1 bản vào docs\BaoCao_OGK.docx
    if docx_path.parent.resolve() != DOCS_DIR.resolve():
        backup = DOCS_DIR / "BaoCao_OGK.docx"
        try:
            backup.write_bytes(docx_path.read_bytes())
            print(f"Da dong thoi sao chep them 1 ban vao: {backup}")
        except Exception:
            pass

    try:
        subprocess.Popen(["explorer", "/select,", str(docx_path)])
    except Exception:
        pass

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
