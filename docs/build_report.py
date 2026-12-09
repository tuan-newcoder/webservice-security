from pathlib import Path
from report_styles import configure_document
from report_sections_front import build_front_matter
from report_sections_ch1_2 import build_chapter_1, build_chapter_2
from report_sections_ch3_4 import build_chapter_3, build_chapter_4
from report_sections_ch5 import build_chapter_5, build_references_and_appendix

ROOT = Path(__file__).resolve().parent.parent
OUT_DOCX = ROOT / "docs" / "Bao_cao_tieu_luan_An_ninh_mang_Web_Service.docx"


def main():
    doc = configure_document()
    build_front_matter(doc)
    build_chapter_1(doc)
    build_chapter_2(doc)
    build_chapter_3(doc)
    build_chapter_4(doc)
    build_chapter_5(doc)
    build_references_and_appendix(doc)

    doc.save(str(OUT_DOCX))
    print(f"Word report saved to: {OUT_DOCX} ({OUT_DOCX.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
