# profiler : a Wi-Fi client capability analyzer tool
# Copyright : (c) 2024 Josh Schmelzle
# License : BSD-3-Clause
# Maintainer : josh@joshschmelzle.com

"""
profiler.pdf
~~~~~~~~~~~~

export profiled clients to a PDF report.
"""

import os
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from fpdf import FPDF
from fpdf.enums import TableCellFillMode, XPos, YPos
from fpdf.fonts import FontFace
from fpdf.outline import OutlineSection

from .__version__ import __version__
from .profiler import REPORT_FOOTNOTES, ClientProfile

FONT_FAMILY = "body"

# ponytail: system fonts, not bundled; glyphs missing from the found font
# (CJK SSIDs under Arial) render as blanks, and with no font found text is
# cut to Latin-1. Ship a Noto/DejaVu TTF as package data if that matters.
_FONT_CANDIDATES = (
    (
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "arial.ttf"),
        os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Fonts", "arialbd.ttf"),
    ),
    (
        "/System/Library/Fonts/Supplemental/Arial.ttf",
        "/System/Library/Fonts/Supplemental/Arial Bold.ttf",
    ),
    (
        "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
        "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
    ),
    (
        "/usr/share/fonts/TTF/DejaVuSans.ttf",
        "/usr/share/fonts/TTF/DejaVuSans-Bold.ttf",
    ),
    (
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
        "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans-Bold.ttf",
    ),
)


def pdf_filename(when: datetime) -> str:
    """profiler-YYYY-MM-DD_HH-MM-SS.pdf for the run started at when"""
    return f"profiler-{when:%Y-%m-%d_%H-%M-%S}.pdf"


def _setup_font(pdf: FPDF) -> Callable[[str], str]:
    """Register a Unicode font if one exists; return a text sanitizer for it"""
    for regular, bold in _FONT_CANDIDATES:
        if os.path.isfile(regular) and os.path.isfile(bold):
            pdf.add_font(FONT_FAMILY, "", regular)
            pdf.add_font(FONT_FAMILY, "B", bold)
            return str
    return lambda text: text.encode("latin-1", "replace").decode("latin-1")


class _ReportPDF(FPDF):
    def footer(self) -> None:
        self.set_y(-12)
        self.set_font(self.font_family, "", 8)
        self.cell(0, 6, f"{self.page_no()}/{{nb}}", align="C")


TOC_ROW_HEIGHT = 7
# fpdf2 needs the TOC to span exactly the pages reserved for it, so rows are
# paged by count, kept below the A4 capacity (34 under a two-line heading, 37
# on later pages) so no row ever triggers an automatic page break.
TOC_ROWS_FIRST_PAGE = 28
TOC_ROWS_PER_PAGE = 34


def toc_entry(client: ClientProfile) -> str:
    """<MAC> - <manufacturer and model> - <band> as listed in the TOC"""
    return f"{client.mac} - {client.device} - {client.band_label}"


def toc_title(source: Path, generated: datetime) -> str:
    """Heading of the TOC: which capture was analyzed and when"""
    return f"Анализ PCAP файла {source.name}, {generated:%d.%m.%Y %H:%M:%S}"


def _toc_pages(entries: int) -> int:
    extra = max(entries - TOC_ROWS_FIRST_PAGE, 0)
    return 1 + -(-extra // TOC_ROWS_PER_PAGE)


def _fit(pdf: FPDF, text: str, width: float) -> str:
    if pdf.get_string_width(text) <= width:
        return text
    while text and pdf.get_string_width(text + "...") > width:
        text = text[:-1]
    return text + "..."


def write_pdf(
    profiles: list[ClientProfile],
    destination: Path,
    source: Path,
    generated: datetime,
) -> Path:
    """Write all client profiles of one run to destination and return it"""
    pdf = _ReportPDF(orientation="portrait", unit="mm", format="A4")
    pdf.set_margins(15, 15, 15)
    pdf.set_auto_page_break(auto=True, margin=18)
    clean = _setup_font(pdf)
    family = FONT_FAMILY if clean is str else "helvetica"
    title = (
        toc_title(source, generated)
        if clean is str
        else f"PCAP file analysis {source.name}, {generated:%d.%m.%Y %H:%M:%S}"
    )
    pdf.set_title(title)
    pdf.set_creator(f"profiler-pcap {__version__}")

    def render_toc(pdf: FPDF, outline: list[OutlineSection]) -> None:
        # fpdf2 restores only y for the placeholder; x is left after the footer.
        pdf.set_x(pdf.l_margin)
        pdf.set_font(family, "B", 14)
        pdf.multi_cell(0, 7, clean(title), new_x=XPos.LMARGIN, new_y=YPos.NEXT)
        pdf.set_font(family, "", 9)
        pdf.cell(
            0,
            6,
            f"profiler-pcap {__version__} | Clients profiled: {len(profiles)}",
            new_x=XPos.LMARGIN,
            new_y=YPos.NEXT,
        )
        pdf.ln(4)
        pdf.set_font(family, "", 10)
        if not outline:
            pdf.cell(0, 6, "No client association requests found in the capture.")
            return
        dot_width = pdf.get_string_width(".")
        for index, section in enumerate(outline):
            page_start = index - TOC_ROWS_FIRST_PAGE
            if index and page_start >= 0 and page_start % TOC_ROWS_PER_PAGE == 0:
                pdf.add_page()
            link = pdf.add_link(page=section.page_number)
            number = str(section.page_number)
            number_width = pdf.get_string_width(number) + 1
            text = _fit(pdf, clean(section.name), pdf.epw - number_width - 10) + " "
            gap = pdf.epw - number_width - pdf.get_string_width(text)
            leader = "." * max(int(gap / dot_width) - 1, 0)
            pdf.cell(pdf.epw - number_width, TOC_ROW_HEIGHT, text + leader, link=link)
            pdf.cell(
                number_width,
                TOC_ROW_HEIGHT,
                number,
                align="R",
                link=link,
                new_x=XPos.LMARGIN,
                new_y=YPos.NEXT,
            )

    pdf.set_font(family, "", 10)
    pdf.add_page()
    pdf.insert_toc_placeholder(
        render_toc, pages=_toc_pages(len(profiles)), reset_page_indices=False
    )

    headings = FontFace(emphasis="BOLD", fill_color=(220, 228, 240))
    for index, client in enumerate(profiles):
        if index:
            pdf.add_page()
        pdf.start_section(clean(toc_entry(client)))
        pdf.set_font(family, "B", 13)
        pdf.cell(
            0, 9, clean(f"Client {client.mac}"), new_x=XPos.LMARGIN, new_y=YPos.NEXT
        )

        pdf.set_font(family, "", 9)
        with pdf.table(
            col_widths=(45, 135),
            text_align="LEFT",
            first_row_as_headings=False,
            line_height=5,
        ) as table:
            for label, value in (
                ("SSID", client.ssid),
                ("OUI manufacturer", client.manuf_label or "Unknown"),
                ("Model (WPS)", client.model or "Not reported"),
                ("Chipset", client.chipset or "Unknown"),
                ("Frequency band", client.band_label),
                ("Capture channel", str(client.channel)),
            ):
                row = table.row()
                row.cell(label)
                row.cell(clean(value))

        pdf.ln(4)
        with pdf.table(
            col_widths=(80, 100),
            text_align="LEFT",
            headings_style=headings,
            cell_fill_color=(245, 247, 250),
            cell_fill_mode=TableCellFillMode.ROWS,
            line_height=5,
        ) as table:
            heading = table.row()
            heading.cell("Capability")
            heading.cell("Value")
            for capability in client.reported_capabilities:
                row = table.row()
                row.cell(clean(capability.name))
                row.cell(clean(str(capability.value)))

        pdf.ln(3)
        pdf.set_font(family, "", 7)
        for note in REPORT_FOOTNOTES:
            pdf.multi_cell(0, 4, note, new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    destination.parent.mkdir(parents=True, exist_ok=True)
    pdf.output(str(destination))
    return destination
