"""Professional cybersecurity incident report generator using ReportLab Platypus."""

from __future__ import annotations

import io
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas as pdf_canvas
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from app.reporting.report_models import ReportContext

# Restraint SOC palette for crisp PDF print & screen readability
NAVY = colors.HexColor("#0F172A")
SLATE_DARK = colors.HexColor("#1E293B")
SLATE_TEXT = colors.HexColor("#334155")
SLATE_MUTED = colors.HexColor("#64748B")
CYAN = colors.HexColor("#0891B2")
CYAN_SOFT = colors.HexColor("#ECFEFF")
ROW_ALT = colors.HexColor("#F8FAFC")
BORDER = colors.HexColor("#CBD5E1")
AMBER_BG = colors.HexColor("#FFFBEB")
AMBER_BORDER = colors.HexColor("#F59E0B")
EMERALD = colors.HexColor("#059669")
ROSE = colors.HexColor("#BE123C")
WHITE = colors.white

NIST_REF_URL = "https://csrc.nist.gov/pubs/sp/800/86/final"


def _esc(value: object) -> str:
    """Safely XML-escape dynamic text before placing into ReportLab Paragraphs."""
    return escape(str(value) if value is not None else "")


def _fmt_bytes(size: int) -> str:
    if size < 1024:
        return f"{size} B"
    if size < 1024 * 1024:
        return f"{size / 1024:.1f} KB"
    return f"{size / (1024 * 1024):.2f} MB"


def _fmt_pct(value: float | None) -> str:
    return "N/A" if value is None else f"{value:.2f}%"


def _build_numbered_canvas_factory(report_id: str, report_title: str):
    class NumberedCanvas(pdf_canvas.Canvas):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self._saved_page_states: list[dict] = []

        def showPage(self):
            self._saved_page_states.append(dict(self.__dict__))
            self._startPage()

        def save(self):
            total_pages = len(self._saved_page_states)
            for state in self._saved_page_states:
                self.__dict__.update(state)
                self._draw_chrome(total_pages)
                super().showPage()
            super().save()

        def _draw_chrome(self, total_pages: int) -> None:
            page_num = self._pageNumber
            width, height = letter
            margin = 0.55 * inch

            # Suppress running chrome on the cover page.
            if page_num == 1:
                return

            self.saveState()
            # Running header
            self.setStrokeColor(BORDER)
            self.setLineWidth(0.6)
            self.line(margin, height - 0.48 * inch, width - margin, height - 0.48 * inch)
            self.setFont("Helvetica-Bold", 7.5)
            self.setFillColor(NAVY)
            self.drawString(margin, height - 0.40 * inch, "TRACEGUARD  |  INCIDENT REPORT")
            self.setFont("Helvetica", 7.5)
            self.setFillColor(SLATE_MUTED)
            self.drawRightString(width - margin, height - 0.40 * inch, f"Report ID: {report_id}")

            # Running footer
            self.line(margin, 0.48 * inch, width - margin, 0.48 * inch)
            self.setFont("Helvetica", 7)
            self.setFillColor(SLATE_MUTED)
            short_title = (report_title[:68] + "...") if len(report_title) > 71 else report_title
            self.drawString(
                margin,
                0.33 * inch,
                f"{short_title}  ·  Triage & Investigation Aid (Not Forensic Certification)",
            )
            self.drawRightString(width - margin, 0.33 * inch, f"Page {page_num} of {total_pages}")
            self.restoreState()

    return NumberedCanvas


def _make_styles():
    base = getSampleStyleSheet()
    return {
        "cover_kicker": ParagraphStyle(
            "cover_kicker",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=9,
            leading=12,
            textColor=CYAN,
            spaceAfter=6,
        ),
        "cover_title": ParagraphStyle(
            "cover_title",
            parent=base["Title"],
            fontName="Helvetica-Bold",
            fontSize=24,
            leading=29,
            textColor=NAVY,
            alignment=0,
            spaceAfter=10,
        ),
        "cover_sub": ParagraphStyle(
            "cover_sub",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=12,
            leading=16,
            textColor=SLATE_TEXT,
            spaceAfter=16,
        ),
        "h1": ParagraphStyle(
            "tg_h1",
            parent=base["Heading1"],
            fontName="Helvetica-Bold",
            fontSize=13,
            leading=16,
            textColor=NAVY,
            spaceBefore=12,
            spaceAfter=6,
        ),
        "h2": ParagraphStyle(
            "tg_h2",
            parent=base["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=10,
            leading=13,
            textColor=CYAN,
            spaceBefore=10,
            spaceAfter=4,
        ),
        "body": ParagraphStyle(
            "tg_body",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=8.5,
            leading=12,
            textColor=SLATE_TEXT,
            spaceAfter=4,
        ),
        "th": ParagraphStyle(
            "tg_th",
            parent=base["Normal"],
            fontName="Helvetica-Bold",
            fontSize=7,
            leading=9,
            textColor=WHITE,
        ),
        "td": ParagraphStyle(
            "tg_td",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=6.8,
            leading=9,
            textColor=SLATE_TEXT,
            wordWrap="CJK",
        ),
        "td_mono": ParagraphStyle(
            "tg_td_mono",
            parent=base["Normal"],
            fontName="Courier",
            fontSize=6.2,
            leading=8,
            textColor=SLATE_DARK,
            wordWrap="CJK",
        ),
        "note": ParagraphStyle(
            "tg_note",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=7.8,
            leading=10.5,
            textColor=SLATE_DARK,
        ),
        "toc": ParagraphStyle(
            "tg_toc",
            parent=base["Normal"],
            fontName="Helvetica",
            fontSize=9,
            leading=15,
            textColor=SLATE_TEXT,
        ),
    }


def _section_heading(title: str, styles) -> list:
    return [
        Paragraph(_esc(title), styles["h1"]),
        HRFlowable(width="100%", thickness=1, color=CYAN, spaceBefore=0, spaceAfter=6),
    ]


def _styled_table(data: list[list], col_widths: list[float], repeat_rows: int = 1) -> Table:
    table = Table(data, colWidths=col_widths, repeatRows=repeat_rows)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), NAVY),
                ("TEXTCOLOR", (0, 0), (-1, 0), WHITE),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 4),
                ("RIGHTPADDING", (0, 0), (-1, -1), 4),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
        )
    )
    return table


def _callout_box(text_html: str, styles, bg=CYAN_SOFT, border=CYAN, width: float = 7.4 * inch) -> Table:
    tbl = Table([[Paragraph(text_html, styles["note"])]], colWidths=[width])
    tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), bg),
                ("BOX", (0, 0), (-1, -1), 0.75, border),
                ("LINEBEFORE", (0, 0), (0, -1), 3, border),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]
        )
    )
    return tbl


def build_incident_report_pdf(ctx: ReportContext) -> bytes:
    """Render a multi-page ReportLab Platypus PDF incident report and return raw bytes."""
    buffer = io.BytesIO()
    margin = 0.55 * inch
    content_width = letter[0] - 2 * margin  # 7.4 in

    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        leftMargin=margin,
        rightMargin=margin,
        topMargin=0.65 * inch,
        bottomMargin=0.62 * inch,
        title=ctx.title,
        author="TraceGuard",
        subject="Digital Forensics and Incident Timeline Report",
    )
    styles = _make_styles()
    story: list = []

    # =========================================================================
    # A. COVER PAGE
    # =========================================================================
    brand_bar = Table(
        [[Paragraph('<font color="#FFFFFF"><b>TRACEGUARD</b> &nbsp;|&nbsp; DIGITAL FORENSICS &amp; INCIDENT TIMELINE</font>', styles["note"])]],
        colWidths=[content_width],
    )
    brand_bar.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), NAVY),
                ("LEFTPADDING", (0, 0), (-1, -1), 14),
                ("TOPPADDING", (0, 0), (-1, -1), 10),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 10),
            ]
        )
    )
    story.append(brand_bar)
    story.append(Spacer(1, 1.3 * inch))
    story.append(Paragraph("INCIDENT INVESTIGATION REPORT", styles["cover_kicker"]))
    story.append(Paragraph(_esc(ctx.title), styles["cover_title"]))
    subtitle = (
        f"Scenario: {_esc(ctx.scenario_name)}"
        if ctx.scenario_name
        else "Unified Evidence Inventory, UTC Timeline &amp; Investigative Observations"
    )
    story.append(Paragraph(subtitle, styles["cover_sub"]))
    story.append(HRFlowable(width="100%", thickness=2, color=CYAN, spaceBefore=4, spaceAfter=18))

    meta_rows = [
        [Paragraph("<b>Report ID</b>", styles["td"]), Paragraph(_esc(ctx.report_id), styles["td_mono"])],
        [Paragraph("<b>Report Status</b>", styles["td"]), Paragraph(_esc(ctx.status), styles["td"])],
        [Paragraph("<b>Generated At (UTC)</b>", styles["td"]), Paragraph(_esc(ctx.generated_at_utc), styles["td_mono"])],
        [
            Paragraph("<b>Scenario Run ID</b>", styles["td"]),
            Paragraph(_esc(ctx.scenario_run_id or "All / custom selection"), styles["td_mono"]),
        ],
        [
            Paragraph("<b>Investigator Label</b>", styles["td"]),
            Paragraph(_esc(ctx.investigator_label or "Not supplied"), styles["td"]),
        ],
        [
            Paragraph("<b>Evidence Files Examined</b>", styles["td"]),
            Paragraph(str(len(ctx.evidence_rows)), styles["td"]),
        ],
        [
            Paragraph("<b>Resolved Timeline Events</b>", styles["td"]),
            Paragraph(str(len(ctx.timeline_rows)), styles["td"]),
        ],
        [
            Paragraph("<b>Cross-Source Correlations</b>", styles["td"]),
            Paragraph(str(len(ctx.correlation_rows)), styles["td"]),
        ],
    ]
    cover_meta = Table(meta_rows, colWidths=[2.3 * inch, content_width - 2.3 * inch])
    cover_meta.setStyle(
        TableStyle(
            [
                ("ROWBACKGROUNDS", (0, 0), (-1, -1), [ROW_ALT, WHITE]),
                ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(cover_meta)
    story.append(Spacer(1, 1.1 * inch))
    story.append(
        _callout_box(
            "<b>IMPORTANT NOTICE:</b> This report is generated strictly from TraceGuard database records "
            "as a lightweight triage and investigation aid. It does <b>not</b> constitute formal forensic "
            "certification, proof of authenticity, or confirmation of a cyberattack or compromise. "
            "All SHA-256 values represent integrity fingerprints against stored collection-time baselines.",
            styles,
            bg=AMBER_BG,
            border=AMBER_BORDER,
            width=content_width,
        )
    )
    story.append(PageBreak())

    # =========================================================================
    # TABLE OF CONTENTS
    # =========================================================================
    story.extend(_section_heading("Table of Contents", styles))
    toc_entries = [
        "1.  Executive Summary",
        "2.  Investigation Details &amp; Scope",
        "3.  Evidence Inventory &amp; SHA-256 Integrity Status",
        "4.  Unified Chronological Incident Timeline",
        "5.  Cross-Source Correlation Observations",
        "6.  Parsing &amp; Normalization Gap Analysis",
        "7.  Investigator Notes",
        "8.  Methodology, Assumptions &amp; Limitations",
    ]
    for entry in toc_entries:
        story.append(Paragraph(entry, styles["toc"]))
    story.append(Spacer(1, 14))

    # =========================================================================
    # B. EXECUTIVE SUMMARY
    # =========================================================================
    story.extend(_section_heading("1. Executive Summary", styles))
    verified_count = sum(1 for e in ctx.evidence_rows if e.integrity_status == "VERIFIED")
    mismatch_count = sum(1 for e in ctx.evidence_rows if e.integrity_status == "MISMATCH")
    missing_count = sum(1 for e in ctx.evidence_rows if e.integrity_status == "MISSING")
    unverified_count = len(ctx.evidence_rows) - verified_count - mismatch_count - missing_count

    story.append(
        Paragraph(
            f"This report summarizes <b>{len(ctx.evidence_rows)}</b> evidence record(s), "
            f"<b>{ctx.total_parsed_events}</b> parsed event(s), "
            f"<b>{len(ctx.timeline_rows)}</b> chronologically ordered UTC event(s), and "
            f"<b>{len(ctx.correlation_rows)}</b> rule-based cross-source observation(s). "
            "Descriptive language is used throughout; no automated attack verdict or compromise conclusion is asserted.",
            styles["body"],
        )
    )
    story.append(Spacer(1, 4))

    kpi_data = [
        [
            Paragraph("<b>Evidence Files</b>", styles["th"]),
            Paragraph("<b>Parsed Events</b>", styles["th"]),
            Paragraph("<b>Resolved Events</b>", styles["th"]),
            Paragraph("<b>Unresolved TS</b>", styles["th"]),
            Paragraph("<b>Parsing Gaps</b>", styles["th"]),
            Paragraph("<b>Norm. Gaps</b>", styles["th"]),
            Paragraph("<b>Correlations</b>", styles["th"]),
        ],
        [
            Paragraph(str(len(ctx.evidence_rows)), styles["td"]),
            Paragraph(str(ctx.total_parsed_events), styles["td"]),
            Paragraph(str(len(ctx.timeline_rows)), styles["td"]),
            Paragraph(str(len(ctx.unresolved_rows)), styles["td"]),
            Paragraph(f"{ctx.total_parsing_gaps} (succ: {_fmt_pct(ctx.parsing_success_pct)})", styles["td"]),
            Paragraph(f"{ctx.total_normalization_gaps} (res: {_fmt_pct(ctx.normalization_success_pct)})", styles["td"]),
            Paragraph(str(len(ctx.correlation_rows)), styles["td"]),
        ],
    ]
    story.append(_styled_table(kpi_data, [content_width / 7.0] * 7))
    story.append(Spacer(1, 6))
    story.append(
        Paragraph(
            f"<b>Integrity Verification Summary:</b> "
            f"{verified_count} VERIFIED &nbsp;|&nbsp; {unverified_count} Unverified/Collected &nbsp;|&nbsp; "
            f"{mismatch_count} MISMATCH &nbsp;|&nbsp; {missing_count} MISSING.",
            styles["body"],
        )
    )

    # =========================================================================
    # C. INVESTIGATION DETAILS
    # =========================================================================
    story.extend(_section_heading("2. Investigation Details & Scope", styles))
    source_types = sorted({e.source_type for e in ctx.evidence_rows})
    date_range = (
        f"{ctx.earliest_resolved_utc} to {ctx.latest_resolved_utc}"
        if ctx.earliest_resolved_utc and ctx.latest_resolved_utc
        else "No resolved timestamps available"
    )
    details_data = [
        [Paragraph("<b>Field</b>", styles["th"]), Paragraph("<b>Value</b>", styles["th"])],
        [Paragraph("Scenario Run ID", styles["td"]), Paragraph(_esc(ctx.scenario_run_id or "Not scoped to a scenario run"), styles["td_mono"])],
        [Paragraph("Scenario Name", styles["td"]), Paragraph(_esc(ctx.scenario_name or "Custom / All Available Evidence"), styles["td"])],
        [Paragraph("Evidence Source Types", styles["td"]), Paragraph(_esc(", ".join(source_types) if source_types else "None"), styles["td"])],
        [Paragraph("Resolved Event Date Range (UTC)", styles["td"]), Paragraph(_esc(date_range), styles["td_mono"])],
        [
            Paragraph("Applied Time Filter", styles["td"]),
            Paragraph(
                _esc(
                    f"start={ctx.start_utc_filter or 'none'}, end={ctx.end_utc_filter or 'none'}, "
                    f"include_unresolved={ctx.include_unresolved}, corr_window={ctx.time_window_seconds}s"
                ),
                styles["td_mono"],
            ),
        ],
    ]
    story.append(_styled_table(details_data, [2.2 * inch, content_width - 2.2 * inch]))
    if ctx.objectives:
        story.append(Spacer(1, 5))
        story.append(Paragraph("<b>Investigation Objectives:</b>", styles["body"]))
        for obj in ctx.objectives:
            story.append(Paragraph(f"&bull; {_esc(obj)}", styles["body"]))

    # =========================================================================
    # D. EVIDENCE INVENTORY
    # =========================================================================
    story.extend(_section_heading("3. Evidence Inventory & SHA-256 Integrity Status", styles))
    if not ctx.evidence_rows:
        story.append(Paragraph("No evidence files are included in this report scope.", styles["body"]))
    else:
        ev_data = [
            [
                Paragraph("Evidence ID", styles["th"]),
                Paragraph("Filename", styles["th"]),
                Paragraph("Source", styles["th"]),
                Paragraph("Size", styles["th"]),
                Paragraph("Collected (UTC)", styles["th"]),
                Paragraph("SHA-256 Fingerprint", styles["th"]),
                Paragraph("Integrity", styles["th"]),
            ]
        ]
        for row in ctx.evidence_rows:
            status_label = row.integrity_status
            if status_label == "COLLECTED":
                status_label = "COLLECTED (unverified)"
            status_color = (
                "#059669"
                if row.integrity_status == "VERIFIED"
                else "#BE123C"
                if row.integrity_status in ("MISMATCH", "MISSING")
                else "#475569"
            )
            ev_data.append(
                [
                    Paragraph(_esc(row.evidence_id), styles["td_mono"]),
                    Paragraph(_esc(row.original_filename), styles["td"]),
                    Paragraph(_esc(row.source_type), styles["td"]),
                    Paragraph(_esc(_fmt_bytes(row.file_size_bytes)), styles["td"]),
                    Paragraph(_esc(row.collection_timestamp_utc), styles["td_mono"]),
                    Paragraph(_esc(row.sha256_hash), styles["td_mono"]),
                    Paragraph(f'<font color="{status_color}"><b>{_esc(status_label)}</b></font>', styles["td"]),
                ]
            )
        story.append(
            _styled_table(
                ev_data,
                [1.1 * inch, 1.05 * inch, 0.72 * inch, 0.52 * inch, 0.96 * inch, 2.25 * inch, 0.8 * inch],
            )
        )
    story.append(Spacer(1, 4))
    story.append(
        Paragraph(
            "Internal storage paths are intentionally omitted. Failed or unverified evidence records are never silently excluded.",
            styles["body"],
        )
    )

    # =========================================================================
    # E. INCIDENT TIMELINE
    # =========================================================================
    story.extend(_section_heading("4. Unified Chronological Incident Timeline", styles))
    story.append(
        Paragraph(
            "Events are ordered strictly by resolved UTC timestamp: <b>[C]</b> corrected UTC (investigator offset applied) "
            "or <b>[N]</b> normalized UTC. Unresolved events are excluded from this table.",
            styles["body"],
        )
    )
    if not ctx.timeline_rows:
        story.append(Paragraph("No resolved timeline events match the selected report scope.", styles["body"]))
    else:
        tl_data = [
            [
                Paragraph("Ordering UTC", styles["th"]),
                Paragraph("Source / Ref", styles["th"]),
                Paragraph("Event / Sev.", styles["th"]),
                Paragraph("IPs (Src / Dst)", styles["th"]),
                Paragraph("User / Host", styles["th"]),
                Paragraph("Message", styles["th"]),
            ]
        ]
        for row in ctx.timeline_rows:
            tag = "[C]" if row.timestamp_source == "corrected UTC" else "[N]"
            ip_txt = f"{row.source_ip}" + (f" -> {row.destination_ip}" if row.destination_ip else "")
            uh_txt = f"{row.username} / {row.hostname}"
            tl_data.append(
                [
                    Paragraph(f"{_esc(row.ordering_timestamp_utc)}<br/><font color='#0891B2'>{tag} {_esc(row.timestamp_source)}</font>", styles["td_mono"]),
                    Paragraph(f"{_esc(row.source_type)}<br/><font color='#64748B'>{_esc(row.evidence_ref)}</font>", styles["td"]),
                    Paragraph(f"{_esc(row.event_type)}<br/><font color='#64748B'>{_esc(row.severity)}</font>", styles["td"]),
                    Paragraph(_esc(ip_txt or "-"), styles["td_mono"]),
                    Paragraph(_esc(uh_txt), styles["td"]),
                    Paragraph(_esc(row.message), styles["td"]),
                ]
            )
        story.append(
            _styled_table(
                tl_data,
                [1.15 * inch, 1.15 * inch, 1.0 * inch, 1.05 * inch, 0.9 * inch, 2.15 * inch],
            )
        )

    # Separate Unresolved Timestamps section
    if ctx.include_unresolved:
        story.append(Paragraph("4.1 Unresolved Timestamp Events (Excluded from Ordering)", styles["h2"]))
        if not ctx.unresolved_rows:
            story.append(Paragraph("No unresolved timestamp events in this report scope.", styles["body"]))
        else:
            unres_data = [
                [
                    Paragraph("Evidence : Line", styles["th"]),
                    Paragraph("Source", styles["th"]),
                    Paragraph("Original TS", styles["th"]),
                    Paragraph("Code", styles["th"]),
                    Paragraph("Reason", styles["th"]),
                    Paragraph("Raw Record", styles["th"]),
                ]
            ]
            for u in ctx.unresolved_rows:
                unres_data.append(
                    [
                        Paragraph(_esc(u.evidence_ref), styles["td_mono"]),
                        Paragraph(_esc(u.source_type), styles["td"]),
                        Paragraph(_esc(u.original_timestamp or "-"), styles["td_mono"]),
                        Paragraph(_esc(u.code), styles["td_mono"]),
                        Paragraph(_esc(u.reason), styles["td"]),
                        Paragraph(_esc(u.raw_record), styles["td_mono"]),
                    ]
                )
            story.append(
                _styled_table(
                    unres_data,
                    [1.15 * inch, 0.8 * inch, 1.0 * inch, 0.95 * inch, 1.55 * inch, 1.95 * inch],
                )
            )

    # =========================================================================
    # F. CROSS-SOURCE CORRELATIONS
    # =========================================================================
    story.extend(_section_heading("5. Cross-Source Correlation Observations", styles))
    story.append(
        _callout_box(
            "<b>Disclaimer:</b> All correlations below are <b>rule-based investigative observations</b> "
            "generated deterministically from shared source IPs, timestamps, and sequence patterns. "
            "They do <b>not</b> prove malicious intent, successful compromise, or confirmed attacks.",
            styles,
            bg=AMBER_BG,
            border=AMBER_BORDER,
            width=content_width,
        )
    )
    story.append(Spacer(1, 6))
    if not ctx.correlation_rows:
        story.append(Paragraph("No cross-source correlations matched for this report scope.", styles["body"]))
    else:
        c_data = [
            [
                Paragraph("Correlation ID", styles["th"]),
                Paragraph("Rule / Strength", styles["th"]),
                Paragraph("Shared IP", styles["th"]),
                Paragraph("Events", styles["th"]),
                Paragraph("UTC Span", styles["th"]),
                Paragraph("Explanation &amp; Evidence IDs", styles["th"]),
            ]
        ]
        for c in ctx.correlation_rows:
            span = f"{c.first_timestamp_utc or 'N/A'} -> {c.last_timestamp_utc or 'N/A'}"
            ev_list = ", ".join(c.related_evidence_ids)
            c_data.append(
                [
                    Paragraph(_esc(c.correlation_id), styles["td_mono"]),
                    Paragraph(f"{_esc(c.rule_name)}<br/><font color='#0891B2'>match: {_esc(c.match_strength)}</font>", styles["td"]),
                    Paragraph(_esc(c.shared_ip), styles["td_mono"]),
                    Paragraph(str(c.event_count), styles["td"]),
                    Paragraph(_esc(span), styles["td_mono"]),
                    Paragraph(f"{_esc(c.explanation)}<br/><font color='#64748B'>Evidence: {_esc(ev_list)}</font>", styles["td"]),
                ]
            )
        story.append(
            _styled_table(
                c_data,
                [1.1 * inch, 1.15 * inch, 0.8 * inch, 0.45 * inch, 1.25 * inch, 2.65 * inch],
            )
        )

    # =========================================================================
    # G. PARSING & NORMALIZATION GAPS
    # =========================================================================
    story.extend(_section_heading("6. Parsing & Normalization Gap Analysis", styles))
    story.append(
        Paragraph(
            f"Parsing gaps (syntax/encoding failures during log parsing) and normalization gaps "
            f"(timestamp resolution failures) are reported strictly separately. "
            f"Total parsing gaps: <b>{ctx.total_parsing_gaps}</b> &nbsp;|&nbsp; "
            f"Total normalization gaps: <b>{ctx.total_normalization_gaps}</b>.",
            styles["body"],
        )
    )

    story.append(Paragraph("6.1 Parsing Gaps", styles["h2"]))
    if not ctx.parsing_gap_rows:
        story.append(Paragraph("No parsing gaps recorded in this scope.", styles["body"]))
    else:
        pg_cat_text = ", ".join(f"{c.category}: {c.count}" for c in ctx.parsing_gap_categories)
        story.append(Paragraph(f"<b>Categories:</b> {_esc(pg_cat_text)}", styles["body"]))
        pg_data = [
            [
                Paragraph("File : Line", styles["th"]),
                Paragraph("Source", styles["th"]),
                Paragraph("Category / Code", styles["th"]),
                Paragraph("Reason", styles["th"]),
                Paragraph("Raw Record", styles["th"]),
            ]
        ]
        for g in ctx.parsing_gap_rows:
            pg_data.append(
                [
                    Paragraph(_esc(g.evidence_ref), styles["td_mono"]),
                    Paragraph(_esc(g.source_type), styles["td"]),
                    Paragraph(f"{_esc(g.category)}<br/><font color='#64748B'>{_esc(g.error_code)}</font>", styles["td"]),
                    Paragraph(_esc(g.reason), styles["td"]),
                    Paragraph(_esc(g.raw_record), styles["td_mono"]),
                ]
            )
        story.append(_styled_table(pg_data, [1.2 * inch, 0.85 * inch, 1.15 * inch, 2.0 * inch, 2.2 * inch]))

    story.append(Paragraph("6.2 Normalization Gaps", styles["h2"]))
    if not ctx.normalization_gap_rows:
        story.append(Paragraph("No normalization gaps recorded in this scope.", styles["body"]))
    else:
        ng_cat_text = ", ".join(f"{c.category}: {c.count}" for c in ctx.normalization_gap_categories)
        story.append(Paragraph(f"<b>Categories:</b> {_esc(ng_cat_text)}", styles["body"]))
        ng_data = [
            [
                Paragraph("File : Line", styles["th"]),
                Paragraph("Source", styles["th"]),
                Paragraph("Category / Code", styles["th"]),
                Paragraph("Reason", styles["th"]),
                Paragraph("Raw Record", styles["th"]),
            ]
        ]
        for g in ctx.normalization_gap_rows:
            ng_data.append(
                [
                    Paragraph(_esc(g.evidence_ref), styles["td_mono"]),
                    Paragraph(_esc(g.source_type), styles["td"]),
                    Paragraph(f"{_esc(g.category)}<br/><font color='#64748B'>{_esc(g.error_code)}</font>", styles["td"]),
                    Paragraph(_esc(g.reason), styles["td"]),
                    Paragraph(_esc(g.raw_record), styles["td_mono"]),
                ]
            )
        story.append(_styled_table(ng_data, [1.2 * inch, 0.85 * inch, 1.15 * inch, 2.0 * inch, 2.2 * inch]))

    # =========================================================================
    # H. INVESTIGATOR NOTES
    # =========================================================================
    story.extend(_section_heading("7. Investigator Notes", styles))
    story.append(
        Paragraph(
            "Notes in this section are explicitly authored and supplied by the investigator. "
            "They are kept distinct from automated system observations.",
            styles["body"],
        )
    )
    if ctx.investigator_notes and ctx.investigator_notes.strip():
        note_author = _esc(ctx.investigator_label or "Investigator (unlabeled)")
        note_body = _esc(ctx.investigator_notes.strip()).replace("\n", "<br/>")
        story.append(
            _callout_box(
                f"<b>Author:</b> {note_author}<br/><br/>{note_body}",
                styles,
                bg=CYAN_SOFT,
                border=CYAN,
                width=content_width,
            )
        )
    else:
        story.append(
            _callout_box(
                "No investigator notes were supplied for this report.",
                styles,
                bg=ROW_ALT,
                border=BORDER,
                width=content_width,
            )
        )

    # =========================================================================
    # I. METHODOLOGY & LIMITATIONS
    # =========================================================================
    story.extend(_section_heading("8. Methodology, Assumptions & Limitations", styles))
    limitations = [
        "<b>Evidence Preservation:</b> Original uploaded log files are stored byte-for-byte in read-only fashion and are never modified during parsing, normalization, correlation, or report generation.",
        "<b>SHA-256 Fingerprints:</b> SHA-256 hashes serve as integrity fingerprints confirming byte consistency against the stored collection-time baseline. They do not prove source authenticity, provenance, or legal admissibility.",
        "<b>Clock-Skew Offsets:</b> All timezone assignments, reference years, and clock-offset adjustments are explicitly investigator-supplied investigative assumptions. TraceGuard does not automatically discover real-world clock skew.",
        "<b>Correlations:</b> Cross-source correlations are deterministic rule-based observations using shared source IPs, time-proximity windows, and event ordering. Shared IPs may reflect NAT, DHCP reassignment, or proxies and do not prove compromise.",
        "<b>Unresolved Timestamps:</b> Events lacking a valid resolved UTC timestamp (e.g., missing year/timezone or ambiguous DST local time) cannot be chronologically positioned reliably and are segregated from the ordered timeline.",
        "<b>Synthetic Scenarios:</b> Built-in TraceGuard scenarios contain exclusively fictional, synthetic log data for testing and demonstration purposes.",
        "<b>Scope Limitation:</b> TraceGuard is a lightweight triage and investigation aid for small teams—not a formal forensic certification tool.",
        f'<b>Reference Guidance:</b> NIST SP 800-86, <i>Guide to Integrating Forensic Techniques into Incident Response</i> — <a href="{NIST_REF_URL}" color="#0891B2">{NIST_REF_URL}</a>.',
    ]
    for bullet in limitations:
        story.append(Paragraph(f"&bull; {bullet}", styles["body"]))

    canvas_factory = _build_numbered_canvas_factory(ctx.report_id, ctx.title)
    doc.build(story, canvasmaker=canvas_factory)
    return buffer.getvalue()
