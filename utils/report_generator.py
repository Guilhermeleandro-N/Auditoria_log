"""Geração de relatório de auditoria em PDF."""
from __future__ import annotations

from io import BytesIO
from typing import Any


def _styles():
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Small", parent=styles["Normal"], fontSize=8.5, leading=10.5, textColor=colors.HexColor("#444444")))
    styles.add(ParagraphStyle(name="Section", parent=styles["Heading3"], fontSize=11, leading=14, spaceBefore=6, spaceAfter=4, textColor=colors.HexColor("#1f4e79")))
    styles.add(ParagraphStyle(name="Cell", parent=styles["Normal"], fontSize=8.5, leading=10))
    styles.add(ParagraphStyle(name="CellSmall", parent=styles["Normal"], fontSize=7.8, leading=9.5))
    return styles


def _p(text: Any, style):
    from reportlab.platypus import Paragraph
    s = "" if text is None else str(text)
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\n", "<br/>")
    return Paragraph(s, style)


def _table(data: list[list[Any]], col_widths=None, header: bool = True):
    from reportlab.lib import colors
    from reportlab.platypus import Table, TableStyle
    styles = _styles()
    rows = []
    for i, row in enumerate(data):
        style = styles["Cell"]
        if header and i == 0:
            rows.append([_p(cell, styles["Cell"]) for cell in row])
        else:
            rows.append([_p(cell, style) for cell in row])
    t = Table(rows, colWidths=col_widths, repeatRows=1 if header else 0)
    style_cmds = [
        ("FONTSIZE", (0, 0), (-1, -1), 8.5),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("PADDING", (0, 0), (-1, -1), 4),
        ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#d6dbe1")),
    ]
    if header and len(rows) > 0:
        style_cmds.extend([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eef4fb")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ])
    if len(rows) > 1:
        style_cmds.append(("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#fafafa")]))
    t.setStyle(TableStyle(style_cmds))
    return t


def build_audit_report_pdf(report: dict[str, Any]) -> bytes:
    """Monta PDF em memória. `report` deve conter apenas dados da auditoria selecionada."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    buf = BytesIO()
    doc = SimpleDocTemplate(buf, pagesize=A4, leftMargin=1.5*cm, rightMargin=1.4*cm, topMargin=1.4*cm, bottomMargin=1.4*cm)
    styles = _styles()
    story = []

    story.append(Paragraph("Relatório de Auditoria de Logs", styles["Title"]))
    story.append(Paragraph("Documento gerado pelo Sistema de Auditoria de Logs. Contém apenas dados da auditoria selecionada.", styles["Small"]))
    story.append(Spacer(1, 0.25*cm))

    audit = report.get("audit", {})
    story.append(Paragraph("Identificação", styles["Section"]))
    story.append(_table([
        ["Campo", "Valor"],
        ["Arquivo analisado", audit.get("file_name", "—")],
        ["Caminho", audit.get("file_path", "—")],
        ["Data/hora de início", audit.get("started_at_fmt", "—")],
        ["Data/hora de conclusão", audit.get("finished_at_fmt", "—")],
        ["Situação", audit.get("status", "—")],
        ["Tamanho do arquivo", audit.get("size_fmt", "—")],
        ["Fingerprint (mtime_ns)", str(audit.get("mtime_ns", "—"))],
    ], col_widths=[5*cm, 12.2*cm]))
    story.append(Spacer(1, 0.2*cm))

    summary = report.get("summary", {})
    story.append(Paragraph("Resumo quantitativo", styles["Section"]))
    story.append(_table([
        ["Métrica", "Valor"],
        ["Total de registros", summary.get("total", 0)],
        ["Registros válidos", summary.get("valid", 0)],
        ["Registros inválidos", summary.get("invalid", 0)],
        ["Eventos INFO", summary.get("info", 0)],
        ["Eventos WARN", summary.get("warn", 0)],
        ["Eventos ERROR", summary.get("error", 0)],
        ["Serviços identificados", summary.get("services", 0)],
    ], col_widths=[8*cm, 9.2*cm]))

    traffic = report.get("traffic", {})
    story.append(Paragraph("Tráfego e erros", styles["Section"]))
    story.append(Paragraph(f"Regra de taxa de erro: {traffic.get('error_rule','')}", styles["Small"]))
    story.append(Spacer(1, 0.1*cm))
    story.append(_table([
        ["Métrica", "Valor"],
        ["Requisições HTTP consideradas (status numérico)", traffic.get("considered", 0)],
        ["Erros HTTP (status >= 400)", traffic.get("errors", 0)],
        ["Erros de cliente (4xx)", traffic.get("client_errors", 0)],
        ["Erros de servidor (5xx)", traffic.get("server_errors", 0)],
        ["Taxa de erro", traffic.get("error_rate_pct", "0%")],
    ], col_widths=[10*cm, 7.2*cm]))

    svc_rows = [["Serviço", "Eventos"]] + [[r.get("service",""), r.get("count",0)] for r in report.get("events_by_service", [])[:15]]
    story.append(Paragraph("Volume por serviço (top 15)", styles["Section"]))
    story.append(_table(svc_rows, col_widths=[12*cm, 5.2*cm]))

    status_rows = [["Status", "Contagem"]] + [[str(r.get("status","")), r.get("count",0)] for r in report.get("events_by_status", [])[:15]]
    story.append(Paragraph("Distribuição de status HTTP (top 15)", styles["Section"]))
    story.append(_table(status_rows, col_widths=[12*cm, 5.2*cm]))

    latency = report.get("latency", {})
    story.append(Paragraph("Latência", styles["Section"]))
    story.append(Paragraph(f"Regra: {latency.get('rule','')}", styles["Small"]))
    story.append(Spacer(1, 0.1*cm))
    lat_rows = [["Serviço", "Amostras", "p50 (ms)", "p95 (ms)", "p99 (ms)", "Média (ms)"]]
    for r in report.get("latency_by_service", [])[:15]:
        lat_rows.append([r.get("service",""), r.get("count",0), r.get("p50_fmt",""), r.get("p95_fmt",""), r.get("p99_fmt",""), r.get("avg_fmt","")])
    if len(lat_rows) == 1:
        lat_rows.append(["Sem dados de latência", "—", "—", "—", "—", "—"])
    story.append(_table(lat_rows, col_widths=[5.2*cm, 1.8*cm, 2.2*cm, 2.2*cm, 2.2*cm, 2.2*cm]))

    deg = report.get("degraded_services", [])
    if deg:
        story.append(Paragraph("Serviços com possível degradação (p95 acima do limiar configurado)", styles["Section"]))
        drows = [["Serviço", "Amostras", "p95 (ms)", "p99 (ms)"]]
        for r in deg:
            drows.append([r.get("service",""), r.get("count",0), r.get("p95_fmt",""), r.get("p99_fmt","")])
        story.append(_table(drows, col_widths=[8*cm, 2.5*cm, 3*cm, 3*cm]))

    sec = report.get("security", {})
    story.append(Paragraph("Segurança / autenticação", styles["Section"]))
    story.append(Paragraph(sec.get("rule", ""), styles["Small"]))
    story.append(Spacer(1, 0.1*cm))
    ip_rows = [["IP", "Falhas", "Última ocorrência (UTC)"]]
    for r in report.get("auth_failures_by_ip", [])[:15]:
        ip_rows.append([r.get("client_ip",""), r.get("count",0), r.get("last_seen","")])
    if len(ip_rows) == 1:
        ip_rows.append(["Nenhum padrão identificado", "—", "—"])
    story.append(_table(ip_rows, col_widths=[7*cm, 2.5*cm, 7.7*cm]))

    inc = report.get("incidents", [])
    story.append(Paragraph("Incidentes registrados", styles["Section"]))
    if inc:
        irows = [["ID", "Título", "Severidade", "Status", "Serviços afetados", "Evidências"]]
        for r in inc:
            irows.append([r.get("id",""), r.get("title",""), r.get("severity",""), r.get("status",""), r.get("affected_services",""), r.get("evidence_count",0)])
        story.append(_table(irows, col_widths=[0.8*cm, 5.2*cm, 2*cm, 2*cm, 5.2*cm, 1.8*cm]))
    else:
        story.append(Paragraph("Nenhum incidente registrado para esta auditoria.", styles["Small"]))

    revenue = report.get("revenue", {})
    story.append(Paragraph("Receita (pedidos únicos)", styles["Section"]))
    story.append(Paragraph(revenue.get("rule", ""), styles["Small"]))
    story.append(Spacer(1, 0.1*cm))
    story.append(_table([
        ["Métrica", "Valor"],
        ["Eventos purchase_completed", revenue.get("purchase_events", 0)],
        ["Pedidos únicos (order_id)", revenue.get("unique_orders", 0)],
        ["Eventos duplicados ignorados", revenue.get("duplicate_events", 0)],
        ["Pedidos sem order_id", revenue.get("missing_order_id", 0)],
        ["Pedidos sem valor válido", revenue.get("missing_value", 0)],
        ["Receita total (BRL)", revenue.get("total_brl", "R$ 0,00")],
    ], col_widths=[9*cm, 8.2*cm]))

    conclusion = report.get("conclusion", "").strip()
    story.append(Paragraph("Conclusões do auditor", styles["Section"]))
    story.append(Paragraph(conclusion if conclusion else "Sem conclusões registradas.", styles["Normal"]))

    doc.build(story)
    return buf.getvalue()
