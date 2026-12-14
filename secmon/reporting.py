"""Report generation module using pandas for CSV, Excel (.xlsx), and HTML exports."""

from __future__ import annotations

import datetime as dt
import html
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy import select
from sqlalchemy.orm import Session

from secmon.models import AuditLog, FileBaseline, FileEvent, ReportRecord, SecurityAlert
from secmon.security import compute_sha256


def generate_security_report(
    db: Session,
    reports_dir: Path,
    created_by: str,
    report_format: str = "xlsx",
    report_type: str = "full_security_summary",
) -> ReportRecord:
    """Export system file events, alerts, baselines, and audit logs using pandas."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    ts_tag = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    fmt = report_format.lower().strip()
    if fmt not in {"csv", "xlsx", "html"}:
        raise ValueError("Дэмжигдэх тайлангийн формат: csv, xlsx, html")

    events = db.scalars(select(FileEvent).order_by(FileEvent.id.desc()).limit(2000)).all()
    alerts = db.scalars(select(SecurityAlert).order_by(SecurityAlert.id.desc()).limit(2000)).all()
    baselines = db.scalars(select(FileBaseline).order_by(FileBaseline.relative_path.asc())).all()
    audits = db.scalars(select(AuditLog).order_by(AuditLog.id.desc()).limit(2000)).all()

    df_events = pd.DataFrame([e.to_dict() for e in events])
    df_alerts = pd.DataFrame([a.to_dict() for a in alerts])
    df_baselines = pd.DataFrame([b.to_dict() for b in baselines])
    df_audits = pd.DataFrame([a.to_dict() for a in audits])

    summary_rows = [
        {"Үзүүлэлт": "Тайлан үүсгэсэн огноо (UTC)", "Утга": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S")},
        {"Үзүүлэлт": "Тайлан үүсгэсэн хэрэглэгч", "Утга": created_by},
        {"Үзүүлэлт": "Нийт файлын үйлдэл", "Утга": len(df_events)},
        {"Үзүүлэлт": "Нийт сэрэмжлүүлэг", "Утга": len(df_alerts)},
        {
            "Үзүүлэлт": "Нээлттэй (OPEN) сэрэмжлүүлэг",
            "Утга": int((df_alerts["status"] == "OPEN").sum()) if not df_alerts.empty else 0,
        },
        {
            "Үзүүлэлт": "CRITICAL / HIGH үйлдлүүд",
            "Утга": int(df_events["risk_level"].isin(["CRITICAL", "HIGH"]).sum()) if not df_events.empty else 0,
        },
        {"Үзүүлэлт": "Нийт хяналттай суурь файл", "Утга": len(df_baselines)},
        {
            "Үзүүлэлт": "Бүрэн бүтэн (MATCHED) файл",
            "Утга": int((df_baselines["status"] == "MATCHED").sum()) if not df_baselines.empty else 0,
        },
        {"Үзүүлэлт": "Нийт аудит бичлэг", "Утга": len(df_audits)},
    ]
    df_summary = pd.DataFrame(summary_rows)

    filename = f"secmon_{report_type}_{ts_tag}.{fmt}"
    out_path = reports_dir / filename

    if fmt == "csv":
        export_df = df_events if report_type != "alerts" else df_alerts
        if export_df.empty:
            export_df = df_summary
        export_df.to_csv(out_path, index=False, encoding="utf-8-sig")
        row_count = len(export_df)
    elif fmt == "xlsx":
        with pd.ExcelWriter(out_path, engine="openpyxl") as writer:
            df_summary.to_excel(writer, sheet_name="Summary", index=False)
            (df_events if not df_events.empty else pd.DataFrame({"info": ["No events"]})).to_excel(
                writer, sheet_name="File_Events", index=False
            )
            (df_alerts if not df_alerts.empty else pd.DataFrame({"info": ["No alerts"]})).to_excel(
                writer, sheet_name="Security_Alerts", index=False
            )
            (df_baselines if not df_baselines.empty else pd.DataFrame({"info": ["No baselines"]})).to_excel(
                writer, sheet_name="Baselines", index=False
            )
            (df_audits if not df_audits.empty else pd.DataFrame({"info": ["No audits"]})).to_excel(
                writer, sheet_name="Audit_Logs", index=False
            )
        row_count = len(df_events) + len(df_alerts)
    else:
        summary_html = df_summary.to_html(index=False, classes="tbl", border=0)
        alerts_html = (
            df_alerts[["id", "created_at", "severity", "status", "relative_path", "title"]].head(50).to_html(
                index=False, classes="tbl", border=0
            )
            if not df_alerts.empty
            else "<p>Сэрэмжлүүлэг бүртгэгдээгүй байна.</p>"
        )
        events_html = (
            df_events[["id", "timestamp", "event_type", "risk_level", "risk_score", "relative_path", "details"]]
            .head(100)
            .to_html(index=False, classes="tbl", border=0)
            if not df_events.empty
            else "<p>Файлын үйлдэл бүртгэгдээгүй байна.</p>"
        )
        html_doc = f"""<!DOCTYPE html>
<html lang="mn">
<head>
<meta charset="utf-8">
<title>SecFileGuard Аюулгүй Байдлын Тайлан — {html.escape(ts_tag)}</title>
<style>
  body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 32px; color: #1e293b; background: #fff; }}
  h1 {{ color: #0f172a; border-bottom: 2px solid #0284c7; padding-bottom: 8px; }}
  h2 {{ color: #0369a1; margin-top: 28px; }}
  table.tbl {{ width: 100%; border-collapse: collapse; margin-top: 10px; font-size: 13px; }}
  table.tbl th, table.tbl td {{ border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }}
  table.tbl th {{ background: #f1f5f9; color: #0f172a; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 20px; }}
</style>
</head>
<body>
  <h1>SecFileGuard — Системийн Файл Менежмент ба Аюулгүй Байдлын Тайлан</h1>
  <div class="meta">Үүсгэсэн: {html.escape(created_by)} | Огноо (UTC): {dt.datetime.now(dt.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')}</div>
  <h2>1. Ерөнхий нэгтгэл</h2>
  {summary_html}
  <h2>2. Сүүлийн аюулгүй байдлын сэрэмжлүүлгүүд</h2>
  {alerts_html}
  <h2>3. Сүүлийн файлын үйл ажиллагааны бүртгэл</h2>
  {events_html}
</body>
</html>"""
        out_path.write_text(html_doc, encoding="utf-8")
        row_count = len(df_events) + len(df_alerts)

    file_hash = compute_sha256(out_path) or ""
    record = ReportRecord(
        created_by=created_by,
        report_type=report_type,
        format=fmt,
        filename=filename,
        sha256_hash=file_hash,
        row_count=row_count,
    )
    db.add(record)
    db.commit()
    db.refresh(record)
    return record
