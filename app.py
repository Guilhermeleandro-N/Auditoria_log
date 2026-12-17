"""
Log Analyzer / Sistema de Auditoria de Logs - aplicação Streamlit.
"""
from __future__ import annotations

import io
from datetime import datetime
from pathlib import Path
from typing import Any

import pandas as pd
import streamlit as st

from utils.audit_analytics import (
    auth_failures_by_ip,
    compute_error_rate,
    compute_overview,
    compute_revenue,
    degraded_services,
    error_periods,
    error_rate_by_service,
    events_by_service,
    events_by_status,
    events_over_time,
    latency_by_service,
    latency_degradation_periods,
    latency_over_time,
    load_records_for_offsets,
    requests_by_ip,
    requests_by_route,
    severity_distribution,
    suspicious_auth_patterns,
    top_error_services,
    trace_timeline,
)
from utils.audit_store import (
    add_evidence,
    count_incidents_by_file,
    create_audit,
    create_incident,
    file_status_for_audit,
    get_audit,
    get_dashboard_summary,
    init_db,
    list_audits,
    list_evidences,
    list_incidents,
    latest_audit_for_file,
)
from utils.filters import Filters, apply_filters, filter_signature, unique_status_values, unique_text_values
from utils.log_formatter import (
    FORTALEZA_TZ,
    country_label,
    display_text,
    environment_label,
    event_description,
    format_brl,
    format_bytes,
    format_datetime,
    format_duration,
    format_utc,
    humanize_field_name,
    method_kind,
    normalize_status,
    parse_timestamp,
    severity_info,
    status_label,
)
from utils.log_reader import (
    discover_log_files,
    file_stamp,
    get_field,
    load_log_index,
    read_raw_lines,
)
from utils.report_generator import build_audit_report_pdf
from utils.user_agent_parser import parse_user_agent

LOGS_DIR = Path(__file__).resolve().parent / "logs_analisados"
PAGE_SIZE = 10


def _init_state() -> None:
    defaults = {
        "page": "Dashboard",
        "selected_file": None,
        "selected_audit_id": None,
        "current_page": 1,
        "filters": Filters(),
        "filter_sig": None,
        "trace_query": "",
        "sec_ip": "",
        "sec_route": "",
        "report_conclusion": "",
        "lat_threshold": 1000.0,
        "lat_min_samples": 10,
        "susp_min_failures": 5,
    }
    for k, v in defaults.items():
        st.session_state.setdefault(k, v)


def _fmt_dt(value: Any) -> str:
    if value is None:
        return "—"
    if hasattr(value, "isoformat") and not isinstance(value, str):
        # datetime
        try:
            return value.astimezone(FORTALEZA_TZ).strftime("%d/%m/%Y %H:%M:%S")
        except Exception:
            pass
    if isinstance(value, str):
        # try parse ISO
        try:
            dt = datetime.fromisoformat(value)
            return dt.astimezone(FORTALEZA_TZ).strftime("%d/%m/%Y %H:%M:%S")
        except Exception:
            return value
    return str(value)


def _safe_option(label: str, page: str) -> None:
    pass


def _sidebar() -> str:
    st.sidebar.title("Auditoria de Logs")
    st.sidebar.caption("Log Analyzer / Sistema de Auditoria de Logs")
    pages = ["Dashboard", "Nova auditoria", "Análise de logs", "Dicionário de dados"]
    # keep state in sync
    current = st.session_state.get("page", "Dashboard")
    if current not in pages:
        current = "Dashboard"
    idx = pages.index(current)
    choice = st.sidebar.radio("Navegação", pages, index=idx)
    st.session_state["page"] = choice

    st.sidebar.markdown("---")
    st.sidebar.markdown("**Arquivo selecionado**")
    sel = st.session_state.get("selected_file")
    st.sidebar.write(sel or "Nenhum")
    audit_id = st.session_state.get("selected_audit_id")
    if audit_id:
        st.sidebar.write(f"Auditoria: #{audit_id}")
    st.sidebar.markdown("---")
    st.sidebar.caption("Fuso de exibição: America/Fortaleza (UTC-3)")
    return choice


def _refresh_files():
    st.cache_data.clear()
    st.rerun()


def _get_files():
    return discover_log_files(LOGS_DIR)


def _select_file(name: str | None):
    st.session_state["selected_file"] = name
    st.session_state["current_page"] = 1
    st.session_state["filter_sig"] = None
    # map to latest audit
    if name:
        audit = latest_audit_for_file(name)
        st.session_state["selected_audit_id"] = audit["id"] if audit else None
    else:
        st.session_state["selected_audit_id"] = None


def _load_selected():
    files = _get_files()
    by_name = {f.name: f for f in files}
    selected = st.session_state.get("selected_file")
    if selected and selected not in by_name:
        # file missing but keep selection for message
        return None, files, by_name
    if not selected and files:
        # don't auto-select on dashboard; but useful elsewhere
        return None, files, by_name
    return by_name.get(selected), files, by_name


def _ensure_index(file_info):
    mtime_ns, size = file_stamp(file_info.path)
    index = load_log_index(str(file_info.path), mtime_ns, size)
    return index, mtime_ns, size


def _render_dashboard():
    st.title("Dashboard de Auditoria")
    st.caption("Painel principal · acompanhe os conjuntos de logs, indicadores e acesse auditorias existentes.")

    files = _get_files()
    summary = get_dashboard_summary()
    incidents_by_file = {r["file_name"]: int(r["incident_count"] or 0) for r in count_incidents_by_file()}

    # services count from latest audit per file
    latest_audits = {}
    for a in list_audits():
        latest_audits.setdefault(a["file_name"], a)
    services_total = sum(int(a.get("service_count") or 0) for a in latest_audits.values())

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("Conjuntos analisados", summary.get("dataset_count", 0))
    c2.metric("Total de eventos", summary.get("total_records", 0))
    c3.metric("INFO / WARN / ERROR", f"{summary.get('info_count',0)} / {summary.get('warn_count',0)} / {summary.get('error_count',0)}")
    c4.metric("Incidentes registrados", summary.get("incident_count", 0))
    c5.metric("Serviços (soma últimas auditorias)", services_total)

    col_a, col_b = st.columns([1, 1])
    with col_a:
        if st.button("➕ Iniciar nova auditoria", use_container_width=True):
            st.session_state["page"] = "Nova auditoria"
            st.rerun()
    with col_b:
        if st.button("🔄 Atualizar lista de conjuntos", use_container_width=True):
            st.cache_data.clear()
            st.rerun()

    st.markdown("### Conjuntos de logs analisados")
    if not files:
        st.info("Nenhum conjunto de logs foi encontrado. Adicione arquivos `.jsonl` em `logs_analisados/` para iniciar uma auditoria.")
        st.code("cp seu_arquivo.jsonl logs_analisados/")
    else:
        rows = []
        for f in files:
            audit = latest_audit_for_file(f.name)
            if audit:
                status = file_status_for_audit(audit, file_exists=True, current_size=f.size, current_mtime_ns=f.mtime_ns)
                rows.append({
                    "Arquivo": f.name,
                    "Última análise": _fmt_dt(audit.get("finished_at") or audit.get("started_at")),
                    "Registros": int(audit.get("total_records") or 0),
                    "Inválidos": int(audit.get("invalid_records") or 0),
                    "Serviços": int(audit.get("service_count") or 0),
                    "Situação": status,
                    "Incidentes": incidents_by_file.get(f.name, int(audit.get("incident_count") or 0)),
                    "audit_id": audit.get("id"),
                })
            else:
                rows.append({
                    "Arquivo": f.name,
                    "Última análise": "—",
                    "Registros": "—",
                    "Inválidos": "—",
                    "Serviços": "—",
                    "Situação": "Não analisado",
                    "Incidentes": incidents_by_file.get(f.name, 0),
                    "audit_id": None,
                })
        df = pd.DataFrame(rows)
        st.dataframe(df.drop(columns=["audit_id"]), use_container_width=True, hide_index=True)

        # action per file
        st.markdown("#### Acessar conjunto")
        labels = [f"{r['Arquivo']}  —  {r['Situação']}" for r in rows]
        sel_idx = 0
        if st.session_state.get("selected_file") in [r["Arquivo"] for r in rows]:
            sel_idx = [r["Arquivo"] for r in rows].index(st.session_state["selected_file"])
        chosen = st.selectbox("Selecione um conjunto para abrir", options=list(range(len(rows))), format_func=lambda i: labels[i], index=sel_idx)
        c1, c2 = st.columns(2)
        with c1:
            if st.button("Abrir análise", use_container_width=True):
                _select_file(rows[chosen]["Arquivo"])
                st.session_state["page"] = "Análise de logs"
                st.rerun()
        with c2:
            if st.button("Iniciar/atualizar auditoria deste arquivo", use_container_width=True):
                _select_file(rows[chosen]["Arquivo"])
                st.session_state["page"] = "Nova auditoria"
                st.rerun()

    st.markdown("### Visualizações")
    # Charts based on real processed data (latest audit per file / aggregates)
    audits = list_audits()
    if not audits:
        st.info("Sem dados de auditorias registradas ainda. Os gráficos serão exibidos após processar conjuntos de logs.")
        return

    # Use latest audit per file for charts
    latest_by_file = {}
    for a in audits:
        latest_by_file.setdefault(a["file_name"], a)
    latest = list(latest_by_file.values())

    chart_col1, chart_col2 = st.columns(2)
    with chart_col1:
        st.markdown("**Distribuição dos eventos por severidade (auditorias registradas)**")
        sev_df = pd.DataFrame({
            "Severidade": ["INFO", "WARN", "ERROR"],
            "Quantidade": [sum(int(a.get("info_count") or 0) for a in latest),
                           sum(int(a.get("warn_count") or 0) for a in latest),
                           sum(int(a.get("error_count") or 0) for a in latest)],
        })
        st.bar_chart(sev_df.set_index("Severidade"))

    with chart_col2:
        st.markdown("**Incidentes por conjunto de logs**")
        inc_df = pd.DataFrame([{ "Arquivo": a["file_name"], "Incidentes": int(a.get("incident_count") or 0)} for a in latest])
        if not inc_df.empty:
            st.bar_chart(inc_df.set_index("Arquivo"))
        else:
            st.caption("Sem incidentes.")

    chart_col3, chart_col4 = st.columns(2)
    with chart_col3:
        st.markdown("**Volume de eventos por serviço (conjunto selecionado/último analisado)**")
        # show for selected file if available, else first latest
        target_name = st.session_state.get("selected_file") or (latest[0]["file_name"] if latest else None)
        target_file = next((f for f in files if f.name == target_name), None)
        if target_file:
            try:
                idx, _, _ = _ensure_index(target_file)
                svc = events_by_service(idx)
                if not svc.empty:
                    st.bar_chart(svc.set_index("service").head(15))
                else:
                    st.caption("Sem dados de serviço.")
            except Exception as e:
                st.warning(f"Não foi possível carregar o índice: {e}")
        else:
            st.caption("Selecione um conjunto para ver este gráfico.")

    with chart_col4:
        st.markdown("**Distribuição dos códigos de resposta HTTP (conjunto selecionado/último analisado)**")
        target_name = st.session_state.get("selected_file") or (latest[0]["file_name"] if latest else None)
        target_file = next((f for f in files if f.name == target_name), None)
        if target_file:
            try:
                idx, _, _ = _ensure_index(target_file)
                stt = events_by_status(idx)
                if not stt.empty:
                    stt = stt.copy()
                    stt["status"] = stt["status"].astype(str)
                    st.bar_chart(stt.set_index("status").head(15))
                else:
                    st.caption("Sem dados de status HTTP.")
            except Exception as e:
                st.warning(f"Não foi possível carregar o índice: {e}")
        else:
            st.caption("Selecione um conjunto para ver este gráfico.")

    st.markdown("**Evolução temporal dos registros (conjunto selecionado/último analisado)**")
    target_name = st.session_state.get("selected_file") or (latest[0]["file_name"] if latest else None)
    target_file = next((f for f in files if f.name == target_name), None)
    if target_file:
        try:
            idx, _, _ = _ensure_index(target_file)
            ts = events_over_time(idx, freq="h")
            if not ts.empty:
                ts = ts.copy()
                ts["period"] = pd.to_datetime(ts["period"])
                st.line_chart(ts.set_index("period"))
            else:
                st.caption("Sem dados temporais para exibir.")
        except Exception as e:
            st.warning(f"Não foi possível carregar o índice: {e}")


def _render_new_audit():
    st.title("Nova auditoria")
    st.caption("Selecione um arquivo JSONL, processe os registros e registre a auditoria para acompanhamento.")

    files = _get_files()
    if not files:
        st.info("Nenhum arquivo `.jsonl` foi encontrado em `logs_analisados/`. Copie arquivos para a pasta e atualize a lista.")
        st.code("cp seu_arquivo.jsonl logs_analisados/")
        if st.button("🔄 Atualizar lista de conjuntos"):
            st.cache_data.clear(); st.rerun()
        return

    names = [f.name for f in files]
    by_name = {f.name: f for f in files}
    default = st.session_state.get("selected_file")
    idx = names.index(default) if default in names else 0
    selected = st.selectbox("Arquivo JSONL em logs_analisados/", names, index=idx)
    st.session_state["selected_file"] = selected
    file_info = by_name[selected]

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Tamanho", format_bytes(file_info.size))
    c2.metric("Modificado em", file_info.modified_at.strftime("%d/%m/%Y %H:%M:%S"))
    last = latest_audit_for_file(selected)
    c3.metric("Última auditoria", f"#{last['id']}" if last else "—")
    c4.metric("Situação", last.get("status") if last else "Não analisado")

    if last:
        status = file_status_for_audit(last, file_exists=True, current_size=file_info.size, current_mtime_ns=file_info.mtime_ns)
        if status == "Arquivo alterado":
            st.warning("O arquivo foi alterado após a última auditoria registrada. Os resultados exibidos abaixo usam o conteúdo atual do arquivo; considere iniciar nova auditoria para atualizar o registro.")
        st.caption(f"Última auditoria registrada: #{last['id']} · { _fmt_dt(last.get('finished_at') or last.get('started_at')) } · status: {last.get('status')}")

    col1, col2 = st.columns([1,1])
    with col1:
        start = st.button("▶️ Iniciar processamento e análise", type="primary", use_container_width=True)
    with col2:
        if st.button("🔄 Atualizar lista", use_container_width=True):
            st.cache_data.clear(); st.rerun()

    if start:
        try:
            mtime_ns, size = file_stamp(file_info.path)
            with st.spinner("Processando e indexando registros..."):
                index = load_log_index(str(file_info.path), mtime_ns, size)
            ov = compute_overview(index)
            audit_id = create_audit(
                file_name=file_info.name,
                file_path=str(file_info.path),
                size_bytes=size,
                mtime_ns=mtime_ns,
                total_records=ov.get("total", len(index)),
                valid_records=int(index["valid"].sum()) if "valid" in index.columns else 0,
                invalid_records=int((~index["valid"]).sum()) if "valid" in index.columns else 0,
                info_count=ov.get("info", 0),
                warn_count=ov.get("warn", 0),
                error_count=ov.get("error", 0),
                service_count=ov.get("services", 0),
                status="Concluída",
                notes="Processamento concluído com sucesso.",
            )
            st.session_state["selected_audit_id"] = audit_id
            st.success(f"Auditoria #{audit_id} registrada com sucesso para {file_info.name}.")
            st.cache_data.clear()
        except Exception as e:
            st.error(f"Não foi possível processar o arquivo: {e}")
            return

    # show validation/result for current file
    st.markdown("### Resultado da validação / processamento")
    try:
        index, mtime_ns, size = _ensure_index(file_info)
    except Exception as e:
        st.error(f"Não foi possível ler o arquivo: {e}")
        return

    ov = compute_overview(index)
    total = len(index)
    invalid = int((~index["valid"]).sum()) if "valid" in index.columns else 0
    valid = int(index["valid"].sum()) if "valid" in index.columns else 0
    c1,c2,c3,c4 = st.columns(4)
    c1.metric("Total de linhas/registros", total)
    c2.metric("Registros válidos", valid)
    c3.metric("Registros inválidos", invalid)
    c4.metric("Serviços identificados", ov.get("services", 0))
    if invalid > 0:
        st.warning(f"Foram encontradas {invalid} linha(s) inválidas. Essas linhas permanecem visíveis na análise para inspeção, sem interromper o processamento.")

    # show invalid sample
    if invalid > 0:
        with st.expander("Ver registros inválidos (amostra)"):
            bad = index[index["valid"] == False].head(20)  # noqa: E712
            # read raw
            offsets = tuple(int(x) for x in bad["offset"].tolist())
            raws = read_raw_lines(str(file_info.path), mtime_ns, offsets)
            rows = []
            for r in raws:
                rows.append({"Linha": next((int(b.line_no) for b in bad.itertuples() if int(b.offset)==r.offset), None), "Erro": r.error, "Conteúdo": r.raw.strip()[:500]})
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.markdown("### Próximo passo")
    c1,c2 = st.columns(2)
    with c1:
        if st.button("📂 Abrir análise do arquivo selecionado", use_container_width=True):
            st.session_state["page"] = "Análise de logs"
            st.rerun()
    with c2:
        if st.button("Ir para Dashboard", use_container_width=True):
            st.session_state["page"] = "Dashboard"
            st.rerun()


def _get_current_context():
    files = _get_files()
    by_name = {f.name: f for f in files}
    selected = st.session_state.get("selected_file")
    file_info = by_name.get(selected) if selected else None
    return files, by_name, selected, file_info


def _audit_for_current(file_info):
    if not file_info:
        return None
    audit = latest_audit_for_file(file_info.name)
    if audit:
        st.session_state["selected_audit_id"] = audit.get("id")
    return audit


def _record_detail_rows(raw_lines):
    rows = []
    for item in raw_lines:
        rec = item.record or {}
        sev = severity_info(get_field(rec, "level"))
        status = normalize_status(get_field(rec, "status"))
        rows.append({
            "Linha": None,
            "Offset": item.offset,
            "Timestamp (Fortaleza)": format_datetime(get_field(rec, "timestamp")) or "—",
            "Nível": sev.get("label"),
            "Serviço": display_text(get_field(rec, "service")) or "—",
            "Evento": display_text(get_field(rec, "event")) or "—",
            "Status": status if status is not None else "—",
            "Rota": display_text(get_field(rec, "route")) or "—",
            "IP": display_text(get_field(rec, "client_ip")) or "—",
            "Trace": display_text(get_field(rec, "trace_id")) or "—",
            "Erro de parse": item.error,
        })
    return rows


def _render_records_table(index: pd.DataFrame, file_info, mtime_ns: int):
    st.markdown("### Registros e filtros")
    # Build filters
    with st.expander("🔎 Filtros", expanded=True):
        f = st.session_state.get("filters", Filters())
        c1,c2,c3,c4 = st.columns(4)
        with c1:
            levels = st.multiselect("Severidade", options=unique_text_values(index, "level") or ["INFO","WARN","ERROR"], default=f.levels)
            services = st.multiselect("Serviço", options=unique_text_values(index, "service"), default=f.services)
            envs = st.multiselect("Ambiente", options=unique_text_values(index, "environment"), default=f.environments)
        with c2:
            countries = st.multiselect("País", options=unique_text_values(index, "country"), default=f.countries)
            methods = st.multiselect("Método HTTP", options=unique_text_values(index, "method"), default=f.methods)
            statuses = st.multiselect("Status HTTP", options=unique_status_values(index), default=f.statuses)
        with c3:
            events = st.multiselect("Evento", options=unique_text_values(index, "event"), default=f.events)
            # date range
            min_date = None
            max_date = None
            if "local_date" in index.columns and index["local_date"].notna().any():
                dates = index["local_date"].dropna()
                min_date = dates.min()
                max_date = dates.max()
            date_from = st.date_input("Data inicial", value=f.date_from or min_date, min_value=min_date, max_value=max_date) if min_date else None
            date_to = st.date_input("Data final", value=f.date_to or max_date, min_value=min_date, max_value=max_date) if max_date else None
        with c4:
            user_id = st.text_input("Usuário (user_id)", value=f.user_id)
            order_id = st.text_input("Pedido (order_id)", value=f.order_id)
            trace_id = st.text_input("Trace (trace_id contém)", value=f.trace_id)
            client_ip = st.text_input("IP (client_ip)", value=f.client_ip)

        b1,b2 = st.columns(2)
        apply_btn = b1.button("Aplicar filtros", use_container_width=True)
        clear_btn = b2.button("🧹 Limpar filtros", use_container_width=True)

        if clear_btn:
            st.session_state["filters"] = Filters()
            st.session_state["current_page"] = 1
            st.session_state["filter_sig"] = None
            st.rerun()
        if apply_btn:
            newf = Filters(levels=levels, services=services, environments=envs, countries=countries,
                           methods=methods, statuses=statuses, events=events,
                           date_from=date_from, date_to=date_to,
                           user_id=user_id, order_id=order_id, trace_id=trace_id, client_ip=client_ip)
            st.session_state["filters"] = newf
            st.session_state["current_page"] = 1
            st.session_state["filter_sig"] = filter_signature(newf)
            st.rerun()

    filters = st.session_state.get("filters", Filters())
    filtered = apply_filters(index, filters)
    total = len(filtered)
    total_all = len(index)
    st.caption(f"{total} registro(s) correspondem aos filtros. (Total no arquivo: {total_all})")

    # pagination
    total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
    page = int(st.session_state.get("current_page", 1))
    page = max(1, min(page, total_pages))
    st.session_state["current_page"] = page

    start = (page - 1) * PAGE_SIZE
    end = start + PAGE_SIZE
    page_df = filtered.iloc[start:end].copy()

    if page_df.empty:
        st.info("Nenhum registro corresponde aos filtros selecionados.")
        return filtered

    # read raw records for current page
    offsets = tuple(int(x) for x in page_df["offset"].tolist())
    raw_lines = read_raw_lines(str(file_info.path), mtime_ns, offsets)
    # build display table
    rows = []
    by_offset = {}
    line_no_map = {int(r.offset): int(r.line_no) for r in page_df.itertuples()}
    for item in raw_lines:
        by_offset[item.offset] = item
        rec = item.record or {}
        sev = severity_info(get_field(rec, "level"))
        stt = normalize_status(get_field(rec, "status"))
        rows.append({
            "Linha": line_no_map.get(item.offset),
            "Timestamp (Fortaleza)": format_datetime(get_field(rec, "timestamp")) or "—",
            "Nível": sev.get("label",""),
            "Serviço": display_text(get_field(rec, "service")) or "—",
            "Evento": display_text(get_field(rec, "event")) or "—",
            "Status": stt if stt is not None else "—",
            "Método": display_text(get_field(rec, "method")) or "—",
            "Rota": display_text(get_field(rec, "route")) or "—",
            "IP": display_text(get_field(rec, "client_ip")) or "—",
            "Trace": display_text(get_field(rec, "trace_id")) or "—",
            "Válido": "Sim" if item.error is None else "Não",
        })
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    # pagination controls
    p1,p2,p3,p4,p5 = st.columns([1,1,2,1,1])
    if p1.button("⏮️ Primeira", disabled=page<=1):
        st.session_state["current_page"] = 1; st.rerun()
    if p2.button("◀️ Anterior", disabled=page<=1):
        st.session_state["current_page"] = page-1; st.rerun()
    p3.markdown(f"<div style='text-align:center'>Página <b>{page}</b> de <b>{total_pages}</b> · 10 registros por página · total de {total}</div>", unsafe_allow_html=True)
    if p4.button("Próxima ▶️", disabled=page>=total_pages):
        st.session_state["current_page"] = page+1; st.rerun()
    if p5.button("Última ⏭️", disabled=page>=total_pages):
        st.session_state["current_page"] = total_pages; st.rerun()

    # detail view
    st.markdown("#### Detalhe do registro")
    options = list(range(len(raw_lines)))
    def _label(i):
        item = raw_lines[i]
        rec = item.record or {}
        ln = line_no_map.get(item.offset, '?')
        ev = display_text(get_field(rec, 'event')) or '(sem evento)'
        ts = format_datetime(get_field(rec, 'timestamp')) or 'sem data'
        return f"Linha {ln} · {ts} · {ev}"
    if options:
        sel = st.selectbox("Selecione um registro da página para ver detalhes", options=options, format_func=_label)
        item = raw_lines[sel]
        rec = item.record
        if item.error:
            st.error(f"Registro inválido: {item.error}")
            st.code(item.raw)
        else:
            left, right = st.columns(2)
            with left:
                st.markdown("**Campos principais**")
                main_fields = ["timestamp","level","service","environment","host","event","method","route","status","duration_ms","client_ip","country","user_id","order_id","trace_id","span_id","parent_span_id"]
                for f in main_fields:
                    v = get_field(rec, f)
                    if v is None:
                        continue
                    if f == "timestamp":
                        shown = f"{format_datetime(v)} (UTC: {format_utc(v)})"
                    elif f == "level":
                        shown = severity_info(v).get("label")
                    elif f == "status":
                        shown = status_label(v) or display_text(v)
                    elif f == "duration_ms":
                        shown = format_duration(v) or display_text(v)
                    elif f == "country":
                        shown = country_label(v) or display_text(v)
                    elif f == "environment":
                        shown = environment_label(v) or display_text(v)
                    elif f == "event":
                        shown = f"{display_text(v)} — {event_description(v)}"
                    else:
                        shown = display_text(v)
                    st.write(f"- **{f}**: {shown}")
                # user agent
                ua = get_field(rec, "user_agent")
                if ua:
                    parsed = parse_user_agent(ua)
                    st.markdown("**User-Agent**")
                    st.write(display_text(ua))
                    if parsed:
                        st.caption(f"Cliente: {parsed.client_label or '—'} · OS: {parsed.os_label or '—'} · Dispositivo: {parsed.device_label or '—'} · Tipo: {parsed.kind}")
            with right:
                st.markdown("**JSON original (registro)**")
                st.json(rec, expanded=False)
                st.markdown("**Conteúdo original da linha**")
                st.code(item.raw)
    return filtered


def _render_analysis():
    st.title("Análise de logs")
    st.caption("Análise técnica · investigação de tráfego, erros, latência, transações e segurança.")

    files, by_name, selected, file_info = _get_current_context()
    if not files:
        st.info("Nenhum arquivo `.jsonl` encontrado em `logs_analisados/`.")
        return
    names = [f.name for f in files]
    idx = names.index(selected) if selected in names else 0
    chosen = st.selectbox("Conjunto de logs", names, index=idx)
    if chosen != selected:
        _select_file(chosen)
        st.rerun()
    file_info = by_name[chosen]

    try:
        index, mtime_ns, size = _ensure_index(file_info)
    except Exception as e:
        st.error(f"Não foi possível carregar o arquivo: {e}")
        return

    audit = _audit_for_current(file_info)
    if audit:
        status = file_status_for_audit(audit, file_exists=True, current_size=file_info.size, current_mtime_ns=file_info.mtime_ns)
        st.caption(f"Última auditoria registrada: #{audit['id']} · {_fmt_dt(audit.get('finished_at') or audit.get('started_at'))} · {status}")
        if status == "Arquivo alterado":
            st.warning("O arquivo foi alterado após a última auditoria registrada. Os resultados abaixo refletem o conteúdo atual; inicie nova auditoria para atualizar o registro.")
    else:
        st.info("Este arquivo ainda não possui auditoria registrada. Você pode explorar os logs, mas recomenda-se iniciar a auditoria na página 'Nova auditoria' para registrar o processamento.")

    tabs = st.tabs(["Registros e filtros", "Área 01 — Tráfego e erros", "Área 02 — Latência", "Área 03 — Transações e segurança", "Área 04 — Resultados"])

    with tabs[0]:
        filtered = _render_records_table(index, file_info, mtime_ns)
        st.session_state["_filtered_index"] = filtered

    # use current filters for analysis areas (consistent)
    filtered = apply_filters(index, st.session_state.get("filters", Filters()))

    with tabs[1]:
        _render_area_traffic(index, filtered)

    with tabs[2]:
        _render_area_latency(index, filtered, file_info, mtime_ns)

    with tabs[3]:
        _render_area_security(index, filtered, file_info, mtime_ns)

    with tabs[4]:
        _render_area_results(index, filtered, file_info, mtime_ns, audit)


def _render_area_traffic(index, filtered):
    st.markdown("### Área 01 — Tráfego e erros")
    st.caption("Análise baseada nos registros válidos do conjunto selecionado (respeita filtros ativos quando aplicável).")

    ov = compute_overview(filtered)
    err = compute_error_rate(filtered)
    c1,c2,c3,c4,c5 = st.columns(5)
    c1.metric("Registros no conjunto filtrado", ov.get("total", 0))
    c2.metric("Requisições HTTP consideradas", err.considered)
    c3.metric("Erros (>=400)", err.errors)
    c4.metric("Erros cliente (4xx)", err.client_errors)
    c5.metric("Taxa de erro", f"{err.rate_pct:.2f}%")

    st.info("Regra da taxa de erro: erros / requisições HTTP consideradas. Consideradas = registros com status HTTP numérico válido. Erros = status >= 400 (inclui 4xx e 5xx). Registros sem status HTTP não entram no denominador.")

    left,right = st.columns(2)
    with left:
        st.markdown("**Volume de eventos por serviço**")
        svc = events_by_service(filtered)
        if svc.empty:
            st.caption("Sem dados.")
        else:
            st.dataframe(svc, use_container_width=True, hide_index=True)
            st.bar_chart(svc.set_index("service").head(20))
    with right:
        st.markdown("**Distribuição de códigos de resposta HTTP**")
        stt = events_by_status(filtered)
        if stt.empty:
            st.caption("Sem dados de status HTTP.")
        else:
            show = stt.copy()
            show["status"] = show["status"].astype(str)
            st.dataframe(show, use_container_width=True, hide_index=True)
            st.bar_chart(show.set_index("status").head(20))

    st.markdown("**Taxa de erro por serviço**")
    ers = error_rate_by_service(filtered)
    if ers.empty:
        st.caption("Sem dados suficientes para taxa de erro por serviço.")
    else:
        show = ers.copy()
        show["error_rate_%"] = (show["error_rate"] * 100).round(2)
        st.dataframe(show[["service","considered","errors","error_rate_%"]], use_container_width=True, hide_index=True)

    st.markdown("**Períodos com concentração de erros (por hora, America/Fortaleza)**")
    ep = error_periods(filtered, freq="h")
    if ep.empty:
        st.caption("Sem dados temporais/status para análise de períodos.")
    else:
        show = ep.copy()
        show["error_rate_%"] = (show["error_rate"] * 100).round(2)
        show["period"] = pd.to_datetime(show["period"]).dt.strftime("%d/%m/%Y %H:%M")
        st.dataframe(show[["period","considered","errors","error_rate_%"]].head(30), use_container_width=True, hide_index=True)

    st.markdown("**Evolução temporal dos eventos**")
    ts = events_over_time(filtered, freq="h")
    if ts.empty:
        st.caption("Sem dados temporais.")
    else:
        t = ts.copy(); t["period"] = pd.to_datetime(t["period"])
        st.line_chart(t.set_index("period"))


def _duration_map_for_index(index_df: pd.DataFrame, file_info, mtime_ns: int) -> dict[int, Any]:
    # Load duration_ms only for rows where it may matter to keep it efficient.
    # We read raw lines for valid rows (offsets) in chunks and extract duration.
    valid = index_df[index_df["valid"] == True] if "valid" in index_df.columns else index_df  # noqa: E712
    offsets = [int(x) for x in valid["offset"].tolist()]
    out: dict[int, Any] = {}
    chunk = 5000
    for i in range(0, len(offsets), chunk):
        part = tuple(offsets[i:i+chunk])
        raws = read_raw_lines(str(file_info.path), mtime_ns, part)
        for item in raws:
            if isinstance(item.record, dict):
                out[int(item.offset)] = get_field(item.record, "duration_ms")
    return out


def _render_area_latency(index, filtered, file_info, mtime_ns):
    st.markdown("### Área 02 — Latência por serviço")
    st.caption("Usa `duration_ms`. Os eventos `checkout_received` e `checkout_started` possuem duração 0 por definição e são excluídos das métricas de latência.")

    c1,c2,c3 = st.columns(3)
    p95_threshold = c1.number_input("Limiar de degradação (p95, ms)", min_value=1.0, value=float(st.session_state.get("lat_threshold", 1000.0)), step=50.0)
    min_samples = int(c2.number_input("Amostras mínimas por serviço/período", min_value=1, value=int(st.session_state.get("lat_min_samples", 10)), step=1))
    freq_label = c3.selectbox("Granularidade temporal", ["Hora", "Dia"], index=0)
    freq = "h" if freq_label == "Hora" else "D"
    st.session_state["lat_threshold"] = p95_threshold
    st.session_state["lat_min_samples"] = min_samples

    with st.spinner("Calculando latências (lendo duration_ms dos registros)..."):
        dur_map = _duration_map_for_index(filtered, file_info, mtime_ns)

    by_service = latency_by_service(filtered, dur_map)
    if by_service.empty:
        st.info("Sem dados de latência para os filtros atuais.")
        return

    show = by_service.copy()
    for col in ["p50","p95","p99","avg","max"]:
        show[col] = show[col].round(2)
    st.markdown("**Latência por serviço (ms)**")
    st.dataframe(show, use_container_width=True, hide_index=True)

    st.markdown("**Comparação p50/p95/p99 por serviço**")
    chart_df = show.set_index("service")[ ["p50","p95","p99"] ].head(20)
    st.bar_chart(chart_df)

    st.markdown("**Evolução da latência ao longo do tempo**")
    over = latency_over_time(filtered, dur_map, freq=freq)
    if over.empty:
        st.caption("Sem dados temporais de latência.")
    else:
        o = over.copy(); o["period"] = pd.to_datetime(o["period"])
        st.line_chart(o.set_index("period")[ ["p50","p95","p99"] ])

    st.markdown("**Períodos de degradação**")
    deg = latency_degradation_periods(filtered, dur_map, freq=freq, p95_threshold_ms=p95_threshold, min_samples=min_samples)
    if deg.empty:
        st.caption("Sem períodos calculados.")
    else:
        d = deg.copy()
        d["period"] = pd.to_datetime(d["period"]).dt.strftime("%d/%m/%Y %H:%M" if freq=="h" else "%d/%m/%Y")
        d["p95"] = d["p95"].round(2); d["p99"] = d["p99"].round(2); d["p50"] = d["p50"].round(2)
        only = d[d["is_degraded"] == True]  # noqa: E712
        st.write(f"Períodos degradados (p95 >= {p95_threshold:.0f} ms e amostras >= {min_samples}): {len(only)}")
        st.dataframe(d[["period","count","p50","p95","p99","is_degraded"]].head(60), use_container_width=True, hide_index=True)

    st.markdown("**Serviços envolvidos na degradação (p95 acima do limiar)**")
    bad = degraded_services(filtered, dur_map, p95_threshold_ms=p95_threshold, min_samples=min_samples)
    bad = bad[bad["is_degraded"] == True] if not bad.empty else bad  # noqa: E712
    if bad.empty:
        st.success("Nenhum serviço acima do limiar configurado para o conjunto filtrado.")
    else:
        b = bad.copy()
        for col in ["p50","p95","p99","avg","max"]:
            b[col] = b[col].round(2)
        st.dataframe(b, use_container_width=True, hide_index=True)

    st.caption("Regra de degradação (configurável): um serviço/período é marcado como degradado quando `amostras >= mínimo` e `p95 >= limiar` (ms). O limiar é um parâmetro de auditoria, não uma classificação automática absoluta.")


def _render_area_security(index, filtered, file_info, mtime_ns):
    st.markdown("### Área 03 — Transações e segurança")

    st.markdown("#### Rastreamento de transações (trace_id)")
    q = st.text_input("Pesquisar trace_id", value=st.session_state.get("trace_query",""), placeholder="Cole ou digite um trace_id")
    c1,c2 = st.columns([1,1])
    if c1.button("Pesquisar trace_id", use_container_width=True):
        st.session_state["trace_query"] = q
    if c2.button("Limpar", use_container_width=True):
        st.session_state["trace_query"] = ""; st.rerun()
    trace_q = st.session_state.get("trace_query", "").strip()
    if trace_q:
        tl = trace_timeline(index, trace_q)
        if tl.empty:
            st.warning("Nenhum evento encontrado para o trace_id informado.")
        else:
            st.success(f"{len(tl)} evento(s) encontrado(s) para o trace_id.")
            # show timeline
            offsets = tuple(int(x) for x in tl["offset"].tolist())
            raws = read_raw_lines(str(file_info.path), mtime_ns, offsets)
            line_map = {int(r.offset): int(r.line_no) for r in tl.itertuples()}
            rows = []
            for item in raws:
                rec = item.record or {}
                rows.append({
                    "Linha": line_map.get(int(item.offset)),
                    "Timestamp (Fortaleza)": format_datetime(get_field(rec, "timestamp")) or "—",
                    "Serviço": display_text(get_field(rec, "service")) or "—",
                    "Evento": display_text(get_field(rec, "event")) or "—",
                    "Status": normalize_status(get_field(rec, "status")) if get_field(rec, "status") is not None else "—",
                    "Duração (ms)": display_text(get_field(rec, "duration_ms")) or "—",
                    "span_id": display_text(get_field(rec, "span_id")) or "—",
                    "parent_span_id": display_text(get_field(rec, "parent_span_id")) or "—",
                    "IP": display_text(get_field(rec, "client_ip")) or "—",
                    "Rota": display_text(get_field(rec, "route")) or "—",
                })
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
            # details
            with st.expander("Ver payloads da transação (em ordem)"):
                for item in raws[:200]:
                    rec = item.record or {}
                    st.markdown(f"**Linha {line_map.get(int(item.offset))}** — {display_text(get_field(rec,'service'))} — {display_text(get_field(rec,'event'))}")
                    st.json(rec, expanded=False)
    else:
        st.caption("Informe um trace_id para visualizar a linha do tempo completa da transação.")

    st.markdown("---")
    st.markdown("#### Investigação de segurança")
    st.caption("Padrões abaixo são apresentados como possíveis comportamentos suspeitos para investigação pelo auditor, sem classificação automática como ataque confirmado.")

    min_fail = int(st.number_input("Mínimo de falhas por IP para sinalizar padrão suspeito", min_value=1, value=int(st.session_state.get("susp_min_failures",5)), step=1))
    st.session_state["susp_min_failures"] = min_fail

    # auth failures
    # Use filtered set for consistency with selected period/file filters.
    failures = auth_failures_by_ip(filtered)
    susp = suspicious_auth_patterns(filtered, min_failures=min_fail)
    c1,c2,c3 = st.columns(3)
    c1.metric("Falhas de autenticação (linhas)", int(len(filtered[filtered["event"].astype('string').str.lower().isin(['user_login_failed','authentication_failed','login_failed']) | filtered["status"].isin([401,403])])) if not filtered.empty else 0)
    c2.metric("IPs com falhas", 0 if failures.empty else len(failures))
    c3.metric("IPs sinalizados (possível padrão)", 0 if susp.empty else int(susp["flagged"].sum()))

    left,right = st.columns(2)
    with left:
        st.markdown("**Falhas por endereço IP (client_ip)**")
        if failures.empty:
            st.caption("Nenhuma falha de autenticação identificada pelos critérios (eventos de login falho ou status 401/403).")
        else:
            show = failures.copy()
            if "last_seen" in show.columns:
                show["last_seen"] = pd.to_datetime(show["last_seen"]).dt.tz_convert(FORTALEZA_TZ).dt.strftime("%d/%m/%Y %H:%M:%S")
            st.dataframe(show, use_container_width=True, hide_index=True)
    with right:
        st.markdown("**Possíveis padrões suspeitos (por volume/frequência)**")
        if susp.empty:
            st.caption("Sem dados.")
        else:
            show = susp.copy()
            show["last_seen"] = pd.to_datetime(show["last_seen"]).dt.tz_convert(FORTALEZA_TZ).dt.strftime("%d/%m/%Y %H:%M:%S")
            st.dataframe(show, use_container_width=True, hide_index=True)
            flagged = show[show["flagged"]==True]  # noqa: E712
            if not flagged.empty:
                st.warning(f"{len(flagged)} IP(s) atingiram o limiar configurado de {min_fail} falhas. Isso é um indicador para investigação, não prova de ataque.")

    st.markdown("**Consultar requisições por IP**")
    ip_q = st.text_input("Endereço IP (client_ip)", value=st.session_state.get("sec_ip",""))
    if st.button("Consultar IP"):
        st.session_state["sec_ip"] = ip_q
    ip_q = st.session_state.get("sec_ip","").strip()
    if ip_q:
        ip_rows = requests_by_ip(filtered, ip_q)
        st.write(f"{len(ip_rows)} registro(s) para o IP {ip_q} (considerando filtros ativos).")
        if not ip_rows.empty:
            offsets = tuple(int(x) for x in ip_rows.head(200)["offset"].tolist())
            raws = read_raw_lines(str(file_info.path), mtime_ns, offsets)
            line_map = {int(r.offset): int(r.line_no) for r in ip_rows.itertuples()}
            rows=[]
            for item in raws:
                rec=item.record or {}
                rows.append({
                    "Linha": line_map.get(int(item.offset)),
                    "Timestamp": format_datetime(get_field(rec,"timestamp")) or "—",
                    "Evento": display_text(get_field(rec,"event")) or "—",
                    "Método": display_text(get_field(rec,"method")) or "—",
                    "Rota": display_text(get_field(rec,"route")) or "—",
                    "Status": normalize_status(get_field(rec,"status")) if get_field(rec,"status") is not None else "—",
                    "Serviço": display_text(get_field(rec,"service")) or "—",
                })
            st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)

    st.markdown("**Consultar requisições por rota**")
    route_q = st.text_input("Rota (contém)", value=st.session_state.get("sec_route",""))
    if st.button("Consultar rota"):
        st.session_state["sec_route"] = route_q
    route_q = st.session_state.get("sec_route","").strip()
    if route_q:
        # route isn't in index; filter by reading raw? we can scan filtered offsets and read route.
        # For performance, sample up to 20000 filtered rows.
        subset = filtered.head(20000)
        offsets = tuple(int(x) for x in subset["offset"].tolist())
        raws = read_raw_lines(str(file_info.path), mtime_ns, offsets)
        rows=[]
        for item in raws:
            rec=item.record or {}
            route = display_text(get_field(rec, "route")) or ""
            if route_q.lower() not in route.lower():
                continue
            rows.append({
                "Linha": None,
                "Timestamp": format_datetime(get_field(rec,"timestamp")) or "—",
                "IP": display_text(get_field(rec,"client_ip")) or "—",
                "Evento": display_text(get_field(rec,"event")) or "—",
                "Método": display_text(get_field(rec,"method")) or "—",
                "Rota": route,
                "Status": normalize_status(get_field(rec,"status")) if get_field(rec,"status") is not None else "—",
            })
        st.write(f"{len(rows)} registro(s) correspondem ao filtro de rota (amostra de até 20.000 registros filtrados).")
        if rows:
            st.dataframe(pd.DataFrame(rows[:500]), use_container_width=True, hide_index=True)

    st.markdown("**Análise por método HTTP e status**")
    # simple pivot
    if not filtered.empty:
        tmp = filtered.copy()
        tmp["method"] = tmp["method"].astype("string").fillna("(sem método)")
        tmp["status"] = tmp["status"].astype("Int64")
        grp = tmp.groupby(["method","status"], dropna=False).size().reset_index(name="count")
        grp = grp.sort_values("count", ascending=False).head(50)
        st.dataframe(grp, use_container_width=True, hide_index=True)
    else:
        st.caption("Sem dados.")


def _render_area_results(index, filtered, file_info, mtime_ns, audit):
    st.markdown("### Área 04 — Resultados da análise")
    st.caption("Registre incidentes, associe evidências e gere relatório consolidado da auditoria selecionada.")

    if not audit:
        st.warning("Nenhuma auditoria registrada para este arquivo. Inicie uma auditoria na página 'Nova auditoria' para registrar incidentes e gerar relatório consolidado.")
        # still allow revenue calc? requirement states audit system; but revenue can be shown. We'll show but disable incident persistence.
    audit_id = audit.get("id") if audit else None

    st.markdown("#### Receita por pedidos concluídos")
    st.caption("Critério: filtrar event = purchase_completed; considerar apenas um registro por order_id; somar order_value; apresentar em BRL. Pedidos duplicados não são contabilizados duas vezes.")
    with st.spinner("Calculando receita (lendo registros purchase_completed)..."):
        purchases_idx = filtered[(filtered["valid"] == True) & (filtered["event"].astype("string") == "purchase_completed")] if "event" in filtered.columns else filtered.iloc[0:0]  # noqa: E712
        offsets = tuple(int(x) for x in purchases_idx["offset"].tolist())
        raws = read_raw_lines(str(file_info.path), mtime_ns, offsets) if offsets else []
        recs = load_records_for_offsets(list(raws))
        rev = compute_revenue(filtered, recs)
    c1,c2,c3,c4 = st.columns(4)
    c1.metric("Eventos purchase_completed", rev.get("purchase_events",0))
    c2.metric("Pedidos únicos", rev.get("unique_orders",0))
    c3.metric("Duplicados ignorados", rev.get("duplicate_events",0))
    c4.metric("Receita total (BRL)", format_brl(rev.get("total_revenue",0.0)) or "R$ 0,00")
    if rev.get("missing_order_id",0) or rev.get("missing_value",0):
        st.caption(f"Observações: {rev.get('missing_order_id',0)} evento(s) sem order_id; {rev.get('missing_value',0)} pedido(s) único(s) sem valor válido (não somados).")

    st.markdown("---")
    st.markdown("#### Registro de incidentes")
    if not audit_id:
        st.info("Registre a auditoria para habilitar o cadastro de incidentes e evidências.")
    else:
        with st.form("new_incident_form", clear_on_submit=True):
            st.markdown("**Novo incidente**")
            title = st.text_input("Título *", placeholder="Ex.: Pico de erros 5xx no payment-gateway")
            desc = st.text_area("Descrição", placeholder="Descreva o que foi identificado, impacto e contexto.")
            occurred_at = st.text_input("Data/hora da ocorrência (texto livre ou ISO)", placeholder="Ex.: 2026-12-07 14:30:00")
            affected = st.text_input("Serviços afetados (separados por vírgula)", placeholder="payment-gateway, checkout")
            sev = st.selectbox("Severidade", ["Baixa","Média","Alta","Crítica"], index=1)
            status = st.selectbox("Status", ["Aberto","Em investigação","Resolvido","Encerrado"], index=0)
            submitted = st.form_submit_button("Registrar incidente")
            if submitted:
                if not title.strip():
                    st.error("Informe um título para o incidente.")
                else:
                    create_incident(audit_id=audit_id, title=title, description=desc, occurred_at=occurred_at.strip() or None,
                                    affected_services=[s.strip() for s in affected.split(",") if s.strip()],
                                    severity=sev, status=status)
                    st.success("Incidente registrado.")
                    st.rerun()

    st.markdown("#### Incidentes registrados")
    incidents = list_incidents(audit_id=audit_id) if audit_id else []
    if not incidents:
        st.info("Nenhum incidente registrado para esta auditoria.")
    else:
        # summary table
        show = pd.DataFrame([{ 
            "ID": i["id"], "Título": i.get("title"), "Severidade": i.get("severity"), "Status": i.get("status"),
            "Ocorrência": i.get("occurred_at") or "—", "Serviços afetados": i.get("affected_services") or "—",
            "Evidências": i.get("evidence_count",0), "Criado em": _fmt_dt(i.get("created_at"))
        } for i in incidents])
        st.dataframe(show, use_container_width=True, hide_index=True)

        # evidence management
        st.markdown("**Adicionar evidência por linha do arquivo**")
        inc_options = {f"#{i['id']} - {i.get('title')}": i["id"] for i in incidents}
        inc_label = st.selectbox("Incidente", options=list(inc_options.keys()))
        inc_id = inc_options[inc_label]
        col1,col2 = st.columns(2)
        with col1:
            line_no = st.number_input("Número da linha (do arquivo JSONL)", min_value=1, value=1, step=1)
        with col2:
            summary = st.text_input("Resumo da evidência", placeholder="Ex.: resposta 500 no checkout")
        if st.button("Associar evidência"):
            # find record by line_no in index
            match = index[index["line_no"] == int(line_no)]
            if match.empty:
                st.error("Linha não encontrada no índice do arquivo.")
            else:
                row = match.iloc[0]
                offset = int(row["offset"])
                raws = read_raw_lines(str(file_info.path), mtime_ns, (offset,))
                item = raws[0] if raws else None
                rec = item.record if item and item.record else None
                add_evidence(
                    incident_id=inc_id,
                    audit_id=audit_id,
                    line_no=int(line_no),
                    file_offset=offset,
                    trace_id=display_text(get_field(rec, "trace_id")) if rec else None,
                    order_id=display_text(get_field(rec, "order_id")) if rec else None,
                    event=display_text(get_field(rec, "event")) if rec else None,
                    timestamp_utc=format_utc(get_field(rec, "timestamp")) if rec else None,
                    service=display_text(get_field(rec, "service")) if rec else None,
                    status_code=normalize_status(get_field(rec, "status")) if rec else None,
                    summary=summary or f"Evidência da linha {int(line_no)}",
                    record_snapshot=rec,
                )
                st.success("Evidência associada ao incidente.")
                st.rerun()

        st.markdown("**Evidências associadas**")
        for inc in incidents:
            evs = list_evidences(inc["id"])
            with st.expander(f"Incidente #{inc['id']} · {inc.get('title')} · evidências: {len(evs)}"):
                if not evs:
                    st.caption("Sem evidências associadas.")
                else:
                    ev_rows = []
                    for e in evs:
                        ev_rows.append({
                            "ID": e.get("id"), "Linha": e.get("line_no"), "Offset": e.get("file_offset"),
                            "Evento": e.get("event"), "Status": e.get("status_code"), "Serviço": e.get("service"),
                            "Trace": e.get("trace_id"), "Resumo": e.get("summary"), "Criado em": _fmt_dt(e.get("created_at")),
                        })
                    st.dataframe(pd.DataFrame(ev_rows), use_container_width=True, hide_index=True)

    st.markdown("---")
    st.markdown("#### Relatório consolidado (PDF)")
    conclusion = st.text_area("Conclusões do auditor (incluídas no relatório)", value=st.session_state.get("report_conclusion",""), height=120)
    st.session_state["report_conclusion"] = conclusion

    if st.button("Gerar relatório PDF", type="primary", disabled=not audit_id):
        if not audit_id:
            st.error("Selecione/registre uma auditoria primeiro.")
        else:
            with st.spinner("Gerando relatório PDF..."):
                report = _build_report_payload(index, filtered, file_info, audit, conclusion, mtime_ns)
                pdf = build_audit_report_pdf(report)
            st.success("Relatório gerado com dados reais da auditoria selecionada.")
            st.download_button("⬇️ Baixar relatório PDF", data=pdf, file_name=f"relatorio_auditoria_{audit_id}_{file_info.name.replace('.jsonl','')}.pdf", mime="application/pdf")


def _build_report_payload(index, filtered, file_info, audit, conclusion: str, mtime_ns: int) -> dict:
    ov = compute_overview(index)
    err = compute_error_rate(index)
    svc = events_by_service(index).head(15).to_dict(orient="records")
    stt = events_by_status(index).head(15).to_dict(orient="records")

    # latency based on full index (real audit data)
    dur_map = _duration_map_for_index(index, file_info, mtime_ns)
    lat = latency_by_service(index, dur_map)
    lat_rows = []
    for _, r in lat.head(15).iterrows():
        lat_rows.append({
            "service": r["service"], "count": int(r["count"]),
            "p50_fmt": f"{r['p50']:.2f}", "p95_fmt": f"{r['p95']:.2f}", "p99_fmt": f"{r['p99']:.2f}", "avg_fmt": f"{r['avg']:.2f}",
        })
    threshold = float(st.session_state.get("lat_threshold", 1000.0))
    min_samples = int(st.session_state.get("lat_min_samples", 10))
    deg = degraded_services(index, dur_map, p95_threshold_ms=threshold, min_samples=min_samples)
    deg_rows = []
    if not deg.empty:
        for _, r in deg[deg["is_degraded"] == True].iterrows():  # noqa: E712
            deg_rows.append({"service": r["service"], "count": int(r["count"]), "p95_fmt": f"{r['p95']:.2f}", "p99_fmt": f"{r['p99']:.2f}"})

    auth = auth_failures_by_ip(index).head(15)
    auth_rows = []
    if not auth.empty:
        for _, r in auth.iterrows():
            ls = r.get("last_seen")
            ls_txt = pd.to_datetime(ls).tz_convert(FORTALEZA_TZ).strftime("%d/%m/%Y %H:%M:%S") if pd.notna(ls) else "—"
            auth_rows.append({"client_ip": r["client_ip"], "count": int(r["count"]), "last_seen": ls_txt})

    # revenue on full index
    purchases_idx = index[(index["valid"] == True) & (index["event"].astype("string") == "purchase_completed")]  # noqa: E712
    offsets = tuple(int(x) for x in purchases_idx["offset"].tolist())
    raws = read_raw_lines(str(file_info.path), mtime_ns, offsets) if offsets else []
    recs = load_records_for_offsets(list(raws))
    rev = compute_revenue(index, recs)

    incidents = list_incidents(audit_id=audit["id"])

    return {
        "audit": {
            "file_name": audit.get("file_name"),
            "file_path": audit.get("file_path"),
            "started_at_fmt": _fmt_dt(audit.get("started_at")),
            "finished_at_fmt": _fmt_dt(audit.get("finished_at")),
            "status": audit.get("status"),
            "size_fmt": format_bytes(audit.get("size_bytes") or 0),
            "mtime_ns": audit.get("mtime_ns"),
        },
        "summary": ov,
        "traffic": {
            "error_rule": "erros / requisições HTTP consideradas. Consideradas = registros com status HTTP numérico; erros = status >= 400. Registros sem status HTTP não entram no denominador.",
            "considered": err.considered,
            "errors": err.errors,
            "client_errors": err.client_errors,
            "server_errors": err.server_errors,
            "error_rate_pct": f"{err.rate_pct:.2f}%",
        },
        "events_by_service": svc,
        "events_by_status": stt,
        "latency": {
            "rule": f"Usa duration_ms. Exclui checkout_received e checkout_started (duração 0 por definição). Degradação sinalizada quando amostras >= {min_samples} e p95 >= {threshold:.0f} ms (limiar configurável).",
        },
        "latency_by_service": lat_rows,
        "degraded_services": deg_rows,
        "security": {
            "rule": f"Falhas de autenticação identificadas por eventos ({', '.join(sorted(['user_login_failed','authentication_failed','login_failed']))}) ou status 401/403. IPs sinalizados quando falhas >= {min_samples if False else int(st.session_state.get('susp_min_failures',5))} (configurável). Padrões são indicativos para investigação, não prova de ataque.",
        },
        "auth_failures_by_ip": auth_rows,
        "incidents": incidents,
        "revenue": {
            "rule": "Filtra event=purchase_completed; considera apenas 1 registro por order_id; soma order_value; valores ausentes/inválidos não entram. Resultado em BRL.",
            **rev,
            "total_brl": format_brl(rev.get("total_revenue", 0.0)) or "R$ 0,00",
        },
        "conclusion": conclusion,
    }


def _render_dictionary():
    st.title("Dicionário de dados")
    st.caption("Campos utilizados nas análises e no processamento dos logs JSONL.")
    rows = [
        ("timestamp", "Data/hora do evento. Base para ordenação temporal e conversão para America/Fortaleza."),
        ("level", "Severidade do registro (ex.: INFO, WARN, ERROR). Usada em contagens e filtros."),
        ("service", "Serviço/aplicação que gerou o evento. Usado para agrupamentos e impacto."),
        ("environment", "Ambiente de execução (prod/dev/homolog etc.)."),
        ("host", "Host/instância de origem do evento."),
        ("trace_id", "Identificador de rastreamento de uma transação/requisição entre serviços."),
        ("span_id", "Identificador do span (etapa) dentro do trace."),
        ("parent_span_id", "Span pai, para reconstruir hierarquia da transação."),
        ("client_ip", "Endereço IP do cliente. Usado em investigação de falhas de autenticação."),
        ("country", "Código/país associado à origem (quando presente)."),
        ("user_agent", "Identificação do cliente (navegador/app/dispositivo)."),
        ("method", "Método HTTP (GET/POST/...)."),
        ("route", "Rota/endpoint acessado."),
        ("status", "Código de status HTTP da resposta."),
        ("duration_ms", "Duração em milissegundos. Usada nas métricas de latência (p50/p95/p99)."),
        ("user_id", "Identificador do usuário (quando presente)."),
        ("event", "Nome do evento de negócio/técnico (ex.: purchase_completed, user_login_failed)."),
        ("order_id", "Identificador do pedido. Usado para deduplicação na receita."),
        ("order_value", "Valor do pedido. Somado na receita quando purchase_completed e pedido único."),
        ("dataset_id", "Identificador do conjunto de dados/lote."),
    ]
    df = pd.DataFrame(rows, columns=["Campo", "Descrição / finalidade"])
    st.dataframe(df, use_container_width=True, hide_index=True)

    st.markdown("### Observações de tratamento")
    st.markdown(
        "- Timestamps são convertidos para o fuso **America/Fortaleza** para exibição; o original em UTC é preservado quando disponível.\n"
        "- Campos ausentes permanecem ausentes (não são inventados). Registros inválidos são exibidos com erro e conteúdo original.\n"
        "- A taxa de erro HTTP considera apenas registros com status numérico: **erros = status >= 400**.\n"
        "- Latência usa `duration_ms` e exclui `checkout_received`/`checkout_started` (duração 0 por definição do dataset).\n"
        "- Receita: `purchase_completed` deduplicado por `order_id`; soma de `order_value` em BRL.\n"
        "- Os arquivos JSONL originais não são copiados para o banco; o banco guarda auditorias, incidentes e evidências."
    )


def main():
    st.set_page_config(page_title="Sistema de Auditoria de Logs", page_icon="🔎", layout="wide")
    init_db()
    _init_state()
    page = _sidebar()

    if page == "Dashboard":
        _render_dashboard()
    elif page == "Nova auditoria":
        _render_new_audit()
    elif page == "Análise de logs":
        _render_analysis()
    elif page == "Dicionário de dados":
        _render_dictionary()
    else:
        _render_dashboard()


if __name__ == "__main__":
    main()
