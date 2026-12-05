"""CodeGuard local dashboard (Streamlit). Shares the exact same engine as the CLI.

Run:  codeguard dashboard     (loopback-only, telemetry off, XSRF protection on)

Security notes: the dashboard has NO authentication, so it must never be reachable from the network.
`codeguard dashboard` only accepts loopback addresses, and this app additionally refuses to render if
Streamlit is configured to listen on anything else. No unsafe_allow_html anywhere; untrusted text
(code, AI output) is shown with st.text/st.code only, and anything placed in markdown labels is
stripped of markdown syntax.
"""
from __future__ import annotations

import os
import re
from pathlib import Path

import streamlit as st

from codeguard.core.config import Config
from codeguard.dashboard.guard import binding_problem
from codeguard.core.exceptions import CodeGuardError
from codeguard.core.models import SEVERITY_ORDER, Category
from codeguard.core.orchestrator import Orchestrator, ScanRequest
from codeguard.core.patching import apply_fix, plan_fix
from codeguard.llm.model_manager import ModelManager, detect_ram_gb, recommend_profile
from codeguard.reporting import FORMATS, export
from codeguard.reporting.formatter import filter_findings, skipped_summary

SEV_MD = {"CRITICAL": ":red[**CRITICAL**]", "HIGH": ":red[HIGH]", "MEDIUM": ":orange[MEDIUM]", "LOW": ":blue[LOW]", "INFO": ":gray[INFO]"}
MAX_SHOWN = 200


def enforce_local_binding() -> None:
    """Refuse to serve the UI unless Streamlit is bound to a loopback address (no authentication exists)."""
    problem = binding_problem(st.get_option("server.address"), os.environ.get("CODEGUARD_DASHBOARD") == "1")
    if problem:
        st.error(problem)
        st.stop()


def plain(text: str, limit: int = 110) -> str:
    """Neutralise markdown (links, images, emphasis) in untrusted strings used inside labels."""
    return re.sub(r"[\[\]()!*_`<>#|~\\]", " ", text)[:limit]


def get_config() -> Config:
    if "config" not in st.session_state:
        try:
            st.session_state.config = Config.load()
        except CodeGuardError as exc:
            st.error(f"Configuration problem: {exc}")
            st.stop()
    return st.session_state.config


def overview(result) -> None:
    if result is None:
        st.info("No scan yet. Open the **Scan** tab and press *Start scan*. Everything runs on this machine.")
        return
    counts = result.counts()
    cols = st.columns(6)
    cols[0].metric("Files scanned", len(result.files))
    cols[1].metric("Total findings", len(result.findings))
    for col, sev in zip(cols[2:], ("CRITICAL", "HIGH", "MEDIUM", "LOW")):
        col.metric(sev.title(), counts[sev])
    st.caption(f"Status: {'complete' if result.complete else 'incomplete'} · mode: {result.mode} · "
               f"info: {counts['INFO']} · duplicates merged: {result.duplicates_removed} · skipped: {len(result.skipped)}")
    ai = result.ai
    if not ai.requested:
        st.caption("AI analysis: not run (static analysis only).")
    elif not ai.available and ai.chunks_ok == 0:
        st.warning("AI analysis was requested but unavailable — showing static findings only.")
    else:
        st.caption(f"AI analysis: {ai.provider}/{ai.model} — {ai.chunks_ok}/{ai.chunks_total} chunks ok, "
                   f"{ai.chunks_failed} failed, {ai.findings_rejected} malformed findings rejected.")
    for w in result.warnings:
        st.warning(w)
    with st.expander(f"Skipped files and exclusions ({len(result.skipped)})"):
        for reason, n, examples in skipped_summary(result):
            st.text(f"{n} × {reason}\n    e.g. {', '.join(examples[:3])}")


def scan_tab(cfg: Config) -> None:
    st.subheader("Scan workspace")
    mode_label = st.radio("What to scan", ["File or project path", "Git: unstaged changes", "Git: staged changes"], horizontal=True)
    path = st.text_input("Path (read on this machine only)", value=st.session_state.get("last_path", "."))
    c1, c2 = st.columns(2)
    use_ai = c1.checkbox("Run local AI analysis", value=True, help="Uses the local model. Never contacts the internet.")
    status = ModelManager(cfg).status()
    names = [m.name for m in status.models] or [cfg.model]
    model = c2.selectbox("Model", names, index=names.index(cfg.model) if cfg.model in names else 0)
    if use_ai and not status.ready:
        st.warning(" ".join(status.problems + status.instructions))
    if st.button("Start scan", type="primary"):
        st.session_state.last_path = path
        bar = st.progress(0.0, text="Starting…")

        def on_progress(stage: str, cur: int, total: int, msg: str) -> None:
            bar.progress(min(cur / max(total, 1), 1.0), text=f"{stage}: {msg}"[:100])

        mode = {"File or project path": "path", "Git: unstaged changes": "diff", "Git: staged changes": "staged"}[mode_label]
        try:
            orch = Orchestrator(cfg, progress=on_progress)
            st.session_state.result = orch.scan(ScanRequest([Path(path)], mode=mode, use_ai=use_ai, model=model))
            st.session_state.root = str(orch.last_root)
            st.session_state.flash = f"Scan finished: {len(st.session_state.result.findings)} findings. See the Overview and Findings tabs."
        except CodeGuardError as exc:
            bar.empty()
            st.error(str(exc))
        else:
            st.rerun()  # re-render the tabs that were drawn before the scan ran


def findings_tab(result) -> None:
    st.subheader("Findings explorer")
    if result is None or not result.findings:
        st.info("No findings to show." if result else "Run a scan first.")
        return
    c = st.columns(4)
    sev = c[0].multiselect("Severity", [s.value for s in SEVERITY_ORDER])
    cat = c[1].multiselect("Category", [x.value for x in Category])
    files = c[2].multiselect("File", sorted({f.file_path for f in result.findings}))
    sort = c[3].selectbox("Sort by", ["severity", "file", "confidence", "category"])
    shown = filter_findings(result.findings, severities=set(sev), categories=set(cat), files=set(files), sort=sort)
    st.caption(f"{len(shown)} of {len(result.findings)} findings" + (f" (showing first {MAX_SHOWN})" if len(shown) > MAX_SHOWN else ""))
    for f in shown[:MAX_SHOWN]:
        tag = "AI assessment" if f.is_ai_assessment else "static"
        with st.expander(f"{f.severity.value} · {plain(f.title)} — {plain(f.file_path)}:{f.start_line}"):
            st.markdown(f"{SEV_MD[f.severity.value]} · {f.category.value} · {tag} · confidence {f.confidence:.2f}")
            st.caption(f.assessment)
            loc = f"{f.file_path}:{f.start_line}" + (f"-{f.end_line}" if f.end_line != f.start_line else "")
            st.text(f"Location: {loc}" + (f"   Rule: {f.rule_id}" if f.rule_id else "") + (f"   {', '.join(f.references)}" if f.references else ""))
            if f.code_excerpt:
                st.code(f.code_excerpt, language=None)
            for label, body in (("Explanation", f.explanation), ("Impact", f.impact), ("Conditions", f.conditions),
                                ("Recommendation", f.recommendation)):
                if body:
                    st.text(f"{label}: {body}")
            for n in f.notes:
                st.caption(f"Note: {n}")


def refactor_tab(cfg: Config, result) -> None:
    st.subheader("Refactoring view")
    st.caption("Read-only by default. Nothing is changed until you tick the confirmation box and press Apply.")
    fixable = [f for f in (result.findings if result else []) if f.fix]
    if not fixable:
        st.info("No findings with a suggested patch.")
        return
    f = st.selectbox("Finding with a suggested patch", fixable, format_func=lambda x: f"{x.severity.value} · {plain(x.title, 70)} — {plain(x.file_path)}:{x.start_line}")
    st.text("Original:"); st.code(f.fix.original_code, language=None)
    st.text("Suggested replacement:"); st.code(f.fix.replacement_code, language=None)
    for label, body in (("Why", f.fix.explanation), ("Expected benefit", f.fix.expected_benefit), ("Compatibility", f.fix.compatibility_notes)):
        if body:
            st.text(f"{label}: {body}")
    root = st.session_state.get("root")
    try:
        plan = plan_fix(f, Path(root))
    except CodeGuardError as exc:
        st.warning(f"This patch cannot be applied right now: {exc}")
        return
    st.text("Unified diff:"); st.code(plan.diff, language="diff")
    confirmed = st.checkbox(f"I confirm: modify {plan.rel_path} (a backup is created first)", key=f"confirm-{f.id}")
    if st.button("Apply patch", disabled=not confirmed):
        try:
            res = apply_fix(plan, confirm=lambda _d: confirmed, backup_root=Path(cfg.backup_dir))
            (st.success if res.applied else st.warning)(f"{res.verification}" + (f" — backup: {res.backup_path}" if res.backup_path else ""))
        except CodeGuardError as exc:
            st.error(str(exc))


def reports_tab(result) -> None:
    st.subheader("Reports")
    if result is None:
        st.info("Run a scan first.")
        return
    st.caption("Reports contain redacted code excerpts and scan-root-relative paths only.")
    cols = st.columns(len(FORMATS))
    for col, (fmt, (_, ext, mime)) in zip(cols, FORMATS.items()):
        col.download_button(f"Download {fmt.upper()}", data=export(result, fmt), file_name=f"codeguard-report{ext}", mime=mime)


def settings_tab(cfg: Config) -> None:
    st.subheader("Settings")
    status = ModelManager(cfg).status()
    st.text(f"Provider: {status.provider}   endpoint: {status.host}   service: {'running' if status.service_running else 'NOT reachable'}"
            + (f"   version: {status.version}" if status.version else ""))
    for line in status.problems + status.instructions:
        st.caption(line)
    prof = recommend_profile(detect_ram_gb())
    st.caption(f"Suggested for this machine: {prof.model}, num_ctx {prof.num_ctx}, chunk {prof.chunk_max_lines} lines. {prof.note}")
    names = [m.name for m in status.models] or [cfg.model]
    cfg.model = st.selectbox("Default model", names, index=names.index(cfg.model) if cfg.model in names else 0, key="set_model")
    cfg.num_ctx = st.slider("Context window (num_ctx)", 1024, 16384, cfg.num_ctx, step=512)
    cfg.chunk_max_lines = st.slider("Lines per AI chunk", 20, 400, cfg.chunk_max_lines, step=10)
    cfg.inference_timeout_s = st.slider("Inference timeout (s)", 10, 900, cfg.inference_timeout_s, step=10)
    excl = st.text_area("Extra exclusion patterns (one glob per line)", "\n".join(cfg.exclude_globs))
    cfg.exclude_globs = [ln.strip() for ln in excl.splitlines() if ln.strip()]
    cfg.redact_before_inference = st.checkbox("Redact secrets before sending code to the local model", cfg.redact_before_inference)
    try:
        cfg.validate()
        st.success("Settings are valid for this session. Persist them in .codeguard.toml to keep them.")
    except CodeGuardError as exc:
        st.error(str(exc))


def main() -> None:
    st.set_page_config(page_title="CodeGuard", page_icon="🛡️", layout="wide")
    enforce_local_binding()
    st.title("CodeGuard")
    st.caption("Local AI code review & security linter · all analysis runs on this machine · no telemetry")
    cfg = get_config()
    flash = st.session_state.pop("flash", None)
    if flash:
        st.success(flash)
    result = st.session_state.get("result")
    tabs = st.tabs(["Overview", "Scan", "Findings", "Refactoring", "Reports", "Settings"])
    with tabs[0]:
        overview(result)
    with tabs[1]:
        scan_tab(cfg)
    with tabs[2]:
        findings_tab(st.session_state.get("result"))
    with tabs[3]:
        refactor_tab(cfg, st.session_state.get("result"))
    with tabs[4]:
        reports_tab(st.session_state.get("result"))
    with tabs[5]:
        settings_tab(cfg)


main()
