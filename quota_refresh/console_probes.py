"""Console UI pages for intelligence probes, Ikaleio/dubias model fingerprinting, and quick side-by-side comparisons."""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import logging
import secrets
import threading
import time
from urllib.parse import urlencode

from . import bindings, dubias, probes
from .errors import redact_secrets
from .console_ui import (
    alert,
    badge,
    can,
    card,
    chip,
    confirm_modal,
    ctx,
    e,
    empty,
    field,
    fmt,
    fmt_ago,
    fmt_full,
    form,
    icon,
    link,
    modal_id,
    page,
    prov_badge,
    switch,
    table,
    tip,
)
from .db import now
from .profiles import RUNNER, format_account_display


class ProbeRunner:
    """Bounded background runner for manual intelligence and dubias probes (avoids HTTP timeout).

    The ``probe_jobs`` table acts as a best-effort execution ledger (not an active queue UI):
    rows left in ``queued``/``running`` after an abrupt exit are marked ``interrupted`` on
    console startup and during ``prune`` once older than ``max_age_seconds``.
    """

    def __init__(self, max_workers=2):
        self.lock = threading.Lock()
        self.jobs = {}
        self._executor = ThreadPoolExecutor(max_workers=max(1, int(max_workers)), thread_name_prefix="qr-probe")

    def shutdown(self, wait=False):
        """Release worker pool threads when the owning console server stops."""
        self._executor.shutdown(wait=wait, cancel_futures=True)

    @staticmethod
    def reap_stale_jobs(db, *, at=None, max_age_seconds=3600, strict=False):
        """Mark orphaned queued/running probe_jobs older than max_age_seconds as interrupted."""
        ts = int(now() if at is None else at)
        cutoff = ts - max(60, int(max_age_seconds))
        try:
            db.execute(
                """UPDATE probe_jobs
                   SET status='interrupted', finished_at=%s,
                       error=COALESCE(NULLIF(error, ''), 'stale_worker_exit')
                   WHERE status IN ('queued','running') AND COALESCE(started_at, created_at)<%s""",
                (ts, cutoff),
            )
        except Exception as err:
            if strict:
                raise
            logging.debug("probe_jobs stale reap skipped: %s", redact_secrets(str(err)))

    def _prune_locked(self):
        cutoff = time.time() - 600
        stale = [
            jid for jid, j in self.jobs.items()
            if j["status"] not in ("queued", "running") and j.get("finished_at", 0) < cutoff
        ]
        for jid in stale:
            self.jobs.pop(jid, None)

    def has_active(self):
        with self.lock:
            self._prune_locked()
            return any(j["status"] in ("queued", "running") for j in self.jobs.values())

    def is_busy(self, account):
        with self.lock:
            self._prune_locked()
            return any(j.get("account") == account and j["status"] in ("queued", "running") for j in self.jobs.values())

    def active_list(self, account=None):
        with self.lock:
            self._prune_locked()
            out = [dict(j) for j in self.jobs.values() if account is None or j.get("account") == account]
        out.sort(key=lambda x: -x.get("started_at", 0))
        return out

    @staticmethod
    def _persist_job(db, sql, args):
        try:
            db.execute(sql, args)
        except Exception as err:
            logging.debug("probe_jobs persistence skipped: %s", redact_secrets(str(err)))

    def start(
        self, connect_fn, run_fn, *, account, pool="", template="dubias",
        model_override="", effort_override="", custom_prompt="", custom_keyword="", save_history=None,
    ):
        jid = secrets.token_hex(6)
        created = time.time()
        rec = {
            "id": jid,
            "account": account,
            "pool": pool or "",
            "template": template,
            "status": "queued",
            "created_at": created,
            "started_at": created,
            "finished_at": 0,
            "result_id": None,
            "summary": "",
            "error": "",
        }
        with self.lock:
            self._prune_locked()
            if any(j.get("account") == account and j["status"] in ("queued", "running") for j in self.jobs.values()):
                raise ValueError("该账号已有正在运行或排队中的测智任务")
            self.jobs[jid] = rec

        def worker():
            started = time.time()
            with self.lock:
                cur = self.jobs.get(jid)
                if cur:
                    cur.update(status="running", started_at=started)
            try:
                with connect_fn() as db:
                    self._persist_job(
                        db,
                        """INSERT INTO probe_jobs(id, account, pool, template, status, created_at, started_at)
                           VALUES(%s,%s,%s,%s,'running',%s,%s)
                           ON CONFLICT(id) DO UPDATE SET status='running', started_at=EXCLUDED.started_at""",
                        (jid, account, pool or "", template, int(created), int(started)),
                    )
                    res = run_fn(
                        db,
                        account,
                        pool or None,
                        template,
                        model_override=model_override,
                        effort_override=effort_override,
                        custom_prompt=custom_prompt,
                        custom_keyword=custom_keyword,
                        save_history=save_history,
                    )
                    fin = time.time()
                    self._persist_job(
                        db,
                        "UPDATE probe_jobs SET status='done', finished_at=%s, result_id=%s WHERE id=%s",
                        (int(fin), res.get("id") if isinstance(res, dict) else None, jid),
                    )
                with self.lock:
                    cur = self.jobs.get(jid)
                    if cur:
                        cur.update(
                            status="done",
                            finished_at=fin,
                            result_id=res.get("id") if isinstance(res, dict) else None,
                            summary=redact_secrets(res.get("summary") or "") if isinstance(res, dict) else "",
                        )
            except Exception as exc:
                fin = time.time()
                err_txt = redact_secrets(str(exc))[:240]
                try:
                    with connect_fn() as db:
                        self._persist_job(
                            db,
                            """INSERT INTO probe_jobs(id, account, pool, template, status, created_at, started_at, finished_at, error)
                               VALUES(%s,%s,%s,%s,'error',%s,%s,%s,%s)
                               ON CONFLICT(id) DO UPDATE SET status='error', finished_at=EXCLUDED.finished_at, error=EXCLUDED.error""",
                            (jid, account, pool or "", template, int(created), int(started), int(fin), err_txt),
                        )
                except Exception:
                    pass
                with self.lock:
                    cur = self.jobs.get(jid)
                    if cur:
                        cur.update(status="error", finished_at=fin, error=err_txt)

        try:
            self._executor.submit(worker)
        except Exception:
            with self.lock:
                self.jobs.pop(jid, None)
            raise
        return jid


def _safe_rows(db, sql, args=(), *, errors=None):
    try:
        rows = db.execute(sql, args).fetchall()
    except Exception as err:
        logging.warning("Probe query failed: %s", redact_secrets(str(err)))
        if isinstance(errors, list):
            errors.append(redact_secrets(str(err))[:160])
        return []
    return [r for r in (rows or []) if isinstance(r, dict)]


def _account_display_map(db):
    rows = _safe_rows(
        db,
        """SELECT a.name, a.provider, a.runner, a.label, a.identity, a.status, a.trashed_at,
                  a.plan_tag, a.probe_configs, s.data AS snap
           FROM accounts a LEFT JOIN snapshots s ON s.id=a.last_snapshot
           ORDER BY a.provider, a.name""",
    )
    out = {}
    for r in rows:
        snap = r.get("snap") if isinstance(r.get("snap"), dict) else {}
        out[r["name"]] = {
            **r,
            "snap": snap,
            "display": format_account_display(r, snap),
        }
    return out


def _status_badge(status, score_passed=None, score_total=None):
    st = str(status or "")
    if st in ("passed", "scored", "visual", "ok"):
        txt = {
            "passed": f"通过 {score_passed}/{score_total}" if score_total else "通过",
            "scored": "三轮已识别",
            "visual": "已生成预览",
            "ok": "完成",
        }[st]
        return badge(txt, "ok")
    if st in ("partial", "open", "fingerprint_only", "queued"):
        txt = {
            "partial": f"部分通过 {score_passed}/{score_total}" if score_total else "部分候选",
            "open": "待对比核对",
            "fingerprint_only": "已提取本地指纹",
            "queued": "排队中",
        }[st]
        return badge(txt, "info")
    if st in ("not_model", "tooLong", "no_html", "unscorable"):
        txt = {
            "not_model": "疑似非模型",
            "tooLong": "超长未判分",
            "no_html": "未提取 HTML",
            "unscorable": "数字不足",
        }[st]
        return badge(txt, "amber")
    txt = {
        "failed": f"未通过（答错 {score_passed}/{score_total}）" if score_total else "未通过（答错）",
        "request_failed": "请求失败",
        "invalid": "格式不符",
    }.get(st, st or "未知")
    return badge(txt, "err")


def _template_options(selected="dubias", *, include_minimal=False):
    items = probes.PROBE_TEMPLATES if include_minimal else probes.RUNNABLE_PROBE_TEMPLATES
    groups = (
        ("minimal", "最低消耗（默认）"),
        ("dubias", "模型指纹识别（Ikaleio/dubias）"),
        ("visual", "图形与开放对比"),
        ("open_reasoning", "开放数学推理"),
        ("scored", "严格客观测智（精确判分）"),
        ("custom", "自定义提示词"),
    )
    by_cat = {}
    for item in items:
        by_cat.setdefault(item["category"], []).append(item)
    parts = []
    for cat, label_txt in groups:
        entries = by_cat.get(cat)
        if not entries:
            continue
        opts = "".join(
            f'<option value="{e(t["id"])}"{" selected" if t["id"] == selected else ""}>'
            f'{e(t["label"])}（{e(t["cost"])}'
            + (f' · {e(t["scale_hint"])}' if t.get("scale_hint") else "")
            + '）</option>'
            for t in entries
        )
        parts.append(f'<optgroup label="{e(label_txt)}">{opts}</optgroup>')
    return "".join(parts)


def _freq_options(selected="none"):
    return "".join(
        f'<option value="{e(k)}"{" selected" if k == selected else ""}>{e(lbl)}</option>'
        for k, lbl in probes.PROBE_FREQUENCIES
    )


def _dubias_digits_svg(profile_summary):
    """Inline 10-bar SVG of last-digit 0..9 distribution with a 10% uniform guide line."""
    digits = (profile_summary or {}).get("last_digits")
    if not isinstance(digits, list) or len(digits) != 10:
        return ""
    peak = max(max(digits), 0.16)
    w, h = 260, 72
    bar_w = 18
    gap = 7
    x0 = 8
    y_base = 56
    y_top = 8
    usable_h = y_base - y_top
    uniform_y = y_base - (0.10 / peak) * usable_h
    bars = [
        f'<line x1="4" y1="{uniform_y:.1f}" x2="{w - 4}" y2="{uniform_y:.1f}" '
        'stroke="var(--faint)" stroke-dasharray="3 3" stroke-width="1"/>'
    ]
    for idx, val in enumerate(digits):
        bh = max(1.0, (max(0.0, float(val)) / peak) * usable_h)
        x = x0 + idx * (bar_w + gap)
        y = y_base - bh
        pct = f"{val * 100:.1f}%"
        bars.append(
            f'<rect x="{x}" y="{y:.1f}" width="{bar_w}" height="{bh:.1f}" rx="3" fill="var(--brand)" opacity=".85">'
            f'<title>末位 {idx}：{pct}</title></rect>'
            f'<text x="{x + bar_w / 2:.1f}" y="68" text-anchor="middle" font-size="9.5" fill="var(--muted)">{idx}</text>'
        )
    return (
        f'<svg class="fp-digits-svg" viewBox="0 0 {w} {h}" role="img" aria-label="数字末位 0-9 分布（虚线为均匀 10%）">'
        + "".join(bars)
        + "</svg>"
    )


def _dubias_top_html(analysis):
    results = (analysis or {}).get("results") or []
    if not results:
        note = (analysis or {}).get("note") or (analysis or {}).get("reference_error") or ""
        return f'<div class="muted small">{e(note)}</div>' if note else ""
    max_score = max((abs(float(r.get("score") or 0)) for r in results), default=1.0) or 1.0
    rows = []
    for idx, item in enumerate(results[:5]):
        name = item.get("display_name") or item.get("model") or ""
        prob = item.get("probability")
        score = item.get("score")
        if isinstance(prob, (int, float)):
            width = max(2.0, min(100.0, float(prob) * 100.0))
            val_txt = f"{prob * 100:.1f}%"
        else:
            width = max(8.0, min(100.0, (max(0.0, float(score or 0)) / max(max_score, 1.0)) * 100.0))
            val_txt = f"分 {score:.2f}" if isinstance(score, (int, float)) else "—"
        name_html = f'<strong>#{idx + 1} {e(name)}</strong>' if idx == 0 else f'#{idx + 1} {e(name)}'
        rows.append(
            f'<div class="fp-bar-row"><span title="{e(item.get("model") or "")}">{name_html}</span>'
            f'<span class="fp-bar-track"><span class="fp-bar-fill" style="width:{width:.1f}%"></span></span>'
            f'<span class="mono small">{e(val_txt)}</span></div>'
        )
    return '<div class="fp-bar-list">' + "".join(rows) + "</div>"


def _drift_warning_html(analysis, template_id):
    if not isinstance(analysis, dict):
        return ""
    if analysis.get("decision") == "not_model":
        return badge("序列异常（疑似非自然语言模型）", "amber")
    pieces = []
    if analysis.get("decision") == "fingerprint_only":
        pieces.append(badge("已提取本地指纹，暂不能识别具体模型", "muted"))
    cmp_info = (analysis.get("comparisons") or {}).get("same_account")
    if isinstance(cmp_info, dict):
        sim = cmp_info.get("similarity")
        prev_pred = cmp_info.get("prediction") or ""
        cur_pred = analysis.get("prediction") or ""
        if prev_pred and cur_pred and prev_pred != cur_pred:
            pieces.append(badge(f"候选模型发生变化（{prev_pred} → {cur_pred}），可对照前后结果", "info"))
        if isinstance(sim, (int, float)):
            cnt = int(cmp_info.get("sample_count") or 1)
            med = cmp_info.get("median")
            lo = cmp_info.get("min")
            hi = cmp_info.get("max")
            stats_txt = (
                f" · 近 {cnt} 次中位 {med:.2f}（{lo:.2f}–{hi:.2f}）"
                if cnt >= 2 and all(isinstance(v, (int, float)) for v in (med, lo, hi))
                else ""
            )
            if template_id == "dubias3":
                desc = "与历史样本差异明显" if sim < 0.25 else "数字偏好分布较接近"
                tone = "amber" if sim < 0.25 else "info"
            else:
                desc = "本次分布差异较大，建议三轮复核" if sim < 0.12 else "数字偏好分布较接近"
                tone = "amber" if sim < 0.12 else "info"
            pieces.append(badge(
                f"{desc}（{sim:.2f}{stats_txt}）",
                tone,
                title="基于去均值 Hellinger + 有序块 Pearson 相关系数，仅供辅助参考，不作为独立判定依据",
            ))
    return " ".join(pieces)


def _graded_checks_html(analysis):
    checks = (analysis or {}).get("checks") or []
    if not checks:
        return ""
    pills = []
    for c in checks:
        ok = bool(c.get("passed"))
        lbl = c.get("field") or c.get("kind") or "项"
        detail = ""
        if c.get("expected") is not None:
            detail = f"预期 {c['expected']}" + (f" / 实际 {c['actual']}" if c.get("actual") is not None else " / 缺失")
        pills.append(badge(f'{"✓" if ok else "✗"} {lbl}', "ok" if ok else "err", title=detail or None))
    return '<div class="check-pills">' + "".join(pills) + "</div>"


def _quick_compare_bar(counts, *, account=""):
    """Quick side-by-side comparison shortcut cards for Pelican, Candy, Dubias, and Custom."""
    cards_spec = (
        ("pelican", "鹈鹕动画 · 快速对比", "在隔离沙箱内预览各账号/历史生成的 SVG / Canvas 2D 动画，支持切换无脚本预览或暂停全部。", "pelican"),
        ("candy", "糖果推理 · 快速对比", "置顶标准参考答案（21 颗），并排核对推理链路。", "candy"),
        ("dubias_all", "模型指纹 · 快速对比", "dubias Top-5 候选排名 + 成对分布相关性矩阵与末位图。", "dubias_all"),
        ("custom", "自定义测试 · 快速对比", "并排对照自由提示词在不同模型/账号间的回复差异。", "custom"),
    )
    items = []
    for key, title, desc, tpl in cards_spec:
        cnt = counts.get(key, 0)
        q = {"template": tpl}
        if account:
            q["account"] = account
        href = "/probes/compare?" + urlencode(q)
        items.append(
            f'<a class="probe-quick-card" href="{e(href)}">'
            f'<div class="probe-quick-top"><span>{icon("compare")} {e(title)}</span>'
            f'<span class="badge badge-{"teal" if cnt else "muted"}">{cnt} 条</span></div>'
            f'<div class="probe-quick-desc">{e(desc)}</div>'
            f'<div class="probe-quick-foot"><span>进入并排对比</span><span>→</span></div>'
            f'</a>'
        )
    return '<div class="probe-quick-grid">' + "".join(items) + "</div>"


def _template_counts(db, *, account=None, errors=None):
    where = "WHERE account=%s" if account else ""
    args = (account,) if account else ()
    rows = _safe_rows(db, f"SELECT template, COUNT(*) AS n FROM probe_results {where} GROUP BY template", args, errors=errors)
    out = {r["template"]: int(r["n"]) for r in rows}
    out["dubias_all"] = out.get("dubias", 0) + out.get("dubias3", 0)
    return out


def _delete_probe_modal(row, csrf, back):
    pid = row["id"]
    tpl_lbl = probes.template_short_label(row.get("template"))
    return confirm_modal(
        modal_id("del-probe", pid),
        "删除",
        "删除该条测试记录",
        f"<p>确认永久删除这条 <strong>{e(tpl_lbl)}</strong> 测试记录（模型 <code>{e(row.get('model') or '—')}</code>）？</p>",
        form(
            "/probe-delete",
            field("id", pid) + field("back", back) + field("confirm", "on")
            + f'<button class="btn-sm btn-danger">{icon("trash")}确认删除</button>',
            csrf,
            cls="inline-form",
        ),
        trigger_cls="btn-sm btn-sec",
        tone="danger",
    )


def account_probe_section(db, account, snap, csrf, *, operate=True, back="", active_jobs=()):
    """Render the '#probes' section inside /account for per-pool cadence, quick run, and quick compare."""
    name = account["name"]
    ref_ts = now()
    groups = (snap or {}).get("groups") or {}
    probe_cfgs = account.get("probe_configs") if isinstance(account.get("probe_configs"), dict) else {}
    global_save_fp = bool((ctx().settings or {}).get("save_fingerprint_history", True))
    q_errors = []
    counts = _template_counts(db, account=name, errors=q_errors)
    parts = []

    running = [j for j in (active_jobs or ()) if j.get("status") in ("queued", "running")]
    recent_err = [j for j in (active_jobs or ()) if j.get("status") == "error"][:1]
    if running:
        j = running[0]
        parts.append(alert(
            f'正在后台运行 <strong>{e(probes.template_label(j["template"]))}</strong>'
            + (f'（额度池 {e(j["pool"])}）' if j.get("pool") else "")
            + "，完成后将自动刷新结果…",
            "info",
        ))
    elif recent_err:
        parts.append(alert(f'最近一次手动测试失败：{e(redact_secrets(recent_err[0].get("error") or ""))}', "err"))

    parts.append(_quick_compare_bar(counts, account=name))

    if operate and not account.get("trashed_at") and account.get("runner") == RUNNER:
        pool_opts = "".join(f'<option value="{e(g)}">{e(g)}</option>' for g in sorted(groups)) or '<option value="">默认额度池</option>'
        avail_probe_models = bindings.pool_models(account.get("provider"), (snap or {}).get("models") or [], None, None)
        model_opts = '<option value="">自动（沿用额度池当前唤醒模型）</option>' + "".join(
            f'<option value="{e(m["id"])}">{e(m["id"])}</option>'
            for m in avail_probe_models
            if isinstance(m, dict) and m.get("id")
        )
        effort_field = (
            '<label>推理等级（选填）<select name="effort"><option value="">跟随默认</option>'
            '<option value="low">low</option><option value="medium">medium</option><option value="high">high</option></select></label>'
            if account.get("provider") != "antigravity" else ""
        )
        run_form = form(
            "/probe-now",
            field("back", back + "#probes")
            + '<div class="form-grid">'
            + f'<label>目标额度池<select name="pool">{pool_opts}</select></label>'
            + f'<label>测试模板{tip("支持 Ikaleio/dubias 模型指纹（单轮/三轮）、鹈鹕动画、糖果推理与严格客观测智题")}'
              f'<select name="template">{_template_options("dubias")}</select></label>'
            + f'<label>指定模型（选填）<select name="model">{model_opts}</select></label>'
            + effort_field
            + '</div>'
            + '<details class="panel" style="margin-top:8px"><summary>自定义提示词与指纹历史选项（选填）</summary>'
            + '<div class="form-grid" style="margin-top:8px">'
            + '<label style="grid-column:1/-1">自定义提示词（仅选择「自定义提示词」模板时生效）'
              '<textarea name="custom_prompt" rows="2" placeholder="输入自定义测试问题…"></textarea></label>'
            + '<label>预期关键字（选填，留空则进入并排对比）<input name="custom_keyword" maxlength="200" placeholder="例如：21"></label>'
            + '</div><div style="margin-top:8px">'
            + field("save_history_present", "1")
            + switch("save_history", "保存模型指纹历史向量以供后续核对", global_save_fp)
            + '</div></details>'
            + '<div class="form-actions">'
            + f'<button>{icon("play")}立即运行单次测试</button>'
            + '<span class="hint">单次测试会消耗对应额度池少量配额（三轮指纹发送 3 次请求）；不会修改正常自动刷新设置。</span></div>',
            csrf,
            name,
        )
        parts.append(f'<div class="probe-pool-row"><h3>{icon("flask")}立即测试（手动）</h3>{run_form}</div>')

    if operate and groups:
        cfg_rows = []
        for gname in sorted(groups):
            pcfg = probes.pool_probe_config(probe_cfgs, gname)
            sh = pcfg["save_history"]
            sh_val = "inherit" if sh is None else ("on" if sh else "off")
            cfg_form = form(
                "/probe-config",
                field("pool", gname) + field("back", back + "#probes")
                + '<div class="form-grid">'
                + f'<label>测智模板<select name="template">{_template_options(pcfg["template"], include_minimal=True)}</select></label>'
                + f'<label>定时测智频率{tip("默认「无（仅手动）」，常规自动刷新始终使用最低消耗提示词（Output OK only）")}'
                  f'<select name="frequency">{_freq_options(pcfg["frequency"])}</select></label>'
                + '<label>保存指纹历史<select name="save_history">'
                  f'<option value="inherit"{" selected" if sh_val == "inherit" else ""}>跟随全局（{"保存" if global_save_fp else "不保存"}）</option>'
                  f'<option value="on"{" selected" if sh_val == "on" else ""}>保存历史向量</option>'
                  f'<option value="off"{" selected" if sh_val == "off" else ""}>仅保留识别结论</option></select></label>'
                + '</div>'
                + ('<details style="margin-top:6px"><summary class="small">自定义提示词 / 预期关键字</summary>'
                   '<div class="form-grid" style="margin-top:6px">'
                   f'<label style="grid-column:1/-1">自定义提示词<textarea name="custom_prompt" rows="2">{e(pcfg["custom_prompt"])}</textarea></label>'
                   f'<label>预期关键字<input name="custom_keyword" maxlength="200" value="{e(pcfg["custom_keyword"])}"></label>'
                   '</div></details>')
                + '<div class="form-actions"><button class="btn-sm btn-sec">保存该池测智策略</button></div>',
                csrf,
                name,
            )
            cur_badge = (
                badge("仅手动", "muted") if pcfg["frequency"] == "none" or pcfg["template"] == "minimal"
                else badge(f'{probes.template_short_label(pcfg["template"])} · {probes.frequency_label(pcfg["frequency"])}', "teal")
            )
            cfg_rows.append(
                f'<div class="probe-pool-row"><div class="cmp-head-row" style="margin-bottom:6px">'
                f'<strong>{e(gname)}</strong>{cur_badge}</div>{cfg_form}</div>'
            )
        parts.append(
            '<details class="layer" style="margin-top:10px"><summary>'
            + icon("sliders") + '各额度池定时测智频率设置<small>默认关闭（仅手动），不影响最低消耗自动刷新</small></summary>'
            + '<div class="layer-body">' + "".join(cfg_rows) + '</div></details>'
        )

    hist = _safe_rows(
        db,
        """SELECT id, pool, template, model, effort, trigger, at, elapsed_ms, status,
                  score_passed, score_total, summary, has_html, analysis
           FROM probe_results WHERE account=%s ORDER BY id DESC LIMIT 10""",
        (name,),
        errors=q_errors,
    )
    if q_errors:
        parts.append(alert("读取测智历史记录时发生数据库异常，请稍后刷新重试。", "err"))
    if hist:
        trows = []
        for r in hist:
            tpl = r.get("template") or ""
            an = r.get("analysis") if isinstance(r.get("analysis"), dict) else {}
            cmp_tpl = "dubias_all" if tpl in ("dubias", "dubias3") else tpl
            cmp_href = "/probes/compare?" + urlencode({"anchor": r["id"], "template": cmp_tpl, "account": name})
            acts = [
                f'<a class="btn btn-sm btn-sec" href="/probe?id={r["id"]}">详情</a>',
                f'<a class="btn btn-sm btn-sec" href="{e(cmp_href)}">{icon("compare")}以此为基准</a>',
            ]
            if r.get("has_html"):
                acts.append(f'<a class="btn btn-sm btn-sec" href="/probe-preview?id={r["id"]}" target="_blank" rel="noopener noreferrer">预览</a>')
            if operate:
                acts.append(_delete_probe_modal(r, csrf, back + "#probes"))
            detail_bits = [f'<div>{e(redact_secrets(r.get("summary") or ""))}</div>']
            drift = _drift_warning_html(an, tpl)
            if drift:
                detail_bits.append(f'<div style="margin-top:4px">{drift}</div>')
            trows.append((
                f'{e(fmt(r.get("at")))}<br><small class="muted">{e(fmt_ago(r.get("at"), ref_ts))}</small>',
                f'<strong>{e(probes.template_short_label(tpl))}</strong><br>'
                f'<small class="muted">{e(r.get("pool") or "")} · {"定时" if r.get("trigger") == "scheduled" else "手动"}</small>',
                f'<code>{e(r.get("model") or "—")}</code>' + (f' <small class="muted">{e(r.get("effort"))}</small>' if r.get("effort") else ""),
                _status_badge(r.get("status"), r.get("score_passed"), r.get("score_total")),
                "".join(detail_bits),
                f'<div class="btn-row">{"".join(acts)}</div>',
            ))
        parts.append(
            '<h3 style="margin-top:14px">最近测智与指纹记录</h3>'
            + table(("时间", "模板 / 额度池", "模型", "状态", "结论与历史对比", "操作"), trows)
            + f'<div class="btn-row" style="margin-top:8px"><a class="btn btn-sm btn-sec" href="/probes?{e(urlencode({"account": name}))}">在「测智与指纹」查看全部记录 →</a></div>'
        )
    else:
        parts.append(empty("该账号尚未运行过测智或模型指纹测试，可在上方选择模板立即测试。", "flask"))

    return (
        '<section id="probes"><div class="card-head"><h2>' + icon("flask") + '测智与模型指纹</h2>'
        + f'<a class="btn btn-sm btn-sec" href="/probes?{e(urlencode({"account": name}))}">进入测智中心</a></div>'
        + "".join(parts)
        + "</section>"
    )


def probes_hub_page(db, csrf, params, *, auth_badge="", principal=None, probe_runner=None):
    """Global /probes hub: quick compare shortcuts, manual launcher, and multi-select history."""
    ref_ts = now()
    operate = principal is None or principal.can("operate")
    q_errors = []
    accts = _account_display_map(db)
    tpl_filter = (params.get("template") or "").strip()
    acct_filter = (params.get("account") or "").strip()
    raw_before = (params.get("before_id") or "").strip()
    before_id = int(raw_before) if raw_before.isdigit() else None
    job_watch = (params.get("job") or "").strip()
    launch_account = (params.get("launch_account") or "").strip()
    launch_pool = (params.get("launch_pool") or "").strip()
    open_new = params.get("new") == "1" or bool(launch_account)
    notice = (params.get("notice") or "").strip()
    global_save_fp = bool((ctx().settings or {}).get("save_fingerprint_history", True))

    def _flt_href(t="", a=acct_filter, *, before=None, new=False, la="", lp=""):
        q = {}
        if t:
            q["template"] = t
        if a:
            q["account"] = a
        if before:
            q["before_id"] = str(before)
        if new:
            q["new"] = "1"
        if la:
            q["launch_account"] = la
        if lp:
            q["launch_pool"] = lp
        return "/probes" + ("?" + urlencode(q) if q else "")

    back_here = _flt_href(tpl_filter, acct_filter, before=before_id)
    flash = ""
    if notice == "probing":
        flash += alert(f'已启动后台测智任务。<a href="{e(back_here)}">点击刷新进度</a>', "info")
    elif notice == "probe_busy":
        flash += alert("该账号已有正在运行或排队中的测智任务，请等待当前任务完成后再发起。", "warn")
    elif notice == "deleted":
        flash += alert("已删除指定测试记录。", "ok")

    active_jobs = probe_runner.active_list() if probe_runner is not None else []
    running_jobs = [j for j in active_jobs if j.get("status") in ("queued", "running")]
    error_jobs = [j for j in active_jobs if j.get("status") == "error" and time.time() - j.get("finished_at", 0) < 90]
    if running_jobs:
        now_ts = time.time()
        line_items = []
        for j in running_jobs[:6]:
            disp = accts.get(j["account"], {}).get("display") or j["account"]
            pool_txt = f'（{e(j["pool"])}）' if j.get("pool") else ""
            if j.get("status") == "queued":
                state_txt = "排队中"
            else:
                elapsed_s = int(max(1, now_ts - j["started_at"]))
                state_txt = f"已耗时 {elapsed_s} 秒"
            line_items.append(
                f'<li><strong>{e(disp)}</strong> · '
                f'{e(probes.template_label(j["template"]))}'
                f'{pool_txt} · {state_txt}</li>'
            )
        lines = "".join(line_items)
        flash += alert(
            f'<strong>正在执行测智 / 指纹任务（{len(running_jobs)}）</strong> '
            f'<a class="btn btn-sm btn-sec" href="{e(back_here)}" style="margin-left:8px">刷新状态</a>'
            f'<ul style="margin:6px 0 0 18px;padding:0">{lines}</ul>',
            "info",
        )
    if error_jobs:
        errs = "".join(
            f'<li><strong>{e(accts.get(j["account"], {}).get("display") or j["account"])}</strong>：{e(j["error"])}</li>'
            for j in error_jobs[:4]
        )
        flash += alert(f'<strong>最近测试失败</strong><ul style="margin:6px 0 0 18px;padding:0">{errs}</ul>', "err")

    counts = _template_counts(db, account=acct_filter or None, errors=q_errors)
    quick_section = _quick_compare_bar(counts, account=acct_filter)

    launcher_html = ""
    ready_accts = [
        r for r in accts.values()
        if not r.get("trashed_at") and r.get("runner") == RUNNER and r.get("status") in ("ready", "retry")
    ]
    if operate and ready_accts:
        selected_acct = launch_account or acct_filter or ready_accts[0]["name"]
        sel_acct_row = next((r for r in ready_accts if r["name"] == selected_acct), ready_accts[0])
        selected_acct = sel_acct_row["name"]
        sel_snap = sel_acct_row.get("snap") if isinstance(sel_acct_row.get("snap"), dict) else {}
        sel_groups = sel_snap.get("groups") if isinstance(sel_snap.get("groups"), dict) else {}
        acct_opts = "".join(
            f'<option value="{e(r["name"])}"{" selected" if r["name"] == selected_acct else ""}>'
            f'{e(r["display"])} ({e(r["provider"])})</option>'
            for r in ready_accts
        )
        pool_opts = '<option value="">自动（默认额度池）</option>' + "".join(
            f'<option value="{e(g)}"{" selected" if g == launch_pool else ""}>{e(g)}</option>'
            for g in sorted(sel_groups)
        )
        grp_obj = sel_groups.get(launch_pool) if launch_pool else None
        avail_models = bindings.pool_models(
            sel_acct_row.get("provider"), sel_snap.get("models") or [], launch_pool or None, grp_obj,
        )
        model_opts = '<option value="">自动（跟随该池唤醒模型）</option>' + "".join(
            f'<option value="{e(m["id"])}">{e(m["id"])}</option>'
            for m in avail_models if isinstance(m, dict) and m.get("id")
        )
        preload_form = (
            '<form method="get" action="/probes#new-probe" class="filter-row" style="margin-bottom:10px">'
            + field("new", "1")
            + (field("template", tpl_filter) if tpl_filter else "")
            + (field("account", acct_filter) if acct_filter else "")
            + f'<label style="flex-direction:row;align-items:center;gap:6px">预选账号<select name="launch_account">{acct_opts}</select></label>'
            + f'<label style="flex-direction:row;align-items:center;gap:6px">预选额度池<select name="launch_pool">{pool_opts}</select></label>'
            + '<button class="btn-sm btn-sec">加载可用模型</button></form>'
        )
        launcher_body = preload_form + form(
            "/probe-now",
            field("back", "/probes")
            + field("name", selected_acct)
            + '<div class="form-grid">'
            + f'<label>目标额度池<select name="pool">{pool_opts}</select></label>'
            + f'<label>测试模板<select name="template">{_template_options(tpl_filter if tpl_filter in probes.PROBE_TEMPLATE_MAP and tpl_filter != "minimal" else "dubias")}</select></label>'
            + f'<label>指定模型（下拉）<select name="model">{model_opts}</select></label>'
            + '<label>或手动输入模型（选填）<input name="model_custom" placeholder="留空使用上方下拉"></label>'
            + '</div>'
            + '<details class="panel" style="margin-top:8px"><summary>自定义提示词 / 推理等级 / 指纹历史设置</summary>'
            + '<div class="form-grid" style="margin-top:8px">'
            + '<label style="grid-column:1/-1">自定义提示词（仅选「自定义提示词」时使用）'
              '<textarea name="custom_prompt" rows="2" placeholder="输入自定义测试题目…"></textarea></label>'
            + '<label>预期关键字（选填）<input name="custom_keyword" maxlength="200" placeholder="留空则人工并排对比"></label>'
            + '<label>推理等级<select name="effort"><option value="">跟随默认</option>'
              '<option value="low">low</option><option value="medium">medium</option><option value="high">high</option></select></label>'
            + '</div><div style="margin-top:8px">'
            + field("save_history_present", "1")
            + switch("save_history", "保存模型指纹历史向量以供核对", global_save_fp)
            + '</div></details>'
            + f'<div class="form-actions"><button>{icon("play")}发起单次测试</button>'
            + f'<span class="hint">当前目标：{e(sel_acct_row["display"])}。默认所有账号均不开启定时测智，同一账号同时仅运行 1 个测智任务。</span></div>',
            csrf,
        )
        launcher_html = (
            f'<details class="layer" id="new-probe" style="margin-bottom:16px"{" open" if open_new else ""}>'
            f'<summary>{icon("flask")}发起单次测智 / 模型指纹检测'
            f'<small>选择账号、模板与模型立即运行（默认折叠，结果优先）</small></summary>'
            f'<div class="layer-body">{launcher_body}</div></details>'
        )

    # Filter bar + history table wrapped in GET /probes/compare for zero-JS multi-select comparison!
    conds, args = [], []
    if acct_filter:
        conds.append("account=%s")
        args.append(acct_filter)
    if tpl_filter == "dubias_all":
        conds.append("template IN ('dubias','dubias3')")
    elif tpl_filter == "scored":
        scored_ids = tuple(t["id"] for t in probes.PROBE_TEMPLATES if t["category"] == "scored") + tuple(probes.LEGACY_TEMPLATE_LABELS)
        conds.append("template = ANY(%s)")
        args.append(list(scored_ids))
    elif tpl_filter:
        conds.append("template=%s")
        args.append(tpl_filter)
    if before_id is not None:
        conds.append("id < %s")
        args.append(before_id)
    where_sql = ("WHERE " + " AND ".join(conds)) if conds else ""
    page_limit = 25
    fetched = _safe_rows(
        db,
        f"""SELECT id, account, provider, pool, template, model, effort, trigger, at, elapsed_ms,
                   status, score_passed, score_total, summary, has_html, analysis,
                   (fingerprint IS NOT NULL) AS has_fp
            FROM probe_results {where_sql} ORDER BY id DESC LIMIT %s""",
        (*args, page_limit + 1),
        errors=q_errors,
    )
    has_more = len(fetched) > page_limit
    rows = fetched[:page_limit]
    if q_errors:
        flash += alert("查询测智历史记录时发生数据库异常，请稍后刷新重试。", "err")

    chips = "".join([
        chip(_flt_href(""), "全部", active=not tpl_filter),
        chip(_flt_href("dubias_all"), "模型指纹", active=tpl_filter == "dubias_all", count=counts.get("dubias_all", 0)),
        chip(_flt_href("pelican"), "鹈鹕动画", active=tpl_filter == "pelican", count=counts.get("pelican", 0)),
        chip(_flt_href("candy"), "糖果推理", active=tpl_filter == "candy", count=counts.get("candy", 0)),
        chip(_flt_href("scored"), "客观测智", active=tpl_filter == "scored"),
        chip(_flt_href("custom"), "自定义", active=tpl_filter == "custom", count=counts.get("custom", 0)),
    ])
    acct_filter_opts = '<option value="">全部账号</option>' + "".join(
        f'<option value="{e(r["name"])}"{" selected" if r["name"] == acct_filter else ""}>{e(r["display"])}</option>'
        for r in accts.values()
    )
    filter_bar = (
        '<div class="filter-bar"><div class="filter-row">'
        + chips
        + '</div><form method="get" action="/probes" class="filter-row">'
        + (field("template", tpl_filter) if tpl_filter else "")
        + f'<label style="flex-direction:row;align-items:center;gap:6px">按账号筛选<select name="account">{acct_filter_opts}</select></label>'
        + '<button class="btn-sm btn-sec">筛选</button></form></div>'
    )

    trows = []
    for r in rows:
        pid = r["id"]
        tpl = r.get("template") or ""
        acct_info = accts.get(r["account"]) or {}
        disp = acct_info.get("display") or r["account"]
        an = r.get("analysis") if isinstance(r.get("analysis"), dict) else {}
        summary_html = f'<div>{e(redact_secrets(r.get("summary") or ""))}</div>'
        if an.get("warning"):
            summary_html += f'<div class="small warn-txt" style="margin-top:2px">{e(redact_secrets(an["warning"]))}</div>'
        drift = _drift_warning_html(an, tpl)
        if drift:
            summary_html += f'<div style="margin-top:4px">{drift}</div>'
        if tpl not in ("dubias", "dubias3"):
            checks_html = _graded_checks_html(an)
            if checks_html:
                summary_html += f'<div style="margin-top:4px">{checks_html}</div>'
        cmp_tpl = "dubias_all" if tpl in ("dubias", "dubias3") else tpl
        acts = [
            f'<a class="btn btn-sm btn-sec" href="/probe?id={pid}">查看详情</a>',
            f'<a class="btn btn-sm btn-sec" href="/probes/compare?{e(urlencode({"anchor": pid, "template": cmp_tpl}))}">以此为基准</a>',
        ]
        if r.get("has_html"):
            acts.append(f'<a class="btn btn-sm btn-sec" href="/probe-preview?id={pid}" target="_blank" rel="noopener noreferrer">独立预览</a>')
        if operate:
            acts.append(_delete_probe_modal(r, csrf, back_here))
        trows.append((
            f'<input type="checkbox" name="id" value="{pid}" form="cmp-select-form" aria-label="选中对比 #{pid}">',
            f'{e(fmt(r.get("at")))}<br><small class="muted">{e(fmt_ago(r.get("at"), ref_ts))}</small>',
            f'{link(r["account"], disp)}<div class="acct-meta">{prov_badge(r.get("provider"))}<span>{e(r.get("pool") or "")}</span></div>',
            f'<strong>{e(probes.template_short_label(tpl))}</strong><br>'
            f'<small class="muted">{"定时" if r.get("trigger") == "scheduled" else "手动"} · {e(r.get("elapsed_ms") or 0)} ms'
            + (" · 已存指纹" if r.get("has_fp") else "") + "</small>",
            f'<code>{e(r.get("model") or "—")}</code>' + (f'<br><small class="muted">{e(r.get("effort"))}</small>' if r.get("effort") else ""),
            _status_badge(r.get("status"), r.get("score_passed"), r.get("score_total")),
            summary_html,
            f'<div class="btn-row">{"".join(acts)}</div>',
        ))

    pager_bits = []
    if before_id is not None:
        pager_bits.append(f'<a class="btn btn-sm btn-sec" href="{e(_flt_href(tpl_filter, acct_filter))}">返回最新</a>')
    if has_more and rows:
        pager_bits.append(f'<a class="btn btn-sm btn-sec" href="{e(_flt_href(tpl_filter, acct_filter, before=rows[-1]["id"]))}">下一页（更早记录）</a>')
    pager_html = f'<div class="btn-row" style="margin-top:10px">{"".join(pager_bits)}</div>' if pager_bits else ""

    if trows:
        cmp_toolbar = (
            '<form id="cmp-select-form" method="get" action="/probes/compare" class="btn-row" style="margin-bottom:10px">'
            f'<button class="btn-sm">{icon("compare")}并排对比勾选记录</button>'
            '<span class="hint">勾选任意 2–6 条记录（可跨账号或同账号跨时间），一键进入并排对比视图；完整提示词与回复请点击「查看详情」。</span></form>'
        )
        hist_body = filter_bar + cmp_toolbar + table(("选", "时间", "账号 / 额度池", "模板", "模型", "状态", "结果与指纹分析", "操作"), trows) + pager_html
    else:
        hist_body = filter_bar + empty("暂无符合条件的测智或指纹记录。", "flask") + pager_html

    content = flash + quick_section + launcher_html + card(f"历史记录（本页 {len(rows)} 条）", hist_body, ico="list")
    clean_watch = bool(
        running_jobs and job_watch and not open_new and not tpl_filter and not acct_filter and before_id is None
    )
    head_actions = (
        (f'<a class="btn btn-sm" href="{e(_flt_href(tpl_filter, acct_filter, new=True))}#new-probe">＋ 新建测试</a>' if operate and ready_accts else "")
        + '<a class="btn btn-sm btn-sec" href="/probes/compare?template=pelican">鹈鹕快速对比</a>'
        + '<a class="btn btn-sm btn-sec" href="/probes/compare?template=dubias_all">指纹快速对比</a>'
    )
    return page(
        "测智与模型指纹",
        content,
        auth_badge=auth_badge,
        wide=True,
        active="probes",
        subtitle="集成 Ikaleio/dubias 模型指纹与多维客观测智题；所有定时测试默认关闭，按需在单账号中启用。",
        actions=head_actions,
        refresh=4 if clean_watch else 0,
        refresh_url=("/probes?" + urlencode({"job": job_watch})) if clean_watch else "",
    )


def probe_detail_page(db, probe_id, csrf, *, auth_badge="", principal=None):
    """Dedicated /probe?id=<id> detail view holding full prompt/reply outside list pages."""
    ref_ts = now()
    operate = principal is None or principal.can("operate")
    q_errors = []
    rows = _safe_rows(
        db,
        """SELECT id, account, provider, pool, template, model, effort, trigger, at, elapsed_ms,
                  status, score_passed, score_total, summary, prompt, reply, has_html, analysis,
                  (fingerprint IS NOT NULL) AS has_fp
           FROM probe_results WHERE id=%s""",
        (int(probe_id),),
        errors=q_errors,
    )
    if q_errors:
        return page("测试详情", alert("读取测试记录时发生数据库异常。", "err"), auth_badge=auth_badge, active="probes")
    if not rows:
        return None
    r = rows[0]
    accts = _account_display_map(db)
    disp = (accts.get(r["account"]) or {}).get("display") or r["account"]
    tpl = r.get("template") or ""
    an = r.get("analysis") if isinstance(r.get("analysis"), dict) else {}
    info = probes.PROBE_TEMPLATE_MAP.get(tpl) or {}
    cmp_tpl = "dubias_all" if tpl in ("dubias", "dubias3") else tpl

    meta_html = (
        '<dl class="kv">'
        f'<dt>账号</dt><dd>{link(r["account"], disp)} {prov_badge(r.get("provider"))}</dd>'
        f'<dt>额度池</dt><dd>{e(r.get("pool") or "—")}</dd>'
        f'<dt>模板</dt><dd>{e(probes.template_label(tpl))}</dd>'
        f'<dt>模型 / 推理</dt><dd><code>{e(r.get("model") or "—")}</code>'
        + (f' · <code>{e(r.get("effort"))}</code>' if r.get("effort") else "") + '</dd>'
        f'<dt>触发方式</dt><dd>{"定时测智" if r.get("trigger") == "scheduled" else "手动运行"}</dd>'
        f'<dt>时间 / 耗时</dt><dd>{e(fmt_full(r.get("at")))}（{e(fmt_ago(r.get("at"), ref_ts))}）· {e(r.get("elapsed_ms") or 0)} ms</dd>'
        f'<dt>状态</dt><dd>{_status_badge(r.get("status"), r.get("score_passed"), r.get("score_total"))}'
        + (' <span class="badge badge-teal">已存指纹向量</span>' if r.get("has_fp") else "") + '</dd>'
        f'<dt>结论</dt><dd>{e(redact_secrets(r.get("summary") or "—"))}</dd>'
        '</dl>'
    )
    parts = [card(f"测试记录 #{r['id']}", meta_html, ico="flask")]
    if an.get("warning"):
        parts.append(alert(f'部分轮次提示：{e(redact_secrets(an["warning"]))}', "warn"))
    if info.get("reference"):
        parts.append(alert(f'<strong>标准参考答案</strong>：{e(info["reference"])}', "ok", "check"))

    if tpl in ("dubias", "dubias3"):
        fb = []
        drift = _drift_warning_html(an, tpl)
        if drift:
            fb.append(f'<div class="btn-row" style="margin-bottom:8px">{drift}</div>')
        fb.append(_dubias_top_html(an))
        ps = an.get("profile_summary") if isinstance(an.get("profile_summary"), dict) else {}
        svg = _dubias_digits_svg(ps)
        if svg:
            fb.append(
                f'<div style="margin-top:10px"><div class="small muted">末位数字 0–9 分布（解析 {e(ps.get("count", 0))} 个整数，去重 {e(ps.get("unique", 0))} 个，均值 {e(ps.get("mean", "—"))}）</div>{svg}</div>'
            )
        same_cmp = (an.get("comparisons") or {}).get("same_account")
        cross_cmp = (an.get("comparisons") or {}).get("cross_account") or []
        if cross_cmp:
            crows = [
                (
                    f'#{c["id"]} {link(c["account"], c.get("display") or c["account"])}',
                    e(fmt(c.get("at"))),
                    f'<code>{c["similarity"]:.2f}</code>' if isinstance(c.get("similarity"), (int, float)) else "—",
                    e(c.get("prediction") or "—"),
                )
                for c in cross_cmp[:6]
            ]
            fb.append('<h3>跨账号同模型对比（辅助参考）</h3>' + table(("账号 / 记录", "时间", "相关系数", "候选"), crows))
        if an.get("note"):
            fb.append(f'<p class="muted small">{e(an["note"])}</p>')
        parts.append(card("模型指纹分析", "".join(fb), ico="grid"))
    else:
        checks_html = _graded_checks_html(an)
        if checks_html:
            parts.append(card("自动判分明细", checks_html, ico="check"))
        if r.get("has_html"):
            prev = (
                f'<iframe class="preview-frame" sandbox="" src="/probe-preview?id={r["id"]}&amp;mode=static" loading="lazy" title="无脚本预览 #{r["id"]}"></iframe>'
                f'<p class="hint" style="margin-top:6px">详情页默认以无脚本预览展示；如需运行本地动画脚本，可点击'
                f'<a href="/probe-preview?id={r["id"]}&amp;mode=full" target="_blank" rel="noopener noreferrer">新标签隔离沙箱预览</a>'
                f'或进入<a href="/probes/compare?{e(urlencode({"anchor": r["id"], "template": cmp_tpl}))}">并排对比</a>。</p>'
            )
            parts.append(card("HTML / SVG 预览", prev, ico="compare"))

    prompt_txt = str(r.get("prompt") or "")
    reply_txt = str(r.get("reply") or "")
    if prompt_txt:
        trunc_note = '<p class="hint">注：提示词超过 256 KiB 存储上限，已截断保存。</p>' if an.get("prompt_truncated") else ""
        if len(prompt_txt) > 1200:
            parts.append(
                '<details class="layer"><summary>完整提示词'
                f'<small>{len(prompt_txt)} 字符</small></summary>'
                f'<div class="layer-body">{trunc_note}<pre class="reply-box" style="max-height:520px">{e(prompt_txt)}</pre></div></details>'
            )
        else:
            parts.append(card("提示词", f'{trunc_note}<pre class="reply-box">{e(prompt_txt)}</pre>'))
    reply_trunc = '<p class="hint">注：回复超过 256 KiB 存储上限，已截断保存。</p>' if an.get("reply_truncated") else ""
    parts.append(card("模型回复", f'{reply_trunc}<pre class="reply-box" style="max-height:640px">{e(reply_txt or "（空回复）")}</pre>'))

    actions = [
        f'<a class="btn btn-sm" href="/probes/compare?{e(urlencode({"anchor": r["id"], "template": cmp_tpl}))}">{icon("compare")}以此为基准对比</a>',
        '<a class="btn btn-sm btn-sec" href="/probes">返回测智中心</a>',
    ]
    if operate:
        actions.append(_delete_probe_modal(r, csrf, "/probes"))
    return page(
        f"测试详情 · #{r['id']}",
        "".join(parts),
        auth_badge=auth_badge,
        wide=True,
        active="probes",
        crumbs=(("测智与指纹", "/probes"), (f"#{r['id']}", None)),
        actions="".join(actions),
    )


def _similarity_matrix_html(rows, accts):
    """Pairwise centered Pearson correlation matrix for dubias comparison runs with saved fingerprints."""
    fp_rows = [r for r in rows if isinstance(r.get("fingerprint"), dict) and r["fingerprint"].get("count")]
    if len(fp_rows) < 2:
        return ""
    headers = ["运行记录"] + [f'#{r["id"]}' for r in fp_rows]
    matrix_rows = []
    for r_a in fp_rows:
        disp_a = (accts.get(r_a["account"]) or {}).get("display") or r_a["account"]
        label_a = f'<strong>#{r_a["id"]}</strong> {e(disp_a)}<br><small class="muted"><code>{e(r_a.get("model") or "—")}</code> · {e(fmt(r_a.get("at")))}</small>'
        cells = [label_a]
        for r_b in fp_rows:
            if r_a["id"] == r_b["id"]:
                cells.append('<span class="muted">1.00</span>')
                continue
            sim = dubias.fingerprint_similarity(r_a["fingerprint"], r_b["fingerprint"])
            if sim is None:
                cells.append('<span class="muted">—</span>')
            else:
                cls = "badge-amber" if sim < 0.15 else ("badge-info" if sim >= 0.30 else "badge-muted")
                cells.append(f'<span class="badge {cls}" title="去均值 Pearson 相关系数（辅助参考）">{sim:.2f}</span>')
        matrix_rows.append(tuple(cells))
    return card(
        "指纹分布成对相关性矩阵",
        '<p class="card-sub">使用去均值 Hellinger + 有序块 Pearson 相关系数；单轮采样波动较大，数值仅供辅助参考，不作为独立判定依据。</p>'
        + table(headers, matrix_rows),
        ico="grid",
    )


def probes_compare_page(db, csrf, params, raw_params, *, auth_badge="", principal=None):
    """Side-by-side quick comparison page for Pelican SVG, Candy, Custom, Dubias, and scored probes."""
    ref_ts = now()
    q_errors = []
    accts = _account_display_map(db)
    explicit_ids = []
    for raw_id in (raw_params.get("id") or []):
        for tok in str(raw_id).split(","):
            tok = tok.strip()
            if tok.isdigit():
                explicit_ids.append(int(tok))
    explicit_ids = list(dict.fromkeys(explicit_ids))[:6]

    raw_anchor = (params.get("anchor") or "").strip()
    anchor_id = int(raw_anchor) if raw_anchor.isdigit() else None
    raw_active = (params.get("active_id") or "").strip()
    active_id = int(raw_active) if raw_active.isdigit() else None
    tpl = (params.get("template") or "").strip()
    acct_filter = (params.get("account") or "").strip()
    scope = (params.get("scope") or "latest_per_account").strip()
    preview_mode = "static" if (params.get("preview") or "full").strip().lower() == "static" else "full"
    try:
        limit = max(2, min(6, int(params.get("limit") or 4)))
    except ValueError:
        limit = 4

    ordered_ids = []
    if explicit_ids:
        ordered_ids = list(explicit_ids)
    else:
        anchor_account = None
        if anchor_id is not None and (not tpl or (scope == "latest_per_account" and not acct_filter)):
            a_rows = _safe_rows(db, "SELECT id, template, account FROM probe_results WHERE id=%s", (anchor_id,), errors=q_errors)
            if a_rows:
                anchor_account = a_rows[0].get("account") or None
                if not tpl:
                    atpl = a_rows[0].get("template") or ""
                    tpl = "dubias_all" if atpl in ("dubias", "dubias3") else atpl
        if not tpl:
            tpl = "pelican"
        if anchor_id is not None:
            ordered_ids.append(anchor_id)
        conds, args = [], []
        if tpl == "dubias_all":
            conds.append("template IN ('dubias','dubias3')")
        elif tpl in probes.PROBE_TEMPLATE_MAP or tpl in probes.LEGACY_TEMPLATE_LABELS:
            conds.append("template=%s")
            args.append(tpl)
        if acct_filter:
            conds.append("account=%s")
            args.append(acct_filter)
        elif scope == "latest_per_account" and anchor_account:
            conds.append("account<>%s")
            args.append(anchor_account)
        if anchor_id is not None:
            conds.append("id<>%s")
            args.append(anchor_id)
        where_sql = ("WHERE " + " AND ".join(conds)) if conds else ""
        need = max(0, limit - len(ordered_ids))
        if need:
            if scope == "latest_per_account" and not acct_filter:
                id_rows = _safe_rows(
                    db,
                    f"""SELECT id FROM (
                            SELECT DISTINCT ON (account) id, at
                            FROM probe_results {where_sql}
                            ORDER BY account, id DESC
                        ) sub ORDER BY at DESC, id DESC LIMIT %s""",
                    (*args, need),
                    errors=q_errors,
                )
            else:
                id_rows = _safe_rows(
                    db,
                    f"SELECT id FROM probe_results {where_sql} ORDER BY id DESC LIMIT %s",
                    (*args, need),
                    errors=q_errors,
                )
            for ir in id_rows:
                cid = ir.get("id")
                if cid is not None and cid not in ordered_ids:
                    ordered_ids.append(cid)

    rows = []
    if ordered_ids:
        fetched = _safe_rows(
            db,
            """SELECT id, account, provider, pool, template, model, effort, trigger, at, elapsed_ms,
                      status, score_passed, score_total, summary, prompt, reply, has_html, analysis, fingerprint
               FROM probe_results WHERE id = ANY(%s) ORDER BY id DESC""",
            (ordered_ids,),
            errors=q_errors,
        )
        by_id = {r["id"]: r for r in fetched}
        rows = [by_id[i] for i in ordered_ids if i in by_id]
        if rows and not tpl:
            tpls = {r["template"] for r in rows}
            if tpls <= {"dubias", "dubias3"}:
                tpl = "dubias_all"
            elif len(tpls) == 1:
                tpl = next(iter(tpls))

    # Top switcher form
    tpl_choices = [
        ("pelican", "鹈鹕动画（SVG 沙箱预览）"),
        ("candy", "糖果推理（数学 · 置顶参考答案）"),
        ("dubias_all", "模型指纹（dubias · 单轮+三轮）"),
        ("custom", "自定义提示词"),
    ] + [(t["id"], t["label"]) for t in probes.PROBE_TEMPLATES if t["category"] == "scored"]
    if tpl in probes.LEGACY_TEMPLATE_LABELS:
        tpl_choices.append((tpl, probes.template_label(tpl)))
    tpl_opts = "".join(f'<option value="{e(k)}"{" selected" if k == tpl else ""}>{e(lbl)}</option>' for k, lbl in tpl_choices)
    acct_opts = '<option value="">全部账号（跨账号对比）</option>' + "".join(
        f'<option value="{e(r["name"])}"{" selected" if r["name"] == acct_filter else ""}>{e(r["display"])}</option>'
        for r in accts.values()
    )
    scope_opts = (
        f'<option value="latest_per_account"{" selected" if scope == "latest_per_account" else ""}>每个账号取最新 1 条</option>'
        f'<option value="recent"{" selected" if scope != "latest_per_account" else ""}>按时间倒序取最近多条</option>'
    )
    limit_opts = "".join(f'<option value="{n}"{" selected" if n == limit else ""}>最多 {n} 栏</option>' for n in (2, 4, 6))
    has_any_html = any(r.get("has_html") for r in rows) or tpl == "pelican"

    def _mode_href(target_mode, *, only_id=None):
        q_items = []
        for eid in explicit_ids:
            q_items.append(("id", str(eid)))
        if not explicit_ids:
            if anchor_id is not None:
                q_items.append(("anchor", str(anchor_id)))
            q_items.append(("template", tpl))
            if acct_filter:
                q_items.append(("account", acct_filter))
            q_items.append(("scope", scope))
            q_items.append(("limit", str(limit)))
        q_items.append(("preview", target_mode))
        if only_id is not None:
            q_items.append(("active_id", str(only_id)))
        return "/probes/compare?" + urlencode(q_items)

    preview_switch_html = ""
    if has_any_html:
        full_cls = "active" if (preview_mode == "full" and active_id is None) else ""
        static_cls = "active" if preview_mode == "static" else ""
        preview_switch_html = (
            '<div class="filter-row" style="margin-top:8px">'
            '<span class="small muted">HTML 预览模式'
            + tip("在隔离沙箱内运行本地动画脚本，限制网络请求及控制台访问。动画异常时可切换至无脚本预览。")
            + '</span>'
            + '<div class="seg">'
            f'<a class="{full_cls}" href="{e(_mode_href("full"))}">完整动画（隔离沙箱）</a>'
            f'<a class="{static_cls}" href="{e(_mode_href("static"))}">暂停全部（无脚本预览）</a>'
            '</div></div>'
        )
    bar = card(
        "",
        '<form method="get" action="/probes/compare" class="filter-row">'
        + (field("preview", preview_mode) if has_any_html else "")
        + (field("anchor", str(anchor_id)) if anchor_id is not None else "")
        + f'<label style="flex-direction:row;align-items:center;gap:6px">对比模板<select name="template">{tpl_opts}</select></label>'
        f'<label style="flex-direction:row;align-items:center;gap:6px">账号范围<select name="account">{acct_opts}</select></label>'
        f'<label style="flex-direction:row;align-items:center;gap:6px">选取方式<select name="scope">{scope_opts}</select></label>'
        f'<label style="flex-direction:row;align-items:center;gap:6px">栏数<select name="limit">{limit_opts}</select></label>'
        '<button class="btn-sm">切换对比</button>'
        '</form>'
        + preview_switch_html,
    )

    ref_banner = ""
    info = probes.PROBE_TEMPLATE_MAP.get(tpl) if tpl in probes.PROBE_TEMPLATE_MAP else None
    if info and info.get("reference"):
        ref_banner = alert(f'<strong>标准参考答案（{e(info["short_label"])}）</strong>：{e(info["reference"])}', "ok", "check")

    sim_matrix = _similarity_matrix_html(rows, accts) if any(r.get("template") in ("dubias", "dubias3") for r in rows) else ""

    shared_prompt = ""
    unique_prompts = {str(r.get("prompt") or "").strip() for r in rows if str(r.get("prompt") or "").strip()}
    if len(unique_prompts) == 1 and tpl not in ("dubias", "dubias3", "dubias_all"):
        p_txt = next(iter(unique_prompts))
        shared_prompt = (
            '<details class="panel" style="margin-bottom:14px"><summary>查看本次对比共用的完整提示词</summary>'
            f'<pre class="reply-box" style="margin-top:8px;max-height:220px">{e(p_txt)}</pre></details>'
        )

    cards_html = []
    for r in rows:
        pid = r["id"]
        rtpl = r.get("template") or ""
        acct_info = accts.get(r["account"]) or {}
        disp = acct_info.get("display") or r["account"]
        an = r.get("analysis") if isinstance(r.get("analysis"), dict) else {}
        head = (
            '<div class="cmp-head">'
            f'<div class="cmp-head-row"><div>{link(r["account"], disp)} {prov_badge(r.get("provider"))}'
            + (' <span class="badge badge-teal">基准</span>' if anchor_id is not None and pid == anchor_id else "")
            + '</div>'
            f'<div>{_status_badge(r.get("status"), r.get("score_passed"), r.get("score_total"))}</div></div>'
            f'<div class="acct-meta"><a href="/probe?id={pid}">#{pid}</a><span><code>{e(r.get("model") or "—")}</code>'
            + (f' · {e(r.get("effort"))}' if r.get("effort") else "")
            + f'</span><span>{e(r.get("pool") or "")}</span>'
            f'<span title="{e(fmt_full(r.get("at")))}">{e(fmt(r.get("at")))}（{e(fmt_ago(r.get("at"), ref_ts))}）</span>'
            f'<span>{e(r.get("elapsed_ms") or 0)} ms</span></div>'
            + '</div>'
        )
        body_bits = []
        if r.get("summary"):
            body_bits.append(f'<div class="small"><strong>结论：</strong>{e(redact_secrets(r["summary"]))}</div>')

        if rtpl in ("dubias", "dubias3"):
            drift = _drift_warning_html(an, rtpl)
            if drift:
                body_bits.append(f'<div class="btn-row">{drift}</div>')
            body_bits.append(_dubias_top_html(an))
            ps = an.get("profile_summary") if isinstance(an.get("profile_summary"), dict) else {}
            svg = _dubias_digits_svg(ps)
            if svg:
                body_bits.append(
                    f'<div><div class="small muted" style="margin-bottom:3px">末位数字 0–9 分布（解析 {e(ps.get("count", 0))} 个整数，去重 {e(ps.get("unique", 0))} 个，均值 {e(ps.get("mean", "—"))}）</div>{svg}</div>'
                )
            top_nums = ps.get("top_numbers") or []
            if top_nums:
                top_txt = " · ".join(f"{num}({cnt}次)" for num, cnt in top_nums[:8])
                body_bits.append(f'<div class="small muted">高频数字：{e(top_txt)}</div>')
            if an.get("note"):
                body_bits.append(f'<div class="small muted">{e(an["note"])}</div>')
        elif r.get("has_html"):
            run_this = (preview_mode != "static") and (active_id is None or active_id == pid)
            if not run_this:
                sb_attr = 'sandbox=""'
                prev_src = f"/probe-preview?id={pid}&amp;mode=static"
                mode_caption = "无脚本预览"
                alt_link = (
                    f'<span class="btn-row">'
                    f'<a href="{e(_mode_href("full", only_id=pid))}">仅运行此栏</a>'
                    f'<a href="/probe-preview?id={pid}&amp;mode=full" target="_blank" rel="noopener noreferrer">新标签预览</a>'
                    f'</span>'
                )
            else:
                sb_attr = 'sandbox="allow-scripts"'
                prev_src = f"/probe-preview?id={pid}&amp;mode=full"
                mode_caption = "在隔离沙箱内运行本地动画脚本，限制网络请求及控制台访问。动画异常时可切换至无脚本预览。"
                alt_link = (
                    f'<span class="btn-row">'
                    f'<a href="{e(_mode_href("full", only_id=pid))}">仅运行此栏</a>'
                    f'<a href="{e(_mode_href("full"))}">重载</a>'
                    f'<a href="/probe-preview?id={pid}&amp;mode=full" target="_blank" rel="noopener noreferrer">新标签预览</a>'
                    f'</span>'
                )
            body_bits.append(
                f'<iframe class="preview-frame" {sb_attr} src="{prev_src}" loading="lazy" '
                f'title="沙箱动画预览 #{pid}"></iframe>'
                f'<div class="cmp-head-row small muted"><span>{e(mode_caption)}</span>{alt_link}</div>'
            )
            if r.get("reply"):
                body_bits.append(
                    f'<details><summary class="small">查看原始 HTML / 回复源码</summary>'
                    f'<pre class="reply-box" style="margin-top:6px">{e(r["reply"][:24000])}</pre></details>'
                )
        else:
            if len(unique_prompts) > 1 and r.get("prompt"):
                body_bits.append(
                    f'<details><summary class="small">查看该条提示词</summary>'
                    f'<pre class="reply-box" style="margin-top:6px;max-height:160px">{e(r["prompt"][:4000])}</pre></details>'
                )
            checks_html = _graded_checks_html(an)
            if checks_html:
                body_bits.append(checks_html)
            body_bits.append(f'<pre class="reply-box">{e(r.get("reply") or "（空回复）")}</pre>')

        cards_html.append(f'<article class="cmp-card">{head}<div class="cmp-body">{"".join(body_bits)}</div></article>')

    grid = (
        f'<div class="cmp-grid">{"".join(cards_html)}</div>'
        if cards_html else
        card("暂无可对比记录", empty("该模板下还没有历史记录，请先在「测智与指纹」运行 1–2 次测试后再对比。", "compare"))
    )
    title_suffix = (
        "模型指纹" if tpl == "dubias_all"
        else (
            info["short_label"] if info
            else (probes.template_short_label(tpl) if tpl in probes.LEGACY_TEMPLATE_LABELS else "多记录对比")
        )
    )
    err_banner = alert("查询对比记录时发生数据库异常，请稍后刷新重试。", "err") if q_errors else ""
    return page(
        f"快速对比 · {title_suffix}",
        err_banner + bar + ref_banner + sim_matrix + shared_prompt + grid,
        auth_badge=auth_badge,
        wide=True,
        active="probes",
        subtitle="支持跨账号同题并排预览，或同一账号不同时间的历史对比。",
        crumbs=(("测智与指纹", "/probes"), ("快速对比", None)),
        actions='<a class="btn btn-sm btn-sec" href="/probes">返回测智中心</a>',
    )
