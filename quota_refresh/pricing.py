"""Read public USD per million text-token rates and model lifecycle notices."""
import json
import re
import urllib.request
from datetime import date, datetime
from decimal import Decimal, InvalidOperation
from html.parser import HTMLParser


OPENAI = "https://developers.openai.com/api/docs/pricing.md"
OPENAI_STATUS = "https://developers.openai.com/api/docs/deprecations.md"
GEMINI = "https://aistudio.google.com/docs/pricing.md"
GEMINI_STATUS = "https://aistudio.google.com/docs/deprecations.md"
CLAUDE = "https://platform.claude.com/docs/en/about-claude/pricing.md"
CLAUDE_STATUS = "https://platform.claude.com/docs/en/about-claude/model-deprecations.md"
PARTNERS = "https://cloud.google.com/model-garden/partner-models/pricing?hl=en"
ANTIGRAVITY_STATUS = "https://antigravity.google/docs/models.md"
OPENROUTER = "https://openrouter.ai/api/v1/models"
DATE = r"[A-Za-z]{3,9}\s+\d{1,2},\s+\d{4}"
ISO_DATE = r"\b(20\d{2}-\d{2}-\d{2})\b"
USD = re.compile(r"\$\s*(\d+(?:\.\d+)?)")
EFFORTS = ("none", "minimal", "low", "medium", "high", "xhigh", "max", "ultra")
SLUG_EFFORTS = ("minimal", "low", "medium", "high", "xhigh")
LABEL_TAG = re.compile(r"\b(retired|removed|shutdown|disabled|decommissioned|retiring|retirement|deprecated|"
                       r"legacy|preview|experimental|beta|alpha|restricted|limited availability|early access|sunset)\b", re.I)
OPENAI_TIERS = frozenset({"standard", "fast", "flex", "ultrafast", "batch", "priority"})
GEMINI_TIERS = frozenset({"standard", "batch", "flex", "priority", "contributor"})
OPENROUTER_BRANDS = frozenset({"openai", "google", "anthropic"})


def key(text):
    return re.sub(r"[^a-z0-9]+", "-", text.casefold()).strip("-")


def _strip_release_date(value):
    return re.sub(r"-(?:20\d{2}-\d{2}-\d{2}|20\d{6})$", "", value)


def model_family(name):
    name = re.sub(r"\s*\((?:thinking|minimal|low|medium|high|xhigh|max|extra|ultra)\)\s*$", "", name, flags=re.I)
    value = _strip_release_date(key(name))
    base, _, suffix = value.rpartition("-")
    if suffix in SLUG_EFFORTS and base:
        value = _strip_release_date(base)
    return value


def get_document(url, *, max_bytes=5_000_000, accept="text/markdown, text/html;q=0.8"):
    request = urllib.request.Request(url, headers={"Accept": accept,
                                     "Accept-Language": "en", "User-Agent": "quota-refresh/1.0"})
    with urllib.request.urlopen(request, timeout=12) as response:
        raw = response.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("Official catalog exceeds size limit")
        return raw.decode("utf-8-sig")


def parse_date(value):
    found = re.search(DATE, value)
    if found:
        for fmt in ("%B %d, %Y", "%b %d, %Y"):
            try:
                return datetime.strptime(found[0], fmt).date()
            except ValueError:
                continue
    iso = re.search(ISO_DATE, value)
    if iso:
        try:
            return datetime.strptime(iso[1], "%Y-%m-%d").date()
        except ValueError:
            pass
    return None


def price(value, today):
    """Select the currently effective short-context text amount in a paid column."""
    prices = list(USD.finditer(value))
    for i, match in enumerate(prices):
        terms = value[match.end():prices[i+1].start() if i+1 < len(prices) else len(value)].lower()
        cutoff = parse_date(terms)
        if cutoff and (("through" in terms or "until" in terms) and today > cutoff
                       or ("starting" in terms or "from " in terms) and today < cutoff):
            continue
        return match[1]
    return None


def lifecycle(text, today):
    tags = {m.lower() for m in LABEL_TAG.findall(text)}
    if re.search(r"will be removed|leaving on|scheduled for retirement|shuts? down on", text, re.I):
        tags -= {"removed", "retirement"}
        cutoff = parse_date(text)
        tags.add("retired" if cutoff and today >= cutoff else "retiring")
    return sorted(tags)


def _strip_md(text):
    text = re.sub(r"\[([^\]]+)\]\([^)]*\)", r"\1", str(text or ""))
    text = text.replace("`", "").replace("**", "").replace("__", "")
    return " ".join(text.split())


def markdown_rows(doc):
    for line in doc.splitlines():
        if line.lstrip().startswith("|"):
            yield [c.strip() for c in line.strip().strip("|").split("|")]


def _is_md_separator(row):
    return bool(row) and all(re.fullmatch(r":?-{2,}:?", c.strip()) for c in row)


def markdoc_rows(table):
    for block in re.split(r"(?m)^\s*---\s*$", table):
        cells = re.split(r"(?m)^[ \t]*\*[ \t]+", block)[1:]
        if cells:
            yield [c.strip() for c in cells]


def _extract_tables(block):
    """Extract tables from Markdoc, HTML <table>, or Markdown pipe blocks."""
    tables = []
    if "{% table %}" in block:
        for t in re.findall(r"{% table %}(.*?){% /table %}", block, re.S):
            rows = list(markdoc_rows(t))
            if rows:
                tables.append(rows)
        if tables:
            return tables
    if "<table" in block.lower():
        parser = PriceTables()
        parser.feed(block)
        if parser.tables:
            return parser.tables
    current = []
    for line in block.splitlines():
        if line.lstrip().startswith("|"):
            row = [c.strip() for c in line.strip().strip("|").split("|")]
            if not _is_md_separator(row):
                current.append(row)
        elif current:
            tables.append(current)
            current = []
    if current:
        tables.append(current)
    return tables


def put(rates, model, tier, inp, out, today):
    inp, out = price(inp, today), price(out, today)
    if inp is not None and out is not None:
        rates.setdefault(key(model), {}).setdefault(tier, {"input": inp, "output": out})


def _find_col(headers, *candidates):
    lowered = [_strip_md(h).casefold() for h in headers]
    for cand in candidates:
        c = cand.casefold()
        for i, h in enumerate(lowered):
            if h == c:
                return i
    for cand in candidates:
        c = cand.casefold()
        for i, h in enumerate(lowered):
            if c in h:
                return i
    return None


def _parse_openai_pricing(doc, today):
    rates, flags = {}, {}
    sections = re.split(r"(?m)^#{2,4}\s+(.+?)\s*$", doc)
    for title, section in zip(sections[1::2], sections[2::2]):
        clean_title = _strip_md(title).casefold()
        tier_name = re.sub(r"\s+pricing(?:\s+data)?$", "", clean_title).strip()
        if tier_name not in OPENAI_TIERS:
            continue
        for rows in _extract_tables(section):
            cols = None
            for row in rows:
                if not row:
                    continue
                first = _strip_md(row[0]).casefold()
                if first == "model":
                    inp_i = _find_col(row, "Short context input", "Base input", "Input")
                    out_i = _find_col(row, "Short context output", "Output")
                    cols = (inp_i, out_i) if inp_i is not None and out_i is not None else None
                    continue
                if cols and len(row) > max(cols):
                    cleaned = _strip_md(row[0])
                    slug = re.match(r"[a-z0-9][a-z0-9.-]*", cleaned, re.I)
                    if slug:
                        put(rates, slug[0], tier_name, row[cols[0]], row[cols[1]], today)
                        if tags := lifecycle(cleaned, today):
                            flags[key(slug[0])] = tags
    return rates, flags


def _parse_openai_status(status, today):
    flags = {}
    if not status:
        return flags
    if "affected model" not in status.casefold():
        raise ValueError("OpenAI lifecycle table missing")
    for rows in _extract_tables(status):
        affected = None
        for row in rows:
            if not row:
                continue
            head0 = _strip_md(row[0])
            if re.match(r"(?i)shutdown date|deprecation date", head0):
                affected = next((i for i, c in enumerate(row) if _strip_md(c).casefold().startswith("affected model")), None)
                continue
            if affected is not None and len(row) > max(affected, 1):
                cutoff = parse_date(head0)
                tags = lifecycle(" ".join(_strip_md(c) for c in row), today)
                if cutoff:
                    tags = ["retired"] if cutoff <= today else sorted(set(tags) | {"retiring"})
                if tags:
                    slugs = re.findall(r"`([a-z0-9._-]+)`", row[affected], re.I)
                    if not slugs:
                        slugs = re.findall(r"\b((?:gpt|o[1-9]|chatgpt|whisper|tts|dall-e|text-embedding|codex|davinci|babbage)[a-z0-9._-]*)\b",
                                           _strip_md(row[affected]), re.I)
                    for slug in slugs:
                        flags[key(slug)] = tags
    return flags


def openai_rates(doc, status, today):
    rates, flags = _parse_openai_pricing(doc or "", today)
    if status is not None:
        flags.update(_parse_openai_status(status, today))
    return rates, flags


def _gemini_table_rows(block):
    tables = _extract_tables(block)
    return tables[0] if tables else []


def _put_gemini_table(rates, model_id, tier, rows, today):
    if not rows:
        return
    col = next(
        (
            i for i, h in enumerate(rows[0])
            if "paid tier" in _strip_md(h).casefold()
            and ("1m" in _strip_md(h).casefold() or "million" in _strip_md(h).casefold())
            and ("usd" in _strip_md(h).casefold() or "$" in h or "token" in _strip_md(h).casefold())
        ),
        None,
    )
    if col is None:
        return
    cells = {}
    for r in rows[1:]:
        if len(r) > col:
            k = _strip_md(r[0]).split(" (", 1)[0].strip().casefold()
            cells.setdefault(k, r[col])
    inp = cells.get("input price") or cells.get("input") or cells.get("input tokens") or ""
    out = cells.get("output price") or cells.get("output") or cells.get("output tokens") or ""
    put(rates, model_id, tier, inp, out, today)


def _gemini_heading_slug(title):
    slug = re.search(r'(?:\bid="|\{#)(gemini-[^"}\s]+)', title, re.I)
    if slug:
        return slug[1].lower()
    cleaned = _strip_md(re.sub(r"\{[^}]*\}", "", title)).strip()
    if cleaned.lower().startswith("gemini "):
        derived = key(cleaned.split("(", 1)[0])
        if derived.startswith("gemini-") and any(ch.isdigit() for ch in derived):
            return derived
    return None


def _parse_gemini_pricing(doc, today):
    rates, flags = {}, {}
    for section in re.split(r"(?m)^## ", doc)[1:]:
        title, _, body = section.partition("\n")
        model_id = _gemini_heading_slug(title)
        if not model_id:
            continue
        tabs = re.findall(r'{% tab title="([^"]+)" %}(.*?){% /tab %}', body, re.S)
        if tabs:
            for tab, content in tabs:
                _put_gemini_table(rates, model_id, tab.casefold(), _gemini_table_rows(content), today)
        elif "<table" in body.lower():
            for match in re.finditer(r"<table\b[^>]*>.*?</table>", body, re.S | re.I):
                before = body[:match.start()]
                prev_end = before.lower().rfind("</table>")
                preamble = before[prev_end + 8:] if prev_end >= 0 else before
                tier = "standard"
                for raw_line in reversed(preamble.splitlines()):
                    cleaned = raw_line.strip().strip("*#_` ")
                    if cleaned.casefold() in GEMINI_TIERS:
                        tier = cleaned.casefold()
                        break
                _put_gemini_table(rates, model_id, tier, _gemini_table_rows(match.group(0)), today)
        else:
            sub_sections = re.split(r"(?m)^###\s+(.+?)\s*$", body)
            matched_tier_sub = False
            for stitle, sbody in zip(sub_sections[1::2], sub_sections[2::2]):
                stier = _strip_md(stitle).casefold()
                if stier in GEMINI_TIERS:
                    matched_tier_sub = True
                    for tbl in _extract_tables(sbody):
                        _put_gemini_table(rates, model_id, stier, tbl, today)
            if not matched_tier_sub:
                for tbl in _extract_tables(body):
                    _put_gemini_table(rates, model_id, "standard", tbl, today)
        if tags := lifecycle(title, today):
            flags[key(model_id)] = tags
    return rates, flags


def _parse_gemini_status(status, today):
    flags = {}
    if not status:
        return flags
    if "shutdown date" not in status.casefold():
        raise ValueError("Gemini lifecycle table missing")
    for section in re.split(r"(?m)^#{2,3} ", status)[1:]:
        heading = section.partition("\n")[0].lower()
        for rows in _extract_tables(section):
            for row in rows:
                if len(row) < 3:
                    continue
                first = row[0].strip()
                cleaned_first = _strip_md(first)
                slug = (
                    re.search(r"`(gemini-[\w.-]+)`", first, re.I)
                    or re.search(r"\b(gemini-[\w.-]+)\b", cleaned_first, re.I)
                )
                if not slug:
                    continue
                shutdown = parse_date(row[2])
                if shutdown and shutdown <= today:
                    flags[key(slug[1])] = ["retired"]
                elif shutdown:
                    flags[key(slug[1])] = ["retiring"] if ("deprecated" not in heading or (shutdown - today).days <= 14) else ["deprecated"]
                elif "deprecated" in heading:
                    flags[key(slug[1])] = ["deprecated"]
                elif "preview" in heading:
                    flags[key(slug[1])] = ["preview"]
    return flags


def gemini_rates(doc, status, today):
    rates, flags = _parse_gemini_pricing(doc or "", today)
    if status is not None:
        flags.update(_parse_gemini_status(status, today))
    return rates, flags


def _parse_claude_pricing(doc, today):
    rates, flags = {}, {}
    for rows in _extract_tables(doc):
        cols = None
        for row in rows:
            if not row:
                continue
            head0 = _strip_md(row[0]).casefold()
            if head0 == "model":
                inp_i = _find_col(row, "Base input tokens", "Input tokens", "Input")
                out_i = _find_col(row, "Output tokens", "Output")
                cols = (inp_i, out_i) if inp_i is not None and out_i is not None else None
                continue
            if cols and len(row) > max(cols):
                raw_name = row[0]
                clean_name = _strip_md(raw_name)
                if clean_name.casefold().startswith(("claude ", "claude-")):
                    name = clean_name.split(" (", 1)[0].strip()
                    put(rates, name, "standard", row[cols[0]], row[cols[1]], today)
                    if tags := lifecycle(raw_name.split("](", 1)[0], today):
                        flags[key(name)] = tags
    return rates, flags


def _parse_claude_status(status, today):
    flags = {}
    if not status:
        return flags
    if "current state" not in status.casefold():
        raise ValueError("Claude lifecycle table missing")
    for rows in _extract_tables(status):
        for row in rows:
            if len(row) >= 2:
                name = _strip_md(row[0]).strip()
                if name.casefold().startswith("claude-"):
                    if tags := lifecycle(" ".join(_strip_md(c) for c in row[1:]), today):
                        flags[key(name)] = tags
    return flags


def claude_rates(doc, status, today):
    rates, flags = _parse_claude_pricing(doc or "", today)
    if status is not None:
        flags.update(_parse_claude_status(status, today))
    return rates, flags


def agy_lifecycle(doc, today):
    section = re.search(r"(?ims)^## (?:Reasoning model|Models|Supported models)\s*\n(.*?)(?:^###? |\Z)", doc)
    if not section:
        raise ValueError("Antigravity availability table missing")
    body = section[1].replace("\\*", "*")
    tables = _extract_tables(body)
    if not tables or not any(row and _strip_md(row[0]).casefold() == "model" for tbl in tables for row in tbl[:1]):
        raise ValueError("Antigravity availability table missing")
    notes = dict(re.findall(r"(?m)^(\*+|†+|‡+)\s+([^\n]+)", body))
    flags = {}
    for rows in tables:
        for row in rows[1:]:
            if not row:
                continue
            name = _strip_md(row[0])
            m = re.search(r"(\*+|†+|‡+)$", name)
            note = ""
            if m:
                if m[1] not in notes:
                    raise ValueError("Unresolved Antigravity availability footnote")
                note = notes[m[1]]
                name = name[:m.start()].strip()
            if tags := lifecycle(name + " " + note, today):
                flags[model_family(name)] = tags
    return {}, flags


class PriceTables(HTMLParser):
    def __init__(self):
        super().__init__()
        self.tables, self.table, self.row, self.cell = [], None, None, None

    def handle_starttag(self, tag, attrs):
        if tag == "table":
            self.table = []
        elif self.table is not None:
            if tag == "tr":
                self.row = []
            elif tag in ("th", "td") and self.row is not None:
                self.cell = []

    def handle_data(self, text):
        if self.cell is not None:
            self.cell.append(text)

    def handle_endtag(self, tag):
        if tag in ("th", "td") and self.cell is not None:
            self.row.append(" ".join(" ".join(self.cell).split()))
            self.cell = None
        elif tag == "tr" and self.row is not None:
            self.table.append(self.row)
            self.row = None
        elif tag == "table" and self.table is not None:
            self.tables.append(self.table)
            self.table = None


def partner_rates(doc, today):
    rates, flags = {}, {}
    for table in _extract_tables(doc):
        if not table or len(table[0]) < 3:
            continue
        h0, h1, h2 = (_strip_md(c).casefold() for c in table[0][:3])
        if (h0, h1) != ("model", "type") or ("1m" not in h2 and "million" not in h2):
            continue
        name, inp = "", ""
        for row in table[1:]:
            if len(row) < 3:
                continue
            if row[0].strip():
                name, inp = _strip_md(row[0]), ""
            kind = _strip_md(row[1]).casefold()
            if kind == "input":
                inp = row[2]
            elif name and kind == "output":
                put(rates, name, "standard", inp, row[2], today)
    return rates, flags


def _fmt_usd_million(per_token):
    if per_token is None or per_token == "":
        return None
    try:
        val = Decimal(str(per_token)) * Decimal("1000000")
    except (InvalidOperation, ValueError, TypeError):
        return None
    if val < 0:
        return None
    text = format(val.normalize(), "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
        if "." in text:
            whole, frac = text.split(".", 1)
            if len(frac) == 1:
                text = f"{whole}.{frac}0"
    return text or "0"


def openrouter_rates(doc, today):
    """Parse OpenRouter's public zero-auth JSON catalog into per-brand USD/1M text rates."""
    payload = json.loads(doc)
    items = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(items, list):
        raise ValueError("Invalid OpenRouter models JSON payload")
    brands = {b: {"rates": {}, "flags": {}, "urls": [OPENROUTER]} for b in OPENROUTER_BRANDS}
    for item in items:
        if not isinstance(item, dict):
            continue
        raw_id = str(item.get("id") or "")
        brand, sep, rest = raw_id.partition("/")
        if not sep or brand not in OPENROUTER_BRANDS or not rest:
            continue
        tier = "standard"
        if ":" in rest:
            base, _, variant = rest.partition(":")
            if variant != "batch":
                continue
            rest, tier = base, "batch"
        pr = item.get("pricing") or {}
        if not isinstance(pr, dict):
            continue
        inp = _fmt_usd_million(pr.get("prompt"))
        out = _fmt_usd_million(pr.get("completion"))
        if inp is None or out is None:
            continue
        if Decimal(inp) == 0 and Decimal(out) == 0:
            continue
        slug_key = key(rest)
        if not slug_key:
            continue
        brands[brand]["rates"].setdefault(slug_key, {}).setdefault(tier, {"input": inp, "output": out})
        exp_raw = item.get("expiration_date")
        if isinstance(exp_raw, str) and exp_raw.strip() and tier == "standard":
            cutoff = parse_date(exp_raw)
            if cutoff:
                brands[brand]["flags"][slug_key] = ["retired"] if cutoff <= today else ["retiring"]
    return brands


SOURCES = {
    "openai": (openai_rates, (OPENAI, OPENAI_STATUS)),
    "google": (gemini_rates, (GEMINI, GEMINI_STATUS)),
    "anthropic": (claude_rates, (CLAUDE, CLAUDE_STATUS)),
    "google_partner": (partner_rates, (PARTNERS,)),
    "antigravity": (agy_lifecycle, (ANTIGRAVITY_STATUS,)),
}

_SPLIT_PARSERS = {
    "openai": (_parse_openai_pricing, _parse_openai_status),
    "google": (_parse_gemini_pricing, _parse_gemini_status),
    "anthropic": (_parse_claude_pricing, _parse_claude_status),
}


def fetch_openrouter(today=None):
    day = today or date.today()
    raw = get_document(OPENROUTER, max_bytes=8_000_000, accept="application/json")
    brands = openrouter_rates(raw, day)
    if not any(b["rates"] for b in brands.values()):
        raise ValueError("No comparable USD text-token rates in OpenRouter JSON")
    return {"brands": brands, "urls": [OPENROUTER]}


def fetch_source(source, today=None):
    day = today or date.today()
    if source == "openrouter":
        return fetch_openrouter(day)
    parse, urls = SOURCES[source]
    if source in _SPLIT_PARSERS and len(urls) == 2:
        parse_rates, parse_status = _SPLIT_PARSERS[source]
        rates, flags = parse_rates(get_document(urls[0]), day)
        if not rates:
            raise ValueError("No comparable USD text-token rates in official source")
        status_error = None
        try:
            flags.update(parse_status(get_document(urls[1]), day))
        except Exception as err:
            status_error = type(err).__name__
        out = {"rates": rates, "flags": flags, "urls": list(urls)}
        if status_error:
            out["status_error"] = status_error
        return out
    rates, flags = parse(*(get_document(url) for url in urls), day)
    if source != "antigravity" and not rates:
        raise ValueError("No comparable USD text-token rates in official source")
    return {"rates": rates, "flags": flags, "urls": list(urls)}
