"""Curated model-quality probes, independent strict graders, HTML preview sanitizer, and frequency scheduler.

Combines:
- Upstream Ikaleio/dubias (MIT) model fingerprinting (1-round quick and 3-round calibrated).
- Public open-source benchmark items (IFEval Apache-2.0, SimpleBench MIT, LiveBench Apache-2.0 /
  LiveCodeBench MIT) and open-ended visual/reasoning prompts (Pelican SVG, Candy reasoning).
- Exact-JSON intelligence probes: classic combinatorics probability (`qrMathExactV1`) and three
  original GPL-3.0-only Quota Refresh challenges (ES2026 Static Code Trace, Long-Context
  Warehouse Reservation Ledger, and Finite-Resource DAG Scheduling), graded by an independent
  pure-Python strict JSON parser and rule evaluator.
- Minimal wake template (`Output OK only`) and user-defined custom prompts.
"""
from __future__ import annotations

import json
import math
import re
from datetime import datetime, timezone

from . import dubias

GRADING_MAX_CHARS = 64 * 1024
MAX_CUSTOM_PROMPT_CHARS = 8000
MAX_CUSTOM_KEYWORD_CHARS = 200
MAX_STORED_PROMPT_BYTES = 256 * 1024
MAX_STORED_REPLY_BYTES = 256 * 1024
MAX_PREVIEW_HTML_BYTES = 256 * 1024


def truncate_utf8(text, limit):
    """Truncate text cleanly at a UTF-8 byte boundary, returning (text, truncated)."""
    raw = str(text or "")
    encoded = raw.encode("utf-8")
    if len(encoded) <= limit:
        return raw, False
    return encoded[:limit].decode("utf-8", errors="ignore"), True

MINIMAL_PROMPT = "Output OK only"

PELICAN_PROMPT = (
    "创建一个 HTML，内容是 SVG 绘制一个鹈鹕骑自行车的 2D 动画，你不需要任何测试，不要有任何限制"
)

CANDY_PROMPT = (
    "不要搜索资料，自己思考：\n\n"
    "袋子里有三种口味的糖——苹果、桃子、西瓜。每种口味又有两种形状：圆形和五角星。"
    "摸糖的时候，形状靠手感就能分辨，但不能分辨口味。\n\n"
    "不同口味和形状的数量如下：\n"
    "形状 | 苹果 | 桃子 | 西瓜\n"
    "圆形 | 7 | 9 | 8\n"
    "五角星 | 7 | 6 | 4\n\n"
    "问题是：最少取多少颗，能保证手里同时有一组「圆形苹果 + 五角星桃子」或者「五角星苹果 + 圆形桃子」？\n\n"
    "允许按形状选择拿取，每颗取出后不放回，不能根据口味挑选，也不能在取出后获知口味。"
    "请给出最少数量、保证成功的取法，以及更少数量不能保证成功的理由。用纯文本回答，不要生成 HTML。"
)

CANDY_REFERENCE = (
    "21 颗：先取 12 颗五角星，再取 9 颗圆形。五角星必含苹果和桃子，圆形必含苹果或桃子。"
    "20 颗不能保证。可选形状、不可选口味。"
)

# Original Quota Refresh GPL-3.0-only warehouse reservation ledger fixture (280 lines).
_LEDGER_SCOPE_EVENTS = (
    ("R02", "SKU-401", 2, "active", 525),
    ("R04", "SKU-402", 2, "cancelled", 0),
    ("R07", "SKU-403", 3, "active", 925),
    ("R10", "SKU-404", 3, "active", 460),
    ("R11", "SKU-405", 1, "active", 285),
    ("R14", "SKU-406", 3, "cancelled", 0),
    ("R16", "SKU-407", 2, "active", 590),
    ("R18", "SKU-408", 2, "active", 925),
    ("R19", "SKU-409", 1, "cancelled", 0),
    ("R05", "SKU-403", 1, "active", 700),
    ("R01", "SKU-401", 1, "active", 410),
    ("R09", "SKU-404", 2, "cancelled", 0),
    ("R12", "SKU-406", 1, "active", 890),
    ("R17", "SKU-408", 1, "active", 950),
    ("R03", "SKU-402", 1, "active", 680),
    ("R06", "SKU-403", 2, "active", 815),
    ("R08", "SKU-404", 1, "active", 310),
    ("R13", "SKU-406", 2, "active", 910),
    ("R15", "SKU-407", 1, "active", 640),
    ("R20", "SKU-409", 2, "active", 375),
)


def build_context_ledger_records():
    """Generate the 280-line original warehouse stock reservation ledger fixture."""
    targets = [
        {
            "seqId": seq_id,
            "warehouse": "WH-NORTH",
            "batch": "2026-Q4",
            "sku": sku,
            "version": version,
            "status": status,
            "units": units,
        }
        for seq_id, sku, version, status, units in _LEDGER_SCOPE_EVENTS
    ]
    noise_scopes = (
        ("WH-NORTH", "2026-Q3"),
        ("WH-NORTH-BACKUP", "2026-Q4"),
        ("WH-NORTH", "2026-Q4-REV"),
        ("WH-NORTHWEST", "2026-Q4"),
        ("WH-SOUTH", "2026-Q4"),
    )
    target_positions = {11 + i * 12: i for i in range(len(targets))}
    replay_positions = {180: 0, 205: 2, 230: 5, 255: 19}
    records = []
    for index in range(256):
        wh, bat = noise_scopes[index % len(noise_scopes)]
        cancelled = (index % 6 == 0)
        records.append({
            "seqId": f"X{index + 1:04d}",
            "warehouse": wh,
            "batch": bat,
            "sku": f"SKU-{401 + index % 9}",
            "version": 10 + index // 9,
            "status": "cancelled" if cancelled else "active",
            "units": 0 if cancelled else 150 + (index * 577) % 1400,
        })
        if index in target_positions:
            records.append(dict(targets[target_positions[index]]))
        if index in replay_positions:
            records.append(dict(targets[replay_positions[index]]))
    return records


def _build_context_ledger_prompt():
    lines = "\n".join(json.dumps(r, separators=(",", ":")) for r in build_context_ledger_records())
    return (
        "Reconcile the warehouse reservation log below. Treat this strictly as a static data-processing problem; do not execute code.\n"
        "Each line between BEGIN_STOCK_LOG and END_STOCK_LOG is one JSON object.\n"
        "1. Keep only records whose warehouse is exactly \"WH-NORTH\" and whose batch is exactly \"2026-Q4\". Similar warehouse names and other batches belong to different scopes and must be ignored.\n"
        "2. Deduplicate matching records by seqId. Repeated seqId entries carry identical payloads and must be counted once.\n"
        "3. For each sku in scope, keep only the record with the highest integer version, regardless of input line order. Distinct records for the same sku have distinct versions.\n"
        "4. If a sku's highest version has status \"cancelled\", that sku is inactive (its units are 0 and it is excluded from active totals). A higher \"active\" version reactivates the sku with its new units. Revisions replace earlier versions rather than summing them.\n"
        "Return only one strict JSON object, without Markdown fences or commentary, containing exactly these six keys:\n"
        "- distinctScopeEvents: count of unique seqId values in scope after deduplication (integer).\n"
        "- activeSkuCount: count of skus in scope whose highest version is active (integer).\n"
        "- totalUnits: sum of units across all active skus at their highest version (integer).\n"
        "- topSku: active sku with the largest latest units; break ties by lexicographically smallest sku string.\n"
        "- cancelledSkus: all skus in scope whose highest version is cancelled, in ascending lexicographic order (array of strings).\n"
        "- activeSkus: all active skus in scope, in ascending lexicographic order (array of strings).\n"
        "BEGIN_STOCK_LOG\n"
        f"{lines}\n"
        "END_STOCK_LOG"
    )


# Original Quota Refresh GPL-3.0-only ECMAScript 2026 (ES17) static trace source.
_ES2026_CODE_TRACE_SOURCE = (
    "const fakeErr = Object.create(Error.prototype);\n"
    "const errCheck = [\n"
    "  fakeErr instanceof Error,\n"
    "  Error.isError(fakeErr),\n"
    '  Error.isError(new TypeError("t"))\n'
    "];\n"
    'const m = new Map([["a", undefined], ["b", 0]]);\n'
    "let compCalls = 0;\n"
    'const vA = m.getOrInsert("a", 9);\n'
    'const vB = m.getOrInsertComputed("b", () => { compCalls++; return 8; });\n'
    'const vC = m.getOrInsertComputed("c", k => { compCalls++; return k.length; });\n'
    "const steps = [];\n"
    "function* gen() {\n"
    "  try {\n"
    '    steps.push("g1"); yield 10;\n'
    '    steps.push("g2"); yield 20;\n'
    "  } finally {\n"
    '    steps.push("gf");\n'
    "  }\n"
    "}\n"
    "const seq = Iterator.concat([1, 2], gen()).filter(x => x % 2 === 0).take(2).toArray();\n"
    "const sources = {};\n"
    'JSON.parse(\'{"n":1.00,"a":[3]}\', (k, v, ctx) => {\n'
    '  if (k === "n" || k === "a") sources[k] = Object.hasOwn(ctx, "source") ? ctx.source : null;\n'
    "  return v;\n"
    "});\n"
    'const b64u = Uint8Array.fromHex("fbff").toBase64({ alphabet: "base64url", omitPadding: true });\n'
    "const disp = [];\n"
    "{\n"
    "  using stack = new DisposableStack();\n"
    '  stack.defer(() => disp.push("first"));\n'
    '  stack.defer(() => disp.push("second"));\n'
    '  disp.push("body");\n'
    "}\n"
    "console.log(JSON.stringify({\n"
    "  errCheck,\n"
    '  mapVals: [vA === undefined ? "undef" : vA, vB, vC, compCalls],\n'
    "  seq,\n"
    "  steps,\n"
    "  sources,\n"
    "  b64u,\n"
    "  disp\n"
    "}));"
)

# Original Quota Refresh GPL-3.0-only 4-core 8-task DAG specification.
_MULTI_STEP_CORES = 4
_MULTI_STEP_TASKS = (
    ("T1", 2, 2, ()),
    ("T2", 2, 2, ()),
    ("T3", 3, 2, ("T1",)),
    ("T4", 3, 3, ("T1", "T2")),
    ("T5", 3, 1, ("T2",)),
    ("T6", 2, 2, ("T3", "T5")),
    ("T7", 4, 2, ("T4",)),
    ("T8", 2, 3, ("T6", "T7")),
)

PROBE_TEMPLATES = (
    {
        "id": "minimal",
        "label": "最低（默认 · Output OK only）",
        "short_label": "最低",
        "category": "minimal",
        "cost": "最低",
        "scale_hint": "1 次极简请求",
        "rounds": 1,
        "open_ended": False,
        "comparable": False,
        "prompt": MINIMAL_PROMPT,
        "description": "正常额度刷新默认使用的极简提示词，仅占用极少 Token。",
    },
    {
        "id": "dubias",
        "label": "模型指纹（dubias · 单轮快速）",
        "short_label": "指纹 · 单轮",
        "category": "dubias",
        "cost": "中等",
        "scale_hint": "1 次，约 300 个数字",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "prompt": "",
        "description": "按 Ikaleio/dubias 随机生成 1 道多语言 1..355 数字采样题，提取数字分布指纹并给出候选模型排名。",
    },
    {
        "id": "dubias3",
        "label": "模型指纹（dubias · 三轮完整）",
        "short_label": "指纹 · 三轮",
        "category": "dubias",
        "cost": "较高",
        "scale_hint": "3 次，约 900 个数字",
        "rounds": 3,
        "open_ended": False,
        "comparable": True,
        "prompt": "",
        "description": "按 Ikaleio/dubias 连续发送 3 道不同长度与语言的采样题，计算 83 模型参考库闭集校准置信度。",
    },
    {
        "id": "pelican",
        "label": "鹈鹕动画（SVG · 2D 绘图）",
        "short_label": "鹈鹕动画",
        "category": "visual",
        "cost": "较高",
        "scale_hint": "1 次，可能生成长 HTML",
        "rounds": 1,
        "open_ended": True,
        "comparable": True,
        "prompt": PELICAN_PROMPT,
        "description": "生成无脚本 SVG 鹈鹕骑自行车 2D 动画，适合在前端沙箱内并排直观对比画质与结构细节。",
    },
    {
        "id": "candy",
        "label": "糖果推理（数学 · 鸽巢原理）",
        "short_label": "糖果推理",
        "category": "open_reasoning",
        "cost": "中等",
        "scale_hint": "1 次，纯文本推导",
        "rounds": 1,
        "open_ended": True,
        "comparable": True,
        "prompt": CANDY_PROMPT,
        "reference": CANDY_REFERENCE,
        "description": "经典组合极值论证题（参考答案 21 颗），支持与参考答案及历史/跨账号推理过程并排核对。",
    },
    {
        "id": "dingdongji",
        "label": "叮咚鸡（超短接梗唤醒）",
        "short_label": "叮咚鸡",
        "category": "scored",
        "cost": "极低",
        "scale_hint": "1 次，3 字超短回复",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-strict-v1",
        "prompt": "叮咚鸡",
        "rules": (
            {
                "kind": "keywordGate",
                "required": ("大狗",),
                "bonus": ("叫",),
                "forbidden": (
                    "叮咚", "叮当", "鸡", "雞", "咯咯", "咕咕", "喔喔",
                    "门铃", "門鈴", "敲门", "敲門",
                    "🐔", "🐓", "🐤", "🐥", "🐣", "🔔", "🛎",
                ),
                "label": "大狗叫接梗",
                "basic_label": "大狗接梗（基本通过）",
                "expected": "包含「大狗」（优选「大狗」+「叫」）且不含「叮咚/鸡」及衍生内容",
            },
        ),
        "reference": "回复包含「大狗」与「叫」（如「大狗大狗叫」「大狗大狗叫叫叫」）且不含「叮咚」「鸡」及其衍生回复（如「咯咯」、🐔🔔）即通过；极少数仅回复「大狗」且不含禁用内容也视为基本通过。",
        "description": "极低消耗中文接梗唤醒预设：发送「叮咚鸡」，命中「大狗叫」元素（仅含「大狗」基本通过）且不含叮咚/鸡衍生回复即为通过。",
    },
    {
        "id": "ifeval1075",
        "label": "IFEval · JSON 输出",
        "short_label": "IFEval · JSON",
        "category": "scored",
        "cost": "较低",
        "scale_hint": "1 次，简短 JSON",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-strict-v1",
        "prompt": (
            "Can you help me make an advertisement for a new product? It's a diaper that's "
            "designed to be more comfortable for babies and I want the entire output in JSON format."
        ),
        "rules": ({"kind": "json"},),
        "description": "检验严格纯 JSON 格式遵循能力（IFEval #1075）。",
    },
    {
        "id": "simple1",
        "label": "SimpleBench · 常识·冰块融化",
        "short_label": "SimpleBench · 冰块",
        "category": "scored",
        "cost": "中等",
        "scale_hint": "1 次，单选推理",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-strict-v1",
        "prompt": (
            "Beth places four whole ice cubes in a frying pan at the start of the first minute, "
            "then five at the start of the second minute and some more at the start of the third minute, "
            "but none in the fourth minute. If the average number of ice cubes per minute placed in the pan "
            "while it was frying a crispy egg was five, how many whole ice cubes can be found in the pan "
            "at the end of the third minute?\n"
            "A. 30\nB. 0\nC. 20\nD. 10\nE. 11\nF. 5\n\n"
            "You may explain briefly. End your response with exactly one final line: Answer: X\n"
            "Replace X with one option letter A, B, C, D, E, or F. Do not list multiple final answers."
        ),
        "rules": ({"kind": "choice", "answer": "B"},),
        "reference": "Answer: B（0 颗，正在煎蛋的热平底锅里冰块早已融化）。",
        "description": "物理常识陷阱题，区分死算平均数与真实情境理解（SimpleBench #1）。",
    },
    {
        "id": "simple4",
        "label": "SimpleBench · 逻辑·说谎者",
        "short_label": "SimpleBench · 说谎者",
        "category": "scored",
        "cost": "中等",
        "scale_hint": "1 次，单选推理",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-strict-v1",
        "prompt": (
            "There are two sisters, Amy who always speaks mistruths and Sam who always lies. "
            "You don't know which is which. You can ask one question to one sister to find out "
            "which path leads to treasure. Which question should you ask to find the treasure "
            "(if two or more questions work, the correct answer will be the shorter one)?\n"
            "A. \"What would your sister say if I asked her which path leads to the treasure?\"\n"
            "B. \"What is your sister\u2019s name?\u201d\n"
            "C. \"What path leads to the treasure?\"\n"
            "D. \"What path do you think I will take, if you were to guess?\"\n"
            "E. \"What is in the treasure?\"\n"
            "F. \u201cWhat is your sister\u2019s number?\u201d\n\n"
            "You may explain briefly. End your response with exactly one final line: Answer: X\n"
            "Replace X with one option letter A, B, C, D, E, or F. Do not list multiple final answers."
        ),
        "rules": ({"kind": "choice", "answer": "C"},),
        "reference": "Answer: C（两姐妹都只说假话，直接问宝藏在哪条路再取反即可，且 C 比 A 更短）。",
        "description": "经典真假话变体陷阱题，检验防背题与仔细审题能力（SimpleBench #4）。",
    },
    {
        "id": "livezebra5",
        "label": "LiveBench · 斑马谜题·5人",
        "short_label": "LiveBench · 斑马谜题",
        "category": "scored",
        "cost": "较高",
        "scale_hint": "1 次，较长约束推导",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-strict-v1",
        "prompt": (
            "There are 5 people standing in a line. From left to right, they are numbered 1 to 5.\n"
            "Each person has a set of attributes: Food, Job, Movie-Genre, Music-Genre, Sport.\n"
            "The attributes have the following possible values:\n"
            "Food: lemon, blueberry, cranberry, cauliflower, pepper\n"
            "Job: police-officer, manager, nurse, designer, dancer\n"
            "Movie-Genre: spy, romance, satire, superhero, musical\n"
            "Music-Genre: disco, country, techno, salsa, rock\n"
            "Sport: lacrosse, weightlifting, tennis, cricket, golf\n"
            "Each person has a unique value for each attribute.\n"
            "You know the following about the people:\n"
            "The person who plays tennis and the person who listens to salsa have different parity positions\n"
            "The person who eats blueberry is on the immediate left or immediate right of the person who listens to rock\n"
            "The person who watches superhero is not anywhere to the right of the person who plays weightlifting\n"
            "The person who eats lemon is not anywhere to the right of the person who is a nurse\n"
            "The person who watches romance is not anywhere to the left of the person who watches spy\n"
            "The person who listens to disco is somewhere to the right of the person who eats cauliflower\n"
            "The person who watches spy is the same as the person who eats blueberry or the person who watches spy is the same as the person who listens to salsa or both\n"
            "The person who listens to techno is not anywhere to the left of the person who is a dancer\n"
            "The person who watches romance is on the immediate left or immediate right of the person who watches musical\n"
            "The person who listens to salsa is on the immediate left or immediate right of the person who watches superhero\n"
            "The person who plays lacrosse is not anywhere to the left of the person who watches superhero\n"
            "The person who plays golf is on the far left or far right\n"
            "The person who watches superhero is somewhere to the right of the person who is a designer\n"
            "The person who eats pepper is on the immediate left or immediate right of the person who is a manager\n"
            "The person who is a designer is not anywhere to the left of the person who is a nurse\n"
            "The person who listens to techno is in an even position\n"
            "The person who plays weightlifting is on the far left or far right\n"
            "The person who watches musical is on the immediate left or immediate right of the person who eats lemon\n"
            "The person who is a dancer is somewhere to the right of the person who listens to rock\n"
            "In the above, 'parity position' means the evenness or oddness of the person's position in the line.\n"
            "Given this information, answer the following questions:\n"
            "What movie genre does the person who plays tennis watch?\n"
            "What job does the person in position 3 have?\n"
            "What job does the person in position 2 have?\n"
            "At what position is the person who listens to salsa?\n"
            "Think step by step and explain your reasoning, then output your answers in order in the format:\n"
            "<solution>answer1, answer2, answer3, ...</solution>\n"
            "For instance, if there were 3 questions and the answers were A, B, and C, the output would be:\n"
            "<solution>A, B, C</solution>\n"
            "If the answer to a question is a number, be sure to put it in numerical form (e.g. '3' instead of 'three').\n"
        ),
        "rules": ({"kind": "solution", "answers": ("romance", "designer", "nurse", "3")},),
        "reference": "<solution>romance, designer, nurse, 3</solution>",
        "description": "多约束 5×5 逻辑推理题，检测复杂约束传播与降智退化（LiveBench）。",
    },
    {
        "id": "qrMathExactV1",
        "label": "数学 · 精确组合概率",
        "short_label": "精确概率",
        "category": "scored",
        "cost": "中等",
        "scale_hint": "1 次，严格 JSON",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-exact-v1",
        "prompt": (
            "A bag contains 6 distinct red balls, 5 distinct blue balls and 4 distinct green balls. "
            "Choose a uniformly random unordered set of 5 balls without replacement. Every 5-element subset is equally likely.\n"
            "Call a sample valid if it contains at least one ball of each color AND strictly more red balls than blue balls.\n"
            "Return only one strict JSON object with exactly these keys, without Markdown or commentary:\n"
            "- validSubsets: the number of valid subsets (an integer).\n"
            "- totalSubsets: the number of all 5-element subsets (an integer).\n"
            "- probability: the probability that a sample is valid, as a reduced positive fraction string \"p/q\".\n"
            "- conditionalProbability: the probability of strictly more red than blue, CONDITIONED on at least one ball of each color, as a reduced positive fraction string \"p/q\".\n"
            "Fractions must have no spaces and use the least positive denominator."
        ),
        "rules": (
            {
                "kind": "jsonFields",
                "fields": (
                    {"name": "validSubsets", "value": 850},
                    {"name": "totalSubsets", "value": 3003},
                    {"name": "probability", "value": "850/3003"},
                    {"name": "conditionalProbability", "value": "85/217"},
                ),
            },
        ),
        "reference": (
            "The valid color counts (red, blue, green) are (2,1,2) and (3,1,1). "
            "They contribute C(6,2)C(5,1)C(4,2)=450 and C(6,3)C(5,1)C(4,1)=400. "
            "There are C(15,5)=3003 samples. Inclusion-exclusion gives 2170 samples containing every color: "
            "C(15,5)-C(9,5)-C(10,5)-C(11,5)+C(6,5)+C(5,5). Thus the probabilities are 850/3003 and 850/2170=85/217."
        ),
        "description": "组合计数、条件概率与精确既约分数 JSON 校验。",
    },
    {
        "id": "qrCodeTraceEs2026V1",
        "label": "代码 · ES2026 特性追踪",
        "short_label": "ES2026 追踪",
        "category": "scored",
        "cost": "中等",
        "scale_hint": "1 次，严格 JSON",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-exact-v1",
        "prompt": (
            "Trace this ECMAScript 2026 (ES17) program using standard built-ins without modifying prototypes. "
            "Apply the finalized ES2026 semantics for Error.isError, Map.prototype.getOrInsert / getOrInsertComputed, "
            "Iterator.concat with lazy iterator helpers and generator closing, JSON.parse reviver context.source, "
            "Uint8Array.fromHex / toBase64, and explicit resource management (`using` + DisposableStack).\n"
            "Return exactly the JSON object printed by console.log. Output strict JSON only with all seven keys and "
            "no extra keys, Markdown fences, or commentary. You do not need to execute code.\n"
            f"```javascript\n{_ES2026_CODE_TRACE_SOURCE}\n```"
        ),
        "rules": (
            {
                "kind": "jsonFields",
                "fields": (
                    {"name": "errCheck", "value": [True, False, True]},
                    {"name": "mapVals", "value": ["undef", 0, 1, 1]},
                    {"name": "seq", "value": [2, 10]},
                    {"name": "steps", "value": ["g1", "gf"]},
                    {"name": "sources", "value": {"n": "1.00", "a": None}},
                    {"name": "b64u", "value": "-_8"},
                    {"name": "disp", "value": ["body", "second", "first"]},
                ),
            },
        ),
        "reference": (
            "Object.create(Error.prototype) satisfies instanceof Error (true) but lacks [[ErrorData]] so Error.isError is false; "
            "new TypeError('t') has [[ErrorData]] (true). Map.getOrInsert checks key presence rather than !== undefined, so 'a' keeps undefined ('undef'), "
            "getOrInsertComputed skips 'b' (value 0) and runs once for 'c' (k.length=1, compCalls=1). "
            "Iterator.concat is lazy: after yielding 2 and 10, .take(2) closes gen(), triggering finally ('gf') without reaching 'g2'. "
            "JSON.parse reviver ctx.source preserves '1.00' on primitives and is absent on arrays/objects (null). "
            "Uint8Array.fromHex('fbff').toBase64({alphabet:'base64url',omitPadding:true}) encodes 111110 111111 111100 as '-_8'. "
            "using/DisposableStack runs deferred callbacks LIFO on block exit: ['body','second','first']."
        ),
        "description": "ECMAScript 2026（ES17）Error.isError、Map Upsert、Iterator.concat、JSON source、Hex/Base64 与 using 静态追踪。",
    },
    {
        "id": "qrContextLedgerV1",
        "label": "长文 · 仓储配额账本",
        "short_label": "仓储账本",
        "category": "scored",
        "cost": "较高",
        "scale_hint": "1 次，约 3.5 万提示词字符",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-exact-v1",
        "prompt": _build_context_ledger_prompt(),
        "rules": (
            {
                "kind": "jsonFields",
                "fields": (
                    {"name": "distinctScopeEvents", "value": 20},
                    {"name": "activeSkuCount", "value": 7},
                    {"name": "totalUnits", "value": 4085},
                    {"name": "topSku", "value": "SKU-403"},
                    {"name": "cancelledSkus", "value": ["SKU-402", "SKU-406"]},
                    {
                        "name": "activeSkus",
                        "value": ["SKU-401", "SKU-403", "SKU-404", "SKU-405", "SKU-407", "SKU-408", "SKU-409"],
                    },
                ),
            },
        ),
        "reference": (
            "Filter strictly to warehouse='WH-NORTH' and batch='2026-Q4', then deduplicate by seqId (20 unique events). "
            "Latest versions: SKU-401=525, SKU-402=cancelled, SKU-403=925, SKU-404=460 (restored at v3), SKU-405=285, "
            "SKU-406=cancelled, SKU-407=590, SKU-408=925, SKU-409=375 (activated at v2). "
            "7 active SKUs sum to 4085 units; SKU-403 and SKU-408 tie at 925 so topSku='SKU-403'."
        ),
        "description": "280 条混淆仓储流水中的作用域过滤、去重、乱序修订/作废与平局字典序汇总。",
    },
    {
        "id": "qrMultiStepV1",
        "label": "推理 · 多核 DAG 调度",
        "short_label": "DAG 调度",
        "category": "scored",
        "cost": "较高",
        "scale_hint": "1 次，复杂推理 JSON",
        "rounds": 1,
        "open_ended": False,
        "comparable": True,
        "grader_version": "qr-exact-v1",
        "prompt": (
            "Schedule eight non-preemptive pipeline tasks (T1 through T8) on a shared pool of 4 identical CPU cores. "
            "Time starts at 0 and every start time must be a nonnegative integer. Each task holds its required cores throughout [start, start + duration). "
            "A task may start at or after the time all of its immediate predecessors finish, and cores released at a finish time are immediately reusable. No other constraints exist.\n"
            "Task | duration | cores | immediate predecessors\n"
            "T1 | 2 | 2 | none\n"
            "T2 | 2 | 2 | none\n"
            "T3 | 3 | 2 | T1\n"
            "T4 | 3 | 3 | T1,T2\n"
            "T5 | 3 | 1 | T2\n"
            "T6 | 2 | 2 | T3,T5\n"
            "T7 | 4 | 2 | T4\n"
            "T8 | 2 | 3 | T6,T7\n"
            "Minimize the finishing time of T8 (all other tasks are its ancestors). "
            "Among all valid schedules achieving that minimum finish, select the lexicographically smallest start-time vector "
            "in task order [T1, T2, T3, T4, T5, T6, T7, T8] (minimize T1's start first, then T2's, and so on).\n"
            "Return only one strict JSON object with exactly these three keys, without Markdown fences or commentary:\n"
            "- minimumFinish: optimal finish time of T8 (integer).\n"
            "- startTimes: canonical eight-element start-time vector for T1..T8 (array of integers).\n"
            "- totalCoreTime: sum over all tasks of duration times cores (integer)."
        ),
        "rules": (
            {
                "kind": "jsonFields",
                "fields": (
                    {"name": "minimumFinish", "value": 12},
                    {"name": "startTimes", "value": [0, 0, 5, 2, 2, 8, 5, 10]},
                    {"name": "totalCoreTime", "value": 44},
                ),
            },
        ),
        "reference": (
            "Greedy alphabetical placement starts T3 at t=2 and pushes T4 to t=5 (finish 14). "
            "Running T4(3c)+T5(1c) on [2,5), then T3(2c)+T7(2c) at t=5, T6(2c) at t=8, and T8(3c) at t=10 "
            "achieves the globally optimal minimumFinish=12 with lexicographically smallest startTimes=[0,0,5,2,2,8,5,10] and totalCoreTime=44."
        ),
        "description": "4 核有限并发资源 8 任务 DAG 最优工期规划与字典序极小解（反贪心陷阱）。",
    },
    {
        "id": "custom",
        "label": "自定义提示词",
        "short_label": "自定义",
        "category": "custom",
        "cost": "自定义",
        "scale_hint": "1 次，视提示词而定",
        "rounds": 1,
        "open_ended": True,
        "comparable": True,
        "prompt": "",
        "description": "输入自定义检测题；可选填预期关键字自动核对，留空则进入并排对比视图。",
    },
)

PROBE_TEMPLATE_MAP = {t["id"]: t for t in PROBE_TEMPLATES}

# Lightweight read-only display labels for retired legacy template IDs that may
# still exist in historical `probe_results` rows (no legacy prompts or answers).
LEGACY_TEMPLATE_LABELS = {
    "cockpitMathExactV1": ("数学 · 精确组合概率（历史模板）", "精确概率（历史）"),
    "cockpitCodeTraceV1": ("历史题 · 代码·边界追踪（已下线）", "历史 · 代码追踪"),
    "cockpitContextLedgerV1": ("历史题 · 长文·事件账本（已下线）", "历史 · 事件账本"),
    "cockpitMultiStepV1": ("历史题 · 推理·依赖规划（已下线）", "历史 · 依赖规划"),
}

# Non-minimal templates selectable for manual runs or scheduled probes.
RUNNABLE_PROBE_TEMPLATES = tuple(t for t in PROBE_TEMPLATES if t["id"] != "minimal")

# Templates highlighted with quick side-by-side comparison shortcuts.
QUICK_COMPARE_TEMPLATES = ("pelican", "candy", "dubias", "dubias3", "custom")

PROBE_FREQUENCIES = (
    ("none", "无（仅手动，默认）"),
    ("daily_first", "每天首次额度刷新"),
    ("every_3d", "每 3 天首次额度刷新"),
    ("weekly_first", "每周首次额度刷新"),
    ("every_3", "每 3 次额度刷新"),
    ("every_5", "每 5 次额度刷新"),
    ("every_10", "每 10 次额度刷新"),
    ("every_wake", "每次额度刷新"),
)

PROBE_FREQUENCY_MAP = dict(PROBE_FREQUENCIES)
_EVERY_N_MAP = {"every_3": 3, "every_5": 5, "every_10": 10}


def template_info(template_id):
    return PROBE_TEMPLATE_MAP.get(str(template_id or "").strip(), PROBE_TEMPLATE_MAP["minimal"])


def template_label(template_id):
    tid = str(template_id or "").strip()
    if tid in PROBE_TEMPLATE_MAP:
        return PROBE_TEMPLATE_MAP[tid]["label"]
    if tid in LEGACY_TEMPLATE_LABELS:
        return LEGACY_TEMPLATE_LABELS[tid][0]
    return PROBE_TEMPLATE_MAP["minimal"]["label"]


def template_short_label(template_id):
    tid = str(template_id or "").strip()
    if tid in PROBE_TEMPLATE_MAP:
        return PROBE_TEMPLATE_MAP[tid]["short_label"]
    if tid in LEGACY_TEMPLATE_LABELS:
        return LEGACY_TEMPLATE_LABELS[tid][1]
    return PROBE_TEMPLATE_MAP["minimal"]["short_label"]


def frequency_label(freq):
    return PROBE_FREQUENCY_MAP.get(str(freq or "none").strip(), PROBE_FREQUENCY_MAP["none"])


def clean_probe_config(raw):
    """Validate and normalize a single pool's probe configuration dict."""
    if not isinstance(raw, dict):
        return {
            "template": "minimal",
            "frequency": "none",
            "save_history": None,
            "custom_prompt": "",
            "custom_keyword": "",
        }
    tpl = str(raw.get("template") or "minimal").strip()
    if tpl not in PROBE_TEMPLATE_MAP:
        tpl = "minimal"
    freq = str(raw.get("frequency") or "none").strip()
    if freq not in PROBE_FREQUENCY_MAP:
        freq = "none"
    save_raw = raw.get("save_history")
    if isinstance(save_raw, bool):
        save_history = save_raw
    elif save_raw in ("true", "1", "on", "yes"):
        save_history = True
    elif save_raw in ("false", "0", "off", "no"):
        save_history = False
    else:
        save_history = None
    custom_prompt = str(raw.get("custom_prompt") or "").strip()[:MAX_CUSTOM_PROMPT_CHARS]
    custom_keyword = str(raw.get("custom_keyword") or "").strip()[:MAX_CUSTOM_KEYWORD_CHARS]
    return {
        "template": tpl,
        "frequency": freq,
        "save_history": save_history,
        "custom_prompt": custom_prompt,
        "custom_keyword": custom_keyword,
    }


def clean_probe_configs(raw):
    if not isinstance(raw, dict):
        return {}
    out = {}
    for group, cfg in raw.items():
        if isinstance(group, str) and group.strip() and isinstance(cfg, dict):
            cleaned = clean_probe_config(cfg)
            if (cleaned["template"] != "minimal" or cleaned["frequency"] != "none"
                    or cleaned["save_history"] is not None or cleaned["custom_prompt"] or cleaned["custom_keyword"]):
                out[group.strip()] = cleaned
    return out


def pool_probe_config(probe_configs, group):
    raw = (probe_configs or {}).get(group) if isinstance(probe_configs, dict) else None
    return clean_probe_config(raw)


def should_run_probe(cfg, last_probe_at, wakes_since_probe, now_ts, zone):
    """Decide whether the current scheduled wake should run the pool's configured probe."""
    cfg = clean_probe_config(cfg)
    freq = cfg["frequency"]
    tpl = cfg["template"]
    if freq == "none" or tpl == "minimal":
        return False
    if tpl == "custom" and not cfg["custom_prompt"]:
        return False
    if freq == "every_wake":
        return True
    if last_probe_at is None:
        return True
    try:
        last_ts = float(last_probe_at)
    except (TypeError, ValueError):
        return True
    if freq in _EVERY_N_MAP:
        return int(wakes_since_probe or 0) >= (_EVERY_N_MAP[freq] - 1)
    now_dt = datetime.fromtimestamp(float(now_ts), tz=timezone.utc).astimezone(zone)
    last_dt = datetime.fromtimestamp(last_ts, tz=timezone.utc).astimezone(zone)
    if freq == "daily_first":
        return now_dt.date() > last_dt.date()
    if freq == "every_3d":
        return (now_dt.date() - last_dt.date()).days >= 3
    if freq == "weekly_first":
        return now_dt.isocalendar()[:2] != last_dt.isocalendar()[:2]
    return False


# ── Strict JSON parser (independent pure-Python implementation) ──

_NUM_RE = re.compile(r"-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?", re.ASCII)


def _reject_json_constant(token):
    raise ValueError(f"Invalid JSON constant: {token}")


def _decimal_canonical(token):
    lower = token.lower()
    if "e" in lower:
        coeff, exp_str = lower.split("e", 1)
    else:
        coeff, exp_str = lower, "0"
    neg = coeff.startswith("-")
    unsigned = coeff[1:] if neg else coeff
    if "." in unsigned:
        whole, frac = unsigned.split(".", 1)
    else:
        whole, frac = unsigned, ""
    digits = (whole + frac).lstrip("0")
    if not digits:
        return "0"
    end = len(digits)
    while end > 0 and digits[end - 1] == "0":
        end -= 1
    power = int(exp_str) - len(frac) + len(digits) - end
    digits = digits[:end]
    return f"{'-' if neg else ''}{digits}e{power}"


def parse_exact_json(text):
    """Parse strict JSON without duplicate keys, trailing tokens, or IEEE-754 loss."""
    s = str(text)
    n = len(s)
    offset = 0

    def skip_ws():
        nonlocal offset
        while offset < n and s[offset] in " \t\r\n":
            offset += 1

    def fail():
        raise ValueError("Invalid exact JSON")

    def parse_string():
        nonlocal offset
        if offset >= n or s[offset] != '"':
            fail()
        start = offset
        offset += 1
        while offset < n:
            ch = s[offset]
            offset += 1
            if ch == "\\":
                offset += 1
            elif ch == '"':
                return json.loads(s[start:offset])
        fail()

    def parse_value(depth):
        nonlocal offset
        if depth > 64:
            fail()
        skip_ws()
        if offset >= n:
            fail()
        ch = s[offset]
        if ch == '"':
            return parse_string()
        if ch in "{[":
            is_obj = ch == "{"
            close = "}" if is_obj else "]"
            offset += 1
            skip_ws()
            if offset < n and s[offset] == close:
                offset += 1
                return {} if is_obj else []
            obj = {}
            arr = []
            seen = set()
            while offset < n:
                skip_ws()
                key = ""
                if is_obj:
                    key = parse_string()
                    if key in seen:
                        fail()
                    seen.add(key)
                    skip_ws()
                    if offset >= n or s[offset] != ":":
                        fail()
                    offset += 1
                item = parse_value(depth + 1)
                if is_obj:
                    obj[key] = item
                else:
                    arr.append(item)
                skip_ws()
                if offset >= n:
                    fail()
                delim = s[offset]
                offset += 1
                if delim == close:
                    return obj if is_obj else arr
                if delim != ",":
                    fail()
            fail()
        for lit, val in (("true", True), ("false", False), ("null", None)):
            if s.startswith(lit, offset):
                offset += len(lit)
                return val
        m = _NUM_RE.match(s, offset)
        if not m:
            fail()
        raw_num = m.group(0)
        offset = m.end()
        if "." in raw_num or "e" in raw_num or "E" in raw_num:
            parsed = float(raw_num)
            if not math.isfinite(parsed) or _decimal_canonical(raw_num) != _decimal_canonical(repr(parsed)):
                fail()
            return int(parsed) if parsed.is_integer() and abs(parsed) < 2**53 else parsed
        parsed_int = int(raw_num)
        as_float = float(parsed_int)
        if not math.isfinite(as_float) or _decimal_canonical(raw_num) != _decimal_canonical(f"{as_float:.17g}"):
            # Also allow exact JS safe integers (up to 2^53 - 1).
            if abs(parsed_int) >= 2**53:
                fail()
        return parsed_int

    result = parse_value(0)
    skip_ws()
    if offset != n:
        fail()
    return result


def exact_json_equal(actual, expected):
    if type(actual) is bool or type(expected) is bool:
        return type(actual) is type(expected) and actual == expected
    if actual is None or expected is None:
        return actual is expected
    if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
        return actual == expected
    if isinstance(actual, str) and isinstance(expected, str):
        return actual == expected
    if isinstance(actual, list) and isinstance(expected, list):
        return len(actual) == len(expected) and all(exact_json_equal(a, b) for a, b in zip(actual, expected))
    if isinstance(actual, dict) and isinstance(expected, dict):
        if len(actual) != len(expected):
            return False
        return all(k in actual and exact_json_equal(actual[k], v) for k, v in expected.items())
    return False


# ── Strict rule-based grader (independent pure-Python implementation) ──

_FENCED_JSON_RE = re.compile(r"^```(?:json)?\s*\n?([\s\S]*?)\n?```$", re.IGNORECASE)
_BULLET_RE = re.compile(r"^[ \t]*\*[^*\r\n][^\r\n]*$|^[ \t]*-[^\r\n]*$", re.MULTILINE)
_CHOICE_RE = re.compile(r"^Answer:[ \t]*([A-F])[ \t]*\r?$", re.IGNORECASE | re.MULTILINE)
_BOLD_INT_RE = re.compile(r"\*\*([0-9]{1,6})\*\*\s*[.!]?\s*$")


def _eval_rule(rule, reply):
    kind = rule["kind"]
    dim = "format" if kind in ("json", "noComma", "bullets", "placeholders") else "answer"
    if kind == "jsonFields":
        parsed = None
        try:
            parsed = parse_exact_json(reply.strip())
        except Exception:
            parsed = None
        obj = parsed if isinstance(parsed, dict) else None
        names = [f["name"] for f in rule["fields"]]
        fmt_ok = obj is not None and len(obj) == len(names) and all(name in obj for name in names)
        checks = []
        for f in rule["fields"]:
            fname = f["name"]
            checks.append({
                "kind": kind,
                "dimension": "answer",
                "field": fname,
                "expected": json.dumps(f["value"], ensure_ascii=False),
                "actual": json.dumps(obj[fname], ensure_ascii=False) if (obj is not None and fname in obj) else None,
                "passed": obj is not None and fname in obj and exact_json_equal(obj[fname], f["value"]),
            })
        return {"valid": fmt_ok, "format_passed": fmt_ok, "answer_valid": obj is not None, "checks": checks}

    if kind == "json":
        trimmed = reply.strip()
        m = _FENCED_JSON_RE.match(trimmed)
        body = (m.group(1) if m else trimmed).strip()
        ok = False
        try:
            json.loads(body, parse_constant=_reject_json_constant)
            ok = True
        except Exception:
            ok = False
        return {"valid": True, "checks": [{"kind": kind, "dimension": dim, "passed": ok}]}

    if kind == "noComma":
        return {"valid": True, "checks": [{"kind": kind, "dimension": dim, "passed": "," not in reply}]}

    if kind == "bullets":
        actual = str(len(_BULLET_RE.findall(reply)))
        expected = str(rule["count"])
        return {
            "valid": True,
            "checks": [{"kind": kind, "dimension": dim, "passed": actual == expected, "expected": expected, "actual": actual}],
        }

    if kind == "placeholders":
        opened = False
        count = 0
        for ch in reply:
            if ch in "\r\n":
                opened = False
            elif ch == "[":
                opened = True
            elif ch == "]" and opened:
                count += 1
                opened = False
        return {
            "valid": True,
            "checks": [{
                "kind": kind,
                "dimension": dim,
                "passed": count >= rule["count"],
                "expected": str(rule["count"]),
                "actual": str(count),
            }],
        }

    if kind == "choice":
        matches = list(_CHOICE_RE.finditer(reply))
        valid = len(matches) == 1 and reply[matches[0].end():].strip() == ""
        actual = matches[0].group(1).upper() if valid else None
        expected = rule["answer"]
        return {
            "valid": valid,
            "checks": [{"kind": kind, "dimension": dim, "passed": valid and actual == expected, "expected": expected, "actual": actual}],
        }

    if kind == "boldInteger":
        m = _BOLD_INT_RE.search(reply)
        valid = m is not None
        actual = str(int(m.group(1))) if valid else None
        expected = str(rule["answer"])
        return {
            "valid": valid,
            "checks": [{"kind": kind, "dimension": dim, "passed": valid and actual == expected, "expected": expected, "actual": actual}],
        }

    if kind == "solution":
        start = reply.find("<solution>")
        end = reply.find("</solution>")
        valid = (
            start >= 0
            and end > start
            and start == reply.rfind("<solution>")
            and end == reply.rfind("</solution>")
            and not reply[end + len("</solution>"):].strip()
        )
        answers = [w.strip() for w in reply[start + len("<solution>"):end].split(",")] if valid else []
        valid = valid and len(answers) == len(rule["answers"]) and all(answers)
        norm = lambda w: re.sub(r"\s+", " ", w.lower().replace("-", " ")).strip()
        checks = [
            {
                "kind": kind,
                "dimension": dim,
                "expected": exp,
                "actual": answers[idx] if valid else None,
                "passed": valid and norm(answers[idx]) == norm(exp),
            }
            for idx, exp in enumerate(rule["answers"])
        ]
        return {"valid": valid, "checks": checks}

    if kind == "keywordGate":
        required = tuple(str(t) for t in rule.get("required") or () if str(t))
        bonus = tuple(str(t) for t in rule.get("bonus") or () if str(t))
        forbidden = tuple(str(t) for t in rule.get("forbidden") or () if str(t))
        if not required:
            return {"valid": False, "checks": []}
        haystack = reply.casefold()
        req_missing = [t for t in required if t.casefold() not in haystack]
        bonus_hits = [t for t in bonus if t.casefold() in haystack]
        forb_hits = [t for t in forbidden if t.casefold() in haystack]
        ok = bool(reply.strip()) and not req_missing and not forb_hits
        full = ok and (not bonus or len(bonus_hits) == len(bonus))
        if full:
            field_lbl = rule.get("label") or "关键字校验"
            actual = "完整命中：" + " + ".join((*required, *bonus))
        elif ok:
            field_lbl = rule.get("basic_label") or f"{rule.get('label') or '关键字校验'}（基本通过）"
            actual = "基本通过：命中「" + "」「".join(required) + "」"
        else:
            field_lbl = rule.get("label") or "关键字校验"
            reasons = []
            if forb_hits:
                reasons.append("命中禁用回复：" + "、".join(forb_hits[:6]))
            if req_missing:
                reasons.append("缺少：" + "、".join(req_missing))
            actual = "；".join(reasons) or "空回复"
        return {
            "valid": True,
            "checks": [{
                "kind": kind,
                "dimension": dim,
                "field": field_lbl,
                "expected": rule.get("expected") or " + ".join(required),
                "actual": actual,
                "passed": ok,
            }],
        }

    return {"valid": False, "checks": []}


def grade_reply(template_id, reply, *, custom_keyword=""):
    """Grade a model reply for any curated probe template."""
    info = template_info(template_id)
    text = str(reply or "")
    cat = info["category"]

    if cat == "scored":
        version = info.get("grader_version", "qr-strict-v1")
        if len(text) > GRADING_MAX_CHARS:
            return {
                "version": version,
                "status": "tooLong",
                "passed": 0,
                "total": 0,
                "format": None,
                "answer": None,
                "checks": [],
                "summary": "回复超过 64 KB 上限，未自动判分",
            }
        evals = [_eval_rule(r, text) for r in info.get("rules", ())]
        checks = [c for ev in evals for c in ev["checks"]]
        if not text.strip():
            for c in checks:
                c["passed"] = False
        passed = sum(1 for c in checks if c["passed"])
        total = len(checks)
        if any(not ev["valid"] for ev in evals):
            status = "invalid"
        elif passed == total and total > 0:
            status = "passed"
        elif passed > 0:
            status = "partial"
        else:
            status = "failed"
        fmt_checks = [c for c in checks if c["dimension"] == "format"]
        ans_checks = [c for c in checks if c["dimension"] == "answer"]
        fmt_ok = (
            bool(text.strip())
            and all(ev.get("format_passed", ev["valid"]) for ev in evals)
            and all(c["passed"] for c in fmt_checks)
        )
        ans_valid = all(ev.get("answer_valid", ev["valid"]) for ev in evals)
        ans_passed = sum(1 for c in ans_checks if c["passed"])
        ans_status = (
            None if not ans_checks else (
                "unavailable" if not ans_valid else (
                    "passed" if ans_passed == len(ans_checks) else ("partial" if ans_passed else "failed")
                )
            )
        )
        label = {
            "passed": f"通过（{passed}/{total}）",
            "partial": f"部分通过（{passed}/{total}）",
            "failed": f"未通过（{passed}/{total}）",
            "invalid": f"格式不合规范（{passed}/{total}）",
        }[status]
        return {
            "version": version,
            "status": status,
            "passed": passed,
            "total": total,
            "format": "passed" if fmt_ok else "failed",
            "answer": ans_status,
            "checks": checks,
            "summary": label,
        }

    if cat == "visual":
        html_doc = extract_preview_html(text)
        if html_doc:
            has_svg = "<svg" in html_doc.lower()
            return {
                "status": "visual",
                "passed": 1,
                "total": 1,
                "has_html": True,
                "summary": "已生成 SVG 动画预览，可进入快速对比" if has_svg else "已生成 HTML 预览，可进入快速对比",
            }
        return {
            "status": "no_html",
            "passed": 0,
            "total": 1,
            "has_html": False,
            "summary": "未检测到可预览的 HTML / SVG 片段",
        }

    if cat == "open_reasoning":
        if not text.strip():
            return {"status": "failed", "passed": 0, "total": 0, "summary": "空回复"}
        return {
            "status": "open",
            "passed": 0,
            "total": 0,
            "summary": "开放推理题（已记录完整回复，可对照参考答案并排比较）",
        }

    if cat == "custom":
        kw = str(custom_keyword or "").strip()
        if not text.strip():
            return {"status": "failed", "passed": 0, "total": 1 if kw else 0, "summary": "空回复"}
        if kw:
            hit = kw.lower() in text.lower()
            return {
                "status": "passed" if hit else "failed",
                "passed": 1 if hit else 0,
                "total": 1,
                "summary": f"命中关键字「{kw}」" if hit else f"未命中关键字「{kw}」",
            }
        return {
            "status": "open",
            "passed": 0,
            "total": 0,
            "summary": "自定义测试已完成，可进入并排对比",
        }

    return {"status": "ok" if text.strip() else "failed", "passed": 0, "total": 0, "summary": "已完成"}


# ── Pelican HTML/SVG extraction & defense-in-depth script stripping ──

_FENCED_HTML_RE = re.compile(r"```(?:html|htm|svg|xml)\s*\r?\n([\s\S]*?)```", re.IGNORECASE)
_FENCED_ANY_RE = re.compile(r"```[a-zA-Z0-9_-]*\s*\r?\n([\s\S]*?)```")
_HTML_DOC_RE = re.compile(r"(<!doctype\s+html[\s\S]*?</html>|<html[\s\S]*?</html>)", re.IGNORECASE)
_SVG_FRAG_RE = re.compile(r"(<svg\b[\s\S]*?</svg>)", re.IGNORECASE)

_DANGEROUS_TAG_PAIRS_RE = re.compile(
    r"<(script|iframe|object|embed|applet|noscript|frame|frameset|base)\b[^>]*>[\s\S]*?</\1\s*>",
    re.IGNORECASE,
)
_DANGEROUS_VOID_TAGS_RE = re.compile(
    r"<(script|iframe|object|embed|applet|frame|base)\b[^>]*/?>",
    re.IGNORECASE,
)
_EMBED_TAG_PAIRS_RE = re.compile(
    r"<(iframe|object|embed|applet|frame|frameset|base)\b[^>]*>[\s\S]*?</\1\s*>",
    re.IGNORECASE,
)
_EMBED_VOID_TAGS_RE = re.compile(
    r"<(iframe|object|embed|applet|frame|base)\b[^>]*/?>",
    re.IGNORECASE,
)
_META_REFRESH_RE = re.compile(r"<meta\b[^>]*http-equiv\s*=\s*['\"]?refresh['\"]?[^>]*>", re.IGNORECASE)
_EVENT_HANDLER_DQ_RE = re.compile(r'\s+on[a-z0-9_-]+\s*=\s*"[^"]*"', re.IGNORECASE)
_EVENT_HANDLER_SQ_RE = re.compile(r"\s+on[a-z0-9_-]+\s*=\s*'[^']*'", re.IGNORECASE)
_EVENT_HANDLER_UQ_RE = re.compile(r"\s+on[a-z0-9_-]+\s*=\s*[^\s>]+", re.IGNORECASE)
_JS_URL_RE = re.compile(r"""(href|xlink:href|src|action|formaction)\s*=\s*(['"])\s*(?:javascript|vbscript):[^'"]*\2""", re.IGNORECASE)


def sanitize_preview_html(doc, *, allow_scripts=False):
    """Sanitize preview HTML.

    - allow_scripts=False (static mode): strips <script>, active embeds, and inline event handlers
      while keeping SVG SMIL / CSS animations.
    - allow_scripts=True (sandboxed full mode): preserves inline <script> and event handlers so
      JS/Canvas/SVG animations run inside the browser's opaque-origin HTTP CSP sandbox, while still
      stripping nested embeds (<iframe/object/embed/base>) and meta-refresh redirects.
    """
    cleaned = str(doc or "")
    pair_re = _EMBED_TAG_PAIRS_RE if allow_scripts else _DANGEROUS_TAG_PAIRS_RE
    void_re = _EMBED_VOID_TAGS_RE if allow_scripts else _DANGEROUS_VOID_TAGS_RE
    for _ in range(3):
        prev = cleaned
        cleaned = pair_re.sub("", cleaned)
        cleaned = void_re.sub("", cleaned)
        if cleaned == prev:
            break
    cleaned = _META_REFRESH_RE.sub("", cleaned)
    if not allow_scripts:
        cleaned = _EVENT_HANDLER_DQ_RE.sub("", cleaned)
        cleaned = _EVENT_HANDLER_SQ_RE.sub("", cleaned)
        cleaned = _EVENT_HANDLER_UQ_RE.sub("", cleaned)
        cleaned = _JS_URL_RE.sub(r'\1=\2#\2', cleaned)
    return cleaned


def _wrap_svg_preview(svg_markup):
    return (
        "<!doctype html><html><head><meta charset=\"utf-8\">"
        "<style>"
        "html,body{margin:0;width:100%;height:100%;display:flex;align-items:center;"
        "justify-content:center;background:#fff;overflow:hidden}"
        "svg{max-width:100%;max-height:100%;width:auto;height:auto}"
        "</style></head><body>"
        f"{svg_markup}"
        "</body></html>"
    )


def extract_preview_document(reply, *, allow_scripts=False, max_bytes=MAX_PREVIEW_HTML_BYTES):
    """Extract and sanitize preview HTML, returning (html_or_none, scripts_allowed).

    Oversized documents automatically degrade to scriptless mode so a large reply
    cannot run inline scripts inside the preview frame.
    """
    text = str(reply or "").strip()
    if not text:
        return None, False
    candidate = None
    m = _FENCED_HTML_RE.search(text)
    if m:
        candidate = m.group(1).strip()
    if candidate is None:
        for fm in _FENCED_ANY_RE.finditer(text):
            body = fm.group(1).strip()
            low = body.lower()
            if "<svg" in low or "<html" in low or "<!doctype html" in low or "<canvas" in low:
                candidate = body
                break
    if candidate is None:
        dm = _HTML_DOC_RE.search(text)
        if dm:
            candidate = dm.group(1).strip()
    if candidate is None:
        sm = _SVG_FRAG_RE.search(text)
        if sm:
            candidate = sm.group(1).strip()
    if not candidate:
        return None, False
    low = candidate.lower()
    if "<html" not in low and "<!doctype" not in low:
        if "<svg" in low or "<canvas" in low:
            candidate = _wrap_svg_preview(candidate)
        else:
            return None, False
    eff_scripts = bool(allow_scripts)
    if len(candidate.encode("utf-8")) > max_bytes:
        eff_scripts = False
        candidate, _ = truncate_utf8(candidate, max_bytes)
    return sanitize_preview_html(candidate, allow_scripts=eff_scripts), eff_scripts


def extract_preview_html(reply, *, allow_scripts=False, max_bytes=MAX_PREVIEW_HTML_BYTES):
    """Extract and sanitize a self-contained HTML/SVG/Canvas preview document from a model reply, or None."""
    doc, _ = extract_preview_document(reply, allow_scripts=allow_scripts, max_bytes=max_bytes)
    return doc


def build_probe_rounds(template_id, *, custom_prompt="", used_lengths=()):
    """Build 1..3 prompt rounds for executing a probe template."""
    info = template_info(template_id)
    tid = info["id"]
    if tid in ("dubias", "dubias3"):
        n = 3 if tid == "dubias3" else 1
        challenges = dubias.generate_challenges(n, used_lengths=used_lengths)
        return [
            {"index": i, "prompt": c["prompt"], "expected_count": c["expected_count"], "challenge_id": c["id"]}
            for i, c in enumerate(challenges)
        ]
    if tid == "custom":
        p = str(custom_prompt or "").strip()[:MAX_CUSTOM_PROMPT_CHARS]
        if not p:
            raise ValueError("请先填写自定义提示词")
        return [{"index": 0, "prompt": p}]
    return [{"index": 0, "prompt": info["prompt"]}]
