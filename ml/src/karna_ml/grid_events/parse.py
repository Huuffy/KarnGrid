"""Element parser and cause taxonomy for Grid-India GD/GI event reports.

`parse_elements(text)` splits an `elements_tripped` string (legacy 2017-20 and current layouts) into elements:
    {"raw", "kind", "kv", "kv_low", "ends", "station", "circuit", "n_circuits"}
kind: line | ict (transformer, incl. GT/ST) | generator | bus | hvdc | reactor | station | other

`cause_rules(details, elements)` applies versioned keyword rules and returns (primary_cause, all_matches).
"""
from __future__ import annotations

import re

PARSER_VERSION = "1.0.0"
CAUSE_RULES_VERSION = "1.2.0"

KV = r"(\d{2,3}(?:\.\d+)?)(?:\s*/\s*(\d{1,3}(?:\.\d+)?))?\s*-?\s*[kK][vV]"
_KV_RE = re.compile(KV)
_KV_ANY = re.compile(r"(\d{2,4}(?:\.\d+)?)\s*-?\s*[kK][vV]")
_LEGACY_ITEM = re.compile(r"(?:(?<=\s)|^)\d{1,2}\.(?=(?:765|800|500|400|230|220|132|110|66)\s*(?:/\s*\d{2,3}\s*)?[kK][vV]|\d{1,4}\s*(?:MW|MVA)\b)")
_MVA = re.compile(r"(\d+\s*[*xX×]\s*)?\d+(?:\.\d+)?\s*MVA", re.I)

STOP_WORDS = {"kv", "line", "lines", "ckt", "ckts", "circuit", "d/c", "s/c", "dc", "sc", "no", "bus", "ict", "mva", "s/s",
              "ss", "substation", "sub", "station", "at", "and", "of", "the", "tripped", "tripping", "end", "from", "feeder",
              "both", "all", "elements", "connected", "to", "on", "in", "with", "i", "ii", "iii", "iv", "main", "tie",
              "transfer", "coupler", "bc", "tbc", "auto", "atr", "power", "transformer", "transformers", "unit", "units",
              "gt", "st", "reactor", "pole", "hvdc", "cb", "breaker", "pg", "ps", "kvs", "nos", "&"}

KIND_PATTERNS = [
    ("hvdc", re.compile(r"\bhvdc\b|\bpole\s*-?\s*\d|\bpole\b|\bbipole\b|\bbtb\b|back\s*to\s*back", re.I)),
    ("generator", re.compile(r"\bunit\s*[-#]?\s*\d|\bunits?\b|\bu\s*#\s*\d|\bgen(?:erator|erating)?\b|\bstpp?\b.*\bunit|\b\d+\s*mw\s+unit|\bgt\s*-?\s*\d\b.*\bccpp\b", re.I)),
    ("ict", re.compile(r"\bict|\bmva\b|transformer|\batr\b|\bgt\s*-?\s*\d|\bst\s*-\s*\d|\bgt\b|\bicts\b|\bpt\s*r", re.I)),
    ("reactor", re.compile(r"reactor|\bbr\b|\blr\b|\bmvar\b|\bstatcom\b|\bsvc\b|\bfsc\b|\btcsc\b", re.I)),
    ("bus", re.compile(r"\bbus\b|\bbus\s*-?\s*(?:bar|\d|i{1,3})|\bbuses\b|bus\s*coupler|\bbc\b|\btbc\b", re.I)),
    ("line", re.compile(r"\bline\b|\bckt|\bd/c\b|\bs/c\b|\bfeeder|\bcircuit|[A-Za-z)]\s*-\s*[A-Za-z(]|\bdc\b|\bt\s*-?\s*connection|\blilo\b", re.I)),
    ("station", re.compile(r"all\s+(?:the\s+)?elements|complete\s+outage|s/s|substation|\bstations?\b", re.I)),
]


def _clean(s) -> str:
    if not isinstance(s, str):
        return ""
    s = s.replace("–", "-").replace("—", "-").replace(" ", " ").replace("\n", " ")
    return re.sub(r"\s+", " ", s).strip()


def split_elements(text: str | None) -> list[str]:
    if not isinstance(text, str) or not text.strip():
        return []
    s = _clean(str(text))
    s = re.sub(r"^(?:tripping\s+of|tripped\s*:?)\s*", "", s, flags=re.I)
    s = re.sub(r"^[^:]{0,40}\belements?\b[^:]{0,20}:\s*", "", s, flags=re.I)
    # legacy "1.220 kV A-B 2.220 kV C-D": item number glued to the voltage
    s = _LEGACY_ITEM.sub("\x00", s)
    # "1) ...", "2. ...", "(3) ..."
    s = re.sub(r"(?:(?<=\s)|^|(?<=[,;]))\(?\d{1,2}\s*\)\s*", "\x00", s)
    s = re.sub(r"(?:(?<=\s)|^|(?<=[,;]))\d{1,2}\.\s+(?=[A-Za-z0-9])", "\x00", s)
    parts = []
    for chunk in re.split(r"\x00|;|,(?!\s*\d{1,2}\s*(?:&|and)\b)|\band\b(?=\s*\d{2,3}\s*[kK][vV])|\s&\s(?=\d{2,3}\s*[kK][vV])", s):
        chunk = chunk.strip(" .,:-")
        if chunk:
            parts.extend(_split_on_voltage(chunk))
    return [p for p in (x.strip(" .,:-") for x in parts) if len(p) >= 3]


def _split_on_voltage(chunk: str) -> list[str]:
    """Split 'X 220 kV A-B 220 kV C-D' at each voltage token that starts a new named element."""
    starts = []
    for m in re.finditer(r"(?:\d+\s*[*xX×]\s*)?\d+(?:\.\d+)?\s*MVA|\d{2,3}(?:\s*/\s*\d{1,3})?\s*-?\s*[kK][vV]", chunk):
        starts.append(m.start())
    if len(starts) <= 1:
        return [chunk]
    out, last = [], 0
    for st in starts[1:]:
        between = chunk[last:st]
        # only split if the segment so far has a name (alphabetic word that is not a unit/keyword)
        words = [w for w in re.findall(r"[A-Za-z][A-Za-z.()_]*", between) if w.lower().strip("().") not in {"kv", "mva", "x", "nos"}]
        prev = chunk[max(0, st - 8):st].lower()
        if len(words) >= 1 and "mva" not in prev and "/" not in chunk[max(0, st - 2):st]:
            out.append(chunk[last:st])
            last = st
    out.append(chunk[last:])
    return out


def element_kind(e: str) -> str:
    for k, rx in KIND_PATTERNS:
        if rx.search(e):
            return k
    return "other"


def element_kv(e: str) -> tuple[float | None, float | None]:
    m = _KV_RE.search(e)
    if m:
        a = float(m.group(1))
        b = float(m.group(2)) if m.group(2) else None
        if b is not None:
            return max(a, b), min(a, b)
        return a, None
    m = _KV_ANY.search(e)
    if m:
        v = float(m.group(1))
        if v in (765, 400, 220, 230, 132, 110, 66, 500, 800, 320, 33, 11, 6.6, 15.75, 21):
            return v, None
    return None, None


_CKT = re.compile(r"(?:ckt|circuit|#|no\.?)\s*[-#.]?\s*(\d{1,2})\b|\b(?:line|ict|unit|bus|pole)\s*[-#]?\s*(\d{1,2}|i{1,3}|iv)\b", re.I)
_ROMAN = {"i": 1, "ii": 2, "iii": 3, "iv": 4}


def element_circuit(e: str) -> tuple[str | None, int]:
    n = 2 if re.search(r"\bd\s*/\s*c\b|\bdouble\s+circuit\b|\bboth\s+(?:ckts|circuits)\b", e, re.I) else 1
    m = re.search(r"\bq\s*/\s*c\b|\bquad", e, re.I)
    if m:
        n = 4
    m = _CKT.search(e)
    if m:
        g = (m.group(1) or m.group(2) or "").lower()
        return str(_ROMAN.get(g, g)), n
    return None, n


def _strip_name(s: str) -> str:
    s = re.sub(r"\([^)]*\)", " ", s)                        # (PG), (RS), (UPC)
    s = _MVA.sub(" ", s)
    s = re.sub(r"\d*(?:\.\d+)?\s*MW\b", " ", s, flags=re.I)
    s = re.sub(KV, " ", s)
    s = _KV_ANY.sub(" ", s)
    s = re.sub(r"\b(?:ckt|circuit|line|feeder|d/c|s/c|q/c|no|nos|unit|ict|icts|atr|bus|pole|gt|st)\s*[-#.]?\s*(?:\d{1,2}|i{1,3}|iv)?\b", " ", s, flags=re.I)
    s = re.sub(r"\b\d+\b", " ", s)
    s = re.sub(r"[^A-Za-z.& _'/]", " ", s)
    return re.sub(r"\s+", " ", s).strip(" .-/&")


def element_ends(e: str, kind: str) -> tuple[list[str], str | None]:
    """End names for lines ('A-B' -> [A, B]); station name for ICT/bus/generator ('... at X')."""
    station = None
    m = re.search(r"\bat\s+([A-Za-z][^,;]*)$", e, re.I)
    if m:
        station = _strip_name(m.group(1))
    if kind in ("line", "hvdc", "other") and station is None:
        body = re.sub(KV, " ", e)
        body = _MVA.sub(" ", body)
        body = re.sub(r"\(([^)]*)\)", lambda mm: " " if "-" not in mm.group(1) else mm.group(0), body)
        segs = [x for x in re.split(r"\s*-\s*|\s+to\s+", body) if x.strip()]
        ends = [_strip_name(x) for x in segs]
        ends = [x for x in ends if x and len(x) >= 3 and x.lower() not in STOP_WORDS]
        if len(ends) >= 2:
            return ends[:3], None
        if len(ends) == 1:
            return ends, None
    if station is None and kind in ("ict", "bus", "generator", "reactor", "station"):
        st = _strip_name(re.sub(r"(?i)^.*?\b(?:of|at)\b", "", e)) if re.search(r"\b(?:of|at)\b", e, re.I) else _strip_name(e)
        station = st or None
    return ([station] if station else []), station


def parse_elements(text: str | None) -> list[dict]:
    out = []
    for raw in split_elements(text):
        kind = element_kind(raw)
        kv, kv_low = element_kv(raw)
        ckt, n = element_circuit(raw)
        ends, station = element_ends(raw, kind)
        ends = [x for x in ends if len(x) >= 3 and not re.fullmatch(r"(?i)(?:bus|line|ckt|the|and)", x)]
        out.append({"raw": raw, "kind": kind, "kv": kv, "kv_low": kv_low, "ends": ends, "station": station,
                    "circuit": ckt, "n_circuits": n})
    return out


# station names mentioned in the details narrative ("at 220kV Khaparkheda S/s", "Narendra substation")
_DET_STATION = re.compile(r"(?:\d{2,3}\s*(?:/\s*\d{1,3}\s*)?k[vV]\s+)([A-Z][A-Za-z.]+(?:\s+[A-Z][A-Za-z.]+){0,2})\s*(?:\([^)]*\)\s*)?(?:S/?S\b|sub\s*-?\s*station|substation|SS\b|PS\b|station)", re.I)
_DET_AT = re.compile(r"\bat\s+(?:\d{2,3}\s*(?:/\s*\d{1,3}\s*)?k[vV]\s+)?([A-Z][A-Za-z.]+(?:[ _][A-Z][A-Za-z.]+){0,2})(?:\s*\([^)]*\))?", re.M)


def detail_stations(details: str | None) -> list[str]:
    if not isinstance(details, str) or not details:
        return []
    d = _clean(details)
    names = [m.group(1) for m in _DET_STATION.finditer(d)] + [m.group(1) for m in _DET_AT.finditer(d)]
    out = []
    for n in names:
        n = _strip_name(n)
        if n and len(n) >= 4 and n.lower() not in STOP_WORDS and not re.match(r"(?i)^(?:hrs?|the|both|same|around|about|approx)", n):
            out.append(n)
    return list(dict.fromkeys(out))


# ------------------------------------------------------------------------------------------------ causes
CAUSES = ["earth_fault", "phase_fault", "lightning_weather", "fog_pollution", "overload", "protection_maloperation",
          "breaker_ct_pt_failure", "islanding_radial", "generation_loss", "hvdc", "fire", "unknown"]

# priority = order (root causes first; mechanisms such as islanding / generation loss last)
CAUSE_RULES: list[tuple[str, re.Pattern]] = [
    ("fire", re.compile(r"\bfire\b|caught\s+fire|burnt|burning|smoke", re.I)),
    ("lightning_weather", re.compile(r"lightning|thunder|storm|cyclone|heavy\s+rain|rain|\bwind|gust|tree\s+(?:fall|branch)|"
                                     r"tree\b|flood|landslide|snow|bad\s+weather|inclement|hail|kite|bird", re.I)),
    ("fog_pollution", re.compile(r"\bfog|foggy|pollution|insulator\s+(?:flash|fail|puncture)|flash\s*-?\s*over\s+of\s+insulator|"
                                 r"smog|\bdust\b|polluted|salt\s+deposit", re.I)),
    ("breaker_ct_pt_failure", re.compile(r"\bct\b(?:\s+\w+){0,3}\s+(?:blast|fail|burst|damage)|\b(?:ct|pt|cvt|la|ctr)\s*(?:blast|burst|failure|failed)|"
                                         r"(?:breaker|cb|isolator|jumper|bushing|conductor|clamp|insulator\s+string|wave\s*trap|"
                                         r"lightning\s+arrester|\bla\b|cvt|\bpt\b|\bct\b)\s+(?:\w+\s+){0,3}(?:fail|blast|burst|snap|broke|damage|"
                                         r"stuck|problem|puncture|flash)|lbb|local\s+breaker\s+backup|breaker\s+failure|"
                                         r"stuck\s+breaker|pole\s+discrepancy|equipment\s+failure|snapping|snapped|broken|"
                                         r"\b(?:la|ct|pt|cvt|ctr|bushing|breaker|cb|isolator|arrester)\b[^;|]{0,80}?\b(?:blast|blasted|burst)|"
                                         r"(?:ct|pt|cvt)\s+failure|failure\s+of\s+(?:ct|pt|cvt|la|breaker|cb|isolator|jumper|bushing)", re.I)),
    ("protection_maloperation", re.compile(r"mal\s*-?\s*operat|spurious|unwanted|wrong(?:ly)?\s+operat|mis\s*-?\s*operat|"
                                           r"maloperation|incorrect\s+(?:operation|setting)|unintended|inadvertent|"
                                           r"protection\s+(?:failure|did\s+not|not\s+operat)|non\s*-?\s*operation\s+of|"
                                           r"(?:relay|scheme)\s+(?:malfunction|problem)|human\s+error|wiring\s+(?:problem|issue)|"
                                           r"de\s*-?\s*energi[sz]ed\s+by\s+mistake|operational\s+error|"
                                           r"dc\s+(?:earth|leakage)|transient\s+in\s+dc", re.I)),
    # v1.1.0: over-current / O/C / SPS operation removed (they name the protection that acted, not an overload trigger)
    ("overload", re.compile(r"over\s*-?\s*load|over\s*-?\s*loading|high\s+loading|heavy\s+loading|thermal\s+limit", re.I)),
    ("hvdc", re.compile(r"\bhvdc\b|\bpole\b|\bbipole\b|valve|converter|back\s*-?\s*to\s*-?\s*back", re.I)),
    ("phase_fault", re.compile(r"\b[ryb]\s*-\s*[ryb](?:\s*-\s*[ryb])?\s*(?:-?\s*(?:ph|phase))?\s*(?:fault|-?\s*n?\s*fault)|"
                               r"\b[ryb][ryb]\s*-?\s*(?:ph\w*\s*)?fault|phase\s+to\s+phase|three\s+phase\s+fault|3\s*-?\s*ph(?:ase)?\s+fault|"
                               r"\bryb\b|\bline\s+to\s+line|ph\s*-\s*ph|double\s+line|two\s+phase", re.I)),
    ("earth_fault", re.compile(r"\b[ryb]\s*-?\s*n\b|\b[ryb]\s*-?\s*(?:ph(?:ase)?\s*)?(?:-?\s*to\s*-?\s*|\s)(?:earth|ground|e)\b|earth\s+fault|"
                               r"ground\s+fault|\be/f\b|single\s+phase|phase\s+to\s+(?:earth|ground)|\b[ryb]\s*-?\s*ph(?:ase)?\s+(?:-?\s*)?(?:to\s+)?"
                               r"(?:earth|ground|fault)|\b[ryb]\s*-?\s*e\b|\bslg\b|distance\s+protection|zone\s*-?\s*[1-3i]|\bz\s*-?\s*[1-3i]\b|"
                               r"fault\s+in\s+(?:the\s+)?line|line\s+fault|\bfault\b", re.I)),
    ("generation_loss", re.compile(r"(?:unit|units|generator|generation)\s+(?:\w+\s+){0,3}tripp|loss\s+of\s+generation|"
                                   r"generation\s+loss|tripping\s+of\s+(?:\w+\s+){0,3}units?|boiler|turbine|flame\s+failure|"
                                   r"\bdrum\s+level|condenser|\bgt\b\s+tripp", re.I)),
    ("islanding_radial", re.compile(r"connected\s+(?:\w+\s+){0,10}through|radial(?:ly)?|separated\s+from|islanded|island|"
                                    r"collapsed|no\s+source|isolated\s+from\s+(?:the\s+)?(?:rest|ner|grid)|"
                                    r"blackout|complete\s+outage|total\s+(?:power\s+)?failure|loss\s+of\s+supply", re.I)),
]

# antecedent-only topology flags (known before the trip; used by the escalation head)
RADIAL_ANTECEDENT = re.compile(r"connected\s+(?:\w+\s+){0,12}(?:through|via)|radial(?:ly)?\s+(?:fed|connected|feeding)|"
                               r"being\s+(?:radially\s+)?fed\s+through|single\s+(?:\d{2,3}\s*kv\s+)?(?:line|ckt|circuit)|"
                               r"was\s+(?:kept\s+)?open|kept\s+open", re.I)
PRIOR_OUTAGE = re.compile(r"(?:under|was\s+on|kept\s+under)\s+(?:planned\s+|forced\s+|emergency\s+)?(?:shut\s*-?\s*down|outage)|"
                          r"prior\s+to\s+(?:the\s+)?event|antecedent|already\s+(?:out|tripped|open)|"
                          r"out\s+of\s+service|under\s+breakdown", re.I)


def cause_rules(details: str | None, elements: str | None) -> tuple[str, list[str]]:
    text = _clean(details) + " . " + _clean(elements)
    hits = [c for c, rx in CAUSE_RULES if rx.search(text)]
    if not hits:
        return "unknown", []
    # a bare word "fault" is only weak evidence of an earth fault: keep earth_fault only if nothing more specific
    return hits[0], hits


def antecedent_flags(details: str | None) -> dict:
    d = _clean(details or "")
    return {"radial_antecedent": bool(RADIAL_ANTECEDENT.search(d)), "prior_outage": bool(PRIOR_OUTAGE.search(d)),
            "pmu_fault_seen": bool(re.search(r"as\s+per\s+pmu", d, re.I)),
            "auto_reclose_fail": bool(re.search(r"auto\s*-?\s*reclos\w*\s+(?:\w+\s+){0,3}(?:fail|unsuccess|not|did)|no\s+auto\s*-?\s*reclos|"
                                                r"a/r\s+(?:fail|unsuccess)", d, re.I))}
