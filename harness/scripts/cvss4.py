"""Minimal CVSS v4.0 base-score implementation (FIRST spec, section 7/8).

Self-contained: the macrovector lookup tables live in cvss4_data.json next to
this file. The tables are the ones published in the FIRST CVSS v4.0
specification document (section 8.2, "MacroVector lookup"), as also shipped
by the BSD-3 RedHatProductSecurity/cvss-v4-calculator; the algorithm below is
written for galinette from the spec (EQ1-EQ6 + interpolation + round half up).

Only base metrics are supported (AV/AC/AT/PR/UI/VC/VI/VA/SC/SI/SA); the
environmental metrics default per spec (E=A, CR/IR/AR=H, modified = base).
"""
import json
import os
from decimal import Decimal as D, ROUND_HALF_UP

_DATA = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "cvss4_data.json"), encoding="utf-8"))
LOOKUP = _DATA["lookup"]
MAX_COMPOSED = _DATA["max_composed"]
MAX_SEVERITY = _DATA["max_severity"]
EPSILON = _DATA["epsilon"]

BASE_METRICS = ("AV", "AC", "AT", "PR", "UI", "VC", "VI", "VA", "SC", "SI", "SA")
METRIC_VALUES = {
    "AV": "NALP", "AC": "LH", "AT": "NP", "PR": "NLH", "UI": "NPA",
    "VC": "HLN", "VI": "HLN", "VA": "HLN", "SC": "HLN", "SI": "HLN", "SA": "HLN",
}


def _final_rounding(x):
    return float(D(x + EPSILON).quantize(D("0.1"), rounding=ROUND_HALF_UP))


def _macrovector(m):
    eq1 = eq2 = eq3 = eq4 = "None"
    if m["AV"] == "N" and m["PR"] == "N" and m["UI"] == "N":
        eq1 = "0"
    elif ((m["AV"] == "N" or m["PR"] == "N" or m["UI"] == "N")
          and not (m["AV"] == "N" and m["PR"] == "N" and m["UI"] == "N")
          and m["AV"] != "P"):
        eq1 = "1"
    elif m["AV"] == "P" or not (m["AV"] == "N" or m["PR"] == "N" or m["UI"] == "N"):
        eq1 = "2"
    eq2 = "0" if (m["AC"] == "L" and m["AT"] == "N") else "1"
    if m["VC"] == "H" and m["VI"] == "H":
        eq3 = "0"
    elif not (m["VC"] == "H" and m["VI"] == "H") and (m["VC"] == "H" or m["VI"] == "H" or m["VA"] == "H"):
        eq3 = "1"
    elif not (m["VC"] == "H" or m["VI"] == "H" or m["VA"] == "H"):
        eq3 = "2"
    if m["SI"] == "S" or m["SA"] == "S":
        eq4 = "0"
    elif not (m["SI"] == "S" or m["SA"] == "S") and (m["SC"] == "H" or m["SI"] == "H" or m["SA"] == "H"):
        eq4 = "1"
    elif not (m["SI"] == "S" or m["SA"] == "S") and not (m["SC"] == "H" or m["SI"] == "H" or m["SA"] == "H"):
        eq4 = "2"
    eq5 = "0"  # E defaults to A (base-only implementation)
    eq6 = "0" if (m["VC"] == "H" or m["VI"] == "H" or m["VA"] == "H") else "1"  # CR/IR/AR=H
    return eq1 + eq2 + eq3 + eq4 + eq5 + eq6


def cvss40_base(vector):
    """CVSS v4.0 base score from a vector string
    'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'."""
    parts = vector.strip().split("/")
    if parts[0] != "CVSS:4.0":
        raise ValueError(f"unexpected prefix '{parts[0]}'")
    m = dict(kv.split(":") for kv in parts[1:])
    if sorted(m) != sorted(BASE_METRICS):
        raise ValueError(f"expected base metrics {BASE_METRICS}, got {sorted(m)}")
    for k, v in m.items():
        if v not in METRIC_VALUES[k]:
            raise ValueError(f"{k}:{v} invalid (expected one of {METRIC_VALUES[k]})")
    if all(m[k] == "N" for k in ("VC", "VI", "VA", "SC", "SI", "SA")):
        return 0.0
    mv = _macrovector(m)
    value = LOOKUP[mv]
    e = [int(c) for c in mv]
    eq1, eq2, eq3, eq4, eq5, eq6 = e

    def nxt(i, inc=1):
        v = list(e); v[i] += inc
        return "".join(map(str, v))

    s1 = LOOKUP.get(nxt(0), float("nan"))
    s2 = LOOKUP.get(nxt(1), float("nan"))
    if eq3 == 0 and eq6 == 0:
        s36 = max(LOOKUP.get(nxt(5), float("nan")), LOOKUP.get(nxt(2), float("nan")))
    elif eq3 == 1 and eq6 == 1:
        s36 = LOOKUP.get(nxt(2), float("nan"))
    elif eq3 == 0 and eq6 == 1:
        s36 = LOOKUP.get(nxt(2), float("nan"))
    elif eq3 == 1 and eq6 == 0:
        s36 = LOOKUP.get(nxt(5), float("nan"))
    else:
        s36 = LOOKUP.get("".join(map(str, [eq1, eq2, eq3 + 1, eq4, eq5, eq6 + 1])), float("nan"))
    s4 = LOOKUP.get(nxt(3), float("nan"))
    s5 = LOOKUP.get(nxt(4), float("nan"))

    # severity distances between the current vector and the "max" vectors of
    # each EQ (the least severe vector of that EQ class)
    lv = {"AV": {"N": 0.0, "A": 0.1, "L": 0.2, "P": 0.3},
          "PR": {"N": 0.0, "L": 0.1, "H": 0.2},
          "UI": {"N": 0.0, "P": 0.1, "A": 0.2},
          "AC": {"L": 0.0, "H": 0.1},
          "AT": {"N": 0.0, "P": 0.1},
          "VC": {"H": 0.0, "L": 0.1, "N": 0.2},
          "VI": {"H": 0.0, "L": 0.1, "N": 0.2},
          "VA": {"H": 0.0, "L": 0.1, "N": 0.2},
          "SC": {"H": 0.1, "L": 0.2, "N": 0.3},
          "SI": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
          "SA": {"S": 0.0, "H": 0.1, "L": 0.2, "N": 0.3},
          "CR": {"H": 0.0, "M": 0.1, "L": 0.2},
          "IR": {"H": 0.0, "M": 0.1, "L": 0.2},
          "AR": {"H": 0.0, "M": 0.1, "L": 0.2}}
    # max vectors: for each eq, the composed max strings; extract metric value
    # from the max vector string (it embeds AV..AR values)
    def metric_in(mv_str, met):
        i = mv_str.index(met) + len(met) + 1
        rest = mv_str[i:]
        return rest[:rest.index("/")] if "/" in rest else rest

    max_vectors = []
    for a in MAX_COMPOSED["eq1"][mv[0]]:
        for b in MAX_COMPOSED["eq2"][mv[1]]:
            for c in MAX_COMPOSED["eq3"][mv[2]][mv[5]]:
                for d in MAX_COMPOSED["eq4"][mv[3]]:
                    for f in MAX_COMPOSED["eq5"][mv[4]]:
                        max_vectors.append(a + b + c + d + f)

    def mm(met):
        # base-only impl: environmental metrics default per spec
        if met in m:
            return m[met]
        return {"E": "A", "CR": "H", "IR": "H", "AR": "H"}[met]

    dist = None
    for mvs in max_vectors:
        d = {met: lv[met][mm(met)] - lv[met][metric_in(mvs, met)]
             for met in ("AV", "PR", "UI", "AC", "AT", "VC", "VI", "VA", "SC", "SI", "SA", "CR", "IR", "AR")}
        if any(v < 0 for v in d.values()):
            continue
        dist = d
        break
    if dist is None:
        return _final_rounding(value)

    cur = {"eq1": dist["AV"] + dist["PR"] + dist["UI"],
           "eq2": dist["AC"] + dist["AT"],
           "eq3eq6": dist["VC"] + dist["VI"] + dist["VA"] + dist["CR"] + dist["IR"] + dist["AR"],
           "eq4": dist["SC"] + dist["SI"] + dist["SA"]}
    step = 0.1
    maxsev = {"eq1": MAX_SEVERITY["eq1"][str(eq1)] * step,
              "eq2": MAX_SEVERITY["eq2"][str(eq2)] * step,
              "eq3eq6": MAX_SEVERITY["eq3eq6"][str(eq3)][str(eq6)] * step,
              "eq4": MAX_SEVERITY["eq4"][str(eq4)] * step}
    avail = {"eq1": value - s1, "eq2": value - s2, "eq3eq6": value - s36,
             "eq4": value - s4, "eq5": value - s5}
    total = 0.0
    n = 0
    for k in ("eq1", "eq2", "eq3eq6", "eq4", "eq5"):
        a = avail[k]
        if isinstance(a, (int, float)) and a >= 0:
            n += 1
            pct = 0.0 if k == "eq5" else cur[k] / maxsev[k]
            total += a * pct
    mean = total / n if n else 0.0
    value = max(0.0, min(10.0, value - mean))
    return _final_rounding(value)
