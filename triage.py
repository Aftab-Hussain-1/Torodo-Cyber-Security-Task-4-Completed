"""Task 4: SBOM Vulnerability Triage Tool. Run: python triage.py"""
import csv, json, math, re
from datetime import date, timedelta
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).parent
DATA, OUT = ROOT / "data", ROOT / "out"
PLAN_DATE = date(2026, 12, 1)  # fixed by the task
APPS = ["booking-web", "booking-api"]
SLA_DAYS = {"P1": 7, "P2": 30, "P3": 90, "P4": 180}
VEX_REASONS = {"component_not_present", "vulnerable_code_not_present",
               "vulnerable_code_not_in_execute_path",
               "vulnerable_code_cannot_be_controlled_by_adversary",
               "inline_mitigations_already_exist"}

def rows(path):
    with open(DATA / path, newline="", encoding="utf-8-sig") as f:
        return list(csv.DictReader(f))

def load_json(path):
    return json.loads((DATA / path).read_text(encoding="utf-8-sig"))

# ---------- versions ----------
def semver_key(v):
    """jsreg: 1.10.0 > 1.9.3, and 2.0.0-rc.1 < 2.0.0."""
    v = v.strip().lstrip("v").split("+")[0]
    core, _, pre = v.partition("-")
    nums = tuple(int(x) for x in core.split("."))
    if not pre:
        return (nums, 1, ())
    return (nums, 0, tuple((0, int(p), "") if p.isdigit() else (1, 0, p)
                           for p in pre.split(".")))

PEP440 = re.compile(r"^(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[.-]?(alpha|beta|rc|a|b|c)(\d+))?"
                    r"(?:\.post(\d+))?(?:\.dev(\d+))?$")

def pep440_key(v):
    """pyreg: dev < a < b < rc < final < post."""
    m = PEP440.match(v.strip().lower())
    if not m:
        raise ValueError(f"bad version: {v}")
    epoch, release, tag, n, post, dev = m.groups()
    nums = [int(x) for x in release.split(".")]
    while nums and nums[-1] == 0:
        nums.pop()
    if tag:
        rank = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2}[tag]
        pre = (0, rank, int(n))
    elif dev is not None and post is None:
        pre = (-1, 0, 0)
    else:
        pre = (1, 0, 0)
    return (int(epoch or 0), tuple(nums), pre,
            -1 if post is None else int(post),
            math.inf if dev is None else int(dev))

def key(eco, v):
    return semver_key(v) if eco == "jsreg" else pep440_key(v)

def is_prerelease(eco, v):
    if eco == "jsreg":
        return "-" in v.split("+")[0]
    m = PEP440.match(v.lower())
    return bool(m.group(3) or m.group(6))

def norm(eco, name):
    return re.sub(r"[-_.]+", "-", name.lower()) if eco == "pyreg" else name

# ---------- parts list (SBOM) ----------
def walk(items):
    for c in items:
        yield c
        yield from walk(c.get("components", []))  # parts inside parts

def parts(app):
    found = {}
    for c in walk(load_json(f"sboms/{app}.cdx.json")["components"]):
        purl = c.get("purl", "").split("#")[0].split("?")[0]
        if "@" not in purl:
            continue
        path, version = purl[4:].rsplit("@", 1)
        eco, name = path.split("/", 1)
        name, version = norm(eco, unquote(name)), unquote(version)
        found[(eco, name, key(eco, version))] = (eco, name, version)
    return sorted(found.values())

# ---------- warnings (advisories) ----------
def load_advisories():
    records = {}
    for a in load_json("advisories/opa-feed.json")["advisories"]:
        ranges, exact = [], []
        for af in a.get("affected", []):
            eco = af["package"]["ecosystem"]
            pkg = (eco, norm(eco, af["package"]["name"]))
            for r in af.get("ranges", []):
                intro = None
                for e in r["events"]:
                    if "introduced" in e:
                        if intro is not None:
                            ranges.append((pkg, intro, None, None))
                        intro = e["introduced"]
                    else:
                        ranges.append((pkg, intro or "0", e.get("fixed"), e.get("last_affected")))
                        intro = None
                if intro is not None:
                    ranges.append((pkg, intro, None, None))
            exact += [(pkg, v) for v in af.get("versions", [])]
        vector = next((s["score"] for s in a.get("severity", []) if s["type"] == "CVSS_V3"), "")
        records[a["id"]] = dict(aliases=a.get("aliases", []), ranges=ranges, exact=exact,
                                vector=vector, withdrawn=bool(a.get("withdrawn")),
                                title=a.get("summary", ""))
    for r in rows("advisories/sec-bulletins.csv"):
        eco = r["ecosystem"]
        rec = records.setdefault(r["bulletin_id"], dict(
            aliases=[x for x in re.split(r"[;, ]+", r["aliases"]) if x], ranges=[], exact=[],
            vector=r["cvss_vector"], withdrawn=r["status"] == "withdrawn", title=r["title"]))
        rec["ranges"].append(((eco, norm(eco, r["package"])), r["introduced"],
                              r["fixed"] or None, r["last_affected"] or None))
    return group(records)

def group(records):
    """Join IDs that are aliases of each other, and keep one main record per group."""
    links = {}
    for i, r in records.items():
        links.setdefault(i, set())
        for a in r["aliases"]:
            links[i].add(a)
            links.setdefault(a, set()).add(i)
    seen, groups = set(), []
    for start in sorted(links):
        if start in seen:
            continue
        ids, todo = set(), [start]
        while todo:
            x = todo.pop()
            if x not in ids:
                ids.add(x)
                todo += links[x]
        seen |= ids
        known = sorted(i for i in ids if i in records)
        main = next((i for i in known if i.startswith("OPA-")), known[0])
        if not records[main]["withdrawn"]:
            groups.append(dict(records[main], id=main, ids=ids))
    return groups

def affected(adv, eco, name, version):
    v, pkg = key(eco, version), (eco, name)
    if any(p == pkg and key(eco, x) == v for p, x in adv["exact"]):
        return True
    for p, intro, fixed, last in adv["ranges"]:
        if p != pkg or (intro != "0" and v < key(eco, intro)):
            continue
        if fixed:
            if v < key(eco, fixed):
                return True
        elif not last or v <= key(eco, last):
            return True
    return False

def fixed_version(eco, name, version, advisories, releases):
    """Lowest newer, stable release that has no known hole."""
    newer = [r["version"] for r in releases
             if r["ecosystem"] == eco and norm(eco, r["package"]) == name
             and not is_prerelease(eco, r["version"])
             and key(eco, r["version"]) > key(eco, version)]
    for v in sorted(newer, key=lambda x: key(eco, x)):
        if not any(affected(a, eco, name, v) for a in advisories):
            return v
    return "none"

# ---------- severity and priority ----------
def cvss(vector):
    """CVSS 3.1 base score, None if there is no vector."""
    if not vector:
        return None
    m = dict(p.split(":") for p in vector.split("/")[1:])
    changed = m["S"] == "C"
    cia = {"H": .56, "L": .22, "N": 0}
    iss = 1 - (1 - cia[m["C"]]) * (1 - cia[m["I"]]) * (1 - cia[m["A"]])
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
    ex = (8.22 * {"N": .85, "A": .62, "L": .55, "P": .2}[m["AV"]]
          * {"L": .77, "H": .44}[m["AC"]] * pr * {"N": .85, "R": .62}[m["UI"]])
    raw = min((1.08 if changed else 1) * (impact + ex), 10)
    n = round(raw * 100000)
    return n / 100000 if n % 10000 == 0 else (n // 10000 + 1) / 10

def priority(exploit, score, exposure, criticality):
    high = score is None or score >= 7
    critical = score is not None and score >= 9
    outside = exposure in ("internet", "partner")
    if exploit == "active" and (outside or critical): p = 1
    elif exploit == "active": p = 2
    elif exploit == "poc" and exposure == "internet" and high: p = 2
    elif critical and outside: p = 2
    elif high or exploit == "poc": p = 3
    else: p = 4
    if criticality == "mission-critical" and p >= 3:
        p -= 1
    return f"P{p}"

def find_holes():
    advisories = load_advisories()
    releases = rows("registry/releases.csv")
    assets = {r["app"]: r for r in rows("assets.csv")}
    exploited = {r["advisory_id"] for r in rows("advisories/exploited.csv")
                 if date.fromisoformat(r["date_added"]) <= PLAN_DATE}
    poc = {r["advisory_id"] for r in rows("advisories/exploit_maturity.csv") if r["maturity"] == "poc"}
    tickets = rows("tickets/tickets_last_quarter.csv")
    holes, skipped = [], []
    for app in APPS:
        vex_file = DATA / f"vex/{app}.vex.json"
        vex = load_json(f"vex/{app}.vex.json")["statements"] if vex_file.exists() else []
        for eco, name, version in parts(app):
            for adv in advisories:
                if not affected(adv, eco, name, version):
                    continue
                if any(s["status"] == "not_affected" and s.get("justification") in VEX_REASONS
                       and s["vulnerability"]["name"] in adv["ids"]
                       and any(same_part(c["@id"], eco, name, version)
                               for p in s["products"] for c in p["subcomponents"])
                       for s in vex):
                    skipped.append((app, name, version, adv["id"]))
                    continue
                a = assets[app]
                exploit = "active" if adv["ids"] & exploited else "poc" if adv["ids"] & poc else "none"
                score = cvss(adv["vector"])
                pr = priority(exploit, score, a["exposure"], a["criticality"])
                t = next((t for t in tickets if t["app"] == app and norm(eco, t["component"]) == name
                          and t["advisory_id"] in adv["ids"]), None)
                start, note = PLAN_DATE, "new"
                if t and t["status"] == "open":
                    start, note = date.fromisoformat(t["opened_on"]), f"open ticket {t['ticket_id']}"
                elif t and t["status"] == "fixed":
                    note = f"came back ({t['ticket_id']})"
                elif t and t["status"] == "risk_accepted":
                    active = date.fromisoformat(t["exception_until"]) >= PLAN_DATE
                    note = f"exception {'active' if active else 'expired'} ({t['ticket_id']})"
                due = "" if note.startswith("exception active") else str(start + timedelta(SLA_DAYS[pr]))
                holes.append(dict(
                    program=app, part=name, version=version, warning=adv["id"], problem=adv["title"],
                    fixed_version=fixed_version(eco, name, version, advisories, releases),
                    used_in_attacks="yes" if exploit == "active" else "no",
                    internet="yes" if a["exposure"] == "internet" else "no",
                    score="" if score is None else score, priority=pr,
                    owner=a["owner_team"], due_date=due, ticket=note))
    # Order: used in attacks first, then internet-facing, then the more severe score.
    holes.sort(key=lambda h: (h["used_in_attacks"] != "yes", h["internet"] != "yes",
                              -(h["score"] if h["score"] != "" else 7.0), h["program"], h["part"]))
    return holes, skipped

def same_part(purl, eco, name, version):
    path, v = purl.split("?")[0][4:].rsplit("@", 1)
    e, n = path.split("/", 1)
    return e == eco and norm(e, unquote(n)) == name and key(e, unquote(v)) == key(eco, version)

def top_five(holes):
    """One row per update: a single update can close several holes."""
    updates = {}
    for h in holes:
        if h["due_date"]:
            updates.setdefault((h["program"], h["part"], h["version"]), []).append(h)
    table = []
    for n, ((app, part, version), hs) in enumerate(list(updates.items())[:5], 1):
        table.append([n, app, part, version, hs[0]["fixed_version"], hs[0]["owner"],
                      min(h["due_date"] for h in hs), ", ".join(h["warning"] for h in hs),
                      "yes" if any(h["used_in_attacks"] == "yes" for h in hs) else "no"])
    return table

def main():
    print("Parts in each program:")
    for app in APPS:
        print(f"\n{app}")
        for _, name, version in parts(app):
            print(f"  {name} {version}")
    holes, skipped = find_holes()
    OUT.mkdir(exist_ok=True)
    with open(OUT / "holes.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(holes[0]))
        w.writeheader()
        w.writerows(holes)
    head = ["#", "Program", "Update this part", "From", "To", "Who", "By", "Warnings", "Attacked now"]
    lines = ["# Task 4: SBOM Vulnerability Triage Tool", "", "## First five updates", "",
             "| " + " | ".join(head) + " |", "|" + "---|" * len(head)]
    lines += ["| " + " | ".join(map(str, r)) + " |" for r in top_five(holes)]
    (OUT / "top5.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"\n{len(holes)} holes written to out/holes.csv; {len(skipped)} ruled out by VEX: {skipped}")

if __name__ == "__main__":
    main()
