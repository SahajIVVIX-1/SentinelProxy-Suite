# ruff: noqa: RUF001, S101  -- fullwidth/IDN inputs are deliberate test data; asserts check fixtures
"""Generate shared/test-vectors/rules.json: rule vectors the API (pytest) and engine (Vitest) both check.

Expectations are written by hand here; they are NOT computed by either implementation. The only
derived values are IDN encodings (from the reference `idna` package, IDNA2008 + UTS #46) and the UTC
instants of local wall-clock times (zoneinfo), which are fixture preparation, not the rule under test.

Run from apps/api:  uv run python ../../shared/test-vectors/generate_rules.py
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path
from zoneinfo import ZoneInfo

import idna

OUT = Path(__file__).with_name("rules.json")
TRACKERS = ["ads", "track", "pixel", "analytics", "telemetry"]
TLDS = ["zip", "mov", "top", "xyz", "link", "click", "quest", "gq", "tk"]


def idn(unicode_name: str) -> str:
    return idna.encode(unicode_name.lower(), uts46=True).decode("ascii")


# ------------------------------------------------------------------ normalize_domain
normalize: list[dict[str, object]] = [
    {"input": "example.com", "expected": "example.com"},
    {"input": "Example.COM", "expected": "example.com"},
    {"input": "EXAMPLE.co.UK", "expected": "example.co.uk"},
    {"input": "example.com.", "expected": "example.com"},
    {"input": "*.example.com", "expected": "example.com"},
    {"input": ".example.com", "expected": "example.com"},
    {"input": "  example.com  ", "expected": "example.com"},
    {"input": "*.Sub.Example.com.", "expected": "sub.example.com"},
    {"input": "a.b", "expected": "a.b"},
    {"input": "1.2.3.4.example", "expected": "1.2.3.4.example"},
    {"input": "xn--bcher-kva.example", "expected": "xn--bcher-kva.example"},
    {"input": "xn--53h.us", "expected": "xn--53h.us"},
    {"input": "a-b.example", "expected": "a-b.example"},
    {"input": "a--b.example", "expected": "a--b.example"},
    {"input": "123.example", "expected": "123.example"},
    {"input": "a" * 63 + ".com", "expected": "a" * 63 + ".com"},
    {"input": "bücher.example", "expected": "xn--bcher-kva.example"},
    {"input": "BÜCHER.example", "expected": "xn--bcher-kva.example"},
    {"input": "münchen.de", "expected": idn("münchen.de")},
    {"input": "MÜNCHEN.DE.", "expected": idn("münchen.de")},
    {"input": "faß.de", "expected": idn("faß.de")},
    {"input": "straße.example", "expected": idn("straße.example")},
    {"input": "äöü.de", "expected": idn("äöü.de")},
    {"input": "例え.jp", "expected": idn("例え.jp")},
    {"input": "例え.テスト", "expected": idn("例え.テスト")},
    {"input": "пример.рф", "expected": idn("пример.рф")},
    {"input": "*.пример.рф", "expected": idn("пример.рф")},
    {"input": "δοκιμή.example", "expected": idn("δοκιμή.example")},
    {"input": "مثال.example", "expected": idn("مثال.example")},
    {"input": "ｅｘａｍｐｌｅ.com", "expected": "example.com"},
    {"input": "例え。jp", "expected": idn("例え.jp")},
    {"input": "", "expected": None},
    {"input": "   ", "expected": None},
    {"input": ".", "expected": None},
    {"input": "*.", "expected": None},
    {"input": "localhost", "expected": None},
    {"input": "com", "expected": None},
    {"input": "192.168.1.1", "expected": None},
    {"input": "1.2.3.4", "expected": None},
    {"input": "999.1.1.1", "expected": None},
    {"input": "::1", "expected": None},
    {"input": "2001:db8::1", "expected": None},
    {"input": "http://example.com", "expected": None},
    {"input": "example.com/path", "expected": None},
    {"input": "example.com:443", "expected": None},
    {"input": "user@example.com", "expected": None},
    {"input": "exa mple.com", "expected": None},
    {"input": "ex\tample.com", "expected": None},
    {"input": "-example.com", "expected": None},
    {"input": "example-.com", "expected": None},
    {"input": "exa_mple.com", "expected": None},
    {"input": "_dmarc.example.com", "expected": None},
    {"input": "example.123", "expected": None},
    {"input": "example..com", "expected": None},
    {"input": "..example.com", "expected": None},
    {"input": "example.com..", "expected": None},
    {"input": "*.*.example.com", "expected": None},
    {"input": "a" * 64 + ".com", "expected": None},
    {"input": ".".join(["a" * 60] * 5) + ".com", "expected": None},
    {"input": "☕.us", "expected": None},
]

# ------------------------------------------------------------------ tracker keywords
tracker: list[dict[str, object]] = [
    {"domain": d, "keywords": TRACKERS, "expected": e}
    for d, e in [
        ("ads.example.com", "ads"),
        ("my-ads.example.com", "ads"),
        ("x-ads-y.example.com", "ads"),
        ("a--ads.example.com", "ads"),
        ("ADS.Example.COM", "ads"),
        ("ads.example.com.", "ads"),
        ("example.ads", "ads"),
        ("downloads.example.com", None),
        ("uploads.example.com", None),
        ("adsl.example.com", None),
        ("roads.example.com", None),
        ("track.example.com", "track"),
        ("tracker.example.com", None),
        ("soundtrack.example.com", None),
        ("racetrack.example.com", None),
        ("pixel-cdn.example.com", "pixel"),
        ("pixels.example.com", None),
        ("analytics.google.com", "analytics"),
        ("google-analytics.com", "analytics"),
        ("telemetry.microsoft.com", "telemetry"),
        ("pixel.ads.example", "ads"),
        ("www.example.com", None),
        ("example.com", None),
    ]
] + [
    {"domain": "ads.example.com", "keywords": [" ADS "], "expected": "ads"},
    {"domain": "ads.example.com", "keywords": [], "expected": None},
    {"domain": "ads.example.com", "keywords": ["", "  "], "expected": None},
    {"domain": "beacon.example.com", "keywords": ["beacon"], "expected": "beacon"},
    {"domain": "x.metrics-collector.io", "keywords": ["metrics", "collector"], "expected": "metrics"},
    {"domain": "x.metrics-collector.io", "keywords": ["collector", "metrics"], "expected": "collector"},
]

# ------------------------------------------------------------------ suspicious TLDs
tld: list[dict[str, object]] = [
    {"domain": d, "tlds": TLDS, "expected": e}
    for d, e in [
        ("evil.zip", "zip"),
        ("EVIL.ZIP", "zip"),
        ("evil.zip.", "zip"),
        ("a.b.c.top", "top"),
        ("example.tk", "tk"),
        ("example.co.tk", "tk"),
        ("zip.example.com", None),
        ("example.topper", None),
        ("example.com", None),
        ("example.xyz", "xyz"),
        ("top", "top"),
        ("example.gq", "gq"),
    ]
] + [
    {"domain": "example.top", "tlds": [" .Top "], "expected": "top"},
    {"domain": "example.xyz", "tlds": [".xyz"], "expected": "xyz"},
    {"domain": "example.top", "tlds": [], "expected": None},
]

# ------------------------------------------------------------------ blocklist suffix matching
blocklist_groups: list[dict[str, object]] = []
entries_a = ["ads.example", "doubleclick.net", "tracker.example.co.uk", "example.org", "sub.example.org"]
cases_a: list[tuple[str, str | None]] = [
    ("ads.example", "ads.example"),
    ("x.ads.example", "ads.example"),
    ("a.b.c.d.ads.example", "ads.example"),
    ("ADS.EXAMPLE", "ads.example"),
    ("x.ads.example.", "ads.example"),
    ("badads.example", None),
    ("downloads.example", None),
    ("ads.example.org", "example.org"),
    ("ads.example.com", None),
    ("example", None),
    ("doubleclick.net", "doubleclick.net"),
    ("ad.doubleclick.net", "doubleclick.net"),
    ("notdoubleclick.net", None),
    ("doubleclick.net.evil.com", None),
    ("net", None),
    ("tracker.example.co.uk", "tracker.example.co.uk"),
    ("a.tracker.example.co.uk", "tracker.example.co.uk"),
    ("example.co.uk", None),
    ("co.uk", None),
    ("example.org", "example.org"),
    ("www.example.org", "example.org"),
    ("sub.example.org", "sub.example.org"),
    ("a.sub.example.org", "sub.example.org"),
    ("other.example.org", "example.org"),
    ("subexample.org", None),
]
for depth in range(1, 21):
    labels = ".".join(f"l{i}" for i in range(depth))
    cases_a.append((f"{labels}.ads.example", "ads.example"))
    cases_a.append((f"{labels}.ads-example.com", None))
blocklist_groups.append({"entries": entries_a, "cases": [{"domain": d, "expected": e} for d, e in cases_a]})
blocklist_groups.append(
    {
        "entries": [],
        "cases": [{"domain": "ads.example", "expected": None}, {"domain": "example.com", "expected": None}],
    }
)


# ------------------------------------------------------------------ schedules
def at(local: str, tz: str) -> str:
    """UTC instant (ISO, Z) of a local wall-clock time; the fold attribute picks the DST side."""
    fold = 0
    if local.endswith("#2"):
        local, fold = local[:-2], 1
    dt = datetime.fromisoformat(local).replace(tzinfo=ZoneInfo(tz), fold=fold)
    return dt.astimezone(UTC).isoformat().replace("+00:00", "Z")


WORK = [{"start": "08:00", "end": "12:00"}, {"start": "13:00", "end": "21:00"}]
SCHOOL = {
    "mon": WORK,
    "tue": WORK,
    "wed": WORK,
    "thu": WORK,
    "fri": [*WORK, {"start": "22:00", "end": "24:00"}],
    "sat": [{"start": "00:00", "end": "02:00"}, {"start": "10:00", "end": "24:00"}],
    "sun": [],
}
schedule: list[dict[str, object]] = []


def sched(name: str, sch: dict[str, object], tz: str, local: str, expected: bool, weekday: str) -> None:
    clean = local.removesuffix("#2")
    assert datetime.fromisoformat(clean).strftime("%a").lower() == weekday, (local, weekday)
    schedule.append(
        {"name": name, "schedule": sch, "timezone": tz, "at": at(local, tz), "expected": expected}
    )


# 2026-12-07 is a Monday; 2026-12-11 Friday; 2026-12-12 Saturday; 2026-12-13 Sunday.
for tz in ("Asia/Kolkata", "UTC", "Europe/London", "America/New_York"):
    for local, exp, wd in [
        ("2026-12-07T07:59", False, "mon"),
        ("2026-12-07T08:00", True, "mon"),
        ("2026-12-07T11:59", True, "mon"),
        ("2026-12-07T12:00", False, "mon"),
        ("2026-12-07T12:30", False, "mon"),
        ("2026-12-07T13:00", True, "mon"),
        ("2026-12-07T20:59", True, "mon"),
        ("2026-12-07T21:00", False, "mon"),
        ("2026-12-07T00:00", False, "mon"),
        ("2026-12-11T21:59", False, "fri"),
        ("2026-12-11T22:00", True, "fri"),
        ("2026-12-11T23:59", True, "fri"),
        ("2026-12-12T00:00", True, "sat"),
        ("2026-12-12T01:59", True, "sat"),
        ("2026-12-12T02:00", False, "sat"),
        ("2026-12-12T09:59", False, "sat"),
        ("2026-12-12T23:59", True, "sat"),
        ("2026-12-13T00:00", False, "sun"),
        ("2026-12-13T12:00", False, "sun"),
    ]:
        sched(f"school {tz} {local}", SCHOOL, tz, local, exp, wd)

for local, wd in [("2026-12-13T03:00", "sun"), ("2026-12-09T15:00", "wed")]:
    sched(f"empty {local}", {}, "Asia/Kolkata", local, True, wd)
    sched(f"only empty days {local}", {"mon": [], "sun": []}, "Asia/Kolkata", local, True, wd)

# Same instant, different zones: 2026-12-07T02:00Z is Mon 07:30 in Kolkata, Sun 21:00 in New York.
MORNING = {"mon": [{"start": "07:00", "end": "08:00"}]}
schedule.append(
    {
        "name": "zone matters (Kolkata)",
        "schedule": MORNING,
        "timezone": "Asia/Kolkata",
        "at": "2026-12-07T02:00:00Z",
        "expected": True,
    }
)
schedule.append(
    {
        "name": "zone matters (New York)",
        "schedule": MORNING,
        "timezone": "America/New_York",
        "at": "2026-12-07T02:00:00Z",
        "expected": False,
    }
)

# DST, America/New_York: 2026-03-08 02:00 EST -> 03:00 EDT; 2026-11-01 02:00 EDT -> 01:00 EST.
SPRING = {"sun": [{"start": "01:00", "end": "03:00"}]}
for utc, exp in [
    ("2026-03-08T05:59:00Z", False),  # 00:59 EST
    ("2026-03-08T06:00:00Z", True),  # 01:00 EST
    ("2026-03-08T06:59:00Z", True),  # 01:59 EST
    ("2026-03-08T07:00:00Z", False),  # 03:00 EDT (02:xx does not exist)
    ("2026-03-08T07:30:00Z", False),  # 03:30 EDT
]:
    schedule.append(
        {
            "name": f"spring forward {utc}",
            "schedule": SPRING,
            "timezone": "America/New_York",
            "at": utc,
            "expected": exp,
        }
    )
FALL = {"sun": [{"start": "01:00", "end": "02:00"}]}
for utc, exp in [
    ("2026-11-01T04:59:00Z", False),  # 00:59 EDT
    ("2026-11-01T05:30:00Z", True),  # 01:30 EDT (first)
    ("2026-11-01T06:30:00Z", True),  # 01:30 EST (repeated hour)
    ("2026-11-01T07:00:00Z", False),  # 02:00 EST
]:
    schedule.append(
        {
            "name": f"fall back {utc}",
            "schedule": FALL,
            "timezone": "America/New_York",
            "at": utc,
            "expected": exp,
        }
    )
# Europe/London spring forward 2026-03-29 01:00 GMT -> 02:00 BST.
LONDON = {"sun": [{"start": "02:00", "end": "03:00"}]}
for utc, exp in [
    ("2026-03-29T00:59:00Z", False),
    ("2026-03-29T01:00:00Z", True),
    ("2026-03-29T01:59:00Z", True),
    ("2026-03-29T02:00:00Z", False),
]:
    schedule.append(
        {
            "name": f"london dst {utc}",
            "schedule": LONDON,
            "timezone": "Europe/London",
            "at": utc,
            "expected": exp,
        }
    )
# Lord Howe Island has a 30-minute DST shift (2026-10-04 02:00 -> 02:30).
HOWE = {"sun": [{"start": "02:00", "end": "03:00"}]}
for utc, exp in [
    ("2026-10-03T15:29:00Z", False),
    ("2026-10-03T15:30:00Z", True),
    ("2026-10-03T16:29:00Z", False),
]:
    schedule.append(
        {
            "name": f"lord howe {utc}",
            "schedule": HOWE,
            "timezone": "Australia/Lord_Howe",
            "at": utc,
            "expected": exp,
        }
    )

# ------------------------------------------------------------------ NXDOMAIN bursts
T0 = "2026-12-01T10:00:00Z"


def ts(minutes: float) -> str:
    base = datetime.fromisoformat(T0.replace("Z", "+00:00")).timestamp()
    return datetime.fromtimestamp(base + minutes * 60, UTC).isoformat().replace("+00:00", "Z")


nx_burst = [
    {
        "name": "three within ten minutes",
        "window_minutes": 10,
        "threshold": 3,
        "max_names": 100,
        "hits": [{"name": "a.example", "ts": ts(m)} for m in (0, 1, 2, 3)],
        "expected": [None, None, 3, 4],
    },
    {
        "name": "old hits leave the window",
        "window_minutes": 10,
        "threshold": 3,
        "max_names": 100,
        "hits": [{"name": "a.example", "ts": ts(m)} for m in (0, 1, 15, 16, 17)],
        "expected": [None, None, None, None, 3],
    },
    {
        "name": "a hit exactly at the window edge still counts",
        "window_minutes": 10,
        "threshold": 2,
        "max_names": 100,
        "hits": [{"name": "a.example", "ts": ts(0)}, {"name": "a.example", "ts": ts(10)}],
        "expected": [None, 2],
    },
    {
        "name": "names are counted separately",
        "window_minutes": 10,
        "threshold": 2,
        "max_names": 100,
        "hits": [
            {"name": n, "ts": ts(i)}
            for i, n in enumerate(["a.example", "b.example", "a.example", "b.example"])
        ],
        "expected": [None, None, 2, 2],
    },
    {
        "name": "least recently seen name is forgotten",
        "window_minutes": 10,
        "threshold": 2,
        "max_names": 2,
        "hits": [
            {"name": n, "ts": ts(i)}
            for i, n in enumerate(["a.example", "b.example", "c.example", "a.example"])
        ],
        "expected": [None, None, None, None],
    },
    {
        "name": "touching a name keeps it",
        "window_minutes": 10,
        "threshold": 2,
        "max_names": 2,
        "hits": [
            {"name": n, "ts": ts(i)}
            for i, n in enumerate(["a.example", "b.example", "a.example", "c.example", "a.example"])
        ],
        "expected": [None, None, 2, None, 3],
    },
    {
        "name": "threshold one",
        "window_minutes": 1,
        "threshold": 1,
        "max_names": 10,
        "hits": [{"name": "a.example", "ts": ts(0)}, {"name": "a.example", "ts": ts(5)}],
        "expected": [1, 1],
    },
]

doc = {
    "description": "Shared rule vectors; apps/api (pytest) and apps/engine (Vitest) must agree 100%. "
    "Regenerate with shared/test-vectors/generate_rules.py.",
    "normalize": normalize,
    "tracker": tracker,
    "tld": tld,
    "blocklist": blocklist_groups,
    "schedule": schedule,
    "nx_burst": nx_burst,
}
OUT.write_text(json.dumps(doc, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
total = (
    len(normalize)
    + len(tracker)
    + len(tld)
    + sum(len(g["cases"]) for g in blocklist_groups)  # type: ignore[arg-type]
    + len(schedule)
    + sum(len(n["hits"]) for n in nx_burst)  # type: ignore[arg-type]
)
print(f"wrote {OUT} ({total} vectors)")
