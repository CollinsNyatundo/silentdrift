"""Deterministic CSV builders shared by the V&V regression and metamorphic tests."""

from __future__ import annotations

ADULT_HEADER = [
    "age",
    "workclass",
    "fnlwgt",
    "education",
    "education-num",
    "marital-status",
    "occupation",
    "relationship",
    "race",
    "sex",
    "capital-gain",
    "capital-loss",
    "hours-per-week",
    "native-country",
    "income",
]

_WORKCLASS = [" Private", " Private", " Self-emp-not-inc", " Local-gov", " State-gov"]
_EDU = [(" HS-grad", 9), (" Bachelors", 13), (" Some-college", 10), (" Masters", 14)]
_MARITAL = [" Married-civ-spouse", " Never-married", " Divorced"]
_OCC = [" Adm-clerical", " Exec-managerial", " Craft-repair", " Sales", " Prof-specialty"]
_REL = [" Husband", " Not-in-family", " Own-child", " Wife"]
_RACE = [" White", " White", " White", " Black", " Asian-Pac-Islander"]
_SEX = [" Male", " Male", " Female"]


def adult_like_rows(n: int = 600) -> list[list[str]]:
    """Census-style records with the leading-space values UCI's adult.data uses."""
    rows: list[list[str]] = []
    for i in range(n):
        edu, edu_num = _EDU[(i * 7) % len(_EDU)]
        rows.append(
            [
                str(17 + (i * 13) % 60),
                _WORKCLASS[(i * 3) % len(_WORKCLASS)],
                str(12285 + (i * 7919) % 1_400_000),
                edu,
                str(edu_num),
                _MARITAL[(i * 5) % len(_MARITAL)],
                _OCC[(i * 11) % len(_OCC)],
                _REL[(i * 2) % len(_REL)],
                _RACE[(i * 17) % len(_RACE)],
                _SEX[(i * 19) % len(_SEX)],
                str((i * 31) % 5000 if i % 9 == 0 else 0),
                "0",
                str(20 + (i * 3) % 40),
                " United-States",
                " >50K" if i % 4 == 0 else " <=50K",
            ]
        )
    return rows


def to_csv_bytes(rows: list[list[str]], header: list[str] | None = None, *, newline: str = "\n") -> bytes:
    lines = ([",".join(header)] if header is not None else []) + [",".join(r) for r in rows]
    return (newline.join(lines) + newline).encode("utf-8")
