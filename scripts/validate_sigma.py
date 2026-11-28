"""Validate rule parsing using upstream pySigma; no query conversion or network."""

from importlib.metadata import version
from pathlib import Path

from sigma.collection import SigmaCollection


def main() -> None:
    paths = sorted((Path(__file__).resolve().parents[1] / "rules").rglob("*.yml"))
    if not paths:
        raise SystemExit("No rules found")
    count = 0
    for path in paths:
        collection = SigmaCollection.from_yaml(path.read_text(encoding="utf-8"), collect_errors=False)
        for rule in collection.rules:
            # Force condition parsing as well as YAML/metadata construction.
            for condition in rule.detection.parsed_condition:
                _ = condition.parsed
            count += 1
    print(f"Upstream pySigma {version('pysigma')} parsed {count} rules and conditions.")


if __name__ == "__main__":
    main()
