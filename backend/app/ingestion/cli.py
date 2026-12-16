"""CLI entry point for running threat-intelligence ingestion."""
from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

from app.db.session import SessionLocal
from app.ingestion.schemas import SourceName
from app.ingestion.service import run_ingestion

ALL_SOURCES: tuple[SourceName, ...] = ("kev", "attack", "nvd")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest NVD CVE, CISA KEV, and MITRE ATT&CK data.")
    parser.add_argument(
        "--source",
        choices=("nvd", "kev", "attack", "all"),
        required=True,
        help="Source to ingest (or 'all').",
    )
    parser.add_argument("--from-file", type=Path, default=None, help="Local JSON file instead of remote fetch.")
    parser.add_argument("--cve-id", type=str, default=None, help="Specific CVE ID (NVD only).")
    parser.add_argument("--since-days", type=int, default=None, help="Modified within last N days (NVD only, 1-120).")
    parser.add_argument("--max-records", type=int, default=None, help="Maximum records to ingest per source.")
    args = parser.parse_args(argv)

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

    if args.source == "all" and args.from_file is not None:
        parser.error("--from-file cannot be combined with --source all")

    sources: tuple[SourceName, ...] = ALL_SOURCES if args.source == "all" else (args.source,)
    results: list[dict[str, object]] = []

    with SessionLocal() as session:
        for src in sources:
            run = run_ingestion(
                session,
                src,
                from_file=args.from_file,
                cve_id=args.cve_id if src == "nvd" else None,
                since_days=args.since_days if src == "nvd" else None,
                max_records=args.max_records,
            )
            results.append(
                {
                    "run_id": str(run.id),
                    "source": run.source,
                    "status": run.status,
                    "source_version": run.source_version,
                    "records_seen": run.records_seen,
                    "inserted": run.inserted,
                    "updated": run.updated,
                    "unchanged": run.unchanged,
                    "failed": run.failed,
                }
            )

    print(json.dumps(results, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
