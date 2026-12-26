import argparse
import csv
import json
import sqlite3
import subprocess
from collections import Counter
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_DB = BASE_DIR / "data" / "reference.sqlite"
DEFAULT_CSV = Path(__file__).resolve().parent / "data" / "synthetic_phishing_url_dataset_900.csv"

NODE_SCORER_SCRIPT = r"""
import { validateSubmittedUrl } from './src/security/ssrf.js';
import { parseDomainHierarchy } from './src/services/dns.service.js';
import { evaluateExplainableIndicators } from './src/services/explainableDetector.service.js';

let input = '';
process.stdin.on('data', (chunk) => { input += chunk; });
process.stdin.on('end', () => {
  const urls = JSON.parse(input);
  const results = urls.map((u) => {
    const check = validateSubmittedUrl(u);
    if (!check.valid) return { score: 0, band: 'Safe', error: check.error };
    const dnsResult = {
      ...parseDomainHierarchy(check.hostname),
      aRecords: [],
      aaaaRecords: [],
      blockedPrivateIps: [],
      dnsRebindingBlocked: false,
      lookupStatus: check.isPrivateOrInternalHost ? 'skipped_ssrf' : 'offline',
    };
    const res = evaluateExplainableIndicators({
      parsedUrl: check.parsed,
      dnsResult,
      threatIntel: { providers: [] },
    });
    return { score: res.riskScore, band: res.riskBandLabel };
  });
  process.stdout.write(JSON.stringify(results));
});
"""


def load_rows(db_path: Path, csv_path: Path) -> list[tuple[str, str]]:
    if db_path.exists():
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        rows = conn.execute("SELECT url, risk_level FROM reference_urls ORDER BY id ASC").fetchall()
        conn.close()
        return [(r[0], r[1]) for r in rows]
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            return [(r["url"].strip(), r["risk_level"].strip()) for r in csv.DictReader(f) if r.get("url")]
    raise FileNotFoundError("Neither reference.sqlite nor CSV file was found.")


def evaluate(db_path: Path = DEFAULT_DB, csv_path: Path = DEFAULT_CSV) -> None:
    rows = load_rows(db_path, csv_path)
    urls = [u for u, _ in rows]

    proc = subprocess.run(
        ["node", "--input-type=module", "-e", NODE_SCORER_SCRIPT],
        cwd=str(BASE_DIR),
        input=json.dumps(urls),
        text=True,
        capture_output=True,
        check=True,
    )
    preds = json.loads(proc.stdout)

    bands = ["Safe", "Low", "Medium", "High", "Critical"]
    matrix: dict[str, Counter] = {}
    mismatches = 0

    for (_, dataset_level), pred in zip(rows, preds):
        predicted_band = pred["band"]
        matrix.setdefault(dataset_level, Counter())[predicted_band] += 1
        if dataset_level.lower() != predicted_band.lower():
            mismatches += 1

    header = f"{'Dataset Level':<16} | " + " | ".join(f"{b:>8}" for b in bands) + " | Total"
    print(header)
    print("-" * len(header))
    for lvl in sorted(matrix.keys()):
        counts = matrix[lvl]
        total = sum(counts.values())
        row_str = f"{lvl:<16} | " + " | ".join(f"{counts[b]:>8}" for b in bands) + f" | {total:>5}"
        print(row_str)

    print(f"\nTotal evaluated: {len(rows)}, Exact band mismatches: {mismatches}")


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate all reference URLs offline using the Node scorer")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    args = parser.parse_args()
    evaluate(args.db, args.csv)


if __name__ == "__main__":
    main()
