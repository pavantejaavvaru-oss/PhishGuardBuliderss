import argparse
import csv
import json
import random
import sqlite3
import subprocess
from collections import Counter, defaultdict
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


def load_rows(db_path: Path, csv_path: Path) -> list[tuple[str, str, int]]:
    if db_path.exists():
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        rows = conn.execute("SELECT url, risk_level, label FROM reference_urls ORDER BY id ASC").fetchall()
        conn.close()
        return [(r[0], r[1], int(r[2])) for r in rows]
    if csv_path.exists():
        with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
            return [
                (r["url"].strip(), r["risk_level"].strip(), int(r["label"]))
                for r in csv.DictReader(f)
                if r.get("url")
            ]
    raise FileNotFoundError("Neither reference.sqlite nor CSV file was found.")


def stratified_split(rows: list[tuple[str, str, int]], seed: int = 42, tune_ratio: float = 0.7):
    by_level: dict[str, list[tuple[str, str, int]]] = defaultdict(list)
    for row in rows:
        by_level[row[1]].append(row)
    rng = random.Random(seed)
    tuning: list[tuple[str, str, int]] = []
    held_out: list[tuple[str, str, int]] = []
    for lvl in sorted(by_level.keys()):
        bucket = list(by_level[lvl])
        rng.shuffle(bucket)
        cut = int(len(bucket) * tune_ratio)
        tuning.extend(bucket[:cut])
        held_out.extend(bucket[cut:])
    return tuning, held_out


def score_rows(rows: list[tuple[str, str, int]]) -> list[dict]:
    urls = [u for u, _, _ in rows]
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", NODE_SCORER_SCRIPT],
        cwd=str(BASE_DIR),
        input=json.dumps(urls),
        text=True,
        capture_output=True,
        check=True,
    )
    return json.loads(proc.stdout)


def print_report(name: str, rows: list[tuple[str, str, int]], preds: list[dict], show_fn: bool = False) -> None:
    bands = ["Safe", "Low", "Medium", "High", "Critical"]
    matrix: dict[str, Counter] = {}
    tp = fn = tn = fp = 0
    exact_matches = 0
    fn_examples: list[tuple[str, str, int]] = []

    for (url, dataset_level, label), pred in zip(rows, preds):
        predicted_band = pred["band"]
        matrix.setdefault(dataset_level, Counter())[predicted_band] += 1
        expected_band = "safe" if dataset_level == "benign_reference" else dataset_level.lower()
        if expected_band == predicted_band.lower():
            exact_matches += 1
        if label == 1:
            if predicted_band == "Safe":
                fn += 1
                fn_examples.append((url, dataset_level, pred["score"]))
            else:
                tp += 1
        else:
            if predicted_band == "Safe":
                tn += 1
            else:
                fp += 1

    print(f"\n=== {name} (n={len(rows)}) ===")
    header = f"{'Dataset Level':<16} | " + " | ".join(f"{b:>8}" for b in bands) + " | Total"
    print(header)
    print("-" * len(header))
    for lvl in sorted(matrix.keys()):
        counts = matrix[lvl]
        total = sum(counts.values())
        print(f"{lvl:<16} | " + " | ".join(f"{counts[b]:>8}" for b in bands) + f" | {total:>5}")

    print(
        f"Exact 5-band matches: {exact_matches}/{len(rows)} ({exact_matches/len(rows)*100:.1f}%) | "
        f"TN={tn}, FP={fp}, TP={tp}, FN={fn}"
    )

    if show_fn and fn_examples:
        print(f"Unique FN URL templates in {name} (strip ?sample=):")
        unique_tpls = sorted({(u.split('?sample=')[0].split('&sample=')[0], lvl, sc) for u, lvl, sc in fn_examples})
        for u, lvl, sc in unique_tpls[:20]:
            print(f"  [{lvl}, score={sc}] {u}")


def evaluate(db_path: Path = DEFAULT_DB, csv_path: Path = DEFAULT_CSV, seed: int = 42, show_tuning_fn: bool = False) -> None:
    rows = load_rows(db_path, csv_path)
    tuning, held_out = stratified_split(rows, seed=seed, tune_ratio=0.7)
    print_report(f"TUNING SET (70%, seed={seed})", tuning, score_rows(tuning), show_fn=show_tuning_fn)
    print_report(f"HELD-OUT SET (30%, seed={seed})", held_out, score_rows(held_out), show_fn=False)
    print_report("FULL DATASET (100%)", rows, score_rows(rows), show_fn=False)


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate reference URLs offline using the Node scorer")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--show-tuning-fn", action="store_true")
    args = parser.parse_args()
    evaluate(args.db, args.csv, seed=args.seed, show_tuning_fn=args.show_tuning_fn)


if __name__ == "__main__":
    main()
