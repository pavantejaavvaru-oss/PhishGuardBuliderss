import argparse
import csv
import ipaddress
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

REQUIRED_COLUMNS = ["url", "label", "risk_level", "pattern", "is_synthetic", "notes"]
KEYWORDS = (
    "login", "signin", "verify", "verification", "secure", "account",
    "update", "confirm", "suspend", "wallet", "password", "billing", "auth",
)

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_CSV = Path(__file__).resolve().parent / "data" / "synthetic_phishing_url_dataset_900.csv"
DEFAULT_DB = BASE_DIR / "data" / "reference.sqlite"


def extract_url_features(raw_url: str) -> dict:
    candidate = raw_url.strip()
    if "://" not in candidate:
        candidate = f"https://{candidate}"
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower()
    has_ip_host = 0
    if host:
        try:
            ipaddress.ip_address(host)
            has_ip_host = 1
        except ValueError:
            has_ip_host = 0

    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()
    has_keywords = 1 if any(k in path_and_query for k in KEYWORDS) else 0
    has_params = 1 if parsed.query else 0

    return {
        "scheme": parsed.scheme or "",
        "host": host,
        "path": parsed.path or "/",
        "query": parsed.query or "",
        "has_ip_host": has_ip_host,
        "has_keywords": has_keywords,
        "has_params": has_params,
    }


def init_db(conn: sqlite3.Connection) -> None:
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS reference_urls (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT UNIQUE NOT NULL,
            label INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            pattern TEXT NOT NULL,
            is_synthetic INTEGER NOT NULL,
            notes TEXT NOT NULL,
            scheme TEXT NOT NULL,
            host TEXT NOT NULL,
            path TEXT NOT NULL,
            query TEXT NOT NULL,
            has_ip_host INTEGER NOT NULL,
            has_keywords INTEGER NOT NULL,
            has_params INTEGER NOT NULL,
            created_at TEXT NOT NULL
        )
        """
    )
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ref_level ON reference_urls(risk_level)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_ref_pattern ON reference_urls(pattern)")
    conn.commit()


def import_csv(csv_path: Path, db_path: Path) -> tuple[int, int]:
    if not csv_path.exists():
        raise FileNotFoundError(f"CSV file not found: {csv_path}")

    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path)
    init_db(conn)

    inserted = 0
    rejected = 0
    now = datetime.now(timezone.utc).isoformat()

    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if not reader.fieldnames or any(col not in reader.fieldnames for col in REQUIRED_COLUMNS):
            conn.close()
            raise ValueError(f"CSV must contain columns: {', '.join(REQUIRED_COLUMNS)}")

        for row in reader:
            url = (row.get("url") or "").strip()
            label_raw = (row.get("label") or "").strip()
            risk_level = (row.get("risk_level") or "").strip()
            pattern = (row.get("pattern") or "").strip()
            is_syn_raw = (row.get("is_synthetic") or "").strip().lower()
            notes = (row.get("notes") or "").strip()

            if not url or label_raw not in ("0", "1") or not risk_level or not pattern:
                rejected += 1
                continue

            is_synthetic = 1 if is_syn_raw in ("1", "true", "yes") else 0
            feats = extract_url_features(url)

            cur = conn.execute(
                """
                INSERT OR IGNORE INTO reference_urls (
                    url, label, risk_level, pattern, is_synthetic, notes,
                    scheme, host, path, query, has_ip_host, has_keywords, has_params, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    url,
                    int(label_raw),
                    risk_level,
                    pattern,
                    is_synthetic,
                    notes,
                    feats["scheme"],
                    feats["host"],
                    feats["path"],
                    feats["query"],
                    feats["has_ip_host"],
                    feats["has_keywords"],
                    feats["has_params"],
                    now,
                ),
            )
            if cur.rowcount == 1:
                inserted += 1
            else:
                rejected += 1

    conn.commit()
    conn.close()
    return inserted, rejected


def main() -> None:
    parser = argparse.ArgumentParser(description="Import synthetic phishing CSV into reference.sqlite")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV, help="Path to CSV file")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB, help="Path to reference.sqlite")
    args = parser.parse_args()

    inserted, rejected = import_csv(args.csv, args.db)
    print(f"Import complete: inserted={inserted}, rejected={rejected}")


if __name__ == "__main__":
    main()
