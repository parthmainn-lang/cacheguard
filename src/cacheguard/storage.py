import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path


def location():
    return Path(os.environ.get("CACHEGUARD_HOME", "~/.cacheguard")).expanduser() / "reports.sqlite3"


def save(report):
    path = location()
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    path.touch(mode=0o600, exist_ok=True)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS reports (id INTEGER PRIMARY KEY, body TEXT NOT NULL)")
        return db.execute("INSERT INTO reports(body) VALUES (?)", (json.dumps(report),)).lastrowid


def history():
    path = location()
    if not path.exists():
        return []
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        return [dict(json.loads(body), id=i) for i, body in
                db.execute("SELECT id,body FROM reports ORDER BY id DESC")]
