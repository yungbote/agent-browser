"""Commit one public synthetic v10 value into an already owned Chrome store."""

import json
import pathlib
import sqlite3
import sys

def commit():
    store = pathlib.Path(sys.argv[1])
    assert store.is_file(), "the synthetic Chrome store already exists"
    database = sqlite3.connect(store.as_uri() + "?mode=rw", uri=True)
    try:
        return update(database)
    finally:
        database.close()


def update(database):
    mode = database.execute("PRAGMA journal_mode=WAL").fetchone()[0]
    value = b"v10" + bytes.fromhex(
        "84eccf4f08805deb91dff1b6d7ff1589a0c3c2349b1fe48c6d536fd1267088e2"
    )
    rows = database.execute(
        "UPDATE logins SET password_value=? WHERE length(password_value)>0", (value,)
    ).rowcount
    assert rows == 1, "exactly one synthetic sign-in is changed"
    database.commit()
    assert database.execute(
        "SELECT count(*) FROM logins WHERE password_value=?", (value,)
    ).fetchone()[0] == 1
    return {"committedRows": rows, "walMode": mode == "wal"}


try:
    print(json.dumps(commit()))
except Exception as error:
    print(json.dumps({"errorKind": type(error).__name__, "sqliteCode": getattr(error, "sqlite_errorname", None)}))
    sys.exit(1)
