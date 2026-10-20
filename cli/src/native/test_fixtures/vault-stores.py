"""Clone only the synthetic stopped Chrome store for the ignored vault journey."""

import pathlib
import sqlite3
import sys

root = pathlib.Path(sys.argv[1])
profile = sys.argv[2]
source = sqlite3.connect((root / profile / "Login Data").as_uri() + "?mode=ro", uri=True)
try:
    for relative, ciphertext in [
        (pathlib.Path(profile) / "Login Data For Account", "3e20baf9ba1ce721ce03a1383dc8082c"),
        (pathlib.Path("Auxiliary") / "Login Data", "f6e214542bb2b0881cfbf2c26d49ddf1"),
    ]:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        database = sqlite3.connect(target)
        source.backup(database)
        database.execute(
            "UPDATE logins SET password_value = ?, username_value = 'synthetic-other', "
            "signon_realm = 'https://vault-fixture.invalid/', "
            "origin_url = 'https://vault-fixture.invalid/', "
            "action_url = 'https://vault-fixture.invalid/' WHERE length(password_value) > 0",
            (b"v10" + bytes.fromhex(ciphertext),),
        )
        database.commit()
        database.close()
finally:
    source.close()
