"""Device registry, run inside the container over SSH (no admin API is exposed to the Internet).

    docker compose -f projects/fota/compose.yml exec fota python -m app.admin add dev01
    ... list | revoke dev01
"""
import re
import sys

from .main import add_device, db

USAGE = "usage: python -m app.admin add <id> | list | revoke <id>"

if __name__ == "__main__":
    args = sys.argv[1:]
    if args[:1] == ["add"] and len(args) == 2 and re.fullmatch(r"[A-Za-z0-9._-]{1,32}", args[1]):
        print(f"device {args[1]} token (shown once, provision it over BLE): {add_device(args[1])}")
    elif args == ["list"]:
        with db() as con:
            for r in con.execute("SELECT id, revoked, last_seen, fw_seq, model_seq FROM devices ORDER BY id"):
                print(dict(r))
    elif args[:1] == ["revoke"] and len(args) == 2:
        with db() as con:
            n = con.execute("UPDATE devices SET revoked=1 WHERE id=?", (args[1],)).rowcount
        print("revoked" if n else "no such device")
    else:
        sys.exit(USAGE)
