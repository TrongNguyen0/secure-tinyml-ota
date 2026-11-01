"""Device registry and staged rollouts, run inside the container over SSH (no admin API on the Internet).

    alias fota='docker compose -f projects/fota/compose.yml exec -T fota python -m app.admin'
    fota enroll dev01 < dev01.pem [--group lab]   # public key read over BLE: tools/provision.py identity vibe-1a2b
    fota list | revoke dev01
    fota rollout start model vibe-s3/candidates/model-7.cose --percent 10 [--group lab] [--halt-at 0.2 --min 3]
    fota rollout widen <id> 50 | promote <id> | halt <id> | list
"""
import argparse
import re
import sys
import time

import cbor2

from .main import ARTIFACTS, TYPES, db, enroll, rollout_stats

NAME = re.compile(r"^[A-Za-z0-9._-]{1,32}$")


def manifest_of(path) -> dict:
    obj = cbor2.loads(path.read_bytes())
    return cbor2.loads((obj.value if isinstance(obj, cbor2.CBORTag) else obj)[2])


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m app.admin", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    e = sub.add_parser("enroll", help="register a device; its PEM public key on stdin")
    e.add_argument("id")
    e.add_argument("--group", default="")
    e.add_argument("--class", dest="dev_class", default="vibe-s3")
    e.add_argument("--node-class", default="stm32-l476")
    sub.add_parser("list")
    sub.add_parser("revoke").add_argument("id")
    r = sub.add_parser("rollout")
    rs = r.add_subparsers(dest="action", required=True)
    st = rs.add_parser("start")
    st.add_argument("type", choices=TYPES)
    st.add_argument("file", help="path below artifacts/, e.g. vibe-s3/candidates/model-7.cose")
    st.add_argument("--percent", type=int, default=10)
    st.add_argument("--group", default="")
    st.add_argument("--halt-at", type=float, default=0.2, help="failure ratio that halts the rollout")
    st.add_argument("--min", type=int, default=3, help="devices that must have tried before halting")
    w = rs.add_parser("widen")
    w.add_argument("id", type=int)
    w.add_argument("percent", type=int)
    for action in ("promote", "halt"):
        rs.add_parser(action).add_argument("id", type=int)
    rs.add_parser("list")
    a = ap.parse_args(argv)

    with db() as con:
        if a.cmd == "enroll":
            if not NAME.match(a.id) or not NAME.match(a.dev_class) or (a.group and not NAME.match(a.group)):
                sys.exit("id/class/group: [A-Za-z0-9._-]{1,32}")
            print(f"enrolled {a.id}, key fingerprint {enroll(a.id, sys.stdin.read(), a.group, a.dev_class, a.node_class)}"
                  " (must match the one the device shows)")
        elif a.cmd == "list":
            for row in con.execute("SELECT id, fingerprint, grp, revoked, last_seen, fw_seq, model_seq FROM devices"):
                print(dict(row))
        elif a.cmd == "revoke":
            print("revoked" if con.execute("UPDATE devices SET revoked=1 WHERE id=?", (a.id,)).rowcount else "no such device")
        elif a.action == "start":
            path = (ARTIFACTS / a.file).resolve()
            if ARTIFACTS.resolve() not in path.parents or path.parent.name != "candidates" or not path.exists():
                sys.exit("file must be an existing artifacts/<class>/candidates/<name>.cose (tools/release.py --candidate)")
            m = manifest_of(path)
            if m.get(2) != TYPES.index(a.type) + 1:
                sys.exit(f"{a.file} is not a {a.type} manifest")
            if not 1 <= a.percent <= 100 or not 0 < a.halt_at <= 1 or a.min < 1:
                sys.exit("percent 1..100, halt-at in (0, 1], min >= 1")
            con.execute("UPDATE rollouts SET status='superseded' WHERE type=? AND dev_class=? AND status='active'",
                        (a.type, path.parent.parent.name))
            after = con.execute("SELECT COALESCE(MAX(id), 0) FROM events").fetchone()[0]
            cur = con.execute("INSERT INTO rollouts (type, dev_class, file, seq, version, percent, grp, halt_ratio, "
                              "min_samples, status, created, after_event) VALUES (?,?,?,?,?,?,?,?,?,'active',?,?)",
                              (a.type, path.parent.parent.name, path.name, m[4], m.get(5), a.percent, a.group,
                               a.halt_at, a.min, time.time(), after))
            print(f"rollout {cur.lastrowid}: {a.type} seq {m[4]} to {a.percent}% of {a.group or 'all devices'}")
        elif a.action == "widen":
            n = con.execute("UPDATE rollouts SET percent=? WHERE id=? AND status='active'",
                            (max(1, min(100, a.percent)), a.id)).rowcount
            print("widened" if n else "no active rollout with that id")
        elif a.action == "promote":
            row = con.execute("SELECT * FROM rollouts WHERE id=? AND status='active'", (a.id,)).fetchone()
            if not row:
                sys.exit("no active rollout with that id")
            con.execute("UPDATE rollouts SET status='done' WHERE id=?", (a.id,))
            print(f"promoted: {row['type']} seq {row['seq']} is now offered to every {row['dev_class']} device")
        elif a.action == "halt":
            n = con.execute("UPDATE rollouts SET status='halted', note='halted by admin' WHERE id=? AND status='active'",
                            (a.id,)).rowcount
            print("halted" if n else "no active rollout with that id")
        else:
            for row in con.execute("SELECT * FROM rollouts ORDER BY id DESC").fetchall():
                tried, failed = rollout_stats(con, row)
                print(dict(row) | {"tried": tried, "failed": failed})


if __name__ == "__main__":
    main()
