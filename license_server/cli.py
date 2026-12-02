"""CLI administration & server launcher for GLOW Flow Link License Server (WO2).

Subcommands:
- `issue  --label <name> [--expires <ISO8601|YYYY-MM-DD>] [--db <path>] [--json]`
- `revoke (--label <name> | --id <int> | --prefix <sha256_hex>) [--db <path>] [--json]`
- `list   [--db <path>] [--json]`
- `audit  [--limit 50] [--label <name>] [--db <path>] [--json]`
- `serve  [--host 127.0.0.1] [--tailscale] [--port 18092] [--db <path>] [--allow-unsafe-bind]`
"""

import argparse
import json
import sys

from . import DEFAULT_PORT, SERVICE_NAME, VERSION
from .db import LicenseDB, default_db_path
from .server import create_license_server, detect_tailscale_ipv4, resolve_serve_host


def build_parser():
    parser = argparse.ArgumentParser(
        prog="python3 -m license_server",
        description="GLOW Flow Link License Server v%s (100%% Python stdlib)" % VERSION,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_issue = sub.add_parser("issue", help="Phat hanh 1 license key moi (chi hien 1 lan)")
    p_issue.add_argument("--label", required=True, help="Nhan nguoi dung / may (vd: tester-01)")
    p_issue.add_argument(
        "--expires",
        default=None,
        help="Thoi diem het han ISO-8601 UTC hoac YYYY-MM-DD (bo trong = khong thoi han)",
    )
    p_issue.add_argument("--db", default=None, help="Duong dan SQLite DB")
    p_issue.add_argument("--json", action="store_true", help="Xuat JSON")

    p_revoke = sub.add_parser("revoke", help="Thu hoi license key tuc thi")
    p_revoke.add_argument("--label", default=None, help="Thu hoi theo label")
    p_revoke.add_argument("--id", type=int, default=None, dest="key_id", help="Thu hoi theo ID")
    p_revoke.add_argument(
        "--prefix",
        default=None,
        dest="key_hash_prefix",
        help="Thu hoi theo 6..64 ky tu dau cua SHA-256",
    )
    p_revoke.add_argument("--db", default=None, help="Duong dan SQLite DB")
    p_revoke.add_argument("--json", action="store_true", help="Xuat JSON")

    p_list = sub.add_parser("list", help="Liet ke danh sach license (khong chua key goc)")
    p_list.add_argument("--db", default=None, help="Duong dan SQLite DB")
    p_list.add_argument("--json", action="store_true", help="Xuat JSON")

    p_audit = sub.add_parser("audit", help="Xem nhat ky kiem tra license (audit_log)")
    p_audit.add_argument("--limit", type=int, default=50, help="So dong toi da (mac dinh 50)")
    p_audit.add_argument("--label", default=None, help="Loc theo label")
    p_audit.add_argument("--db", default=None, help="Duong dan SQLite DB")
    p_audit.add_argument("--json", action="store_true", help="Xuat JSON")

    p_serve = sub.add_parser("serve", help="Chay HTTP License Server (:18092)")
    p_serve.add_argument("--host", default=None, help="Dia chi bind (mac dinh 127.0.0.1)")
    p_serve.add_argument(
        "--tailscale",
        action="store_true",
        help="Tu dong bind dia chi Tailscale 100.64.0.0/10 (fallback 127.0.0.1 neu chua bat)",
    )
    p_serve.add_argument("--port", type=int, default=DEFAULT_PORT, help="Cong TCP (mac dinh 18092)")
    p_serve.add_argument("--db", default=None, help="Duong dan SQLite DB")
    p_serve.add_argument(
        "--allow-unsafe-bind",
        action="store_true",
        help="Cho phep bind ngoai loopback/Tailscale (khong khuyen nghi)",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    db_path = args.db or default_db_path()

    if args.command == "issue":
        db = LicenseDB(db_path=db_path)
        issued = db.issue_key(label=args.label, expires_at=args.expires)
        if args.json:
            print(json.dumps(issued, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            print("== GLOW Flow Link License Issued ==")
            print("ID          : %d" % issued["id"])
            print("Label       : %s" % issued["label"])
            print("Key (SAVE!) : %s" % issued["key"])
            print("SHA-256[0:8]: %s" % issued["key_prefix"])
            print("Issued At   : %s" % issued["issued_at"])
            print("Expires At  : %s" % (issued["expires_at"] or "NEVER"))
            print("Luu y: Key goc chi hien DUNG 1 LAN nay va khong luu trong SQLite.")
        return 0

    if args.command == "revoke":
        db = LicenseDB(db_path=db_path)
        res = db.revoke_key(
            label=args.label,
            key_id=args.key_id,
            key_hash_prefix=args.key_hash_prefix,
        )
        if args.json:
            print(json.dumps(res, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            print(
                "Revoked %d key(s): ids=%s at %s"
                % (res["matched"], res["revoked_ids"], res["revoked_at"])
            )
        return 0 if res["matched"] > 0 else 1

    if args.command == "list":
        db = LicenseDB(db_path=db_path)
        items = db.list_keys()
        if args.json:
            print(json.dumps(items, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            if not items:
                print("(Chua co license key nao trong DB)")
            for row in items:
                status = "REVOKED" if row["revoked"] else "ACTIVE"
                print(
                    "#%d [%s] label=%s sha256_prefix=%s issued=%s expires=%s last_seen=%s"
                    % (
                        row["id"],
                        status,
                        row["label"],
                        row["key_prefix"],
                        row["issued_at"],
                        row["expires_at"] or "-",
                        row["last_seen_at"] or "-",
                    )
                )
        return 0

    if args.command == "audit":
        db = LicenseDB(db_path=db_path)
        rows = db.list_audit(limit=args.limit, label=args.label)
        if args.json:
            print(json.dumps(rows, indent=2, sort_keys=True, ensure_ascii=False))
        else:
            if not rows:
                print("(Chua co ban ghi audit_log)")
            for row in rows:
                verdict = "ALLOW" if row["allow"] else "DENY"
                print(
                    "[%s] %s reason=%s ip=%s label=%s prefix=%s machine=%s ver=%s"
                    % (
                        row["ts"],
                        verdict,
                        row["reason"],
                        row["ip"],
                        row["label"] or "-",
                        row["key_sha256_prefix"] or "-",
                        row["machine_id"] or "-",
                        row["client_version"] or "-",
                    )
                )
        return 0

    if args.command == "serve":
        try:
            bind_host = resolve_serve_host(
                host=args.host,
                use_tailscale=bool(args.tailscale),
                allow_unsafe=bool(args.allow_unsafe_bind),
            )
            if args.tailscale and not args.host and detect_tailscale_ipv4() is None:
                sys.stderr.write(
                    "[license-server] Tailscale IP chua san sang; fallback an toan ve 127.0.0.1\n"
                )
            httpd = create_license_server(
                host=bind_host,
                port=args.port,
                db_path=db_path,
                allow_unsafe_bind=bool(args.allow_unsafe_bind),
            )
        except ValueError as exc:
            sys.stderr.write("[license-server] %s\n" % exc)
            return 2

        actual_host, actual_port = httpd.server_address[:2]
        print(
            "[%s v%s] Listening on http://%s:%d (db=%s)"
            % (SERVICE_NAME, VERSION, actual_host, actual_port, httpd.license_db.db_path),
            flush=True,
        )
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            httpd.server_close()
        return 0

    return 2
