import json
import sys

PURE = {
    "command/atext", "command/auth_login", "command/auth_login_password",
    "command/auth_login_user", "command/auth_plain", "command/data", "command/ehlo", "command/mail",
    "command/quit", "command/rcpt", "command/reset", "command/starttls",
    "command/validate_mailbox", "command/validate_user",
    "message/build", "message/is_eight_bit", "message/stuff", "message/wire_bytes",
    "reply/feed", "reply/new", "smtp/limits",
}
EXPECTED = {
    **dict.fromkeys(PURE, []),
    **dict.fromkeys(("live/quit", "live/reset", "live/send"), ["Net"]),
    "live/open": ["Net", "Secret"],
    "message/date_now": ["Clock"],
}

with open(sys.argv[1], encoding="utf-8") as source:
    document = json.load(source)
packages = document["packages"]
if len(packages) != 1 or packages[0]["id"] != "hirsel.ai/smtp@2":
    raise SystemExit("expected exactly the packed SMTP dependency")

card = packages[0]["card"]
if sorted(card["verdict"]) != ["Clock", "Net", "Secret"]:
    raise SystemExit(f"unexpected SMTP package verdict {card['verdict']}")
reached = card["reached"]
if reached.keys() != EXPECTED.keys():
    raise SystemExit(
        f"missing exports {sorted(EXPECTED.keys() - reached.keys())}, "
        f"additional exports {sorted(reached.keys() - EXPECTED.keys())}"
    )
for export, kinds in EXPECTED.items():
    expected = {"kinds": kinds, "contained": [], "provided": [], "unresolved": None}
    if {key: reached[export][key] for key in expected} != expected:
        raise SystemExit(f"{export}: expected {expected}, got {reached[export]}")
