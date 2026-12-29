import email.parser, email.policy, email.utils, hashlib, imaplib, json, os, re, ssl, sys, time

cfg = json.load(sys.stdin)
ROOT = cfg["root"]
SPECIAL = {
    "\\Sent": {"sent", "sent items", "sent messages", "sent mail"},
    "\\Drafts": {"drafts", "draft"},
    "\\Trash": {"trash", "deleted items", "deleted messages", "bin"},
    "\\Junk": {"junk", "spam", "junk mail", "junk e-mail"},
    "\\Archive": {"archive", "archives"},
}
FLAGS = {"S": "\\Seen", "R": "\\Answered", "F": "\\Flagged", "T": "\\Deleted", "D": "\\Draft"}


def say(kind, **fields):
    print(json.dumps(dict(kind=kind, **fields), ensure_ascii=False), flush=True)


# What every special folder is called when the target has none marked
CANONICAL = {"\\Sent": "Sent", "\\Drafts": "Drafts", "\\Trash": "Trash", "\\Junk": "Junk", "\\Archive": "Archive"}


def source_folders(maildir):
    """Maildir++: INBOX is the root, every other folder is a '.'-prefixed directory.
    A folders.json beside them (written by the exporter) gives the real names"""
    found = []
    named = {}
    listing = os.path.join(maildir, "folders.json")
    if os.path.isfile(listing):
        named = json.load(open(listing))
    if os.path.isdir(os.path.join(maildir, "cur")):
        found.append(("INBOX", maildir, ""))
    for entry in sorted(os.listdir(maildir)):
        path = os.path.join(maildir, entry)
        if entry.startswith(".") and os.path.isdir(os.path.join(path, "cur")):
            info = named.get(entry)
            if info:
                found.append((info["name"].replace(info.get("delimiter") or "/", "/"), path, info.get("special", "")))
            else:
                found.append((entry[1:].replace(".", "/"), path, ""))
    return found


def source_messages(path):
    for sub in ("cur", "new"):
        directory = os.path.join(path, sub)
        if not os.path.isdir(directory):
            continue
        for name in sorted(os.listdir(directory)):
            if name.startswith("."):
                continue
            flags = []
            if ":2," in name:
                flags = [FLAGS[c] for c in name.split(":2,", 1)[1] if c in FLAGS]
            elif sub == "new":
                flags = []
            yield os.path.join(directory, name), flags


def header_key(raw_headers):
    msg = email.parser.BytesParser(policy=email.policy.compat32).parsebytes(raw_headers, headersonly=True)
    mid = (msg.get("Message-ID") or "").strip()
    if mid:
        return mid.lower()
    parts = [" ".join(str(msg.get(h) or "").split()) for h in ("Date", "Subject", "From")]
    return "nid:" + hashlib.sha1("|".join(parts).encode("utf-8", "replace")).hexdigest()


def quote(name):
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def connect(user, password):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    imap = imaplib.IMAP4_SSL(cfg["host"], cfg["port"], ssl_context=context, timeout=120)
    imap.login(user, password)
    return imap


def server_folders(imap):
    status, data = imap.list()
    folders, delimiter = {}, "/"
    for line in data or []:
        text = line.decode("utf-8", "replace")
        match = re.match(r'\((?P<attrs>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)$', text)
        if not match:
            continue
        delimiter = match.group("delim").strip('"') or "/"
        name = match.group("name").strip()
        if name.startswith('"') and name.endswith('"'):
            name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        folders[name] = match.group("attrs")
    return folders, delimiter


def target_name(source, folders, delimiter, special=""):
    if source.upper() == "INBOX":
        return "INBOX"
    leaf = source.lower()
    wanted = special or next((attribute for attribute, names in SPECIAL.items() if leaf in names), "")
    if wanted:
        for name, attrs in folders.items():
            if wanted.lower() in attrs.lower():
                return name
        for name in folders:
            if name.lower() == CANONICAL[wanted].lower():
                return name
        return CANONICAL[wanted]
    return delimiter.join(source.split("/"))


def existing_keys(imap, folder):
    status, _ = imap.select(quote(folder), readonly=True)
    if status != "OK":
        return set()
    status, data = imap.uid("SEARCH", None, "ALL")
    ids = data[0].split() if status == "OK" and data and data[0] else []
    keys = set()
    for start in range(0, len(ids), 200):
        batch = b",".join(ids[start:start + 200]).decode()
        status, rows = imap.uid("FETCH", batch, "(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID DATE SUBJECT FROM)])")
        for row in rows or []:
            if isinstance(row, tuple):
                keys.add(header_key(row[1]))
    return keys


def count_in(imap, folder):
    status, data = imap.select(quote(folder), readonly=True)
    if status != "OK":
        return 0
    return int(data[0] or 0)


def copy_user(account):
    user, password, maildir = account["user"], account["password"], os.path.join(ROOT, account["dir"])
    totals = dict(found=0, copied=0, skipped=0, failed=0)
    imap = connect(user, password)
    folders, delimiter = server_folders(imap)
    expected = {}
    for source, path, special in source_folders(maildir):
        name = target_name(source, folders, delimiter, special)
        if name not in folders and name != "INBOX":
            status, _ = imap.create(quote(name))
            if status == "OK":
                imap.subscribe(quote(name))
                folders[name] = ""
        have = existing_keys(imap, name)
        messages = list(source_messages(path))
        names, count = expected.setdefault(name, ([], 0))
        names.append(source)
        expected[name] = (names, count + len(messages))
        done = 0
        for file, flags in messages:
            totals["found"] += 1
            raw = open(file, "rb").read()
            key = header_key(raw[:65536])
            if raw.startswith(b"CRYPTED") or raw[:4] == b"\x04\x22\x4d\x18":
                totals["failed"] += 1
                say("failure", user=user, folder=source, detail="the old engine wrote the message encrypted or compressed")
            elif key in have:
                totals["skipped"] += 1
            else:
                stamp = imaplib.Time2Internaldate(os.path.getmtime(file))
                try:
                    status, answer = imap.append(quote(name), "(" + " ".join(flags) + ")", stamp, raw)
                except Exception as error:
                    status, answer = "NO", [str(error).encode()]
                    imap = connect(user, password)
                if status == "OK":
                    totals["copied"] += 1
                else:
                    totals["failed"] += 1
                    say("failure", user=user, folder=source, detail=(answer[0] or b"").decode("utf-8", "replace")[:200])
            done += 1
            if done % 25 == 0 or done == len(messages):
                say("progress", user=user, folder=source, done=done, total=len(messages))
    for name, (names, count) in expected.items():
        say("folder", user=user, folder=", ".join(names), target=name, messages=count, present=count_in(imap, name))
    imap.logout()
    return totals


result = {}
for account in cfg["accounts"]:
    try:
        result[account["user"]] = copy_user(account)
    except Exception as error:
        result[account["user"]] = dict(found=0, copied=0, skipped=0, failed=-1, error=str(error)[:200])
        say("failure", user=account["user"], folder="", detail=str(error)[:200])
say("summary", accounts=result)
sys.exit(0)
