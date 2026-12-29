import calendar, imaplib, json, os, re, ssl, sys, time

cfg = json.load(sys.stdin)
ROOT = cfg["root"]
LETTERS = {"\\Seen": "S", "\\Answered": "R", "\\Flagged": "F", "\\Deleted": "T", "\\Draft": "D"}
SPECIAL = ("\\Sent", "\\Drafts", "\\Trash", "\\Junk", "\\Archive")
BATCH = 20


def say(kind, **fields):
    print(json.dumps(dict(kind=kind, **fields), ensure_ascii=False), flush=True)


def connect(login, password):
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    imap = imaplib.IMAP4_SSL(cfg["host"], cfg["port"], ssl_context=context, timeout=300)
    imap.login(login, password)
    return imap


def list_folders(imap):
    status, data = imap.list()
    found = []
    for line in data or []:
        text = line.decode("utf-8", "replace")
        match = re.match(r'\((?P<attrs>[^)]*)\) (?P<delim>"[^"]*"|NIL) (?P<name>.+)$', text)
        if not match:
            continue
        attrs = match.group("attrs")
        if "\\noselect" in attrs.lower() or "\\nonexistent" in attrs.lower():
            continue
        delimiter = match.group("delim").strip('"') or "/"
        name = match.group("name").strip()
        if name.startswith('"') and name.endswith('"'):
            name = name[1:-1].replace('\\"', '"').replace("\\\\", "\\")
        special = next((item for item in SPECIAL if item.lower() in attrs.lower()), "")
        found.append((name, delimiter, special))
    return found


def quote(name):
    return '"' + name.replace("\\", "\\\\").replace('"', '\\"') + '"'


def folder_dir(index, name):
    """INBOX is the Maildir itself; every other folder gets a directory whose name cannot clash"""
    return "" if name.upper() == "INBOX" else ".f%04d" % index


def maildir_name(uid, stamp, flags):
    letters = "".join(sorted(LETTERS[f] for f in flags if f in LETTERS))
    return "%d.%d.gx:2,%s" % (stamp, uid, letters)


def parse_head(head):
    flags_match = re.search(rb"FLAGS \(([^)]*)\)", head)
    flags = flags_match.group(1).decode("utf-8", "replace").split() if flags_match else []
    date_match = re.search(rb'INTERNALDATE "([^"]+)"', head)
    stamp = int(time.time())
    if date_match:
        parsed = imaplib.Internaldate2tuple(b'INTERNALDATE "' + date_match.group(1) + b'"')
        if parsed:
            stamp = calendar.timegm(parsed)
    uid_match = re.search(rb"UID (\d+)", head)
    return (int(uid_match.group(1)) if uid_match else 0), flags, stamp


def export_folder(imap, name, target, counts):
    for sub in ("cur", "new", "tmp"):
        os.makedirs(os.path.join(target, sub), exist_ok=True)
    status, _ = imap.select(quote(name), readonly=True)
    if status != "OK":
        return 0
    status, data = imap.uid("SEARCH", None, "ALL")
    uids = data[0].split() if status == "OK" and data and data[0] else []
    written = 0
    for start in range(0, len(uids), BATCH):
        batch = b",".join(uids[start:start + BATCH]).decode()
        status, rows = imap.uid("FETCH", batch, "(UID FLAGS INTERNALDATE BODY.PEEK[])")
        if status != "OK":
            counts["failed"] += len(uids[start:start + BATCH])
            say("failure", folder=name, detail="the server refused to give some messages")
            continue
        for row in rows or []:
            if not isinstance(row, tuple):
                continue
            uid, flags, stamp = parse_head(row[0])
            path = os.path.join(target, "cur", maildir_name(uid, stamp, flags))
            with open(path, "wb") as out:
                out.write(row[1])
            os.utime(path, (stamp, stamp))
            written += 1
        say("progress", folder=name, done=min(start + BATCH, len(uids)), total=len(uids))
    return written


def export_user(account):
    login, directory = account["login"], os.path.join(ROOT, account["dir"])
    counts = dict(messages=0, failed=0)
    imap = connect(login, account["password"])
    index, mapping = 0, {}
    for name, delimiter, special in list_folders(imap):
        index += 1
        sub = folder_dir(index, name)
        target = os.path.join(directory, sub) if sub else directory
        counts["messages"] += export_folder(imap, name, target, counts)
        mapping[sub] = {"name": name, "delimiter": delimiter, "special": special}
    os.makedirs(directory, exist_ok=True)
    with open(os.path.join(directory, "folders.json"), "w") as out:
        json.dump(mapping, out)
    imap.logout()
    return counts


result = {}
for account in cfg["accounts"]:
    try:
        result[account["user"]] = export_user(account)
    except Exception as error:
        result[account["user"]] = dict(messages=0, failed=-1, error=str(error)[:200])
        say("failure", user=account["user"], folder="", detail=str(error)[:200])
say("exported", accounts=result)
sys.exit(1 if any(a["failed"] != 0 for a in result.values()) else 0)
