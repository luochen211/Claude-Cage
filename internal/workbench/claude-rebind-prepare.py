"""Sign out one stopped account's clients without replacing their profiles."""
import json
import os
from pathlib import Path
import re
import shutil
import sys
from tempfile import NamedTemporaryFile


def checked(path):
    if path.is_symlink() or path.resolve() != path:
        raise ValueError("linked account data")
    return path


def remove(path):
    checked(path)
    if path.is_dir():
        shutil.rmtree(path)
    else:
        path.unlink(missing_ok=True)


def remove_db(path):
    for suffix in ("", "-wal", "-shm", "-journal"):
        remove(path.with_name(path.name + suffix))


def forget_fields(path, names):
    if not checked(path).is_file():
        return
    settings = json.loads(path.read_bytes())
    if not isinstance(settings, dict):
        raise ValueError("invalid account settings")
    kept = {key: value for key, value in settings.items()
            if key.lower().split(":")[0] not in names}
    if kept == settings:
        return
    tmp = NamedTemporaryFile(dir=path.parent, delete=False)
    try:
        with tmp:
            tmp.write(json.dumps(kept, ensure_ascii=False).encode())
        os.replace(tmp.name, path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def chromium(profile):
    # Keep History, Bookmarks, Preferences, extensions and saved passwords.
    for name in ("Cookies", "Network/Cookies"):
        remove_db(profile / name)
    for name in ("Local Storage", "Session Storage", "IndexedDB", "Service Worker",
                 "WebStorage", "Sessions", "Last Session", "Current Session",
                 "Last Tabs", "Current Tabs"):
        remove(profile / name)


def browser(base):
    home = base / "home"
    firefox = home / ".mozilla/firefox/default"
    for name in ("cookies.sqlite", "webappsstore.sqlite"):
        remove_db(firefox / name)
    for name in ("sessionstore.jsonlz4", "sessionstore-backups", "sessionstore.js"):
        remove(firefox / name)
    # Leave extension storage, history and bookmarks (places.sqlite) alone.
    storage = checked(firefox / "storage/default")
    if storage.is_dir():
        for origin in storage.iterdir():
            if origin.name.startswith(("https+++", "http+++")):
                remove(origin)
    chrome = checked(home / ".config/google-chrome")
    if chrome.is_dir():
        for profile in chrome.iterdir():
            if re.fullmatch(r"Default|Profile [0-9]+", profile.name):
                chromium(checked(profile))
    for name in ("browser-session.pending", "browser-authorization.json"):
        remove(base / name)


def desktop(profile):
    chromium(profile)
    for name in ("ant-did", "fcache", "anthropic-device-id", "sentry", "Crashpad", "logs"):
        remove(profile / name)
    if checked(profile).is_dir():
        for entry in profile.iterdir():
            if entry.name.startswith("umber-finch"):
                remove(entry)
    forget_fields(profile / "config.json", {"oauth", "auth", "sessionkey", "accesstoken", "refreshtoken"})


def main(guest, browser_id, *desktops):
    def valid(value):
        return re.fullmatch("[a-f0-9]{24}", value)
    if not valid(guest) or (browser_id and not valid(browser_id)) or any(
            item and item != "default" and not valid(item) for item in desktops):
        raise ValueError("invalid account")
    home = Path.home().resolve()
    share = home / ".local/share"
    displays = share / "desktop-profiles"
    base = checked(share / "workbench/claude-accounts" / guest)
    config = checked(base / "config")
    if browser_id:
        browser(checked(displays / browser_id))
    for instance in desktops:
        # Keep .local/state/desktop-identities so a follow-up rebind with
        # import_desktop_history=True can still locate the previous account UUID.
        if instance == "default":
            desktop(home / ".config/Claude")
        elif instance:
            folder = checked(displays / instance)
            desktop(folder / "data")
            desktop(folder / "home/.config/Claude")
            remove(folder / "authorization.json")
    forget_fields(config / ".claude.json", {"oauthaccount", "primaryapikey"})
    remove(config / ".credentials.json")
    remove(base / "quota.json")


if __name__ == "__main__":
    main(*sys.argv[1:])
