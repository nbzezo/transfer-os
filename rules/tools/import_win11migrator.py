"""Chuyển danh mục của Win11Migrator (MIT) sang rules/ của Transfer OS.

Cách chạy (Python 3.10+, không cần thư viện ngoài):
    1. Tải 3 file từ https://github.com/AuthorityGate/Win11Migrator (thư mục Config/):
       AppProfileCatalog.json, WingetIdMap.json, ExcludedApps.json  -> vào một thư mục SRC
    2. python -I rules/tools/import_win11migrator.py SRC <commit-sha>
    3. cargo test -p tos-apps   (kiểm mọi quy tắc sinh ra)

Chỉ ghi đè quy tắc có source bắt đầu bằng "win11migrator@"; quy tắc tự viết (source "tos") giữ nguyên.
"""

import json
import re
import sys
from pathlib import Path

RULES = Path(__file__).resolve().parent.parent
PATH_VARS = ("%USERPROFILE%", "%APPDATA%", "%LOCALAPPDATA%", "%PROGRAMDATA%",
             "%PROGRAMFILES%", "%PROGRAMFILES(X86)%")
# File trình duyệt Chromium mã hóa bằng khóa gắn máy (DPAPI/App-Bound): chép sang máy mới
# không giải mã được, và chép "Local State" còn đè khóa của trình duyệt mới -> mất đăng nhập.
DPAPI_BOUND = ("\\Login Data", "\\Local State", "\\Cookies", "\\Web Data")
# Thư mục khóa/bí mật DPAPI của Windows: không chép chính nó và mọi thứ bên dưới (so theo thành phần, không phân biệt
# hoa thường). Credential Manager do collector P2-13 (tos-win/src/settings/credential.rs) chuyển qua API, chỉ mục
# Generic; quy tắc nhập hết files thì bị bỏ. Thư mục cha của chúng: test repo_rules_secrets.rs bắt.
DPAPI_DIRS = ("\\microsoft\\credentials", "\\microsoft\\protect", "\\microsoft\\vault")
DPAPI_NOTE = ("Không chép mật khẩu/cookie: mã hóa gắn với máy cũ. "
              "Hướng dẫn người dùng bật đồng bộ tài khoản trình duyệt (xem P4-8).")
DPAPI_DIRS_NOTE = ("Không chép Credential Manager/khóa DPAPI: gắn với máy cũ; "
                   "mục Generic của Credential Manager do collector riêng chuyển.")
# Mục danh mục gốc không sinh quy tắc nữa (slug -> lý do): đã gộp hoặc đổi tên thành quy tắc tự viết.
RETIRED = {
    "qbittorrent-settings": "gộp vào qbittorrent",
    "windows-task-scheduler-custom-tasks": "đổi tên thành windows-task-manager-settings (chép cài đặt Task Manager)",
}
WINGET_ID = re.compile(r"^[A-Za-z0-9_+\-]+(\.[A-Za-z0-9_+\-]+)+$")


def dpapi_file(path: str) -> bool:
    """File trình duyệt gắn máy (theo tên cuối, không phân biệt hoa thường)."""
    low = path.lower().replace("/", "\\").rstrip("\\")
    return low.endswith(tuple(b.lower() for b in DPAPI_BOUND))


def dpapi_dir(path: str) -> bool:
    """Bằng hoặc nằm dưới một thư mục DPAPI_DIRS (so theo thành phần, `/` như `\\`)."""
    low = path.lower().replace("/", "\\").rstrip("\\") + "\\"
    return any(d + "\\" in low for d in DPAPI_DIRS)


def slug(name: str) -> str:
    # Giống tos_apps::slug: chữ thường ASCII + chữ số, còn lại gộp thành một "-".
    out = ""
    for c in name.lower():
        if c.isascii() and c.isalnum():
            out += c
        elif out and not out.endswith("-"):
            out += "-"
    return out.rstrip("-")


def load(path: Path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path: Path, data) -> None:
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")


def main(src: Path, commit: str) -> None:
    # Console Windows (và runner CI) mặc định cp1252, in tiếng Việt sẽ lỗi. Đặt ở đây chứ không chỉ ở __main__
    # vì test gọi thẳng main(). stdout bị thay bằng đối tượng không có reconfigure (StringIO) thì để nguyên.
    reconfigure = getattr(sys.stdout, "reconfigure", None)
    if reconfigure is not None:
        reconfigure(encoding="utf-8")
    source = f"win11migrator@{commit[:12]}"
    winget = {k: v for k, v in load(src / "WingetIdMap.json").items()
              if not k.startswith("_") and isinstance(v, str) and WINGET_ID.match(v)}

    rules: dict[str, dict] = {}
    skipped = []
    for e in load(src / "AppProfileCatalog.json"):
        name = e["Name"].strip()
        matches = [m for m in e.get("DisplayMatch", []) if m != "__always__"]
        files = [f for f in e.get("Files", []) if f.startswith(PATH_VARS)]
        dropped = [f for f in files if dpapi_file(f)]
        dropped_dirs = [f for f in files if dpapi_dir(f)]
        files = [f for f in files if f not in dropped and f not in dropped_dirs]
        registry = [r.replace("HKCU:\\", "HKCU\\").replace("HKLM:\\", "HKLM\\").rstrip("\\")
                    for r in e.get("Registry", [])]
        if slug(name) in RETIRED:
            skipped.append(name)
            continue
        if not files and not registry:
            skipped.append(name)  # làm bằng collector cài đặt riêng (Phase 2) hoặc chưa đủ thông tin
            continue
        keys = [name.lower()] + [m.strip("*").strip().lower() for m in matches]
        rule = rules.setdefault(slug(name), {
            "name": name,
            "category": e.get("Category", "Other"),
            "display_match": [],
            "always": "__always__" in e.get("DisplayMatch", []),
            "winget_id": next((winget[k] for k in keys if k in winget), None),
            "files": [],
            "registry": [],
            "sensitive": bool(e.get("RequiresConsent", False)),
            "notes": [],
            "source": source,
        })
        # Tên trùng trong danh mục gốc: gộp lại.
        for key, vals in (("display_match", matches), ("files", files), ("registry", registry)):
            rule[key] += [v for v in vals if v not in rule[key]]
        notes = [e.get("Note")] + ([DPAPI_NOTE] if dropped else []) + ([DPAPI_DIRS_NOTE] if dropped_dirs else [])
        for note in notes:
            if note and note not in rule["notes"]:
                rule["notes"].append(note)

    apps = RULES / "apps"
    apps.mkdir(exist_ok=True)
    for old in apps.glob("*.json"):
        if load(old).get("source", "").startswith("win11migrator@"):
            old.unlink()
    for s, rule in sorted(rules.items()):
        target = apps / f"{s}.json"
        if target.exists():
            print(f"giữ quy tắc tự viết: {target.name}")
            continue
        write(target, rule)

    write(RULES / "winget-map.json", dict(sorted(winget.items())))
    write(RULES / "excluded.json", [p for p in load(src / "ExcludedApps.json") if p.strip()])
    print(f"{len(rules)} quy tắc, {len(winget)} mã winget; bỏ qua {len(skipped)}: {', '.join(skipped)}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(Path(sys.argv[1]), sys.argv[2])
