// Sample agent data in the real contract shapes (types.ts), so screens built on mock mode work unchanged with the agent.
import type { Item, Manifest, Report, Sid } from "./types";

const LAN: Sid = "S-1-5-21-3623811015-3361044348-30300820-1001";
const MINH: Sid = "S-1-5-21-3623811015-3361044348-30300820-1002";
const GB = 1024 ** 3;
// FILETIME as a string (exceeds 2^53): 2024-06-01 08:00 UTC.
const FT = "133616832000000000";

let nextId = 0;
const profile = (sid: Sid) => ({ kind: "profile" as const, value: sid });

function dir(group: string, owner: Sid, rel: string): Item {
  return {
    id: nextId++,
    group,
    context: "admin",
    owner,
    kind: { type: "directory", path: { root: profile(owner), rel }, attributes: 16 },
  };
}

function file(group: string, owner: Sid, rel: string, size: number): Item {
  return {
    id: nextId++,
    group,
    context: "admin",
    owner,
    kind: {
      type: "file",
      path: { root: profile(owner), rel },
      size,
      attributes: 32,
      created_ft: FT,
      modified_ft: FT,
      alt_streams: rel.endsWith(".pdf") ? [{ name: "Zone.Identifier", size: 26 }] : [],
    },
  };
}

const items: Item[] = [
  dir("Tài liệu", LAN, "Documents"),
  file("Tài liệu", LAN, "Documents\\Bao cao Q3.xlsx", 2_400_000),
  file("Tài liệu", LAN, "Documents\\Hop dong 2024.pdf", 845_000),
  dir("Ảnh", LAN, "Pictures"),
  file("Ảnh", LAN, "Pictures\\2024\\Da Lat\\IMG_4821.HEIC", 3_100_000),
  file("Video", LAN, "Videos\\Tat nien.mp4", Math.round(12.4 * GB)),
  dir("Màn hình nền", LAN, "Desktop"),
  file("Màn hình nền", LAN, "Desktop\\Ghi chu.txt", 1_200),
  file("Tài liệu", MINH, "Documents\\Luan van.docx", 5_600_000),
  {
    id: nextId++,
    group: "Zalo",
    context: "admin",
    owner: LAN,
    kind: {
      type: "registry_key",
      hive: { kind: "user", sid: LAN },
      key: "Software\\Zalo",
      view: "native",
      values: [{ name: "Language", data: { type: "sz", value: "vi" } }],
    },
  },
  {
    id: nextId++,
    group: "Wi-Fi",
    context: "admin",
    owner: null,
    kind: { type: "setting", kind: "wifi_profile", name: "VanPhong-5G", payload: {} },
  },
  {
    id: nextId++,
    group: "Máy in",
    context: "user",
    owner: LAN,
    kind: { type: "setting", kind: "printer", name: "HP LaserJet M404", payload: {} },
  },
  {
    id: nextId++,
    group: "Biến môi trường",
    context: "user",
    owner: LAN,
    kind: { type: "setting", kind: "env_var", name: "PATH (user)", payload: {} },
  },
  // Git: one part from its rule, one sensitive (rule), one guessed (heuristic), one both (ADR 0013 mục 1).
  file("Git", LAN, ".gitconfig", 1_800),
  file("Git", LAN, ".git-credentials", 120),
  dir("Git", LAN, ".config\\git"),
  dir("Git", LAN, ".ssh"),
];

const zaloKey = items.find((i) => i.group === "Zalo")!.id;
const [gitConfig, gitCredentials, gitDir, sshDir] = items.filter((i) => i.group === "Git").map((i) => i.id);

export const MANIFEST: Manifest = {
  schema_version: 1,
  package_id: "mock-20241209-0800",
  created_unix: 1733731200,
  source: {
    hostname: "LAPTOP-KETOAN",
    os_product: "Windows 11 Pro",
    os_display_version: "24H2",
    os_build: 26100,
    arch: "x64",
    locale: "vi-VN",
  },
  users: [
    { sid: LAN, account: "LAPTOP-KETOAN\\lan", profile_dir: "C:\\Users\\lan", is_domain: false },
    { sid: MINH, account: "LAPTOP-KETOAN\\minh", profile_dir: "C:\\Users\\minh", is_domain: false },
  ],
  items,
  apps: [
    {
      id: 1,
      name: "Zalo",
      version: "24.11.1",
      publisher: "VNG Corp.",
      sources: ["uninstall_key", "winget"],
      winget_id: "VNG.ZaloPC",
      winget_match: { how: "rule", confidence: 100 },
      rule: "zalo",
      tier: "green",
      reasons: ["Có trên winget và có quy tắc chép cài đặt"],
      strategy: "reinstall",
      components: [zaloKey],
    },
    {
      id: 2,
      name: "MISA SME 2023",
      version: "R12",
      publisher: "MISA JSC",
      install_dir: { root: { kind: "program_files_x86" }, rel: "MISA Group\\MISA SME.NET 2023" },
      sources: ["uninstall_key", "program_files"],
      tier: "yellow",
      reasons: ["Không có trên winget, sẽ chép nguyên khối"],
      strategy: "copy_whole",
      components: [],
    },
    {
      id: 3,
      name: "Kaspersky Standard",
      version: "21.19",
      publisher: "Kaspersky",
      sources: ["uninstall_key"],
      tier: "red",
      reasons: ["Phần mềm diệt virus có driver, phải cài lại bằng tay"],
      strategy: "manual_only",
      components: [],
    },
    {
      id: 4,
      name: "Git",
      version: "2.47.1",
      publisher: "The Git Development Community",
      install_dir: { root: { kind: "program_files" }, rel: "Git" },
      sources: ["uninstall_key", "program_files"],
      // Found by name only: below the planner's threshold, so the GUI says "chưa xác minh".
      winget_id: "Git.Git",
      winget_match: { how: "fuzzy", confidence: 60 },
      rule: "git",
      tier: "yellow",
      reasons: ["Mã winget tìm theo tên, chưa chắc đúng", "Sẽ chép nguyên khối chương trình"],
      strategy: "copy_whole",
      components: [gitConfig, gitCredentials, gitDir, sshDir],
      guessed: [gitDir, sshDir],
      sensitive: [gitCredentials, sshDir],
      notes: ["Đăng nhập lại GitHub trong Git Credential Manager sau khi chuyển."],
    },
  ],
};

/**
 * `MANIFEST` where MISA SME 2023 (copied whole) brings its install folder: the folder, its exe and a licence key a
 * rule marks sensitive (ADR 0014 mục 8 bước 3). Tests turn it on with `TREE_SAMPLE` of mock.ts; the
 * other screens keep the plain sample so their counts stay put.
 */
export const TREE_MANIFEST: Manifest = (() => {
  const misaDir = "MISA Group\\MISA SME.NET 2023";
  const at = (rel: string) => ({ root: { kind: "program_files_x86" as const }, rel });
  const first = Math.max(...MANIFEST.items.map((i) => i.id)) + 1;
  const tree: Item[] = [
    {
      id: first,
      group: "MISA SME 2023",
      context: "admin",
      owner: null,
      kind: { type: "directory", path: at(misaDir), attributes: 16 },
    },
    ...["MISA.SME.exe", "license.key"].map((name, n): Item => ({
      id: first + 1 + n,
      group: "MISA SME 2023",
      context: "admin",
      owner: null,
      kind: {
        type: "file",
        path: at(`${misaDir}\\${name}`),
        size: name.endsWith(".exe") ? 48_000_000 : 2_048,
        attributes: 32,
        created_ft: FT,
        modified_ft: FT,
        alt_streams: [],
      },
    })),
  ];
  return {
    ...MANIFEST,
    items: [...MANIFEST.items, ...tree],
    apps: MANIFEST.apps.map((a) =>
      a.name === "MISA SME 2023" ? { ...a, components: tree.map((i) => i.id), sensitive: [first + 2] } : a,
    ),
  };
})();

/** Report for `MANIFEST` with everything selected. */
export function report(packageId: string): Report {
  return {
    package_id: packageId,
    started_unix: 1733731200,
    finished_unix: 1733733660,
    results: items.map((i) =>
      i.kind.type === "setting" && i.kind.kind === "printer"
        ? { id: i.id, status: "manual", message: "Máy in cục bộ: cần cài driver trên máy mới" }
        : { id: i.id, status: "done" },
    ),
    manual_tasks: [
      {
        app: 3,
        title: "Cài lại Kaspersky Standard",
        detail: "Phần mềm diệt virus không chuyển được; tải từ trang hãng.",
      },
      { title: "Cài driver máy in HP LaserJet M404", detail: "Tải driver từ trang HP rồi thêm máy in trong Cài đặt." },
      { title: "Đăng nhập lại OneDrive", detail: "Tệp trên OneDrive không chép; đăng nhập để đồng bộ lại." },
      // What the agent adds for a launch check that did not pass (ADR 0014 mục 9, PR C).
      {
        app: 2,
        title: "Kiểm tra MISA SME 2023",
        detail:
          "Máy mới thiếu thư viện (DLL) hoặc bộ chạy (runtime) mà ứng dụng cần. Cài bộ chạy theo hướng dẫn của hãng rồi mở lại ứng dụng.",
      },
    ],
    // The two apps copied whole (`copy_whole`), each run once in the user's session (ADR 0014 mục 9).
    apps: [
      {
        app: 2,
        name: "MISA SME 2023",
        outcome: "copied",
        attempts: 0,
        launch: { status: "exited", code: 0xc0000135 },
      },
      { app: 4, name: "Git", outcome: "copied", attempts: 0, launch: { status: "running" } },
    ],
  };
}
