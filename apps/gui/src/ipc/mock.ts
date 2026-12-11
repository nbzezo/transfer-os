// Mock agent: answers calls and pushes events like tos-agent would, from sample data. No Tauri, no pipe.
import { IpcFailure, PROTOCOL, type Backend, type Call, type UiState, type UiStateStore } from "./core.ts";
import type {
  BaseCandidate,
  Check,
  CheckSeverity,
  ErrorCode,
  Event,
  Manifest,
  Phase,
  Plan,
  Preflight,
  Reply,
} from "./types";
import { MANIFEST, report } from "./mock-data.ts";

const fail = (code: ErrorCode, message: string) => Promise.reject(new IpcFailure({ code, message }));

const GIB = 1024 ** 3;
const SPEED = 112 * 1024 ** 2;
const ORDER: CheckSeverity[] = ["error", "warning", "info", "ok"];
// The agent writes its own Vietnamese numbers; the mock cannot import i18n (it runs under plain Node in tests).
const gb = (n: number) => `${(n / GIB).toFixed(1).replace(".", ",")} GB`;
const check = (code: Check["code"], severity: CheckSeverity, title: string, detail = ""): Check => ({
  code,
  severity,
  title,
  detail,
});

/** Preflight the way the agent words it (ADR 0009 mục 1), for `plan` on a target with `free` bytes on C:. */
export function preflight(plan: Plan, free: number): Preflight {
  const chosen = MANIFEST.items.filter((i) => plan.selected.includes(i.id));
  const total = chosen.reduce((n, i) => n + (i.kind.type === "file" ? i.kind.size : 0), 0);
  const app = (id: number) => MANIFEST.apps.find((a) => a.id === id)!;
  const moved = plan.apps.filter((a) => a.strategy === "reinstall" || a.strategy === "copy_whole");
  const whole = plan.apps.filter((a) => a.strategy === "copy_whole").map((a) => app(a.app).name);
  const manual = plan.apps
    .filter((a) => a.strategy !== "skip" && app(a.app).tier === "red")
    .map((a) => app(a.app).name);
  const checks = [
    total > free
      ? check(
          "low_space",
          "error",
          "Ổ C: trên máy mới thiếu chỗ",
          `Cần khoảng ${gb(total)}, còn trống ${gb(free)}. Bỏ bớt mục hoặc dọn ổ C: rồi kiểm tra lại.`,
        )
      : free - total < 2 * GIB
        ? check("low_space", "warning", "Ổ C: sẽ gần đầy sau khi chép", `Còn khoảng ${gb(free - total)} sau khi chép.`)
        : check("low_space", "ok", "Đủ chỗ trống", `Ổ C: còn khoảng ${gb(free - total)} sau khi chép.`),
    check("admin", "ok", "Đang chạy với quyền quản trị"),
    check("windows_version", "ok", "Phiên bản Windows phù hợp", "Windows 11 Pro 24H2 → Windows 11 Pro 24H2"),
    ...(whole.length
      ? [
          check(
            "wholesale",
            "warning",
            `${whole.length} ứng dụng sẽ được chép nguyên khối`,
            `${whole.join(", ")}. Có thể cần cài lại nếu không chạy.`,
          ),
        ]
      : []),
    ...(manual.length
      ? [
          check(
            "antivirus",
            "warning",
            `${manual.length} ứng dụng phải cài lại bằng tay`,
            `${manual.join(", ")}. Đã thêm vào danh sách việc cần làm tay.`,
          ),
        ]
      : []),
    ...(moved.length
      ? [
          check(
            "license",
            "info",
            "Đăng nhập hoặc kích hoạt lại bản quyền sau khi chuyển",
            moved.map((a) => app(a.app).name).join(", "),
          ),
        ]
      : []),
  ];
  checks.sort((a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity));
  return { checks, total_bytes: total, estimate_secs: Math.ceil(total / SPEED) };
}

/** The agent's words (crates/tos-agent/src/lib.rs, tos-package `UnlockError`, `PasswordError`). */
export const AGENT_TEXT = {
  passwordRequired: "Gói này đã mã hóa; nhập mật khẩu để mở.",
  wrongPassword: "Mật khẩu không đúng, hoặc thông tin khóa trong gói bị hỏng.",
  tooManyWrong: "Đã nhập sai mật khẩu 3 lần cho gói này; đóng rồi mở lại Transfer OS để thử tiếp.",
  shortPassword: "Mật khẩu phải có ít nhất 8 ký tự.",
} as const;
const MAX_UNLOCK_FAILURES = 3;

/** What the next package to arrive is like (tests). `password`: encrypted with it (drive only, like the agent). */
export interface NextPackage {
  password?: string;
  presync?: boolean;
  /** Base package id: a hand-over package (ADR 0016). */
  base?: string;
}

/** An `export_to` the mock accepted. Only whether a password came: the mock keeps none. */
export interface ExportSeen {
  dir: string;
  presync: boolean;
  base_dir: string | null;
  encrypted: boolean;
}

export interface MockBackend extends Backend {
  /** Push an agent event (tests: `unpaired`, `warning`). */
  emit(e: Event): void;
  /** Free bytes on the target's C: drive (default 64 GiB). */
  setFree(bytes: number): void;
  /** New machine: the package comes now (the old machine sends, or the drive import finishes). */
  deliver(): void;
  /** Tests: keep the package back until `deliver()`, so a screen can be checked while it waits. */
  hold(): void;
  /** Tests: the last plan `set_plan` accepted. */
  plan(): Plan | null;
  /** Tests: the next package (drive import or network) is encrypted, pre-sync or a hand-over. */
  nextPackage(p: NextPackage): void;
  /** Tests: the next call of this method fails with `code` (the agent's base errors of ADR 0016). */
  failNext(method: "export_to" | "import_from", code: ErrorCode, message?: string): void;
  /** Tests: every `export_to` accepted so far. */
  exports(): ExportSeen[];
  /** Tests: pre-sync packages the new machine holds (`TargetInfo::base_candidates`). */
  setBaseCandidates(list: BaseCandidate[]): void;
}

type Role = "source" | "target";
/** Agent state by role (ADR 0011 mục 1). */
type State = "idle" | "scanned" | "sending" | "sent" | "receiving" | "opened" | "applying";

// Survives a page reload like the real agent does, so a reloaded page can `get_manifest` again. Only ids and the
// pre-sync/hand-over flags: the mock rebuilds the manifest from sample data, nothing secret is stored.
const STORE = "tos.mock";

/** Manifest of an opened package: the sample data under this id, pre-sync or hand-over as it came. */
function opened(pkg: string, kind: NextPackage = {}): Manifest {
  return {
    ...MANIFEST,
    package_id: pkg,
    ...(kind.presync && { presync: true }),
    ...(kind.base && {
      base: { package_id: kind.base, index_blake3: "0".repeat(64), manifest_blake3: "1".repeat(64) },
    }),
  };
}
const storage = () => (typeof sessionStorage === "undefined" ? null : sessionStorage);

/** sessionStorage keys of the mock's stand-in for the src-tauri screen state; e2e tests seed them directly. */
const UI_KEYS = {
  role: "tos.role",
  link: "tos.link",
  drive_dir: "tos.drive_dir",
  package: "tos.package",
  finished_package: "tos.package_id",
} as const satisfies Record<keyof UiState, string>;

/**
 * Stand-in for `ui_state_get`/`ui_state_set` of src-tauri. The mock is not in Tauri builds (src/ipc/index.ts), so
 * this is the only browser storage left: dev server and Playwright, where a reload must keep the state too.
 */
export function mockUiState(): UiStateStore {
  return {
    async get() {
      const s = storage();
      const out: UiState = {};
      if (!s) return out;
      for (const [k, key] of Object.entries(UI_KEYS) as [keyof UiState, string][]) {
        const v = s.getItem(key);
        if (v !== null) (out as Record<string, string>)[k] = v;
      }
      if (out.role !== "source" && out.role !== "target") delete out.role;
      if (out.link !== "network" && out.link !== "drive") delete out.link;
      return out;
    },
    async set(state) {
      const s = storage();
      if (!s) return;
      for (const [k, key] of Object.entries(UI_KEYS) as [keyof UiState, string][]) {
        const v = state[k];
        if (v === undefined) s.removeItem(key);
        else s.setItem(key, v);
      }
    },
  };
}

/** `tick`: ms between progress events (0 in tests). `steps`: progress events per phase. */
export function mockBackend({ tick = 120, steps = 25 } = {}): MockBackend {
  const listeners = new Set<(e: Event) => void>();
  const emit = (e: Event) => listeners.forEach((l) => l(e));
  const saved = JSON.parse(storage()?.getItem(STORE) ?? "null") as
    ({ role: Role; pkg: string } & Pick<NextPackage, "presync" | "base">) | null;
  let free = 64 * GIB;
  let timers: ReturnType<typeof setTimeout>[] = [];
  let role: Role | null = saved?.role ?? null;
  let state: State = saved ? "opened" : "idle";
  let paired = false;
  let scans = 0;
  let held = false;
  let importing = false;
  let next: NextPackage = {};
  let unlockFailures = 0;
  let candidates: BaseCandidate[] = [];
  const exportsSeen: ExportSeen[] = [];
  const failures = new Map<string, { code: ErrorCode; message: string }>();
  let pendingImport: NextPackage & { encrypted: boolean } = { encrypted: false };
  /** The failure a test asked for, once. */
  function failure(method: string) {
    const f = failures.get(method);
    if (!f) return null;
    failures.delete(method);
    return fail(f.code, f.message);
  }
  /** Old machine: manifest of the last scan. New machine: manifest of the open package. */
  let manifest: Manifest | null = saved ? opened(saved.pkg, saved) : null;
  let plan: Plan | null = null;
  let job: { timer?: ReturnType<typeof setTimeout>; paused: boolean; resume: () => void } | null = null;
  const later = (f: () => void, ticks = 1) => timers.push(setTimeout(f, tick * ticks));
  const bytesOf = (m: Manifest, ids?: number[]) =>
    m.items.reduce((n, i) => n + (i.kind.type === "file" && (!ids || ids.includes(i.id)) ? i.kind.size : 0), 0);

  /** Emit `steps` progress events per phase, then call `onDone`. Only one job runs at a time. */
  function run(phases: Phase[], totalBytes: number, totalItems: number, onDone: () => void) {
    let step = 0;
    const next = () => {
      if (!job || job.paused) return;
      const p = Math.min(Math.floor(step / steps), phases.length - 1);
      const f = (step % steps) / steps;
      const phaseDone = step >= phases.length * steps;
      const frac = phaseDone ? 1 : f;
      emit({
        event: "progress",
        data: {
          phase: phases[p],
          done_bytes: Math.round(totalBytes * frac),
          total_bytes: totalBytes,
          done_items: Math.round(totalItems * frac),
          total_items: totalItems,
          current: phaseDone ? null : MANIFEST.items[step % MANIFEST.items.length].group,
          bytes_per_sec: phases[p] === "transferring" ? 112 * 1024 ** 2 : 0,
        },
      });
      if (phaseDone) {
        job = null;
        onDone();
        return;
      }
      step++;
      job.timer = setTimeout(next, tick);
    };
    job = { paused: false, resume: next };
    job.timer = setTimeout(next, tick);
  }

  /** New machine: a package is complete and checked; announce it (ADR 0011 mục 2). */
  function open(pkg: string, kind: NextPackage & { encrypted?: boolean } = {}) {
    role = "target";
    state = "opened";
    plan = null;
    const m = opened(pkg, kind);
    manifest = m;
    storage()?.setItem(STORE, JSON.stringify({ role, pkg, presync: kind.presync, base: kind.base }));
    emit({
      event: "package_ready",
      data: {
        package_id: pkg,
        source: m.source,
        total_items: m.items.length,
        total_bytes: bytesOf(m),
        encrypted: kind.encrypted === true,
        ...(kind.presync && { presync: true }),
        ...(kind.base && { base: kind.base }),
      },
    });
  }

  /** New machine: the old one sends what its user chose, counted in source bytes on both ends. */
  function receive() {
    if (job || state === "applying") return;
    state = "receiving";
    // Over the network the package comes in the clear until P6-1b (ADR 0015 mục 1).
    const { presync, base } = next;
    next = {};
    run(["transferring"], bytesOf(MANIFEST), MANIFEST.items.length, () =>
      open(`mock-pkg-${Date.now()}`, { presync, base }),
    );
  }

  /** Old machine: snapshot, pack and send (or export) the plan, then `package_sent`. */
  function send(p: Plan, m: Manifest) {
    state = "sending";
    run(["snapshot", "transferring"], bytesOf(m, p.selected), p.selected.length, () => {
      state = "sent";
      emit({ event: "package_sent", data: { package_id: p.package_id } });
    });
  }

  const busy = () => fail("invalid_state", "Đang có việc khác chạy.");

  function handle(c: Call): Promise<Reply> | Reply {
    switch (c.method) {
      case "hello":
        return c.params.protocol === PROTOCOL
          ? { type: "hello", value: { protocol: PROTOCOL, elevated: true } }
          : fail("protocol_mismatch", "Phiên bản giao diện và agent không khớp. Hãy cài lại Transfer OS.");
      case "ping":
        return { type: "pong" };
      case "scan":
        if (job) return busy();
        role = "source";
        return new Promise((resolve) =>
          run(["scanning"], 0, MANIFEST.items.length, () => {
            // One scan, one package id: choosing again after sending means scanning again (ADR 0011 mục 1).
            const id = scans++ ? `${MANIFEST.package_id}-${scans}` : MANIFEST.package_id;
            const m: Manifest = { ...MANIFEST, package_id: id };
            manifest = m;
            state = "scanned";
            plan = null;
            resolve({ type: "manifest", value: m });
          }),
        );
      case "pair": {
        const r = c.params.role;
        role = r;
        later(() => {
          if (r === "source" && !c.params.peer) {
            emit({ event: "peer_found", data: { name: "DESKTOP-MOI", addr: "192.168.1.57", link: "ethernet" } });
            emit({ event: "peer_found", data: { name: "THINKPAD-X1", addr: "169.254.12.8", link: "cable" } });
          }
          emit({ event: "pairing_code", data: { code: "482913" } });
        });
        return { type: "ok" };
      }
      case "confirm_code":
        if (c.params.matches)
          later(() => {
            paired = true;
            emit({ event: "paired", data: { peer: role === "source" ? "DESKTOP-MOI" : "MAY-CU" } });
            // The old machine's user now scans and chooses; here the package simply comes a little later.
            if (role === "target" && !held) later(receive, 10);
          });
        return { type: "ok" };
      case "cancel_pair":
        if (job || state === "opened" || state === "applying")
          return fail("invalid_state", "Đang chuyển dữ liệu; dùng Dừng chuyển.");
        timers.forEach(clearTimeout);
        timers = [];
        paired = false;
        return { type: "ok" };
      case "get_manifest":
        if (role !== "target" || !manifest || manifest.package_id !== c.params.package_id)
          return fail("invalid_state", "Không có gói này trên máy.");
        return { type: "manifest", value: manifest };
      case "preflight":
        if (!plan) return fail("invalid_state", "Chưa chọn mục nào để chuyển.");
        if (job) return busy();
        return { type: "preflight", value: preflight(plan, free) };
      case "target_info":
        // Old machine: the new machine's numbers, known only once paired (ADR 0011 mục 3).
        if (role === "source" && !paired) return fail("invalid_state", "Chưa ghép đôi với máy mới.");
        return {
          type: "target_info",
          value: {
            drives: [
              { letter: "C", free_bytes: free, total_bytes: 512 * GIB, removable: false },
              { letter: "E", free_bytes: 900 * GIB, total_bytes: 1000 * GIB, removable: true },
            ],
            program_files_drive: "C",
            program_files_x86_drive: "C",
            program_data_drive: "C",
            profiles_drive: "C",
            journal_drive: "C",
            ...(candidates.length && { base_candidates: candidates }),
          },
        };
      case "set_plan": {
        const p = c.params.plan;
        const open = role === "source" ? state === "scanned" : state === "opened";
        if (!manifest || !open) return fail("invalid_state", "Chưa có gì để chọn, hoặc đã bắt đầu chuyển.");
        if (p.package_id !== manifest.package_id) return fail("bad_request", "Lựa chọn không thuộc gói này.");
        const known = new Set(manifest.items.map((i) => i.id));
        if (!p.selected.every((id) => known.has(id))) return fail("bad_request", "Có mục không nằm trong danh sách.");
        if (role === "source" && p.user_map.length)
          return fail("bad_request", "Máy cũ không ánh xạ tài khoản; việc này làm ở máy mới.");
        plan = p;
        return { type: "ok" };
      }
      case "export_to": {
        if (role !== "source" || state !== "scanned" || !plan || !manifest)
          return fail("invalid_state", "Chọn những gì cần chuyển trước khi ghi ra ổ.");
        const { dir, presync, base_dir, password } = c.params;
        if (password != null && [...password.normalize("NFC")].length < 8)
          return fail("bad_request", AGENT_TEXT.shortPassword);
        if (presync && base_dir) return fail("bad_request", "Gói gửi trước không ghi trên gói nền được.");
        const failed = failure("export_to");
        if (failed) return failed;
        exportsSeen.push({ dir, presync: presync === true, base_dir: base_dir ?? null, encrypted: password != null });
        send(plan, manifest);
        return { type: "ok" };
      }
      case "import_from": {
        if (state === "applying") return busy();
        const { password } = c.params;
        const encrypted = next.password !== undefined;
        // Same order as the agent: the count of wrong passwords first, then whether one is needed.
        if (encrypted && password != null && unlockFailures >= MAX_UNLOCK_FAILURES)
          return fail("invalid_state", AGENT_TEXT.tooManyWrong);
        if (encrypted && password == null) return fail("password_required", AGENT_TEXT.passwordRequired);
        if (encrypted && password !== next.password) {
          unlockFailures = Math.min(unlockFailures + 1, MAX_UNLOCK_FAILURES);
          return fail("wrong_password", AGENT_TEXT.wrongPassword);
        }
        const failed = failure("import_from");
        if (failed) return failed;
        unlockFailures = 0;
        const kind = { presync: next.presync, base: next.base, encrypted };
        next = {};
        // The reply comes first, the package after (ADR 0011 mục 2).
        if (held) {
          importing = true;
          pendingImport = kind;
        } else later(() => open(`mock-drive-${Date.now()}`, kind));
        return { type: "ok" };
      }
      case "start": {
        if (job) return busy();
        if (role === "source") {
          if (state !== "scanned" || !plan || !manifest) return fail("invalid_state", "Chưa chọn mục nào để chuyển.");
          if (!paired) return fail("invalid_state", "Chưa ghép đôi với máy mới.");
          send(plan, manifest);
          return { type: "ok" };
        }
        if (state !== "opened" || !plan || !manifest || plan.selected.length === 0)
          return fail("invalid_state", "Chưa chọn mục nào để chuyển.");
        if (preflight(plan, free).checks.some((k) => k.severity === "error"))
          return fail("invalid_state", "Kiểm tra trước còn lỗi. Xử lý rồi bắt đầu lại.");
        const id = plan.package_id;
        state = "applying";
        // One state per app that moves (ADR 0013 mục 3): installing or copying now, its outcome at the end. The
        // first ones go out before `start` answers, the earliest the agent can send them: Đang chuyển is not shown
        // yet, so the GUI must keep them from app start (dang-chuyen/app-store.ts).
        const moving = plan.apps.filter((a) => a.strategy === "reinstall" || a.strategy === "copy_whole");
        moving.forEach(({ app, strategy }) =>
          emit({
            event: "app",
            data: { app, state: strategy === "reinstall" ? { state: "installing", attempt: 1 } : { state: "applying" } },
          }),
        );
        run(["applying", "verifying"], bytesOf(manifest, plan.selected), plan.selected.length, () => {
          moving.forEach(({ app, strategy }) =>
            emit({
              event: "app",
              data: { app, state: { state: "done", outcome: strategy === "reinstall" ? "installed" : "copied" } },
            }),
          );
          emit({ event: "finished", data: { package_id: id } });
        });
        return { type: "ok" };
      }
      case "pause":
      case "resume":
        if (!job) return fail("invalid_state", "Không có việc nào đang chạy.");
        if (c.method === "pause") {
          job.paused = true;
          clearTimeout(job.timer);
        } else if (job.paused) {
          job.paused = false;
          job.resume();
        }
        return { type: "ok" };
      case "cancel":
        if (job) clearTimeout(job.timer);
        job = null;
        if (state === "sending") state = "scanned";
        if (state === "applying") state = "opened";
        return { type: "ok" };
      case "rollback": {
        if (job) return busy();
        const id = c.params.package_id;
        run(["rolling_back"], 0, MANIFEST.items.length, () => emit({ event: "finished", data: { package_id: id } }));
        return { type: "ok" };
      }
      case "get_report":
        return { type: "report", value: report(c.params.package_id) };
      case "reserve_backup":
        return { type: "backup_path", value: { path: `C:\\ProgramData\\tos\\journal\\backups\\${c.params.task_id}` } };
      case "journal_record":
      case "user_task_done":
        return { type: "ok" };
      // Contract of #126; the agent answers like this until P6-1b (b), and the GUI does not call them yet.
      case "unlock":
      case "list_received":
        return fail("bad_request", "Bản này chưa mở được gói mã hóa nhận qua mạng.");
    }
  }

  return {
    call: async (c) => handle(c),
    onEvent(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    emit,
    setFree: (bytes) => (free = bytes),
    deliver: () => {
      role = "target";
      if (importing) open(`mock-drive-${Date.now()}`, pendingImport);
      else receive();
      importing = false;
    },
    hold: () => (held = true),
    plan: () => plan,
    nextPackage: (p) => {
      next = { ...p };
      unlockFailures = 0;
    },
    failNext: (method, code, message = code) => void failures.set(method, { code, message }),
    exports: () => exportsSeen.map((e) => ({ ...e })),
    setBaseCandidates: (list) => (candidates = [...list]),
  };
}
