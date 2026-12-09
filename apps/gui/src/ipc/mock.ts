// Mock agent: answers calls and pushes events like tos-agent would, from sample data. No Tauri, no pipe.
import { IpcFailure, PROTOCOL, type Backend, type Call } from "./core.ts";
import type { Check, CheckSeverity, ErrorCode, Event, Phase, Plan, Preflight, Reply } from "./types";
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

export interface MockBackend extends Backend {
  /** Push an agent event (tests: `unpaired`, `warning`). */
  emit(e: Event): void;
  /** Free bytes on the target's C: drive (default 64 GiB). */
  setFree(bytes: number): void;
}

/** `tick`: ms between progress events (0 in tests). `steps`: progress events per phase. */
export function mockBackend({ tick = 120, steps = 25 } = {}): MockBackend {
  const listeners = new Set<(e: Event) => void>();
  const emit = (e: Event) => listeners.forEach((l) => l(e));
  let free = 64 * GIB;
  let pairing: ReturnType<typeof setTimeout>[] = [];
  let plan: Plan | null = null;
  let job: { timer?: ReturnType<typeof setTimeout>; paused: boolean; resume: () => void } | null = null;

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

  function handle(c: Call): Promise<Reply> | Reply {
    switch (c.method) {
      case "hello":
        return c.params.protocol === PROTOCOL
          ? { type: "hello", value: { protocol: PROTOCOL, elevated: true } }
          : fail("protocol_mismatch", "Phiên bản giao diện và agent không khớp. Hãy cài lại Transfer OS.");
      case "ping":
        return { type: "pong" };
      case "scan":
        if (job) return fail("invalid_state", "Đang có việc khác chạy.");
        return new Promise((resolve) =>
          run(["scanning"], 0, MANIFEST.items.length, () => resolve({ type: "manifest", value: MANIFEST })),
        );
      case "pair":
        pairing.push(
          setTimeout(() => {
            if (c.params.role === "source" && !c.params.peer) {
              emit({ event: "peer_found", data: { name: "DESKTOP-MOI", addr: "192.168.1.57", link: "ethernet" } });
              emit({ event: "peer_found", data: { name: "THINKPAD-X1", addr: "169.254.12.8", link: "cable" } });
            }
            emit({ event: "pairing_code", data: { code: "482913" } });
          }, tick),
        );
        return { type: "ok" };
      case "confirm_code":
        if (c.params.matches)
          pairing.push(setTimeout(() => emit({ event: "paired", data: { peer: "DESKTOP-MOI" } }), tick));
        return { type: "ok" };
      case "cancel_pair":
        if (job) return fail("invalid_state", "Đang chuyển dữ liệu; dùng Dừng chuyển.");
        pairing.forEach(clearTimeout);
        pairing = [];
        return { type: "ok" };
      case "preflight":
        if (!plan) return fail("invalid_state", "Chưa chọn mục nào để chuyển.");
        if (job) return fail("invalid_state", "Đang có việc khác chạy.");
        return { type: "preflight", value: preflight(plan, free) };
      case "target_info":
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
          },
        };
      case "set_plan": {
        const known = new Set(MANIFEST.items.map((i) => i.id));
        if (!c.params.plan.selected.every((id) => known.has(id)))
          return fail("bad_request", "Có mục không nằm trong danh sách đã quét.");
        plan = c.params.plan;
        return { type: "ok" };
      }
      case "export_to":
      case "import_from":
        return { type: "ok" };
      case "start": {
        if (!plan || plan.selected.length === 0) return fail("invalid_state", "Chưa chọn mục nào để chuyển.");
        if (job) return fail("invalid_state", "Đang có việc khác chạy.");
        if (preflight(plan, free).checks.some((k) => k.severity === "error"))
          return fail("invalid_state", "Kiểm tra trước còn lỗi. Xử lý rồi bắt đầu lại.");
        const chosen = MANIFEST.items.filter((i) => plan!.selected.includes(i.id));
        const bytes = chosen.reduce((n, i) => n + (i.kind.type === "file" ? i.kind.size : 0), 0);
        const id = plan.package_id;
        run(["snapshot", "transferring", "applying", "verifying"], bytes, chosen.length, () =>
          emit({ event: "finished", data: { package_id: id } }),
        );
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
        return { type: "ok" };
      case "rollback": {
        if (job) return fail("invalid_state", "Đang có việc khác chạy.");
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
  };
}
