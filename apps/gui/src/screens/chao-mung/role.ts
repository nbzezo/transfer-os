import type { Role } from "../../ipc";
import { setUiState, uiState } from "../../uiState.ts";

// Role and link picked on Welcome, read by later screens; kept in src/uiState.ts so a reload keeps them.

/** How the package travels: over the network, or carried on a removable drive. */
export type Link = "network" | "drive";

export const machineRole = (): Role => (uiState().role === "source" ? "source" : "target");
export const setMachineRole = (role: Role) => setUiState({ role });

export const machineLink = (): Link => (uiState().link === "drive" ? "drive" : "network");
export const setMachineLink = (link: Link) => setUiState({ link });

/**
 * "Mở lại gói" on Kiểm tra trước (P6-3 (a2)): the package on the drive changed since it was opened, so Chào mừng
 * opens with "Ổ rời → Nhận" picked. Page memory, and only this button sets it: any other visit asks as usual.
 */
let reopenDrive = false;
export const requestReopen = () => void (reopenDrive = true);
export const reopenRequested = () => reopenDrive;
export const clearReopen = () => void (reopenDrive = false);

/** Folder on the drive the old machine writes the package to, after choosing (ADR 0011 mục 3). */
export const driveDir = () => uiState().drive_dir ?? "";
export const setDriveDir = (dir: string) => setUiState({ drive_dir: dir });

/**
 * ADR 0008 §5: this machine writes the package to disk when the old machine exports to a drive or the new machine
 * receives over the network. Sending over the network writes nothing, and importing from a drive only reads a
 * package that is already there. Whether it is in the clear decides the warning: the drive export asks (ExportSheet,
 * encrypted by default, ADR 0015 mục 7); what comes over the network is in the clear until P6-1b.
 */
export const writesPackage = (role: Role, link: Link) => (role === "source" ? link === "drive" : link === "network");
