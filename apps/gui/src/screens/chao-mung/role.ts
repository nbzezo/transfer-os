import type { Role } from "../../ipc";

// Role picked on Welcome, read by later screens; sessionStorage so a reload keeps it.
const KEY = "tos.role";

export const machineRole = (): Role => (sessionStorage.getItem(KEY) === "source" ? "source" : "target");
export const setMachineRole = (role: Role) => sessionStorage.setItem(KEY, role);
