import type { Role } from "../../ipc";

// Role and link picked on Welcome, read by later screens; sessionStorage so a reload keeps them.
const KEY = "tos.role";
const LINK_KEY = "tos.link";

/** How the package travels: over the network, or carried on a removable drive. */
export type Link = "network" | "drive";

export const machineRole = (): Role => (sessionStorage.getItem(KEY) === "source" ? "source" : "target");
export const setMachineRole = (role: Role) => sessionStorage.setItem(KEY, role);

export const machineLink = (): Link => (sessionStorage.getItem(LINK_KEY) === "drive" ? "drive" : "network");
export const setMachineLink = (link: Link) => sessionStorage.setItem(LINK_KEY, link);

/**
 * ADR 0008 §5: this machine writes the (still unencrypted, until P6-2) package to disk when the old machine
 * exports to a drive or the new machine receives over the network. Sending over the network writes nothing,
 * and importing from a drive only reads a package that is already there.
 */
export const writesPackage = (role: Role, link: Link) => (role === "source" ? link === "drive" : link === "network");
