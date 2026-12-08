import { useEffect, useRef, type ReactNode } from "react";

/**
 * Modal sheet on native <dialog>: the browser gives focus trap, Esc to close and
 * focus return to the opener for free.
 */
export function Sheet({
  open,
  onClose,
  label,
  children,
}: {
  open: boolean;
  onClose: () => void;
  label: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dialog = ref.current;
    if (!dialog) return;
    if (open && !dialog.open) dialog.showModal();
    if (!open && dialog.open) dialog.close();
  }, [open]);

  return (
    <dialog ref={ref} className="sheet" aria-label={label} onClose={onClose}>
      {children}
    </dialog>
  );
}
