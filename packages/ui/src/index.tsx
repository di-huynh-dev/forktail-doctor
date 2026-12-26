import * as Dialog from "@radix-ui/react-dialog";
import { X } from "lucide-react";
import type { ReactNode } from "react";

export function Panel({
  title,
  action,
  children,
}: {
  title: string;
  action?: ReactNode;
  children: ReactNode;
}) {
  return (
    <section className="panel">
      <header className="flex items-center justify-between gap-3">
        <h2>{title}</h2>
        {action}
      </header>
      {children}
    </section>
  );
}

export function Sheet({
  title,
  description,
  onClose,
  children,
  mode = "drawer",
}: {
  title: string;
  description: string;
  onClose: () => void;
  children: ReactNode;
  mode?: "drawer" | "palette";
}) {
  return (
    <Dialog.Root
      open
      onOpenChange={(open) => {
        if (!open) onClose();
      }}
    >
      <Dialog.Portal>
        <Dialog.Overlay className="overlay" />
        <Dialog.Content
          className={mode}
          onOpenAutoFocus={(e) => {
            if (mode === "palette") {
              e.preventDefault();
              document.querySelector<HTMLInputElement>(".palette input")?.focus();
            }
          }}
        >
          <Dialog.Close className="icon close" aria-label="Close">
            <X />
          </Dialog.Close>
          <Dialog.Title>{title}</Dialog.Title>
          <Dialog.Description>{description}</Dialog.Description>
          {children}
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  );
}

export function Badge({ tone = "muted", children }: { tone?: string; children: ReactNode }) {
  return (
    <span className="badge" data-tone={tone}>
      {children}
    </span>
  );
}
