import { WarningCircle } from "@phosphor-icons/react/dist/ssr";
import type { ReactNode } from "react";

export function InlineError({ title, children, id }: { title: string; children?: ReactNode; id?: string }) {
  return (
    <div id={id} role="alert" className="flex gap-3 border border-accent-text bg-accent-wash p-3 text-[0.9375rem]">
      <WarningCircle size={20} className="mt-0.5 shrink-0 text-accent-text" aria-hidden />
      <div><p className="font-medium text-fg">{title}</p>{children && <div className="mt-0.5 text-fg-2">{children}</div>}</div>
    </div>
  );
}
