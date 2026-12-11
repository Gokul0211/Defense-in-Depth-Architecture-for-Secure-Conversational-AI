import Link from "next/link";
import { forwardRef, type ButtonHTMLAttributes, type ReactNode } from "react";
import { ArrowRight } from "@phosphor-icons/react/dist/ssr";
import clsx from "clsx";

type Variant = "primary" | "secondary" | "ghost" | "link";
type Size = "sm" | "md";

const base =
  "inline-flex items-center justify-center gap-2 border font-medium whitespace-nowrap select-none " +
  "transition-[background-color,color,border-color,transform] duration-[var(--dur-control)] ease-[var(--ease-out)] " +
  "active:scale-[0.98] active:duration-[var(--dur-press)] disabled:pointer-events-none disabled:opacity-40";
const variants: Record<Variant, string> = {
  // The painted block: orange fill, ink outline, ink label (5.6:1).
  primary: "border-accent-border bg-accent text-on-accent hover:bg-accent-hover",
  secondary: "border-fg bg-transparent text-fg hover:bg-fg hover:text-paper",
  ghost: "border-transparent text-fg-2 hover:bg-paper-2 hover:text-fg",
  link: "link-arrow border-transparent text-fg underline-offset-4 hover:underline",
};
const sizes: Record<Size, string> = { sm: "h-10 px-4 text-[0.9375rem]", md: "h-12 px-6 text-base" };

type Common = { variant?: Variant; size?: Size; className?: string; children: ReactNode; arrow?: boolean };

export const Button = forwardRef<HTMLButtonElement, Common & ButtonHTMLAttributes<HTMLButtonElement>>(
  function Button({ variant = "primary", size = "md", className, children, arrow, type = "button", ...rest }, ref) {
    return (
      <button ref={ref} type={type} className={clsx(base, variants[variant], variant !== "link" && sizes[size], className)} {...rest}>
        {children}{arrow && <ArrowRight size={16} aria-hidden />}
      </button>
    );
  },
);

export const ButtonLink = forwardRef<HTMLAnchorElement, Common & { href: string; external?: boolean }>(
  function ButtonLink({ variant = "primary", size = "md", className, children, href, external, arrow }, ref) {
    const cls = clsx(base, variants[variant], variant !== "link" && sizes[size], className);
    const inner = <>{children}{arrow && <ArrowRight size={16} aria-hidden />}</>;
    return external
      ? <a ref={ref} href={href} className={cls} target="_blank" rel="noreferrer">{inner}</a>
      : <Link ref={ref} href={href} className={cls}>{inner}</Link>;
  },
);
