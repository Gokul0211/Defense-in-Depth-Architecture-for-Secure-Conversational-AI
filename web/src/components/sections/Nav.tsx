"use client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { List, X } from "@phosphor-icons/react";
import clsx from "clsx";
import { Wordmark } from "@/components/brand/Wordmark";
import { ButtonLink } from "@/components/ui/Button";
import { ROUTES } from "@/lib/constants/routes";
import { ThemeToggle } from "./ThemeToggle";

const LINKS = [
  { href: ROUTES.architecture, label: "Architecture" },
  { href: ROUTES.results, label: "Results" },
  { href: ROUTES.research, label: "Research" },
  { href: ROUTES.playground, label: "Playground" },
  { href: ROUTES.chatbot, label: "Chat guide" },
  { href: ROUTES.about, label: "About" },
] as const;

export function Nav() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  useEffect(() => setOpen(false), [pathname]);
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => { if (e.key === "Escape") setOpen(false); };
    document.body.style.overflow = "hidden";
    window.addEventListener("keydown", onKey);
    return () => { document.body.style.overflow = ""; window.removeEventListener("keydown", onKey); };
  }, [open]);
  const current = (href: string) => (pathname === href || pathname.startsWith(`${href}/`) ? "page" : undefined);

  return (
    <header className="sticky top-0 border-b border-line bg-paper/85 backdrop-blur-md" style={{ zIndex: "var(--z-nav)" }}>
      <nav aria-label="Primary" className="container-x flex h-[var(--nav-h)] items-center gap-4">
        <Link href={ROUTES.home} aria-label="DIDA, home" className="-mx-1 px-1 py-2"><Wordmark /></Link>
        <ul className="ml-auto hidden items-center lg:flex">
          {LINKS.map((l) => (
            <li key={l.href}>
              <Link href={l.href} aria-current={current(l.href)}
                className="flex h-10 items-center px-3 text-[0.9375rem] text-fg-2 transition-colors duration-[var(--dur-control)] hover:text-fg aria-[current=page]:text-fg">
                <span className="nav-link pb-0.5">{l.label}</span>
              </Link>
            </li>
          ))}
        </ul>
        <ThemeToggle className="max-lg:ml-auto lg:ml-2" />
        <ButtonLink href={ROUTES.console} size="sm" className="ml-3 max-lg:hidden">Open console</ButtonLink>
        <button type="button" className="grid size-11 place-items-center text-fg active:bg-paper-2 lg:hidden" aria-label={open ? "Close menu" : "Open menu"}
          aria-expanded={open} aria-controls="site-menu" onClick={() => setOpen((v) => !v)}>
          {open ? <X size={22} aria-hidden /> : <List size={22} aria-hidden />}
        </button>
      </nav>
      <div id="site-menu" hidden={!open} className="fixed inset-x-0 bottom-0 top-[var(--nav-h)] overflow-y-auto border-t border-line bg-paper lg:hidden">
        <ul className="container-x pt-4">
          {[{ href: ROUTES.home, label: "Home" }, ...LINKS].map((l) => (
            <li key={l.href} className="border-b border-line">
              <Link href={l.href} aria-current={current(l.href)} onClick={() => setOpen(false)}
                className={clsx("flex h-14 items-center text-xl font-medium text-fg-2 aria-[current=page]:text-fg")}>{l.label}</Link>
            </li>
          ))}
        </ul>
        <div className="container-x py-6"><ButtonLink href={ROUTES.console} className="w-full">Open console</ButtonLink></div>
      </div>
    </header>
  );
}
