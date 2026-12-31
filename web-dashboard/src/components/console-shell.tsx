"use client";

import { useState } from "react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { ChevronRight, FlaskConical, Menu, PanelLeftClose, PanelLeftOpen, ShieldCheck } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle, SheetTrigger } from "@/components/ui/sheet";
import { LiveMode } from "@/components/live/common";
import { useLive } from "@/lib/live-state";
import { overview, sections } from "@/lib/sections";

const navigation = [
  { href: "/", ...overview },
  ...sections.map((section) => ({ href: "/" + section.slug, ...section })),
];

function Brand({ onClick }: { onClick?: () => void }) {
  return (
    <Link href="/" className="brand" aria-label="AEGIS · Panoramica" onClick={onClick}>
      <span className="brand-mark"><ShieldCheck size={23} strokeWidth={1.7} /></span>
      <span className="brand-copy">
        <span className="brand-name">AEGIS</span>
        <span className="brand-product">Security Console</span>
      </span>
    </Link>
  );
}

function Navigation({ pathname, onNavigate }: { pathname: string; onNavigate?: () => void }) {
  return (
    <nav className="console-nav" aria-label="Navigazione della console">
      <span className="nav-heading">Console</span>
      {navigation.map(({ href, title, icon: Icon }) => (
        <Link
          key={href}
          href={href}
          aria-label={title}
          aria-current={pathname === href ? "page" : undefined}
          title={title}
          onClick={onNavigate}
        >
          <Icon size={18} strokeWidth={1.65} />
          <span>{title}</span>
        </Link>
      ))}
    </nav>
  );
}

export function ConsoleShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { mode } = useLive();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const title = navigation.find(({ href }) => href === pathname)?.title ?? "Console";

  return (
    <div className="console-shell" data-collapsed={collapsed}>
      <a className="skip-link" href="#main-content">Vai al contenuto</a>
      <aside className="sidebar">
        <Brand />
        <Navigation pathname={pathname} />
        <div className="sidebar-footer">
          <Button
            variant="ghost"
            className="collapse-button"
            aria-label={collapsed ? "Espandi barra laterale" : "Comprimi barra laterale"}
            aria-expanded={!collapsed}
            title={collapsed ? "Espandi barra laterale" : "Comprimi barra laterale"}
            onClick={() => setCollapsed((value) => !value)}
          >
            {collapsed ? <PanelLeftOpen /> : <PanelLeftClose />}
            <span>Comprimi</span>
          </Button>
        </div>
      </aside>

      <div className="workspace">
        <header className="workspace-header">
          <div className="header-position">
            <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
              <SheetTrigger asChild>
                <Button variant="outline" size="icon" className="mobile-trigger" aria-label="Apri navigazione">
                  <Menu />
                </Button>
              </SheetTrigger>
              <SheetContent side="left" className="mobile-sidebar" aria-describedby={undefined}>
                <SheetTitle className="sr-only">Navigazione AEGIS</SheetTitle>
                <Brand onClick={() => setMobileOpen(false)} />
                <Navigation pathname={pathname} onNavigate={() => setMobileOpen(false)} />
              </SheetContent>
            </Sheet>
            <span className="workspace-label">Console</span>
            <ChevronRight className="workspace-chevron" size={14} aria-hidden />
            <span className="workspace-position">{title}</span>
          </div>
          <div className="header-modes">
            {mode === "demo" && <div className="demo-mode demo-indicator"><FlaskConical size={15} strokeWidth={1.8} aria-hidden /><span>Modalità demo</span></div>}
            <LiveMode />
          </div>
        </header>
        <main className="content" id="main-content" tabIndex={-1}>{children}</main>
      </div>
    </div>
  );
}
