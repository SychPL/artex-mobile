"use client";

import * as React from "react";

import Link from "next/link";
import { usePathname } from "next/navigation";

import {
  Activity,
  Bot,
  Brain,
  Bug,
  ClipboardList,
  FolderOpen,
  LayoutDashboard,
  Menu,
  MessageSquare,
  Network,
  Plug,
  ScrollText,
  Settings2,
  ShieldAlert,
  Sparkles,
  Target,
  Terminal,
  Wrench,
  X,
} from "lucide-react";

import { t } from "@/i18n";
import { cn } from "@/lib/utils";

const PRIMARY_TABS = [
  { id: "dashboard", label: t("Dashboard"), href: "/dashboard", icon: LayoutDashboard },
  { id: "chat", label: t("Chat"), href: "/chat", icon: MessageSquare },
  { id: "tasks", label: t("Tasks"), href: "/function/tasks", icon: Target },
  { id: "findings", label: t("Findings"), href: "/function/findings", icon: Bug },
] as const;

const MORE_ITEMS = [
  { label: t("Traffic"), href: "/function/traffic", icon: Activity },
  { label: t("Assets"), href: "/function/assets", icon: Network },
  { label: t("Tool Execution"), href: "/function/commands", icon: Terminal },
  { label: t("Workspace"), href: "/function/workspace", icon: FolderOpen },
  { label: t("LLM"), href: "/system/llm", icon: Brain },
  { label: t("Agent"), href: "/system/agents", icon: Bot },
  { label: t("MCP"), href: "/system/mcp", icon: Plug },
  { label: t("Skill"), href: "/system/skills", icon: Sparkles },
  { label: t("Tools"), href: "/system/tools", icon: Wrench },
  { label: t("Interception Rules"), href: "/system/intercept", icon: ShieldAlert },
  { label: t("Approval Records"), href: "/system/intercept/approvals", icon: ClipboardList },
  { label: t("Logs"), href: "/system/logs", icon: ScrollText },
  { label: t("System Settings"), href: "/system/settings", icon: Settings2 },
] as const;

function isRouteActive(pathname: string, href: string): boolean {
  const clean = pathname.replace(/\/+$/, "") || "/";
  const target = href.replace(/\/+$/, "") || "/";
  return clean === target || clean.startsWith(`${target}/`);
}

export function MobileBottomNav() {
  const pathname = usePathname() || "/";
  const [moreOpen, setMoreOpen] = React.useState(false);

  const moreActive = MORE_ITEMS.some((item) => isRouteActive(pathname, item.href));

  return (
    <>
      {moreOpen && (
        <div
          className="fixed inset-0 z-50 flex flex-col justify-end bg-black/60 backdrop-blur-xs md:hidden"
          onClick={() => setMoreOpen(false)}
        >
          <div
            className="max-h-[75svh] overflow-y-auto rounded-t-2xl border-t bg-card px-4 pt-3 pb-[calc(1rem+env(safe-area-inset-bottom))] shadow-2xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="mb-3 flex items-center justify-between">
              <div className="mx-auto h-1 w-10 rounded-full bg-muted-foreground/30" />
              <button
                type="button"
                aria-label="Close menu"
                onClick={() => setMoreOpen(false)}
                className="absolute right-4 top-3 flex size-8 items-center justify-center rounded-full text-muted-foreground active:bg-accent"
              >
                <X className="size-4" />
              </button>
            </div>
            <div className="grid grid-cols-3 gap-2 pt-1">
              {MORE_ITEMS.map((item) => {
                const Icon = item.icon;
                const active = isRouteActive(pathname, item.href);
                return (
                  <Link
                    key={item.href}
                    href={item.href}
                    onClick={() => setMoreOpen(false)}
                    className={cn(
                      "flex min-h-16 flex-col items-center justify-center gap-1.5 rounded-xl border p-2 text-center text-[11px] font-medium transition-colors active:scale-[0.98]",
                      active
                        ? "border-primary/40 bg-primary/10 text-primary"
                        : "border-border/60 bg-background/60 text-muted-foreground hover:text-foreground",
                    )}
                  >
                    <Icon className="size-5 shrink-0" />
                    <span className="line-clamp-1 leading-tight">{item.label}</span>
                  </Link>
                );
              })}
            </div>
          </div>
        </div>
      )}

      <nav
        aria-label="Mobile navigation"
        className="fixed inset-x-0 bottom-0 z-40 border-t bg-background/95 pb-[env(safe-area-inset-bottom)] backdrop-blur-md md:hidden"
      >
        <div className="grid h-14 grid-cols-5 items-center">
          {PRIMARY_TABS.map((tab) => {
            const Icon = tab.icon;
            const active = isRouteActive(pathname, tab.href);
            return (
              <Link
                key={tab.id}
                href={tab.href}
                onClick={() => setMoreOpen(false)}
                className={cn(
                  "flex h-full flex-col items-center justify-center gap-0.5 text-[10px] font-medium transition-colors",
                  active ? "text-primary" : "text-muted-foreground active:text-foreground",
                )}
              >
                <Icon className={cn("size-5", active && "stroke-[2.25]")} />
                <span className="truncate leading-none">{tab.label}</span>
              </Link>
            );
          })}
          <button
            type="button"
            onClick={() => setMoreOpen((v) => !v)}
            className={cn(
              "flex h-full flex-col items-center justify-center gap-0.5 text-[10px] font-medium transition-colors",
              moreOpen || moreActive ? "text-primary" : "text-muted-foreground active:text-foreground",
            )}
          >
            <Menu className={cn("size-5", (moreOpen || moreActive) && "stroke-[2.25]")} />
            <span className="truncate leading-none">More</span>
          </button>
        </div>
      </nav>
    </>
  );
}
