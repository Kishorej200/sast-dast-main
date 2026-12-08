import { Link, useRouterState } from "@tanstack/react-router";
import { LayoutDashboard, FileCode2, Globe, ShieldAlert, History, FileText, Settings, ShieldCheck } from "lucide-react";
import { Sidebar, SidebarContent, SidebarGroup, SidebarGroupContent, SidebarGroupLabel, SidebarHeader, SidebarMenu, SidebarMenuButton, SidebarMenuItem } from "@/components/ui/sidebar";

const items = [
  { title: "Dashboard", url: "/", icon: LayoutDashboard },
  { title: "SAST Scanner", url: "/sast", icon: FileCode2 },
  { title: "DAST Scanner", url: "/dast", icon: Globe },
  { title: "Vulnerabilities", url: "/vulnerabilities", icon: ShieldAlert },
  { title: "Scan History", url: "/history", icon: History },
  { title: "Reports", url: "/reports", icon: FileText },
  { title: "Settings", url: "/settings", icon: Settings },
] as const;

export function AppSidebar() {
  const path = useRouterState({ select: (r) => r.location.pathname });
  return (
    <Sidebar collapsible="icon">
      <SidebarHeader>
        <Link to="/" className="flex items-center gap-2 px-1 py-2">
          <div className="glow flex h-8 w-8 shrink-0 items-center justify-center rounded-lg bg-gradient-primary"><ShieldCheck className="h-5 w-5 text-primary-foreground" /></div>
          <div className="leading-tight group-data-[collapsible=icon]:hidden"><div className="font-bold tracking-wider text-gradient">SECURESCAN</div><div className="text-[10px] uppercase tracking-widest text-muted-foreground">SAST · DAST</div></div>
        </Link>
      </SidebarHeader>
      <SidebarContent>
        <SidebarGroup>
          <SidebarGroupLabel>Command Center</SidebarGroupLabel>
          <SidebarGroupContent>
            <SidebarMenu>
              {items.map((it) => (
                <SidebarMenuItem key={it.url}>
                  <SidebarMenuButton asChild isActive={path === it.url} tooltip={it.title}>
                    <Link to={it.url}><it.icon className="h-4 w-4" /><span>{it.title}</span></Link>
                  </SidebarMenuButton>
                </SidebarMenuItem>
              ))}
            </SidebarMenu>
          </SidebarGroupContent>
        </SidebarGroup>
      </SidebarContent>
    </Sidebar>
  );
}
