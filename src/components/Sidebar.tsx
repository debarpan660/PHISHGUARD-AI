import {
  BookOpen,
  Globe,
  History,
  LayoutDashboard,
  MessageSquareWarning,
  Radar,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';

export type NavSection =
  | 'overview'
  | 'url-scanner'
  | 'message-scanner'
  | 'threat-intel'
  | 'history'
  | 'education'
  | 'settings';

interface NavItem {
  id: NavSection;
  label: string;
  icon: typeof LayoutDashboard;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'url-scanner', label: 'URL Scanner', icon: Globe },
  { id: 'message-scanner', label: 'Message Scanner', icon: MessageSquareWarning },
  { id: 'threat-intel', label: 'Threat Intelligence', icon: Radar },
  { id: 'history', label: 'Scan History', icon: History },
  { id: 'education', label: 'Security Education', icon: BookOpen },
  { id: 'settings', label: 'Settings', icon: Settings },
];

interface SidebarProps {
  activeSection: NavSection;
  onSelectSection: (section: NavSection) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
  vtConfigured: boolean | null;
}

export function Sidebar({
  activeSection,
  onSelectSection,
  mobileOpen,
  onCloseMobile,
  vtConfigured,
}: SidebarProps) {
  return (
    <>
      {mobileOpen && (
        <div
          className="fixed inset-0 z-40 bg-black/70 backdrop-blur-xs lg:hidden"
          onClick={onCloseMobile}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-50 flex w-64 flex-col border-r border-slate-800/80 bg-[#0B1222] transition-transform duration-200 lg:static lg:translate-x-0 ${
          mobileOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
        aria-label="Primary Navigation"
      >
        <div className="flex items-center justify-between border-b border-slate-800/80 px-5 py-5">
          <div className="flex items-center gap-3 min-w-0">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg bg-gradient-to-br from-[#00D9FF]/20 to-blue-600/20 border border-[#00D9FF]/35">
              <ShieldAlert className="h-5 w-5 text-[#00D9FF]" />
            </div>
            <div className="min-w-0">
              <div className="font-display text-base font-bold tracking-tight text-white whitespace-nowrap">
                PHISHGUARD AI
              </div>
              <p className="text-[11px] text-slate-400 truncate">
                Detect Threats. Protect Identity.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onCloseMobile}
            className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-white lg:hidden"
            aria-label="Close navigation menu"
          >
            <X className="h-5 w-5" />
          </button>
        </div>

        <nav className="flex-1 space-y-1 px-3 py-4 overflow-y-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeSection === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectSection(item.id);
                  onCloseMobile();
                }}
                className={`flex w-full items-center gap-3 rounded-lg px-3.5 py-2.5 text-sm font-medium transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-[#00D9FF]/12 text-[#00D9FF] border border-[#00D9FF]/30'
                    : 'text-slate-300 border border-transparent hover:bg-slate-800/60 hover:text-white'
                }`}
                aria-current={isActive ? 'page' : undefined}
              >
                <Icon
                  className={`h-4 w-4 shrink-0 ${
                    isActive ? 'text-[#00D9FF]' : 'text-slate-400'
                  }`}
                />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 px-5 py-4">
          <div className="text-xs text-slate-400">
            <div className="font-medium text-slate-300">Threat Intel Engine</div>
            <div className="mt-1 flex items-center justify-between text-[12px]">
              <span>VirusTotal v3</span>
              <span
                className={`font-mono ${
                  vtConfigured === true
                    ? 'text-emerald-400'
                    : vtConfigured === false
                      ? 'text-orange-400'
                      : 'text-slate-400'
                }`}
              >
                {vtConfigured === true
                  ? 'Configured'
                  : vtConfigured === false
                    ? 'Key Missing'
                    : 'Checking'}
              </span>
            </div>
          </div>
        </div>
      </aside>
    </>
  );
}
