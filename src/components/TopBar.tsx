import { Menu, Search } from 'lucide-react';
import { NAV_ITEMS, type NavSection } from './Sidebar.tsx';

interface TopBarProps {
  activeSection: NavSection;
  onOpenMobileMenu: () => void;
  onQuickUrlScan: () => void;
}

export function TopBar({ activeSection, onOpenMobileMenu, onQuickUrlScan }: TopBarProps) {
  const current = NAV_ITEMS.find((item) => item.id === activeSection) ?? NAV_ITEMS[0];

  return (
    <header className="sticky top-0 z-30 flex items-center justify-between gap-4 border-b border-slate-800/80 bg-[#080D19]/90 px-4 py-3.5 backdrop-blur-md sm:px-6 lg:px-8">
      <div className="flex items-center gap-3 min-w-0">
        <button
          type="button"
          onClick={onOpenMobileMenu}
          className="inline-flex h-10 w-10 items-center justify-center rounded-lg border border-slate-800 bg-[#101827] text-slate-300 hover:border-slate-700 hover:text-white lg:hidden"
          aria-label="Open navigation menu"
        >
          <Menu className="h-5 w-5" />
        </button>

        <div className="flex items-center gap-2 text-sm min-w-0">
          <span className="text-slate-400 whitespace-nowrap hidden sm:inline">PHISHGUARD AI</span>
          <span className="text-slate-600 hidden sm:inline" aria-hidden="true">/</span>
          <h1 className="font-display text-base font-semibold text-white truncate sm:text-lg">
            {current.label}
          </h1>
        </div>
      </div>

      <div className="flex items-center gap-3 shrink-0">
        <button
          type="button"
          onClick={onQuickUrlScan}
          className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-[#00D9FF] to-blue-600 px-4 py-2 text-xs font-semibold text-[#080D19] shadow-sm transition-opacity hover:opacity-95 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-[#00D9FF] whitespace-nowrap shrink-0 sm:text-sm"
        >
          <Search className="h-4 w-4 shrink-0" />
          <span>New URL Scan</span>
        </button>
      </div>
    </header>
  );
}
