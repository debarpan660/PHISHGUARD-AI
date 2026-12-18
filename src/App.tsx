import { useCallback, useEffect, useState } from 'react';
import { DetailedReportModal } from './components/DetailedReportModal.tsx';
import { Sidebar, type NavSection } from './components/Sidebar.tsx';
import { TopBar } from './components/TopBar.tsx';
import { MessageScannerPage } from './pages/MessageScannerPage.tsx';
import { OverviewPage } from './pages/OverviewPage.tsx';
import { ScanHistoryPage } from './pages/ScanHistoryPage.tsx';
import { SecurityEducationPage } from './pages/SecurityEducationPage.tsx';
import { SettingsPage } from './pages/SettingsPage.tsx';
import { ThreatIntelPage } from './pages/ThreatIntelPage.tsx';
import { UrlScannerPage } from './pages/UrlScannerPage.tsx';
import { fetchBackendHealth } from './services/apiClient.ts';
import {
  clearScanHistory,
  loadPreferences,
  loadScanHistory,
  saveMessageScanToHistory,
  savePreferences,
  saveUrlScanToHistory,
  type AppPreferences,
} from './services/historyStorage.ts';
import type {
  BackendHealthStatus,
  MessageScanResult,
  ScanHistoryEntry,
  UrlScanReport,
} from './types/phishguard.ts';

export default function App() {
  const [activeSection, setActiveSection] = useState<NavSection>('overview');
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [history, setHistory] = useState<ScanHistoryEntry[]>(() => loadScanHistory());
  const [preferences, setPreferences] = useState<AppPreferences>(() => loadPreferences());
  const [health, setHealth] = useState<BackendHealthStatus | null>(null);
  const [inspectedReport, setInspectedReport] = useState<
    UrlScanReport | MessageScanResult | null
  >(null);

  const refreshHealth = useCallback(async () => {
    try {
      const status = await fetchBackendHealth();
      setHealth(status);
    } catch {
      setHealth(null);
    }
  }, []);

  useEffect(() => {
    void refreshHealth();
  }, [refreshHealth]);

  const handleUrlScanComplete = (report: UrlScanReport) => {
    if (preferences.saveHistoryLocally) {
      setHistory(saveUrlScanToHistory(report));
    }
  };

  const handleMessageScanComplete = (result: MessageScanResult) => {
    if (preferences.saveHistoryLocally) {
      setHistory(saveMessageScanToHistory(result));
    }
  };

  const handleClearHistory = () => {
    setHistory(clearScanHistory());
  };

  const handleUpdatePreferences = (nextPrefs: AppPreferences) => {
    setPreferences(nextPrefs);
    savePreferences(nextPrefs);
  };

  return (
    <div className="min-h-screen bg-[#080D19] text-slate-100 soc-grid-bg flex">
      <Sidebar
        activeSection={activeSection}
        onSelectSection={setActiveSection}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
        vtConfigured={health ? health.virustotalConfigured : null}
      />

      <div className="flex flex-1 flex-col min-w-0">
        <TopBar
          activeSection={activeSection}
          onOpenMobileMenu={() => setMobileMenuOpen(true)}
          onQuickUrlScan={() => setActiveSection('url-scanner')}
        />

        <main className="flex-1 px-4 py-6 sm:px-6 lg:px-8">
          <div className="mx-auto max-w-7xl">
            {activeSection === 'overview' && (
              <OverviewPage
                history={history}
                onNavigate={setActiveSection}
                onInspectReport={setInspectedReport}
              />
            )}

            {activeSection === 'url-scanner' && (
              <UrlScannerPage
                onScanComplete={handleUrlScanComplete}
                onInspectReport={setInspectedReport}
              />
            )}

            {activeSection === 'message-scanner' && (
              <MessageScannerPage onScanComplete={handleMessageScanComplete} />
            )}

            {activeSection === 'threat-intel' && (
              <ThreatIntelPage vtConfigured={health ? health.virustotalConfigured : null} />
            )}

            {activeSection === 'history' && (
              <ScanHistoryPage
                history={history}
                onInspectReport={setInspectedReport}
                onClearHistory={handleClearHistory}
              />
            )}

            {activeSection === 'education' && <SecurityEducationPage />}

            {activeSection === 'settings' && (
              <SettingsPage
                health={health}
                preferences={preferences}
                historyCount={history.length}
                onUpdatePreferences={handleUpdatePreferences}
                onClearHistory={handleClearHistory}
                onRefreshHealth={() => void refreshHealth()}
              />
            )}
          </div>
        </main>
      </div>

      <DetailedReportModal
        report={inspectedReport}
        onClose={() => setInspectedReport(null)}
      />
    </div>
  );
}
