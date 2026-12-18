import { useState, type FormEvent } from 'react';
import {
  AlertCircle,
  CheckCircle2,
  FileJson,
  FileSpreadsheet,
  Lock,
  MessageSquareWarning,
  ShieldAlert,
} from 'lucide-react';
import { RiskGauge } from '../components/RiskGauge.tsx';
import { scanMessageRequest } from '../services/apiClient.ts';
import type { MessageChannel, MessageScanResult } from '../types/phishguard.ts';
import {
  formatReportAsCsv,
  formatReportAsJson,
  triggerFileDownload,
} from '../utils/reportExporter.ts';
import { formatTimestamp, getSeverityStyle } from '../utils/riskStyles.ts';

interface MessageScannerPageProps {
  onScanComplete: (result: MessageScanResult) => void;
}

const CHANNELS: { id: MessageChannel; label: string }[] = [
  { id: 'sms', label: 'SMS' },
  { id: 'email', label: 'Email' },
  { id: 'whatsapp', label: 'WhatsApp' },
  { id: 'other', label: 'Other Text' },
];

const SAMPLE_MESSAGES: { label: string; channel: MessageChannel; text: string }[] = [
  {
    label: 'Normal Appointment',
    channel: 'sms',
    text: 'Hello, your appointment is confirmed for tomorrow at 10 AM.',
  },
  {
    label: 'Phishing OTP Scam',
    channel: 'sms',
    text: 'URGENT! Your bank account will be suspended. Verify your account immediately using this link and enter your OTP.',
  },
  {
    label: 'Fake Delivery Lure',
    channel: 'whatsapp',
    text: 'Your parcel is on hold due to an unpaid customs fee. Click this link to confirm your debit card details within 24 hours.',
  },
];

export function MessageScannerPage({ onScanComplete }: MessageScannerPageProps) {
  const [channel, setChannel] = useState<MessageChannel>('sms');
  const [messageText, setMessageText] = useState('');
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<MessageScanResult | null>(null);

  const handleAnalyze = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!messageText.trim()) {
      setError('Enter the suspicious SMS, email, or chat message text to analyze.');
      return;
    }

    setScanning(true);
    try {
      const scanResult = await scanMessageRequest({
        message: messageText,
        channel,
      });
      setResult(scanResult);
      onScanComplete(scanResult);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Unable to analyze message.');
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      <section className="glass-panel rounded-2xl p-6">
        <h2 className="font-display text-xl font-semibold text-white">
          Phishing Message Detection
        </h2>
        <p className="mt-1 text-sm text-slate-300">
          Analyzes SMS, email, WhatsApp, and social messages for urgency pressure, OTP/password
          solicitation, fake delivery lures, prize scams, and impersonation cues.
        </p>

        <form onSubmit={handleAnalyze} className="mt-5 space-y-4">
          {/* Channel Segmented Selector */}
          <div>
            <span className="block text-xs font-medium text-slate-300">Message Channel</span>
            <div className="mt-2 inline-flex flex-wrap items-center gap-1 rounded-lg border border-slate-800 bg-[#080D19] p-1">
              {CHANNELS.map((c) => (
                <button
                  key={c.id}
                  type="button"
                  onClick={() => setChannel(c.id)}
                  className={`rounded-md px-3 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    channel === c.id
                      ? 'bg-[#00D9FF]/15 text-[#00D9FF] border border-[#00D9FF]/30'
                      : 'text-slate-400 border border-transparent hover:text-white'
                  }`}
                >
                  {c.label}
                </button>
              ))}
            </div>
          </div>

          {/* Message Textarea */}
          <div>
            <div className="flex items-center justify-between">
              <label htmlFor="message-input" className="text-xs font-medium text-slate-300">
                Message Content
              </label>
              <span className="font-mono text-xs text-slate-400 tabular-nums">
                {messageText.length} / 10,000 chars
              </span>
            </div>
            <textarea
              id="message-input"
              rows={5}
              value={messageText}
              onChange={(e) => setMessageText(e.target.value)}
              placeholder="Paste suspicious SMS, email body, or WhatsApp text here..."
              className="mt-2 w-full rounded-xl border border-slate-700 bg-[#080D19] p-3.5 text-sm leading-relaxed text-slate-100 placeholder:text-slate-500 focus:border-[#00D9FF] focus:outline-none"
            />
          </div>

          {/* Interactive Test Samples */}
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-slate-400">Sample messages:</span>
            {SAMPLE_MESSAGES.map((sample) => (
              <button
                key={sample.label}
                type="button"
                onClick={() => {
                  setChannel(sample.channel);
                  setMessageText(sample.text);
                  setError(null);
                }}
                className="rounded-md border border-slate-800 bg-slate-900/70 px-2.5 py-1 text-slate-300 hover:border-[#00D9FF]/40 hover:text-white transition-colors"
              >
                {sample.label}
              </button>
            ))}
          </div>

          {/* Privacy Guarantee Banner */}
          <div className="flex items-start gap-3 rounded-xl border border-slate-800 bg-[#0B1222] p-3.5 text-xs text-slate-300">
            <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00D9FF]" />
            <span>
              Zero external sharing: Message content is never sent to VirusTotal or third-party
              services, and raw message text is redacted before saving local scan summaries.
            </span>
          </div>

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={scanning}
              className="inline-flex items-center gap-2 rounded-lg bg-gradient-to-r from-[#00D9FF] to-blue-600 px-5 py-2.5 text-sm font-semibold text-[#080D19] transition-opacity hover:opacity-95 disabled:opacity-60"
            >
              <MessageSquareWarning className="h-4 w-4" />
              <span>{scanning ? 'Analyzing Message...' : 'Analyze Message'}</span>
            </button>
          </div>

          {error && (
            <div
              role="alert"
              className="flex items-start gap-2.5 rounded-xl border border-red-500/35 bg-red-500/10 p-3.5 text-sm text-red-300"
            >
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
              <span>{error}</span>
            </div>
          )}
        </form>
      </section>

      {result && (
        <section className="space-y-6">
          <div className="glass-panel rounded-xl p-5 flex flex-col gap-4 sm:flex-row sm:items-center sm:justify-between">
            <div>
              <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                <span className="font-mono text-[#00D9FF]">{result.scanId}</span>
                <span aria-hidden="true">·</span>
                <span className="uppercase">{result.channel}</span>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums">{formatTimestamp(result.timestamp)}</span>
              </div>
              <div className="mt-1 font-mono text-xs text-slate-300">
                Stored preview: {result.maskedPreview}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() =>
                  triggerFileDownload(
                    `${result.scanId.toLowerCase()}-message-report.json`,
                    formatReportAsJson(result),
                    'application/json'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40"
              >
                <FileJson className="h-3.5 w-3.5 text-[#00D9FF]" />
                <span>JSON</span>
              </button>
              <button
                type="button"
                onClick={() =>
                  triggerFileDownload(
                    `${result.scanId.toLowerCase()}-message-report.csv`,
                    formatReportAsCsv(result),
                    'text/csv;charset=utf-8'
                  )
                }
                className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-xs font-medium text-slate-200 hover:border-[#00D9FF]/40"
              >
                <FileSpreadsheet className="h-3.5 w-3.5 text-[#00D9FF]" />
                <span>CSV</span>
              </button>
            </div>
          </div>

          <div className="grid gap-6 lg:grid-cols-3">
            <RiskGauge
              title="Message Phishing Risk Score"
              score={result.score}
              classification={result.classification}
              subtitle={result.explanation}
            />

            <div className="lg:col-span-2 glass-panel rounded-xl p-5 space-y-4">
              <h3 className="font-display text-base font-semibold text-white">
                Detected Suspicious Phrases ({result.suspiciousPhrases.length})
              </h3>
              {result.suspiciousPhrases.length === 0 ? (
                <div className="flex items-center gap-2.5 text-sm text-slate-300">
                  <CheckCircle2 className="h-5 w-5 text-emerald-400 shrink-0" />
                  <span>No suspicious social-engineering phrases matched.</span>
                </div>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {result.suspiciousPhrases.map((phrase) => (
                    <span
                      key={phrase}
                      className="rounded-md border border-orange-500/30 bg-orange-500/10 px-2.5 py-1 font-mono text-xs text-orange-300"
                    >
                      &ldquo;{phrase}&rdquo;
                    </span>
                  ))}
                </div>
              )}

              <div className="border-t border-slate-800 pt-4">
                <h4 className="flex items-center gap-2 text-sm font-semibold text-white">
                  <ShieldAlert className="h-4 w-4 text-[#00D9FF]" />
                  <span>Recommended Actions</span>
                </h4>
                <ul className="mt-2.5 space-y-2 text-xs leading-relaxed text-slate-300">
                  {result.recommendations.map((rec, idx) => (
                    <li key={idx} className="flex items-start gap-2">
                      <span className="mt-1.5 h-1.5 w-1.5 shrink-0 rounded-full bg-[#00D9FF]" />
                      <span>{rec}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>
          </div>

          {result.indicators.length > 0 && (
            <div className="glass-panel rounded-xl overflow-hidden">
              <div className="border-b border-slate-800/80 px-5 py-4">
                <h3 className="font-display text-base font-semibold text-white">
                  Pattern Detection Breakdown
                </h3>
              </div>
              <div className="divide-y divide-slate-800/70">
                {result.indicators.map((ind) => (
                  <div key={ind.id} className="p-4 sm:px-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <span className="font-medium text-white">{ind.name}</span>
                      <div className="flex items-center gap-2">
                        <span
                          className={`rounded-md border px-2 py-0.5 text-[11px] font-semibold ${getSeverityStyle(
                            ind.severity
                          )}`}
                        >
                          {ind.severity}
                        </span>
                        <span className="font-mono text-xs font-semibold text-slate-200 tabular-nums">
                          +{ind.scoreContribution} pts
                        </span>
                      </div>
                    </div>
                    <p className="mt-1.5 text-xs text-slate-300">{ind.description}</p>
                    {ind.evidence && (
                      <div className="mt-1.5 font-mono text-xs text-[#00D9FF]">
                        Trigger: {ind.evidence}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}
