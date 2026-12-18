import type {
  BackendHealthStatus,
  MessageChannel,
  MessageScanResult,
  UrlScanReport,
  VirusTotalReport,
} from '../types/phishguard.ts';

async function parseApiResponse<T>(res: Response): Promise<T> {
  const data = (await res.json().catch(() => ({}))) as T & { error?: string };
  if (!res.ok) {
    throw new Error(data.error || `Request failed with status ${res.status}`);
  }
  return data;
}

export async function fetchBackendHealth(): Promise<BackendHealthStatus> {
  const res = await fetch('/api/health');
  return parseApiResponse<BackendHealthStatus>(res);
}

export async function scanUrlRequest(params: {
  url: string;
  submitToVirusTotal: boolean;
  explicitConsent: boolean;
}): Promise<UrlScanReport> {
  const res = await fetch('/api/scan/url', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return parseApiResponse<UrlScanReport>(res);
}

export async function lookupVirusTotalRequest(params: {
  url: string;
  explicitConsent: boolean;
}): Promise<{
  scanId: string;
  normalizedUrl: string;
  urlId: string;
  virusTotal: VirusTotalReport;
}> {
  const res = await fetch('/api/threat-intel/lookup', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return parseApiResponse(res);
}

export async function scanMessageRequest(params: {
  message: string;
  channel: MessageChannel;
}): Promise<MessageScanResult> {
  const res = await fetch('/api/scan/message', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(params),
  });
  return parseApiResponse<MessageScanResult>(res);
}
