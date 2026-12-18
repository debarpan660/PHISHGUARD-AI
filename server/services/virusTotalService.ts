import type { VirusTotalReport, VirusTotalVendorFinding } from '../../src/types/phishguard.ts';

// Strictly pinned official VirusTotal API v3 host — prevents SSRF.
const VT_API_BASE = 'https://www.virustotal.com/api/v3';

export interface VirusTotalClientOptions {
  apiKey?: string;
  fetchImpl?: typeof fetch;
  pollIntervalMs?: number;
  maxPollAttempts?: number;
  requestTimeoutMs?: number;
}

export function encodeVirusTotalUrlId(normalizedUrl: string): string {
  return Buffer.from(normalizedUrl, 'utf8').toString('base64url').replace(/=+$/, '');
}

function emptyReport(
  partial: Partial<VirusTotalReport> & Pick<VirusTotalReport, 'status' | 'available' | 'message'>
): VirusTotalReport {
  return {
    malicious: 0,
    suspicious: 0,
    harmless: 0,
    undetected: 0,
    timeout: 0,
    totalMeaningfulEngines: 0,
    detectionRatio: 0,
    detectionRatioLabel: '0 / 0',
    reputation: null,
    lastAnalysisDate: null,
    flaggedBy: [],
    ...partial,
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function extractVendorFindings(resultsObj: Record<string, unknown> | undefined): VirusTotalVendorFinding[] {
  if (!resultsObj || typeof resultsObj !== 'object') return [];
  const findings: VirusTotalVendorFinding[] = [];
  for (const [engine, val] of Object.entries(resultsObj)) {
    if (!val || typeof val !== 'object') continue;
    const entry = val as Record<string, unknown>;
    const category = entry.category;
    if (category === 'malicious' || category === 'suspicious') {
      findings.push({
        engine,
        category,
        result: typeof entry.result === 'string' ? entry.result : category,
      });
    }
  }
  return findings.slice(0, 15);
}

function buildReportFromStats(params: {
  urlId: string;
  analysisId: string;
  stats: Record<string, unknown>;
  results?: Record<string, unknown>;
  reputation?: number | null;
  lastAnalysisDate?: number | null;
  pendingNote?: string;
}): VirusTotalReport {
  const malicious = Number(params.stats.malicious ?? 0) || 0;
  const suspicious = Number(params.stats.suspicious ?? 0) || 0;
  const harmless = Number(params.stats.harmless ?? 0) || 0;
  const undetected = Number(params.stats.undetected ?? 0) || 0;
  const timeout = Number(params.stats.timeout ?? 0) || 0;
  const totalMeaningfulEngines = malicious + suspicious + harmless + undetected;
  const detectionRatio = totalMeaningfulEngines > 0 ? malicious / totalMeaningfulEngines : 0;

  return {
    status: 'completed',
    available: true,
    urlId: params.urlId,
    analysisId: params.analysisId,
    malicious,
    suspicious,
    harmless,
    undetected,
    timeout,
    totalMeaningfulEngines,
    detectionRatio,
    detectionRatioLabel: `${malicious} / ${totalMeaningfulEngines}`,
    reputation: typeof params.reputation === 'number' ? params.reputation : null,
    lastAnalysisDate:
      typeof params.lastAnalysisDate === 'number'
        ? new Date(params.lastAnalysisDate * 1000).toISOString()
        : null,
    flaggedBy: extractVendorFindings(params.results),
    message:
      params.pendingNote ??
      (malicious > 0
        ? `${malicious} out of ${totalMeaningfulEngines} security engines flagged this URL as malicious.`
        : suspicious > 0
          ? `${suspicious} out of ${totalMeaningfulEngines} security engines marked this URL as suspicious.`
          : `0 out of ${totalMeaningfulEngines} security engines flagged this URL. Zero detections do not guarantee safety.`),
  };
}

export async function analyzeUrlWithVirusTotal(
  normalizedUrl: string,
  options: VirusTotalClientOptions = {}
): Promise<VirusTotalReport> {
  const apiKey = (options.apiKey ?? process.env.VIRUSTOTAL_API_KEY ?? '').trim();
  if (!apiKey) {
    return emptyReport({
      status: 'unavailable',
      available: false,
      message: 'External threat intelligence is temporarily unavailable.',
      detail: 'VIRUSTOTAL_API_KEY is not configured on the server.',
    });
  }

  const fetchFn = options.fetchImpl ?? fetch;
  const pollIntervalMs = options.pollIntervalMs ?? 2000;
  const maxPollAttempts = options.maxPollAttempts ?? 5;
  const requestTimeoutMs = options.requestTimeoutMs ?? 10000;
  const urlId = encodeVirusTotalUrlId(normalizedUrl);

  const vtHeaders = {
    'x-apikey': apiKey,
    Accept: 'application/json',
  };

  try {
    // Step A: POST /urls to submit URL for scanning
    const submitBody = new URLSearchParams({ url: normalizedUrl }).toString();
    const submitRes = await fetchFn(`${VT_API_BASE}/urls`, {
      method: 'POST',
      headers: {
        ...vtHeaders,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: submitBody,
      signal: AbortSignal.timeout(requestTimeoutMs),
    });

    if (submitRes.status === 429) {
      return emptyReport({
        status: 'rate_limited',
        available: false,
        urlId,
        message: 'External threat intelligence is temporarily unavailable.',
        detail: 'VirusTotal API rate limit reached (HTTP 429).',
      });
    }
    if (submitRes.status === 401 || submitRes.status === 403) {
      return emptyReport({
        status: 'auth_error',
        available: false,
        urlId,
        message: 'External threat intelligence is temporarily unavailable.',
        detail: 'VirusTotal API authentication failed.',
      });
    }
    if (!submitRes.ok) {
      return emptyReport({
        status: 'unavailable',
        available: false,
        urlId,
        message: 'External threat intelligence is temporarily unavailable.',
        detail: `VirusTotal submission failed with HTTP ${submitRes.status}.`,
      });
    }

    const submitJson = (await submitRes.json()) as { data?: { id?: string } };
    const analysisId = submitJson?.data?.id;
    if (!analysisId) {
      return emptyReport({
        status: 'unavailable',
        available: false,
        urlId,
        message: 'External threat intelligence is temporarily unavailable.',
        detail: 'VirusTotal did not return an analysis identifier.',
      });
    }

    // Step B: Poll GET /analyses/{analysis_id} until completed or poll budget exhausted
    let analysisStatus = 'queued';
    let analysisAttrs: Record<string, unknown> | undefined;

    for (let attempt = 0; attempt < maxPollAttempts; attempt++) {
      const analysisRes = await fetchFn(
        `${VT_API_BASE}/analyses/${encodeURIComponent(analysisId)}`,
        {
          method: 'GET',
          headers: vtHeaders,
          signal: AbortSignal.timeout(requestTimeoutMs),
        }
      );

      if (analysisRes.status === 429) {
        return emptyReport({
          status: 'rate_limited',
          available: false,
          urlId,
          analysisId,
          message: 'External threat intelligence is temporarily unavailable.',
          detail: 'VirusTotal API rate limit reached during analysis polling (HTTP 429).',
        });
      }

      if (analysisRes.ok) {
        const analysisJson = (await analysisRes.json()) as {
          data?: { attributes?: Record<string, unknown> };
        };
        analysisAttrs = analysisJson?.data?.attributes;
        analysisStatus = String(analysisAttrs?.status ?? 'queued');
        if (analysisStatus === 'completed') {
          break;
        }
      }

      if (attempt < maxPollAttempts - 1) {
        await sleep(pollIntervalMs);
      }
    }

    // Step C: Retrieve the URL report GET /urls/{url_id}
    const urlReportRes = await fetchFn(`${VT_API_BASE}/urls/${encodeURIComponent(urlId)}`, {
      method: 'GET',
      headers: vtHeaders,
      signal: AbortSignal.timeout(requestTimeoutMs),
    });

    if (urlReportRes.status === 429) {
      return emptyReport({
        status: 'rate_limited',
        available: false,
        urlId,
        analysisId,
        message: 'External threat intelligence is temporarily unavailable.',
        detail: 'VirusTotal API rate limit reached retrieving URL report (HTTP 429).',
      });
    }

    if (urlReportRes.ok) {
      const urlJson = (await urlReportRes.json()) as {
        data?: { attributes?: Record<string, unknown> };
      };
      const attrs = urlJson?.data?.attributes ?? {};
      const stats = (attrs.last_analysis_stats ?? analysisAttrs?.stats) as Record<string, unknown> | undefined;
      const results = (attrs.last_analysis_results ?? analysisAttrs?.results) as Record<string, unknown> | undefined;

      if (stats) {
        return buildReportFromStats({
          urlId,
          analysisId,
          stats,
          results,
          reputation: typeof attrs.reputation === 'number' ? attrs.reputation : null,
          lastAnalysisDate:
            typeof attrs.last_analysis_date === 'number' ? attrs.last_analysis_date : null,
          pendingNote:
            analysisStatus !== 'completed'
              ? 'Latest submission is still queued on VirusTotal; displaying the most recent available URL threat report.'
              : undefined,
        });
      }
    }

    // Fallback to completed /analyses stats if /urls/{url_id} returned 404 or lacked stats
    if (analysisStatus === 'completed' && analysisAttrs?.stats) {
      return buildReportFromStats({
        urlId,
        analysisId,
        stats: analysisAttrs.stats as Record<string, unknown>,
        results: analysisAttrs.results as Record<string, unknown> | undefined,
        reputation: null,
        lastAnalysisDate:
          typeof analysisAttrs.date === 'number' ? analysisAttrs.date : null,
      });
    }

    if (analysisStatus !== 'completed') {
      return emptyReport({
        status: 'pending',
        available: false,
        urlId,
        analysisId,
        message: 'External threat intelligence is temporarily unavailable.',
        detail: 'VirusTotal analysis is still queued/in-progress. Please retry shortly.',
      });
    }

    return emptyReport({
      status: 'unavailable',
      available: false,
      urlId,
      analysisId,
      message: 'External threat intelligence is temporarily unavailable.',
      detail: 'VirusTotal report data was not available for this URL.',
    });
  } catch (error) {
    const isTimeout = error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError');
    return emptyReport({
      status: 'unavailable',
      available: false,
      urlId,
      message: 'External threat intelligence is temporarily unavailable.',
      detail: isTimeout
        ? 'VirusTotal API request timed out.'
        : 'Network or communication error contacting VirusTotal API.',
    });
  }
}
