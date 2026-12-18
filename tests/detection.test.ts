import assert from 'node:assert/strict';
import test from 'node:test';
import { computeCombinedAssessment } from '../server/services/combinedScorer.ts';
import { analyzeMessageContent, createMaskedMessagePreview } from '../server/services/messageAnalyzer.ts';
import { analyzeUrlHeuristics } from '../server/services/urlAnalyzer.ts';
import {
  analyzeUrlWithVirusTotal,
  encodeVirusTotalUrlId,
} from '../server/services/virusTotalService.ts';
import { computeDashboardMetrics } from '../src/services/historyStorage.ts';
import type { ScanHistoryEntry, UrlScanReport } from '../src/types/phishguard.ts';
import { formatReportAsCsv, formatReportAsJson } from '../src/utils/reportExporter.ts';

test('URL Analyzer classifies normal Google URL as LOW RISK', () => {
  const result = analyzeUrlHeuristics('https://www.google.com');
  assert.equal(result.classification, 'LOW RISK');
  assert.ok(result.score < 30);
  assert.equal(result.domain, 'www.google.com');
  assert.equal(result.protocol, 'HTTPS');
});

test('URL Analyzer classifies IP-based credential URL as HIGH RISK', () => {
  const result = analyzeUrlHeuristics('http://192.168.1.10/login/verify-account');
  assert.equal(result.classification, 'HIGH RISK');
  assert.ok(result.score >= 60);
  const ids = result.indicators.map((i) => i.id);
  assert.ok(ids.includes('insecure_http'));
  assert.ok(ids.includes('ip_address_host'));
  assert.ok(ids.includes('suspicious_keywords'));
});

test('URL Analyzer rejects invalid and dangerous schemes', () => {
  assert.throws(() => analyzeUrlHeuristics(''));
  assert.throws(() => analyzeUrlHeuristics('not a valid url'));
  assert.throws(() => analyzeUrlHeuristics('javascript:alert(1)'));
  assert.throws(() => analyzeUrlHeuristics('ftp://files.example.com'));
});

test('URL Analyzer does not count the same indicator repeatedly', () => {
  const single = analyzeUrlHeuristics('https://example.com/login');
  const repeated = analyzeUrlHeuristics('https://example.com/login/login/login');
  assert.equal(single.score, repeated.score);
  assert.equal(repeated.indicators.length, 1);
});

test('URL Analyzer flags sensitive credentials/tokens to protect privacy', () => {
  const withToken = analyzeUrlHeuristics('https://app.example.com/callback?access_token=secret123');
  assert.equal(withToken.sensitiveDataCheck.hasSensitiveData, true);

  const withUserInfo = analyzeUrlHeuristics('https://admin:hunter2@example.com/portal');
  assert.equal(withUserInfo.sensitiveDataCheck.hasSensitiveData, true);
});

test('Message Analyzer classifies normal appointment message as LOW RISK', () => {
  const result = analyzeMessageContent(
    'Hello, your appointment is confirmed for tomorrow at 10 AM.',
    'sms',
    'PG-MSG-TEST1'
  );
  assert.equal(result.classification, 'LOW RISK');
  assert.equal(result.score, 0);
  assert.equal(result.indicators.length, 0);
});

test('Message Analyzer classifies phishing OTP scam as HIGH RISK and masks stored preview', () => {
  const rawMessage =
    'URGENT! Your bank account will be suspended. Verify your account immediately using this link and enter your OTP.';
  const result = analyzeMessageContent(rawMessage, 'sms', 'PG-MSG-TEST2');
  assert.equal(result.classification, 'HIGH RISK');
  assert.ok(result.score >= 60);
  assert.ok(result.suspiciousPhrases.length >= 3);

  const masked = createMaskedMessagePreview('Your OTP is 482910 at https://evil.example/claim');
  assert.ok(!masked.includes('482910'));
  assert.ok(!masked.includes('https://evil.example/claim'));
});

test('VirusTotal Base64url encoding strips padding correctly', () => {
  const id = encodeVirusTotalUrlId('https://www.google.com/');
  assert.ok(!id.includes('='));
  assert.ok(!id.includes('+'));
  assert.ok(!id.includes('/'));
});

test('VirusTotal client submits, polls until completed, and extracts report', async () => {
  let callCount = 0;
  const mockFetch: typeof fetch = async (input, init) => {
    const url = String(input);
    callCount += 1;

    if (url.endsWith('/urls') && init?.method === 'POST') {
      return new Response(JSON.stringify({ data: { id: 'u-analysis-123' } }), { status: 200 });
    }
    if (url.includes('/analyses/u-analysis-123')) {
      const status = callCount === 2 ? 'queued' : 'completed';
      return new Response(
        JSON.stringify({
          data: {
            attributes: {
              status,
              stats: { malicious: 5, suspicious: 1, harmless: 80, undetected: 4, timeout: 0 },
            },
          },
        }),
        { status: 200 }
      );
    }
    if (url.includes('/urls/')) {
      return new Response(
        JSON.stringify({
          data: {
            attributes: {
              reputation: -45,
              last_analysis_date: 1734400000,
              last_analysis_stats: {
                malicious: 5,
                suspicious: 1,
                harmless: 80,
                undetected: 4,
                timeout: 0,
              },
              last_analysis_results: {
                PhishTank: { category: 'malicious', result: 'phishing' },
                CleanEngine: { category: 'harmless', result: 'clean' },
              },
            },
          },
        }),
        { status: 200 }
      );
    }
    return new Response('{}', { status: 404 });
  };

  const vt = await analyzeUrlWithVirusTotal('http://192.168.1.10/login', {
    apiKey: 'test-vt-key',
    fetchImpl: mockFetch,
    pollIntervalMs: 1,
    maxPollAttempts: 3,
  });

  assert.equal(vt.available, true);
  assert.equal(vt.status, 'completed');
  assert.equal(vt.malicious, 5);
  assert.equal(vt.suspicious, 1);
  assert.equal(vt.totalMeaningfulEngines, 90);
  assert.equal(vt.detectionRatioLabel, '5 / 90');
  assert.equal(vt.reputation, -45);
  assert.equal(vt.flaggedBy.length, 1);
  assert.equal(vt.flaggedBy[0].engine, 'PhishTank');
});

test('VirusTotal client handles missing API key, HTTP 429, HTTP 401, and network failures gracefully', async () => {
  const missingKey = await analyzeUrlWithVirusTotal('https://www.google.com', { apiKey: '' });
  assert.equal(missingKey.available, false);
  assert.equal(missingKey.message, 'External threat intelligence is temporarily unavailable.');

  const rateLimited = await analyzeUrlWithVirusTotal('https://www.google.com', {
    apiKey: 'test-key',
    fetchImpl: async () => new Response('Rate limit', { status: 429 }),
  });
  assert.equal(rateLimited.available, false);
  assert.equal(rateLimited.status, 'rate_limited');
  assert.equal(rateLimited.message, 'External threat intelligence is temporarily unavailable.');

  const invalidKey = await analyzeUrlWithVirusTotal('https://www.google.com', {
    apiKey: 'bad-key',
    fetchImpl: async () => new Response('Unauthorized', { status: 401 }),
  });
  assert.equal(invalidKey.available, false);
  assert.equal(invalidKey.status, 'auth_error');

  const networkFail = await analyzeUrlWithVirusTotal('https://www.google.com', {
    apiKey: 'test-key',
    fetchImpl: async () => {
      throw new Error('ECONNREFUSED');
    },
  });
  assert.equal(networkFail.available, false);
  assert.equal(networkFail.status, 'unavailable');
});

test('Combined Scorer escalates malicious VT findings and preserves local risk on 0 VT detections', () => {
  const lowLocal = analyzeUrlHeuristics('https://www.google.com');
  const highLocal = analyzeUrlHeuristics('http://192.168.1.10/login/verify-account');

  const vtMultiMalicious = {
    status: 'completed' as const,
    available: true,
    malicious: 4,
    suspicious: 0,
    harmless: 80,
    undetected: 6,
    timeout: 0,
    totalMeaningfulEngines: 90,
    detectionRatio: 4 / 90,
    detectionRatioLabel: '4 / 90',
    reputation: -20,
    lastAnalysisDate: null,
    flaggedBy: [],
    message: 'Malicious',
  };
  const escalated = computeCombinedAssessment(lowLocal, vtMultiMalicious);
  assert.equal(escalated.combinedClassification, 'HIGH RISK');

  const vtZero = {
    ...vtMultiMalicious,
    malicious: 0,
    detectionRatio: 0,
    detectionRatioLabel: '0 / 90',
  };
  const preserved = computeCombinedAssessment(highLocal, vtZero);
  assert.equal(preserved.combinedClassification, 'HIGH RISK');
  assert.equal(preserved.combinedScore, highLocal.score);
});

test('Dashboard statistics and JSON/CSV report exporters calculate accurately', () => {
  const local = analyzeUrlHeuristics('http://192.168.1.10/login/verify-account');
  const vtUnavailable = {
    status: 'unavailable' as const,
    available: false,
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
    message: 'External threat intelligence is temporarily unavailable.',
  };
  const combined = computeCombinedAssessment(local, vtUnavailable);
  const urlReport: UrlScanReport = {
    scanId: 'PG-URL-DEMO1',
    scanType: 'url',
    timestamp: '2026-12-17T10:00:00.000Z',
    submittedUrl: local.normalizedUrl,
    urlAnalysis: local,
    virusTotal: vtUnavailable,
    combined,
  };
  const msgReport = analyzeMessageContent(
    'Hello, your appointment is confirmed for tomorrow at 10 AM.',
    'sms',
    'PG-MSG-DEMO1'
  );

  const history: ScanHistoryEntry[] = [
    {
      scanId: urlReport.scanId,
      scanType: 'url',
      timestamp: urlReport.timestamp,
      maskedTarget: 'http://192.168.1.10/login/verify-account',
      localScore: urlReport.urlAnalysis.score,
      virusTotalSummary: null,
      finalScore: urlReport.combined.combinedScore,
      classification: urlReport.combined.combinedClassification,
      report: urlReport,
    },
    {
      scanId: msgReport.scanId,
      scanType: 'message',
      timestamp: msgReport.timestamp,
      maskedTarget: '[SMS] Hello...',
      localScore: msgReport.score,
      virusTotalSummary: null,
      finalScore: msgReport.score,
      classification: msgReport.classification,
      report: msgReport,
    },
  ];

  const metrics = computeDashboardMetrics(history);
  assert.equal(metrics.totalUrlScans, 1);
  assert.equal(metrics.totalMessageScans, 1);
  assert.equal(metrics.highRiskCount, 1);
  assert.equal(metrics.lowRiskCount, 1);
  assert.equal(metrics.mediumRiskCount, 0);

  const jsonOut = formatReportAsJson(urlReport);
  assert.ok(jsonOut.includes('PG-URL-DEMO1'));
  const csvOut = formatReportAsCsv(urlReport);
  assert.ok(csvOut.includes('Scan ID,Scan Type'));
  assert.ok(csvOut.includes('PG-URL-DEMO1'));
});
