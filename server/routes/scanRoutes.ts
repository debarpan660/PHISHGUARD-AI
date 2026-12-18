import crypto from 'node:crypto';
import { Router } from 'express';
import type {
  BackendHealthStatus,
  MessageChannel,
  UrlScanReport,
  VirusTotalReport,
} from '../../src/types/phishguard.ts';
import { createRateLimiter } from '../middleware/security.ts';
import { computeCombinedAssessment } from '../services/combinedScorer.ts';
import { analyzeMessageContent } from '../services/messageAnalyzer.ts';
import { analyzeUrlHeuristics } from '../services/urlAnalyzer.ts';
import { analyzeUrlWithVirusTotal, encodeVirusTotalUrlId } from '../services/virusTotalService.ts';

const VALID_CHANNELS = new Set<MessageChannel>(['sms', 'email', 'whatsapp', 'other']);

const generalScanLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 60,
  message: 'Too many scan requests from this client. Please wait a minute before retrying.',
});

const externalVtLimiter = createRateLimiter({
  windowMs: 60_000,
  maxRequests: 12,
  message: 'External VirusTotal lookup rate limit reached. Please wait before submitting another URL.',
});

function generateScanId(prefix: 'URL' | 'MSG' | 'VTI'): string {
  const random = crypto.randomBytes(4).toString('hex').toUpperCase();
  return `PG-${prefix}-${random}`;
}

function buildNotRequestedVtReport(urlId: string): VirusTotalReport {
  return {
    status: 'not_requested',
    available: false,
    urlId,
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
    message: 'External VirusTotal scan was not requested for this run.',
  };
}

function buildBlockedPrivacyVtReport(urlId: string, reasons: string[]): VirusTotalReport {
  return {
    status: 'blocked_privacy',
    available: false,
    urlId,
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
    message: 'External VirusTotal submission blocked to protect sensitive data.',
    detail: reasons.join(' '),
  };
}

export const scanRouter = Router();

scanRouter.get('/health', (_req, res) => {
  const vtConfigured = Boolean((process.env.VIRUSTOTAL_API_KEY ?? '').trim());
  const payload: BackendHealthStatus = {
    status: 'ok',
    virustotalConfigured: vtConfigured,
    serverTime: new Date().toISOString(),
  };
  res.json(payload);
});

scanRouter.post('/scan/url', generalScanLimiter, async (req, res, next) => {
  try {
    const body = req.body as {
      url?: unknown;
      submitToVirusTotal?: unknown;
      explicitConsent?: unknown;
    };

    if (typeof body?.url !== 'string') {
      res.status(400).json({ error: 'A valid URL string is required.' });
      return;
    }

    let urlAnalysis;
    try {
      urlAnalysis = analyzeUrlHeuristics(body.url);
    } catch (validationErr) {
      res.status(400).json({
        error: validationErr instanceof Error ? validationErr.message : 'Invalid URL provided.',
      });
      return;
    }

    const wantVt = body.submitToVirusTotal === true;
    const hasConsent = body.explicitConsent === true;
    const urlId = encodeVirusTotalUrlId(urlAnalysis.normalizedUrl);

    if (wantVt && !hasConsent) {
      res.status(400).json({
        error: 'Explicit user consent is required before submitting a URL to VirusTotal.',
      });
      return;
    }

    let virusTotalReport: VirusTotalReport;
    if (!wantVt) {
      virusTotalReport = buildNotRequestedVtReport(urlId);
    } else if (urlAnalysis.sensitiveDataCheck.hasSensitiveData) {
      virusTotalReport = buildBlockedPrivacyVtReport(
        urlId,
        urlAnalysis.sensitiveDataCheck.reasons
      );
    } else {
      // Enforce stricter rate limit for external VirusTotal API calls
      let rateLimited = false;
      externalVtLimiter(req, res, () => {
        rateLimited = false;
      });
      if (res.headersSent) {
        rateLimited = true;
        return;
      }
      if (!rateLimited) {
        virusTotalReport = await analyzeUrlWithVirusTotal(urlAnalysis.normalizedUrl);
      } else {
        return;
      }
    }

    const combined = computeCombinedAssessment(urlAnalysis, virusTotalReport);
    const report: UrlScanReport = {
      scanId: generateScanId('URL'),
      scanType: 'url',
      timestamp: new Date().toISOString(),
      submittedUrl: urlAnalysis.normalizedUrl,
      urlAnalysis,
      virusTotal: virusTotalReport,
      combined,
    };

    res.json(report);
  } catch (err) {
    next(err);
  }
});

scanRouter.post('/threat-intel/lookup', externalVtLimiter, async (req, res, next) => {
  try {
    const body = req.body as {
      url?: unknown;
      explicitConsent?: unknown;
    };

    if (typeof body?.url !== 'string') {
      res.status(400).json({ error: 'A valid URL string is required.' });
      return;
    }
    if (body?.explicitConsent !== true) {
      res.status(400).json({
        error: 'Explicit user consent is required before submitting a URL to VirusTotal.',
      });
      return;
    }

    let urlAnalysis;
    try {
      urlAnalysis = analyzeUrlHeuristics(body.url);
    } catch (validationErr) {
      res.status(400).json({
        error: validationErr instanceof Error ? validationErr.message : 'Invalid URL provided.',
      });
      return;
    }

    const urlId = encodeVirusTotalUrlId(urlAnalysis.normalizedUrl);
    if (urlAnalysis.sensitiveDataCheck.hasSensitiveData) {
      const blocked = buildBlockedPrivacyVtReport(urlId, urlAnalysis.sensitiveDataCheck.reasons);
      res.json({
        scanId: generateScanId('VTI'),
        normalizedUrl: urlAnalysis.normalizedUrl,
        urlId,
        virusTotal: blocked,
      });
      return;
    }

    const virusTotal = await analyzeUrlWithVirusTotal(urlAnalysis.normalizedUrl);
    res.json({
      scanId: generateScanId('VTI'),
      normalizedUrl: urlAnalysis.normalizedUrl,
      urlId,
      virusTotal,
    });
  } catch (err) {
    next(err);
  }
});

scanRouter.post('/scan/message', generalScanLimiter, (req, res, next) => {
  try {
    const body = req.body as {
      message?: unknown;
      channel?: unknown;
    };

    if (typeof body?.message !== 'string') {
      res.status(400).json({ error: 'Message text is required.' });
      return;
    }

    const rawChannel = typeof body.channel === 'string' ? body.channel.toLowerCase() : 'other';
    const channel: MessageChannel = VALID_CHANNELS.has(rawChannel as MessageChannel)
      ? (rawChannel as MessageChannel)
      : 'other';

    let result;
    try {
      result = analyzeMessageContent(body.message, channel, generateScanId('MSG'));
    } catch (validationErr) {
      res.status(400).json({
        error: validationErr instanceof Error ? validationErr.message : 'Invalid message input.',
      });
      return;
    }

    // Never persist or log sensitive message bodies on the server.
    res.json(result);
  } catch (err) {
    next(err);
  }
});
