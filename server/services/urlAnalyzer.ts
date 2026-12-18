import type { RiskLevel, ThreatIndicator, UrlHeuristicResult } from '../../src/types/phishguard.ts';

const SUSPICIOUS_KEYWORDS = [
  'login',
  'verify',
  'update',
  'secure',
  'account',
  'password',
  'banking',
  'wallet',
  'authentication',
  'confirm',
  'signin',
  'credential',
  'suspend',
  'unlock',
  'billing',
] as const;

const URL_SHORTENERS = new Set([
  'bit.ly',
  'tinyurl.com',
  't.co',
  'goo.gl',
  'ow.ly',
  'is.gd',
  'buff.ly',
  'rb.gy',
  'cutt.ly',
  'shorturl.at',
  'rebrand.ly',
  'tiny.cc',
  's.id',
  'v.gd',
]);

const UNUSUAL_TLDS = new Set([
  'xyz',
  'top',
  'click',
  'loan',
  'work',
  'gq',
  'tk',
  'ml',
  'cf',
  'ga',
  'buzz',
  'club',
  'icu',
  'vip',
  'cam',
  'rest',
  'cfd',
  'sbs',
  'zip',
  'mov',
]);

interface BrandDefinition {
  brand: string;
  officialDomains: string[];
}

const MONITORED_BRANDS: BrandDefinition[] = [
  { brand: 'paypal', officialDomains: ['paypal.com', 'paypal.me'] },
  { brand: 'google', officialDomains: ['google.com', 'googleapis.com', 'googleusercontent.com', 'gstatic.com', 'youtube.com'] },
  { brand: 'microsoft', officialDomains: ['microsoft.com', 'live.com', 'outlook.com', 'office.com', 'azure.com'] },
  { brand: 'apple', officialDomains: ['apple.com', 'icloud.com'] },
  { brand: 'amazon', officialDomains: ['amazon.com', 'amazon.in', 'amazon.co.uk', 'aws.amazon.com'] },
  { brand: 'netflix', officialDomains: ['netflix.com'] },
  { brand: 'facebook', officialDomains: ['facebook.com', 'fb.com', 'meta.com'] },
  { brand: 'instagram', officialDomains: ['instagram.com'] },
  { brand: 'chase', officialDomains: ['chase.com'] },
  { brand: 'bankofamerica', officialDomains: ['bankofamerica.com'] },
  { brand: 'wellsfargo', officialDomains: ['wellsfargo.com'] },
  { brand: 'citibank', officialDomains: ['citi.com', 'citibank.com'] },
  { brand: 'hdfc', officialDomains: ['hdfcbank.com'] },
  { brand: 'icici', officialDomains: ['icicibank.com'] },
  { brand: 'sbi', officialDomains: ['onlinesbi.sbi', 'sbi.co.in'] },
  { brand: 'coinbase', officialDomains: ['coinbase.com'] },
  { brand: 'binance', officialDomains: ['binance.com'] },
  { brand: 'dhl', officialDomains: ['dhl.com'] },
  { brand: 'fedex', officialDomains: ['fedex.com'] },
  { brand: 'linkedin', officialDomains: ['linkedin.com'] },
  { brand: 'adobe', officialDomains: ['adobe.com'] },
];

const SENSITIVE_PARAM_NAMES = new Set([
  'password',
  'passwd',
  'pwd',
  'pass',
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'auth',
  'apikey',
  'api_key',
  'secret',
  'otp',
  'pin',
  'cvv',
  'ssn',
  'session',
  'sessionid',
  'sid',
  'jwt',
  'bearer',
  'private_key',
]);

export function classifyScore(score: number): RiskLevel {
  if (score >= 60) return 'HIGH RISK';
  if (score >= 30) return 'MEDIUM RISK';
  return 'LOW RISK';
}

export function validateAndParseUrl(rawInput: string): URL {
  if (typeof rawInput !== 'string') {
    throw new Error('URL must be a text string.');
  }

  const trimmed = rawInput.trim();
  if (!trimmed) {
    throw new Error('Please enter a URL to scan.');
  }
  if (trimmed.length > 2048) {
    throw new Error('URL exceeds maximum supported length of 2048 characters.');
  }
  if (/[\s\r\n\t]/.test(trimmed)) {
    throw new Error('URL cannot contain spaces or line breaks.');
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    throw new Error('URL must start with http:// or https://.');
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error('Malformed URL syntax. Provide a valid http:// or https:// address.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Only http:// and https:// protocols are permitted.');
  }
  if (!parsed.hostname) {
    throw new Error('URL must contain a valid hostname or IP address.');
  }

  return parsed;
}

export function inspectSensitiveUrlData(parsed: URL): { hasSensitiveData: boolean; reasons: string[] } {
  const reasons: string[] = [];

  if (parsed.username || parsed.password) {
    reasons.push('URL contains embedded username/password credentials.');
  }

  for (const [key, value] of parsed.searchParams.entries()) {
    const normalizedKey = key.toLowerCase().trim();
    if (SENSITIVE_PARAM_NAMES.has(normalizedKey)) {
      reasons.push(`Query parameter "${key}" appears to carry confidential authentication or secret data.`);
    } else if (/^eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/.test(value)) {
      reasons.push(`Query parameter "${key}" contains a JWT-formatted token.`);
    }
  }

  if (/token=|password=|otp=|secret=/i.test(parsed.hash)) {
    reasons.push('URL fragment contains sensitive authentication parameters.');
  }

  return {
    hasSensitiveData: reasons.length > 0,
    reasons,
  };
}

function isIpLiteral(hostname: string): boolean {
  const cleanHost = hostname.replace(/^\[|\]$/g, '');
  const ipv4Regex = /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;
  const ipv6Regex = /^[0-9a-fA-F:]+$/;
  if (ipv4Regex.test(cleanHost)) return true;
  if (cleanHost.includes(':') && ipv6Regex.test(cleanHost)) return true;
  // Also catch integer/hex IP representations like 0x7f000001
  if (/^0x[0-9a-f]+$/i.test(cleanHost) || /^\d{8,10}$/.test(cleanHost)) return true;
  return false;
}

function isOfficialDomain(hostname: string, officialDomains: string[]): boolean {
  return officialDomains.some((official) => hostname === official || hostname.endsWith(`.${official}`));
}

export function analyzeUrlHeuristics(rawUrl: string): UrlHeuristicResult {
  const parsed = validateAndParseUrl(rawUrl);
  const hostname = parsed.hostname.toLowerCase();
  const normalizedUrl = parsed.toString();
  const sensitiveDataCheck = inspectSensitiveUrlData(parsed);

  // Deduplicated map of indicator ID -> ThreatIndicator
  const indicatorMap = new Map<string, ThreatIndicator>();

  const addIndicator = (indicator: ThreatIndicator) => {
    if (!indicatorMap.has(indicator.id)) {
      indicatorMap.set(indicator.id, indicator);
    }
  };

  // 1. HTTP vs HTTPS
  if (parsed.protocol === 'http:') {
    addIndicator({
      id: 'insecure_http',
      name: 'Unencrypted HTTP Protocol',
      description: 'The URL uses unencrypted HTTP instead of HTTPS, exposing transmitted data to interception.',
      severity: 'MEDIUM',
      scoreContribution: 20,
      evidence: parsed.protocol,
    });
  }

  // 2. IP address instead of domain name
  const hostIsIp = isIpLiteral(hostname);
  if (hostIsIp) {
    addIndicator({
      id: 'ip_address_host',
      name: 'Raw IP Address Hostname',
      description: 'Legitimate consumer portals rarely operate directly on raw IP literals; attackers use raw IPs to bypass domain reputation checks.',
      severity: 'HIGH',
      scoreContribution: 35,
      evidence: hostname,
    });
  }

  // 3. @ symbol in URL (userinfo credential obfuscation)
  if (parsed.username || parsed.password || normalizedUrl.includes('@')) {
    addIndicator({
      id: 'at_symbol_obfuscation',
      name: 'Embedded "@" Symbol / Userinfo',
      description: 'Browsers ignore text before "@" in the authority section and navigate to the host after it, a classic phishing masking technique.',
      severity: 'HIGH',
      scoreContribution: 30,
      evidence: '@',
    });
  }

  // 4. Excessive subdomains
  if (!hostIsIp) {
    const labels = hostname.split('.').filter(Boolean);
    const effectiveLabels = labels[0] === 'www' ? labels.slice(1) : labels;
    if (effectiveLabels.length >= 4) {
      addIndicator({
        id: 'excessive_subdomains',
        name: 'Excessive Subdomain Nesting',
        description: `The hostname contains ${effectiveLabels.length} domain labels, often used to mimic trusted brands in subdomains while hiding the true root domain.`,
        severity: 'MEDIUM',
        scoreContribution: 15,
        evidence: hostname,
      });
    }
  }

  // 5. Unusually long URL
  if (normalizedUrl.length > 75) {
    const veryLong = normalizedUrl.length > 140;
    addIndicator({
      id: 'unusually_long_url',
      name: 'Unusually Long URL',
      description: `The URL is ${normalizedUrl.length} characters long, which can conceal malicious parameters or push the real domain out of view.`,
      severity: veryLong ? 'MEDIUM' : 'LOW',
      scoreContribution: veryLong ? 18 : 12,
      evidence: `${normalizedUrl.length} characters`,
    });
  }

  // 6. Suspicious keywords (counted once regardless of repetitions)
  const inspectableLower = `${hostname}${parsed.pathname}${parsed.search}`.toLowerCase();
  const matchedKeywords = SUSPICIOUS_KEYWORDS.filter((kw) => inspectableLower.includes(kw));
  if (matchedKeywords.length > 0) {
    const highDensity = matchedKeywords.length >= 3;
    addIndicator({
      id: 'suspicious_keywords',
      name: 'Credential & Verification Keywords',
      description: `Contains high-risk phishing terminology (${matchedKeywords.join(', ')}) commonly used in fake sign-in and account recovery pages.`,
      severity: highDensity ? 'HIGH' : 'MEDIUM',
      scoreContribution: highDensity ? 25 : 15,
      evidence: matchedKeywords.join(', '),
    });
  }

  // 7. URL shortener
  if (URL_SHORTENERS.has(hostname) || URL_SHORTENERS.has(hostname.replace(/^www\./, ''))) {
    addIndicator({
      id: 'url_shortener',
      name: 'URL Shortener Service',
      description: 'Shortened URLs obscure the final destination domain and are frequently abused in phishing campaigns.',
      severity: 'MEDIUM',
      scoreContribution: 18,
      evidence: hostname,
    });
  }

  // 8. Suspicious URL encoding or Punycode homograph
  const percentMatches = normalizedUrl.match(/%[0-9a-fA-F]{2}/g) || [];
  const hasPunycode = hostname.split('.').some((label) => label.startsWith('xn--'));
  if (hasPunycode || percentMatches.length >= 3) {
    addIndicator({
      id: 'suspicious_encoding',
      name: hasPunycode ? 'IDN Punycode Homograph Encoding' : 'Heavy Percent-Encoding Obfuscation',
      description: hasPunycode
        ? 'Domain uses xn-- punycode encoding, which can visually imitate trusted characters (homograph attack).'
        : `URL contains ${percentMatches.length} percent-encoded sequences that may obscure path or query payloads.`,
      severity: 'MEDIUM',
      scoreContribution: 15,
      evidence: hasPunycode ? hostname : `${percentMatches.length} encoded sequences`,
    });
  }

  // 9. Unusual domain extension (TLD)
  if (!hostIsIp) {
    const labels = hostname.split('.').filter(Boolean);
    const tld = labels[labels.length - 1] ?? '';
    if (UNUSUAL_TLDS.has(tld)) {
      addIndicator({
        id: 'unusual_tld',
        name: 'High-Risk Top-Level Domain',
        description: `The ".${tld}" domain extension is disproportionately associated with disposable phishing infrastructure.`,
        severity: 'MEDIUM',
        scoreContribution: 15,
        evidence: `.${tld}`,
      });
    }
  }

  // 10. Brand impersonation & suspicious brand-name combinations
  if (!hostIsIp) {
    for (const entry of MONITORED_BRANDS) {
      if (hostname.includes(entry.brand) && !isOfficialDomain(hostname, entry.officialDomains)) {
        addIndicator({
          id: 'brand_impersonation',
          name: 'Potential Brand Impersonation',
          description: `Hostname references "${entry.brand}" outside of its verified official domains (${entry.officialDomains.join(', ')}).`,
          severity: 'HIGH',
          scoreContribution: 30,
          evidence: `${entry.brand} in ${hostname}`,
        });
        break;
      }
    }
  }

  // 11. Multiple hyphens in domain (suspicious brand/keyword concatenation)
  if (!hostIsIp) {
    const labels = hostname.split('.').filter(Boolean);
    const sld = labels.length >= 2 ? labels[labels.length - 2] : hostname;
    const hyphenCount = (sld.match(/-/g) || []).length;
    if (hyphenCount >= 2) {
      addIndicator({
        id: 'hyphenated_suspicious_domain',
        name: 'Multi-Hyphenated Domain Pattern',
        description: 'Domains combining multiple hyphenated terms frequently imitate legitimate service portals.',
        severity: 'LOW',
        scoreContribution: 10,
        evidence: sld,
      });
    }
  }

  // 12. Non-standard port
  if (parsed.port && parsed.port !== '80' && parsed.port !== '443') {
    addIndicator({
      id: 'non_standard_port',
      name: 'Non-Standard Network Port',
      description: `URL targets explicit port :${parsed.port} rather than standard web ports 80/443.`,
      severity: 'MEDIUM',
      scoreContribution: 12,
      evidence: `:${parsed.port}`,
    });
  }

  const indicators = Array.from(indicatorMap.values());
  const rawScore = indicators.reduce((sum, item) => sum + item.scoreContribution, 0);
  const score = Math.min(100, Math.max(0, rawScore));
  const classification = classifyScore(score);

  let explanation: string;
  if (indicators.length === 0) {
    explanation =
      'Local lexical and structural checks did not detect common phishing patterns. However, low heuristic risk does not guarantee that a site is safe or authentic.';
  } else {
    explanation = `Detected ${indicators.length} structural or lexical risk indicator${indicators.length > 1 ? 's' : ''} contributing to a local heuristic score of ${score}/100 (${classification}).`;
  }

  const recommendations: string[] = [];
  if (classification === 'HIGH RISK') {
    recommendations.push('Do not open this URL, enter credentials, or download attachments from this destination.');
    recommendations.push('Verify the service independently by typing the official organization domain manually.');
  } else if (classification === 'MEDIUM RISK') {
    recommendations.push('Treat this link with caution and verify the sender through a trusted secondary channel.');
    recommendations.push('Inspect the registered root domain carefully before signing in.');
  } else {
    recommendations.push('Even with a low heuristic score, confirm the root domain matches the expected organization.');
  }

  if (parsed.protocol === 'http:') {
    recommendations.push('Avoid transmitting passwords or personal details over unencrypted HTTP.');
  }
  if (sensitiveDataCheck.hasSensitiveData) {
    recommendations.push('This URL contains sensitive query parameters or embedded credentials and was excluded from external threat-intelligence sharing.');
  }

  return {
    normalizedUrl,
    protocol: parsed.protocol.replace(':', '').toUpperCase(),
    domain: hostname,
    port: parsed.port || (parsed.protocol === 'https:' ? '443' : '80'),
    pathname: parsed.pathname || '/',
    score,
    classification,
    indicators,
    explanation,
    recommendations,
    sensitiveDataCheck,
  };
}
