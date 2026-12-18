import type { MessageChannel, MessageScanResult, ThreatIndicator } from '../../src/types/phishguard.ts';
import { classifyScore } from './urlAnalyzer.ts';

interface MessageRule {
  id: string;
  name: string;
  description: string;
  severity: 'LOW' | 'MEDIUM' | 'HIGH';
  scoreContribution: number;
  patterns: RegExp[];
}

const MESSAGE_RULES: MessageRule[] = [
  {
    id: 'urgency_threat',
    name: 'Urgency & Time-Pressure Tactics',
    description: 'Pressures the recipient to act immediately to bypass rational verification.',
    severity: 'HIGH',
    scoreContribution: 20,
    patterns: [
      /\burgent\b/i,
      /\bimmediately\b/i,
      /\bact\s+now\b/i,
      /\bwithin\s+\d+\s*(hours?|hrs?|minutes?)\b/i,
      /\bfinal\s+(notice|warning)\b/i,
      /\baction\s+required\b/i,
      /\bexpires?\s+(today|soon)\b/i,
    ],
  },
  {
    id: 'account_suspension',
    name: 'Account Suspension or Lock Threat',
    description: 'Threatens account closure, suspension, or restriction to induce panic.',
    severity: 'HIGH',
    scoreContribution: 22,
    patterns: [
      /\baccount\s+(will\s+be\s+|has\s+been\s+|is\s+)?(suspended|locked|deactivated|terminated|restricted|closed|disabled)\b/i,
      /\b(suspended|locked|deactivated)\s+account\b/i,
      /\bunauthorized\s+(access|activity|login)\b/i,
      /\baccount\s+compromised\b/i,
    ],
  },
  {
    id: 'otp_credential_request',
    name: 'OTP, Password, or Secret Request',
    description: 'Solicits one-time passcodes, passwords, PINs, or card security codes—which legitimate institutions never request via message.',
    severity: 'HIGH',
    scoreContribution: 30,
    patterns: [
      /\b(enter|share|send|provide|confirm|verify)\s+(your\s+)?(otp|one[-\s]?time\s+password|pin|password|passcode|cvv)\b/i,
      /\botp\b/i,
      /\bverification\s+code\b/i,
      /\blogin\s+credentials?\b/i,
      /\breset\s+your\s+password\b/i,
    ],
  },
  {
    id: 'banking_financial_lure',
    name: 'Banking & Financial Lure',
    description: 'References bank accounts, KYC compliance, card charges, or refunds to fabricate financial stakes.',
    severity: 'MEDIUM',
    scoreContribution: 18,
    patterns: [
      /\bbank\s+account\b/i,
      /\bkyc\b/i,
      /\b(credit|debit)\s+card\b/i,
      /\btax\s+refund\b/i,
      /\bpayment\s+(declined|failed)\b/i,
      /\bunusual\s+transaction\b/i,
      /\bwire\s+transfer\b/i,
      /\bupi\s+(id|pin|blocked)\b/i,
    ],
  },
  {
    id: 'payment_verification_request',
    name: 'Account or Payment Verification Request',
    description: 'Prompts the user to verify, validate, or reactivate an account or billing profile.',
    severity: 'MEDIUM',
    scoreContribution: 15,
    patterns: [
      /\bverify\s+your\s+(account|identity|details|payment|information)\b/i,
      /\bconfirm\s+your\s+(account|identity|details|payment)\b/i,
      /\bupdate\s+your\s+(account|payment|billing|kyc)\b/i,
      /\breactivate\s+your\b/i,
    ],
  },
  {
    id: 'prize_lottery_scam',
    name: 'Prize, Lottery, or Windfall Claim',
    description: 'Offers unexpected rewards, lottery winnings, or free gift cards to entice clicks or advance fees.',
    severity: 'HIGH',
    scoreContribution: 25,
    patterns: [
      /\byou\s+(have\s+)?won\b/i,
      /\bcongratulations\b/i,
      /\blottery\b/i,
      /\bclaim\s+your\s+(prize|reward|gift)\b/i,
      /\bselected\s+(as\s+a\s+)?winner\b/i,
      /\bfree\s+gift\s+card\b/i,
    ],
  },
  {
    id: 'fake_delivery_notification',
    name: 'Fake Delivery or Customs Notification',
    description: 'Impersonates courier services claiming a parcel is held pending address confirmation or small fee payment.',
    severity: 'MEDIUM',
    scoreContribution: 18,
    patterns: [
      /\bpackage\s+(could\s+not\s+be\s+delivered|is\s+on\s+hold|pending)\b/i,
      /\bparcel\s+(on\s+hold|held|delivery)\b/i,
      /\bcustoms\s+(fee|duty|clearance)\b/i,
      /\bredelivery\s+fee\b/i,
      /\bdelivery\s+(failed|attempted)\b/i,
    ],
  },
  {
    id: 'suspicious_embedded_link',
    name: 'Embedded Link or Call-to-Click Directive',
    description: 'Directs the recipient to click an embedded link or visit an unverified URL.',
    severity: 'MEDIUM',
    scoreContribution: 15,
    patterns: [
      /https?:\/\/[^\s]+/i,
      /\b(using|via|click|tap|follow|open)\s+(this|the|below)\s+link\b/i,
      /\bclick\s+here\b/i,
      /\bbit\.ly\/|tinyurl\.com\/|t\.co\//i,
    ],
  },
  {
    id: 'impersonation_pattern',
    name: 'Institutional Impersonation Cue',
    description: 'Claims official authority from a security desk, fraud department, or government agency.',
    severity: 'MEDIUM',
    scoreContribution: 12,
    patterns: [
      /\bfraud\s+(department|team|alert)\b/i,
      /\bsecurity\s+(team|department|alert)\b/i,
      /\bcustomer\s+(support|service)\s+team\b/i,
      /\bofficial\s+notice\b/i,
      /\birs\b|\btax\s+authority\b/i,
    ],
  },
];

export function createMaskedMessagePreview(message: string): string {
  const normalized = message.replace(/\s+/g, ' ').trim();
  // Redact explicit URLs, emails, long numeric sequences (OTPs/cards/phones)
  const redacted = normalized
    .replace(/https?:\/\/[^\s]+/gi, '[URL_REDACTED]')
    .replace(/\b\d{4,}\b/g, '[NUM_REDACTED]');
  if (redacted.length <= 54) {
    return `${redacted.slice(0, 24)}... (${normalized.length} chars, content protected)`;
  }
  return `${redacted.slice(0, 36)}... (${normalized.length} chars, content protected)`;
}

export function analyzeMessageContent(
  message: string,
  channel: MessageChannel = 'other',
  scanId: string
): MessageScanResult {
  if (typeof message !== 'string') {
    throw new Error('Message content must be a text string.');
  }
  const trimmed = message.trim();
  if (!trimmed) {
    throw new Error('Please enter a message to analyze.');
  }
  if (trimmed.length > 10000) {
    throw new Error('Message exceeds maximum length of 10,000 characters.');
  }

  const indicators: ThreatIndicator[] = [];
  const phraseSet = new Set<string>();

  for (const rule of MESSAGE_RULES) {
    const ruleMatches: string[] = [];
    for (const pattern of rule.patterns) {
      const match = trimmed.match(pattern);
      if (match && match[0]) {
        const snippet = match[0].trim();
        ruleMatches.push(snippet);
        phraseSet.add(snippet);
      }
    }

    if (ruleMatches.length > 0) {
      indicators.push({
        id: rule.id,
        name: rule.name,
        description: rule.description,
        severity: rule.severity,
        scoreContribution: rule.scoreContribution,
        evidence: Array.from(new Set(ruleMatches)).join(' | '),
      });
    }
  }

  const rawScore = indicators.reduce((sum, item) => sum + item.scoreContribution, 0);
  const score = Math.min(100, Math.max(0, rawScore));
  const classification = classifyScore(score);
  const suspiciousPhrases = Array.from(phraseSet);

  let explanation: string;
  if (indicators.length === 0) {
    explanation =
      'No common social-engineering, urgency, credential-harvesting, or suspicious link patterns were identified. Always verify unexpected requests independently.';
  } else {
    explanation = `Identified ${indicators.length} social-engineering indicator${indicators.length > 1 ? 's' : ''} across this ${channel.toUpperCase()} message, resulting in a risk score of ${score}/100 (${classification}).`;
  }

  const recommendations: string[] = [];
  if (classification === 'HIGH RISK') {
    recommendations.push('Do not click any links, reply to the sender, or share OTPs, PINs, or passwords.');
    recommendations.push('Contact the purported organization directly using an official phone number or app.');
    recommendations.push('Block and report the sender as phishing/spam.');
  } else if (classification === 'MEDIUM RISK') {
    recommendations.push('Verify the sender identity through an independent official channel before taking action.');
    recommendations.push('Inspect any referenced domain carefully and avoid entering credentials from message links.');
  } else {
    recommendations.push('Remain cautious of unexpected attachments or follow-up requests even when initial text indicators are low.');
  }

  return {
    scanId,
    scanType: 'message',
    timestamp: new Date().toISOString(),
    channel,
    characterCount: trimmed.length,
    maskedPreview: createMaskedMessagePreview(trimmed),
    score,
    classification,
    suspiciousPhrases,
    indicators,
    explanation,
    recommendations,
    safetyDisclaimer:
      'Message analysis runs locally using pattern heuristics. Message contents are never sent to VirusTotal and raw sensitive message text is never saved in persistent history.',
  };
}
