import { useState } from 'react';
import {
  CheckCircle2,
  Eye,
  KeyRound,
  Link2,
  LockKeyhole,
  ShieldCheck,
  Smartphone,
  Workflow,
  XCircle,
} from 'lucide-react';

interface EducationTopic {
  id: string;
  title: string;
  summary: string;
  keyTakeaways: string[];
  icon: typeof Eye;
}

const EDUCATION_TOPICS: EducationTopic[] = [
  {
    id: 'what-is-phishing',
    title: '01. What Phishing Is',
    summary:
      'Phishing is a social-engineering attack where adversaries impersonate trusted banks, SaaS providers, couriers, or colleagues to steal credentials, OTPs, payment details, or deploy malware.',
    keyTakeaways: [
      'Targets human trust rather than software vulnerabilities directly.',
      'Delivered via email, SMS (smishing), WhatsApp, voice calls (vishing), or deceptive search ads.',
    ],
    icon: Eye,
  },
  {
    id: 'how-attacks-work',
    title: '02. How Phishing Attacks Work',
    summary:
      'Attackers craft an urgent pretext (suspended account, unpaid parcel fee, tax refund), lure victims to a lookalike landing page, and capture submitted passwords and session cookies in real time.',
    keyTakeaways: [
      'Stage 1: Reconnaissance & domain spoofing.',
      'Stage 2: Lure delivery with manufactured urgency.',
      'Stage 3: Credential harvesting or adversary-in-the-middle MFA relay.',
    ],
    icon: Workflow,
  },
  {
    id: 'fake-websites',
    title: '03. How to Recognize Fake Websites',
    summary:
      'Clone sites copy official logos and CSS precisely, so visual appearance is unreliable. Always inspect the registered root domain—the label immediately preceding the TLD (.com, .org, .in).',
    keyTakeaways: [
      'Watch for typosquatting (e.g., paypa1.com, micros0ft-support.xyz).',
      'Watch for brand names buried in subdomains: login.paypal.verify-portal.top is controlled by verify-portal.top.',
    ],
    icon: ShieldCheck,
  },
  {
    id: 'suspicious-links',
    title: '04. How to Identify Suspicious Links',
    summary:
      'Malicious links frequently rely on raw IP addresses, "@" userinfo tricks, URL shorteners, excessive percent-encoding, or punycode (xn--) homograph domains.',
    keyTakeaways: [
      'In https://google.com@evil-site.com, the browser navigates to evil-site.com.',
      'Hover over links on desktop or long-press on mobile to inspect the true destination before tapping.',
    ],
    icon: Link2,
  },
  {
    id: 'https-myth',
    title: '05. Why HTTPS Does Not Guarantee Legitimacy',
    summary:
      'HTTPS encrypts data in transit between your browser and the destination server—it does not verify that the website owner is trustworthy. Over 80% of modern phishing domains use valid TLS certificates.',
    keyTakeaways: [
      'Anyone can obtain a free TLS padlock certificate for a deceptive domain in minutes.',
      'A padlock only means the connection to that server is encrypted—even if that server belongs to an attacker.',
    ],
    icon: LockKeyhole,
  },
  {
    id: 'otp-safety',
    title: '06. Why OTPs Must Never Be Shared',
    summary:
      'One-Time Passwords (OTPs) authorize high-privilege actions such as bank transfers, SIM swaps, or password resets. No legitimate bank, courier, or support agent will ever ask you to read back an OTP.',
    keyTakeaways: [
      'Never enter an OTP on a site opened from an unsolicited SMS or WhatsApp link.',
      'Read the full SMS context: attackers often trigger a transaction OTP while pretending it is for "KYC verification".',
    ],
    icon: Smartphone,
  },
  {
    id: 'password-protection',
    title: '07. Password Protection Best Practices',
    summary:
      'Password reuse turns a single breach or phishing incident into full multi-account compromise. Use a unique, high-entropy passphrase for every financial, email, and academic account.',
    keyTakeaways: [
      'Use a password manager—it also refuses to auto-fill credentials on spoofed domains.',
      'Protect your primary email account with your strongest unique passphrase, as it controls password resets.',
    ],
    icon: KeyRound,
  },
  {
    id: 'two-factor-auth',
    title: '08. Two-Factor Authentication (2FA)',
    summary:
      'Phishing-resistant MFA—such as FIDO2/WebAuthn hardware security keys or passkeys—cryptographically binds authentication to the genuine origin domain, neutralizing fake login pages.',
    keyTakeaways: [
      'Prefer passkeys, hardware keys, or authenticator apps over SMS OTPs.',
      'Never approve unexpected MFA push prompts ("MFA fatigue" attacks).',
    ],
    icon: ShieldCheck,
  },
  {
    id: 'safe-browsing',
    title: '09. Safe Browsing Practices',
    summary:
      'Adopt zero-trust habits when handling unexpected communications: navigate via bookmarks, verify urgent alerts out-of-band, and inspect unknown URLs before opening them.',
    keyTakeaways: [
      'Navigate to banking portals via saved bookmarks or typing the known domain directly.',
      'Keep browsers and OS security patches updated to maintain safe-browsing blocklists.',
    ],
    icon: CheckCircle2,
  },
];

const QUIZ_CASES = [
  {
    url: 'https://login.microsoft.com.security-check.xyz/auth',
    isPhishing: true,
    explanation:
      'The registered root domain is security-check.xyz, not microsoft.com. "login.microsoft.com" is merely a deceptive subdomain prefix.',
  },
  {
    url: 'https://accounts.google.com/signin',
    isPhishing: false,
    explanation:
      'The registered root domain is google.com with official subdomain accounts.google.com over HTTPS.',
  },
  {
    url: 'https://www.paypal.com@198.51.100.42/verify',
    isPhishing: true,
    explanation:
      'Uses the "@" userinfo obfuscation trick; browsers ignore "www.paypal.com" and route directly to the raw IP 198.51.100.42.',
  },
];

interface IllustrationCardProps {
  src: string;
  alt: string;
  title: string;
  caption: string;
}

function IllustrationCard({ src, alt, title, caption }: IllustrationCardProps) {
  const [failed, setFailed] = useState(false);

  return (
    <div className="glass-panel rounded-xl overflow-hidden flex flex-col">
      <div className="aspect-4/3 w-full bg-[#080D19] relative overflow-hidden">
        {!failed ? (
          <img
            src={src}
            alt={alt}
            referrerPolicy="no-referrer"
            onError={() => setFailed(true)}
            className="h-full w-full object-cover"
          />
        ) : (
          <div className="flex h-full w-full flex-col items-center justify-center bg-gradient-to-br from-[#0B1426] to-[#101827] p-6 text-center">
            <ShieldCheck className="h-10 w-10 text-[#00D9FF]" />
            <div className="mt-2 text-xs font-medium text-slate-300">{title}</div>
          </div>
        )}
      </div>
      <div className="p-4 flex-1">
        <h3 className="font-display text-sm font-semibold text-white">{title}</h3>
        <p className="mt-1 text-xs leading-relaxed text-slate-300">{caption}</p>
      </div>
    </div>
  );
}

export function SecurityEducationPage() {
  const [quizAnswers, setQuizAnswers] = useState<Record<number, boolean | null>>({});

  return (
    <div className="space-y-6">
      <section className="glass-panel rounded-2xl p-6">
        <h2 className="font-display text-xl font-semibold text-white">
          Cybersecurity Awareness & Phishing Defense Guide
        </h2>
        <p className="mt-1 text-sm text-slate-300">
          Essential defensive knowledge for identifying deceptive URLs, social-engineering
          messages, and credential-harvesting infrastructure.
        </p>

        {/* Visual Diagrams */}
        <div className="mt-6 grid gap-5 md:grid-cols-3">
          <IllustrationCard
            src="/src/assets/images/edu_phishing_anatomy_1797575346256.jpg"
            alt="Diagram illustrating deceptive browser address bar and spoofed login form intercepted by heuristic analysis"
            title="Anatomy of a Spoofed Login Portal"
            caption="Attackers replicate brand login layouts while hosting forms on lookalike domains or raw IP addresses."
          />
          <IllustrationCard
            src="/src/assets/images/edu_https_myth_1797575348500.jpg"
            alt="Diagram showing an encrypted SSL/TLS padlock tunnel connected to a deceptive server node"
            title="The HTTPS Padlock Misconception"
            caption="TLS encryption protects transit privacy, not domain authenticity. Phishing servers routinely hold valid HTTPS certificates."
          />
          <IllustrationCard
            src="/src/assets/images/edu_mfa_shield_1797575348108.jpg"
            alt="Diagram showing multi-factor hardware security key and cryptographic defense shield"
            title="Phishing-Resistant Authentication"
            caption="Hardware keys and passkeys verify the true origin domain cryptographically, defeating lookalike login portals."
          />
        </div>
      </section>

      {/* 9 Educational Modules */}
      <section className="grid gap-4 md:grid-cols-2 lg:grid-cols-3">
        {EDUCATION_TOPICS.map((topic) => {
          const Icon = topic.icon;
          return (
            <article key={topic.id} className="glass-panel rounded-xl p-5 flex flex-col">
              <div className="flex items-center gap-2.5">
                <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-lg border border-[#00D9FF]/30 bg-[#00D9FF]/10">
                  <Icon className="h-4 w-4 text-[#00D9FF]" />
                </div>
                <h3 className="font-display text-base font-semibold text-white">{topic.title}</h3>
              </div>

              <p className="mt-3 text-xs leading-relaxed text-slate-300">{topic.summary}</p>

              <ul className="mt-4 space-y-1.5 border-t border-slate-800/80 pt-3 text-xs text-slate-400">
                {topic.keyTakeaways.map((tip, idx) => (
                  <li key={idx} className="flex items-start gap-2">
                    <span className="mt-1.5 h-1 w-1 shrink-0 rounded-full bg-[#00D9FF]" />
                    <span>{tip}</span>
                  </li>
                ))}
              </ul>
            </article>
          );
        })}
      </section>

      {/* Interactive URL Recognition Drill */}
      <section className="glass-panel rounded-2xl p-6">
        <h3 className="font-display text-lg font-semibold text-white">
          Interactive Check: Spot the Deceptive URL
        </h3>
        <p className="mt-1 text-xs text-slate-400">
          Test your ability to distinguish legitimate root domains from spoofing patterns.
        </p>

        <div className="mt-4 space-y-3">
          {QUIZ_CASES.map((item, idx) => {
            const userChoice = quizAnswers[idx];
            const answered = userChoice !== undefined && userChoice !== null;
            const isCorrect = answered && userChoice === item.isPhishing;

            return (
              <div
                key={item.url}
                className="rounded-xl border border-slate-800 bg-[#0B1222] p-4 space-y-3"
              >
                <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
                  <code className="font-mono text-xs text-slate-100 break-all">{item.url}</code>
                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => setQuizAnswers((prev) => ({ ...prev, [idx]: false }))}
                      className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                        userChoice === false
                          ? 'border-emerald-500/50 bg-emerald-500/15 text-emerald-300'
                          : 'border-slate-700 text-slate-300 hover:text-white'
                      }`}
                    >
                      Legitimate Domain
                    </button>
                    <button
                      type="button"
                      onClick={() => setQuizAnswers((prev) => ({ ...prev, [idx]: true }))}
                      className={`rounded-md border px-3 py-1.5 text-xs font-medium transition-colors ${
                        userChoice === true
                          ? 'border-red-500/50 bg-red-500/15 text-red-300'
                          : 'border-slate-700 text-slate-300 hover:text-white'
                      }`}
                    >
                      Phishing Pattern
                    </button>
                  </div>
                </div>

                {answered && (
                  <div
                    className={`flex items-start gap-2 rounded-lg border p-3 text-xs ${
                      isCorrect
                        ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-200'
                        : 'border-orange-500/30 bg-orange-500/10 text-orange-200'
                    }`}
                  >
                    {isCorrect ? (
                      <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                    ) : (
                      <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-orange-400" />
                    )}
                    <span>
                      <strong>{isCorrect ? 'Correct:' : 'Review:'}</strong> {item.explanation}
                    </span>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
