export function CyberShieldHero({
  title = 'PhishGuard Threat Intelligence',
  subtitle = 'Real-time explainable URL inspection, SSRF-safe DNS/IP correlation, and threat timeline tracking.',
}: {
  title?: string;
  subtitle?: string;
}) {
  return (
    <section className="pg-hero" aria-label="PhishGuard Security Overview">
      <div className="pg-hero-copy">
        <span className="badge badge-high">ACTIVE THREAT DEFENSE</span>
        <h1 className="pg-hero-title">{title}</h1>
        <p className="pg-hero-subtitle">{subtitle}</p>
      </div>
      <div className="pg-hero-shield" aria-hidden="true">
        <svg viewBox="0 0 220 220" width="170" height="170" fill="none" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <radialGradient id="pgShieldGlow" cx="50%" cy="45%" r="55%">
              <stop offset="0%" stopColor="var(--color-critical)" stopOpacity="0.35" />
              <stop offset="65%" stopColor="var(--color-high)" stopOpacity="0.1" />
              <stop offset="100%" stopColor="var(--bg-main)" stopOpacity="0" />
            </radialGradient>
            <filter id="pgNeonRed" x="-25%" y="-25%" width="150%" height="150%">
              <feDropShadow dx="0" dy="0" stdDeviation="6" floodColor="var(--color-critical)" floodOpacity="0.7" />
              <feDropShadow dx="0" dy="0" stdDeviation="12" floodColor="var(--color-high)" floodOpacity="0.4" />
            </filter>
          </defs>
          <circle cx="110" cy="110" r="95" fill="url(#pgShieldGlow)" />
          <path d="M18 110 H52 M168 110 H202 M110 14 V38 M110 182 V206" stroke="var(--color-high)" strokeOpacity="0.3" strokeWidth="1.2" strokeDasharray="4 4" />
          <path
            d="M110 24 L176 50 V106 C176 150 147 182 110 198 C73 182 44 150 44 106 V50 L110 24 Z"
            stroke="var(--color-critical)"
            strokeWidth="2.4"
            fill="var(--bg-card)"
            fillOpacity="0.78"
            filter="url(#pgNeonRed)"
          />
          <path
            d="M110 38 L163 59 V105 C163 141 139 168 110 182 C81 168 57 141 57 105 V59 L110 38 Z"
            stroke="var(--color-high)"
            strokeWidth="1.4"
            strokeOpacity="0.85"
          />
          <path
            d="M110 54 L148 70 V104 C148 131 130 152 110 164 C90 152 72 131 72 104 V70 L110 54 Z"
            stroke="var(--color-high)"
            strokeWidth="1"
            strokeOpacity="0.45"
          />
          <path d="M94 110 L106 122 L128 96" stroke="var(--color-safe)" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" />
        </svg>
      </div>
    </section>
  );
}
