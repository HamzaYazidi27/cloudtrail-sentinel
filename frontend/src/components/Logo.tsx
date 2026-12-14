/** CloudTrail Sentinel logo: shield + radar sweep + cloud trail. */

export function Logo({ className = 'h-8 w-8' }: { className?: string }) {
  return (
    <svg viewBox="0 0 64 64" fill="none" xmlns="http://www.w3.org/2000/svg" className={className} aria-label="CloudTrail Sentinel">
      <defs>
        <linearGradient id="cts-grad" x1="8" y1="6" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop stopColor="#22d3ee" />
          <stop offset="1" stopColor="#0ea5e9" />
        </linearGradient>
        <linearGradient id="cts-grad-soft" x1="8" y1="6" x2="56" y2="60" gradientUnits="userSpaceOnUse">
          <stop stopColor="#22d3ee" stopOpacity="0.35" />
          <stop offset="1" stopColor="#0ea5e9" stopOpacity="0.05" />
        </linearGradient>
      </defs>
      <path
        d="M32 3.5 55 11v16.5c0 14.6-9.3 26.6-23 33-13.7-6.4-23-18.4-23-33V11L32 3.5Z"
        fill="url(#cts-grad-soft)"
        stroke="url(#cts-grad)"
        strokeWidth="2.2"
        strokeLinejoin="round"
      />
      <path
        d="M23.5 35.5c0-4.4 3.6-8 8-8 1.2 0 2.4.3 3.4.8C36 24.6 39.4 22 43.5 22c4.7 0 8.5 3.8 8.5 8.5"
        stroke="#e2f7fb"
        strokeWidth="2.4"
        strokeLinecap="round"
      />
      <circle cx="31" cy="38" r="9" stroke="url(#cts-grad)" strokeWidth="2.2" />
      <circle cx="31" cy="38" r="3" fill="#e2f7fb" />
      <path d="M31 38 39 30" stroke="url(#cts-grad)" strokeWidth="2.2" strokeLinecap="round" />
      <circle cx="31" cy="38" r="14.5" stroke="#22d3ee" strokeOpacity="0.35" strokeWidth="1.4" strokeDasharray="3 5" />
    </svg>
  )
}
