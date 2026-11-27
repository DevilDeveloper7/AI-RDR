// The official AI-RDR symbol (same geometry as assets/brand/ai-rdr-symbol.svg), drawn inline so the near-black bracket
// can follow the theme: it turns light in dark mode instead of needing a background chip.
export default function Logo({ size = 32, wordmark = false, className }) {
  const w = wordmark ? size * (276 / 64) : size
  return (
    <svg className={className} width={w} height={size} viewBox={wordmark ? '0 0 276 64' : '0 0 64 64'} fill="none" role="img" aria-label="AI-RDR" style={{ width: w, height: size }}>
      <g strokeWidth="10">
        <path d="M55 9V35A20 20 0 0 1 35 55H9" stroke="#C81E1E" />
        <path d="M9 55V29A20 20 0 0 1 29 9H55" stroke="var(--logo-ink,#171717)" />
        <path d="M9 55H24" stroke="#C81E1E" />
      </g>
      <rect x="29" y="29" width="6" height="6" fill="var(--logo-ink,#171717)" transform="rotate(45 32 32)" />
      {wordmark && (
        <g strokeWidth="6" strokeLinejoin="miter">
          <g stroke="var(--logo-ink,#171717)">
            <path d="M84 49 98 15 112 49M89 37H107" />
            <path d="M124 15V49" />
            <path d="M163 49V18H174A9 9 0 0 1 174 36H163M174 36 187 49" />
            <path d="M201 18V49H212A15.5 15.5 0 0 0 212 18Z" />
            <path d="M243 49V18H254A9 9 0 0 1 254 36H243M254 36 267 49" />
          </g>
          <path d="M136 32H148" stroke="#C81E1E" />
        </g>
      )}
    </svg>
  )
}
