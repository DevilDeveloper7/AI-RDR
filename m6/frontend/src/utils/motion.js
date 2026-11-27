// True when the analyst has asked the system for reduced motion. Safe where matchMedia does not exist.
export const reducedMotion = () => typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches
