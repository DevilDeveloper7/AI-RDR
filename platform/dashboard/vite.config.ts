import { defineConfig } from 'vite';
import react, { reactCompilerPreset } from '@vitejs/plugin-react';
import babel from '@rolldown/plugin-babel';

// AI-RDR Dashboard - stack decision recorded in
// planning/dashboard-implementation-task-breakdown.md, reviewed directly
// against ~/Lumax-project/lumax-frontend's own working vite.config.ts
// rather than picked fresh. React Compiler wiring (babel + reactCompilerPreset)
// is Vite 8's Rolldown-based mechanism for it - copied verbatim from that
// sibling project's own config, which already has it working.
//
// Deliberately NOT carried over from Lumax (no real use case here - see
// the task-breakdown doc's own reasoning): vite-plugin-pwa/workbox (no
// offline use case for an internal, always-online SOC dashboard),
// i18next (single-language internal tool), code-splitting groups tuned
// for a much larger app than this one starts as.
export default defineConfig({
  server: {
    host: true,
  },

  plugins: [
    react(),
    // React Compiler: auto-memoises components/hooks at build time
    // (infer mode) - this is the literal "optimized, compiled" answer
    // from the original request, not decoration. Don't hand-add
    // useMemo/useCallback/memo for performance; let the compiler do it.
    babel({ presets: [reactCompilerPreset()] }),
  ],

  resolve: {
    dedupe: ['react', 'react-dom'],
  },

  build: {
    target: 'es2022',
  },
});
