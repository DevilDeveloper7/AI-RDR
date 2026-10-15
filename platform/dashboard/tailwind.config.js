/** @type {import('tailwindcss').Config} */
// Color tokens are the real Figma file's own fill values (AI-RDR Figma
// file, key II7VPnJwXnPqtsTkSZhLSR), confirmed directly via the Figma
// MCP's own GLOBAL_VARS output while deep-pulling the Alerts screen
// (planning/dashboard-vs-backend-gap.md/dashboard-figma-design.md) - not
// guessed or approximated:
//   Athens Gray  #F7F7F8  - page/app background
//   Iron         #D4D4D8  - default borders/dividers
//   Iron (alt)   #E4E4E7  - a second, slightly different divider shade
//                           the Alerts screen's own sidebar border uses
//   White        #FFFFFF  - card/sidebar surface background
//   Thunderbird  #C81E1E  - the logo mark's accent red
export default {
  content: ['./index.html', './src/**/*.{js,ts,jsx,tsx}'],
  theme: {
    extend: {
      colors: {
        'athens-gray': '#F7F7F8',
        iron: '#D4D4D8',
        'iron-alt': '#E4E4E7',
        thunderbird: '#C81E1E',
      },
    },
  },
  plugins: [],
};
