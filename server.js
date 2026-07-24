# ja4checker — Local dev only
# This file is NOT used on Cloudflare Pages (which uses @astrojs/cloudflare adapter via wrangler.toml)
# Run locally with: npm run dev

import { analyzeConnection } from './src/lib/ja4-engine.js';

console.log('Use `npm run dev` (astro dev) or `npm run build && npm run preview` to run locally.');
console.log('For production, deploy to Cloudflare Pages — see wrangler.toml.');
