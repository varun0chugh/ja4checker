import express from 'express';
import { analyzeConnection } from './src/lib/ja4-engine.js';
import { handler as astroHandler } from './dist/server/entry.mjs';

const app = express();
const PORT = process.env.PORT || 3000;

// Enable CORS and disable x-powered-by
app.use((req, res, next) => {
  res.header('Access-Control-Allow-Origin', '*');
  res.header('Access-Control-Allow-Headers', '*');
  next();
});

// API Endpoint: /api/ja4 (Plaintext JA4 string)
app.get('/api/ja4', (req, res) => {
  const analysis = analyzeConnection(req, req.headers);
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.send(analysis.ja4);
});

// API Endpoint: /api/json (JSON dump)
app.get('/api/json', (req, res) => {
  const analysis = analyzeConnection(req, req.headers);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.json(analysis);
});

// API Endpoint: /api/inspect (Formatted terminal text view)
app.get('/api/inspect', (req, res) => {
  const analysis = analyzeConnection(req, req.headers);
  const textOutput = `
===================================================================
 🔒 JA4 / TLS FINGERPRINT INSPECTOR & DEBUGGER
===================================================================
 JA4 Fingerprint : ${analysis.ja4}
 JA4H Fingerprint: ${analysis.ja4h}
 ALPN Negotiated : ${analysis.alpn}
 WAF Risk Score  : ${analysis.risk_score} / 100 (${analysis.risk_level})
 User-Agent      : ${analysis.user_agent}

-------------------------------------------------------------------
 🚩 DETECTED HEURISTIC FLAGS:
${analysis.flags.map(f => '   • ' + f).join('\n')}

-------------------------------------------------------------------
 ⚙️  CLI Quick Commands:
   • Get raw JA4 string : curl https://ja4checker.com/api/ja4
   • Get full JSON dump : curl https://ja4checker.com/api/json
===================================================================
`;
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store, max-age=0');
  res.send(textOutput.trim());
});

// Serve static assets from dist/client
app.use(express.static('./dist/client'));

// Delegate all Web UI page requests to Astro SSR handler
app.use((req, res, next) => {
  astroHandler(req, res, next);
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`🚀 JA4 Microservice running live at http://localhost:${PORT}`);
});
