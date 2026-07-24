import { analyzeConnection } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const analysis = await analyzeConnection(request, request.headers);

  const textOutput = `===================================================================
 JA4 / TLS FINGERPRINT INSPECTOR & DEBUGGER — ja4checker.com
===================================================================
 JA4 Fingerprint : ${analysis.ja4}
 JA4H Fingerprint: ${analysis.ja4h}
 ALPN Negotiated : ${analysis.alpn}
 WAF Risk Score  : ${analysis.risk_score} / 100
 Risk Level      : ${analysis.risk_level}
 User-Agent      : ${analysis.user_agent}

-------------------------------------------------------------------
 DETECTED HEURISTIC FLAGS:
${analysis.flags.length ? analysis.flags.map(f => '   • ' + f).join('\n') : '   • None — connection looks like a real browser'}

-------------------------------------------------------------------
 CLI ENDPOINTS:
   Get raw JA4 string : curl https://ja4checker.com/api/ja4
   Get full JSON dump : curl https://ja4checker.com/api/json
===================================================================`;

  return new Response(textOutput, {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
