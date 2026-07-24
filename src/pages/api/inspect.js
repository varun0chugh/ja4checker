import { analyzeConnection } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = ({ request }) => {
  const analysis = analyzeConnection(request, request.headers);
  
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

  return new Response(textOutput.trim(), {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
