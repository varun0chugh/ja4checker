import { analyzeConnection } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const url = new URL(request.url);
  const format = url.searchParams.get('format') || request.headers.get('accept') || '';
  const analysis = await analyzeConnection(request, request.headers);

  // If JSON format requested
  if (format.includes('json') || format === 'json') {
    return new Response(JSON.stringify(analysis, null, 2), {
      status: 200,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store, max-age=0',
        'Access-Control-Allow-Origin': '*'
      }
    });
  }

  // Plaintext terminal view
  const topMatch = analysis.similarityScores[0];
  const textOutput = `
===================================================================
 🔒 JA4 / TLS FINGERPRINT INSPECTOR & DEBUGGER — ja4checker.com
===================================================================
 JA4 Fingerprint : ${analysis.ja4}
 JA4H Fingerprint: ${analysis.ja4h}
 JA4T Fingerprint: ${analysis.ja4t}
 ALPN Negotiated : ${analysis.alpn}
 TLS Version     : ${analysis.tlsVersion}
 User-Agent      : ${analysis.user_agent}

-------------------------------------------------------------------
 📊 BROWSER SIMILARITY MATCH:
   Top Match: ${topMatch ? `${topMatch.name} (${topMatch.score}%)` : 'Unknown'}
${analysis.similarityScores.map(s => `   • ${s.name.padEnd(35)} : ${s.score}% Match`).join('\n')}

-------------------------------------------------------------------
 🤖 BOT AUTOMATION & CLOUDFLARE WAF DIAGNOSIS:
   Automation Score : ${analysis.botWafAnalysis.botScore} / 100
   Diagnosis        : ${analysis.botWafAnalysis.statusText}

 Signals Evaluated:
${analysis.botWafAnalysis.signals.map(sig => `   [${sig.status.padEnd(4)}] ${sig.title} -> ${sig.desc}`).join('\n')}

-------------------------------------------------------------------
 ⚙️  CLI ENDPOINTS & API QUICK COMMANDS:
    • Get raw JA4 string    : curl https://ja4checker.com/api/ja4
    • Get full JSON dump    : curl https://ja4checker.com/api/json
    • Get your public IP    : curl https://ja4checker.com/api/ip
    • Full network identity : curl https://ja4checker.com/api/whoami
    • Echo HTTP headers     : curl https://ja4checker.com/api/headers
    • TLS deep inspector    : curl https://ja4checker.com/api/tls
    • Am I a bot? verdict   : curl https://ja4checker.com/api/score
    • DNS lookup            : curl https://ja4checker.com/api/dns/google.com
    • Search database       : curl https://ja4checker.com/api/db?q=chrome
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
