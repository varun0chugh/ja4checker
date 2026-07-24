// GET /api/score — "Am I a Bot?" Verdict with Actionable Fix Recommendations (JSON)
import { getHeader, parseJA4, explainJA4, calculateBrowserSimilarity, evaluateBotRiskSignals } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const headers = request.headers;
  const ua = getHeader(headers, 'user-agent') || 'Unknown';
  const acceptLang = getHeader(headers, 'accept-language') || '';

  const parsed = parseJA4(headers);
  const explained = explainJA4(parsed.ja4, ua);
  const botEval = evaluateBotRiskSignals(headers, parsed.ja4);
  const similarity = calculateBrowserSimilarity(parsed.ja4, ua, acceptLang);

  // --- Determine verdict ---
  let verdict, riskLevel;
  if (botEval.score <= 15) {
    verdict = 'PASS';
    riskLevel = 'LOW';
  } else if (botEval.score <= 40) {
    verdict = 'CHALLENGED';
    riskLevel = 'MEDIUM';
  } else {
    verdict = 'BLOCKED';
    riskLevel = 'HIGH';
  }

  // --- Build detailed reasons list ---
  const reasons = [];
  const recommendations = [];

  // Check GREASE
  const secChUa = getHeader(headers, 'sec-ch-ua');
  if (!secChUa) {
    reasons.push('Missing Sec-CH-UA client hints (Chromium browsers always send these)');
    recommendations.push('Ensure your HTTP client sends Sec-CH-UA, Sec-CH-UA-Mobile, and Sec-CH-UA-Platform headers');
  }

  // Check ALPN
  if (explained.alpn && explained.alpn.includes('1.1')) {
    reasons.push('HTTP/1.1 negotiated instead of HTTP/2 (modern browsers always use h2)');
    recommendations.push('Configure your TLS client to advertise ALPN protocol h2 (HTTP/2)');
  }

  // Check Accept-Language
  if (!acceptLang) {
    reasons.push('Missing Accept-Language header (all browsers send this)');
    recommendations.push('Add Accept-Language header: "en-US,en;q=0.9"');
  }

  // Check Accept-Encoding
  const acceptEnc = getHeader(headers, 'accept-encoding');
  if (!acceptEnc || !acceptEnc.includes('br')) {
    reasons.push('Missing Brotli (br) in Accept-Encoding (Chrome/Firefox support Brotli)');
    recommendations.push('Add Accept-Encoding: "gzip, deflate, br, zstd"');
  }

  // Check TLS version
  if (explained.tlsVersion && !explained.tlsVersion.includes('1.3')) {
    reasons.push(`Using ${explained.tlsVersion} instead of TLS 1.3 (modern browsers default to 1.3)`);
    recommendations.push('Upgrade your TLS client to support TLS 1.3');
  }

  // Engine-specific recommendations
  const engineLower = (explained.likelyEngine || '').toLowerCase();
  if (engineLower.includes('openssl') || engineLower.includes('python')) {
    reasons.push('OpenSSL cipher ordering detected (not browser-native, lacks GREASE extensions)');
    recommendations.push('Python: Use curl_cffi with impersonate="chrome120" to match Chrome\'s TLS fingerprint');
    recommendations.push('Python: pip install curl_cffi && use requests.get(url, impersonate="chrome120")');
  } else if (engineLower.includes('go')) {
    reasons.push('Go crypto/tls cipher ordering detected (unique fingerprint, easily flagged)');
    recommendations.push('Go: Use github.com/refraction-networking/utls to impersonate browser TLS fingerprints');
  } else if (engineLower.includes('curl')) {
    reasons.push('cURL/libcurl OpenSSL fingerprint detected');
    recommendations.push('Use curl-impersonate (github.com/lwthiker/curl-impersonate) to match Chrome\'s TLS signature');
  }

  if (reasons.length === 0 && verdict === 'PASS') {
    reasons.push('All TLS and HTTP signals match a legitimate browser profile');
  }

  if (verdict === 'PASS') {
    recommendations.push('No action needed — your client passes WAF bot detection');
  }

  // Closest browser match
  const topMatch = similarity && similarity.length > 0 ? similarity[0] : null;
  const worstMatch = similarity && similarity.length > 1 ? similarity[similarity.length - 1] : null;

  const report = {
    verdict,
    risk_score: botEval.score,
    risk_level: riskLevel,
    reasons,
    recommendations,
    ja4: parsed.ja4,
    estimated_engine: explained.likelyEngine,
    closest_browser_match: topMatch ? { name: topMatch.name, score: topMatch.score } : null,
    furthest_browser_match: worstMatch ? { name: worstMatch.name, score: worstMatch.score } : null,
    tls_version: explained.tlsVersion,
    alpn_protocol: explained.alpn,
    user_agent: ua
  };

  return new Response(JSON.stringify(report, null, 2) + '\n', {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
