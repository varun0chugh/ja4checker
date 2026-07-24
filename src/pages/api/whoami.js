// GET /api/whoami — Full network identity + JA4 fingerprint report (JSON)
import { getHeader, parseJA4, explainJA4, calculateBrowserSimilarity, evaluateBotRiskSignals } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const headers = request.headers;
  const cf = request.cf || {};

  // --- IP & Network Identity ---
  const ip = getHeader(headers, 'cf-connecting-ip')
    || getHeader(headers, 'x-real-ip')
    || getHeader(headers, 'x-forwarded-for')?.split(',')[0]?.trim()
    || '127.0.0.1';

  const country = cf.country || getHeader(headers, 'cf-ipcountry') || null;
  const city = cf.city || null;
  const region = cf.region || null;
  const regionCode = cf.regionCode || null;
  const postalCode = cf.postalCode || null;
  const latitude = cf.latitude ? parseFloat(cf.latitude) : null;
  const longitude = cf.longitude ? parseFloat(cf.longitude) : null;
  const timezone = cf.timezone || null;
  const asn = cf.asn ? parseInt(cf.asn, 10) : null;
  const asOrganization = cf.asOrganization || null;
  const colo = cf.colo || null;

  // --- Datacenter / VPN / Proxy heuristics ---
  const dcKeywords = ['amazon', 'aws', 'google', 'microsoft', 'azure', 'digitalocean', 'linode', 'vultr', 'ovh', 'hetzner', 'cloudflare', 'oracle', 'alibaba', 'tencent', 'rackspace', 'ibm', 'softlayer'];
  const orgLower = (asOrganization || '').toLowerCase();
  const isDatacenter = dcKeywords.some(k => orgLower.includes(k));
  const isLikelyProxy = isDatacenter || orgLower.includes('proxy') || orgLower.includes('vpn') || orgLower.includes('hosting');

  // --- TLS & JA4 Fingerprint ---
  const ua = getHeader(headers, 'user-agent') || 'Unknown';
  const acceptLang = getHeader(headers, 'accept-language') || '';
  const parsed = parseJA4(headers);
  const explained = explainJA4(parsed.ja4, ua);
  const botEval = evaluateBotRiskSignals(headers, parsed.ja4);

  const tlsVersion = cf.tlsVersion || explained.tlsVersion || null;
  const tlsCipher = cf.tlsCipher || null;
  const httpProtocol = cf.httpProtocol || explained.alpn || null;

  // --- Browser similarity (top match only for compact response) ---
  const similarity = calculateBrowserSimilarity(parsed.ja4, ua, acceptLang);
  const topMatch = similarity && similarity.length > 0 ? similarity[0] : null;

  const report = {
    // Network Identity
    ip,
    country,
    country_iso: country,
    city,
    region,
    region_code: regionCode,
    postal_code: postalCode,
    latitude,
    longitude,
    timezone,
    asn,
    as_organization: asOrganization,
    is_datacenter: isDatacenter,
    is_likely_proxy_or_vpn: isLikelyProxy,

    // TLS & Protocol
    tls_version: tlsVersion,
    tls_cipher: tlsCipher,
    http_protocol: httpProtocol,

    // JA4 Fingerprint Suite
    ja4: parsed.ja4,
    ja4h: parsed.ja4h,
    ja4t: parsed.ja4t,
    ja4_decoded: {
      transport: explained.protocol,
      tls_version: explained.tlsVersion,
      sni: explained.sni,
      cipher_count: explained.ciphers,
      alpn: explained.alpn,
      estimated_engine: explained.likelyEngine
    },

    // Bot Risk Assessment
    bot_risk_score: botEval.score,
    bot_risk_status: botEval.status,
    closest_browser_match: topMatch ? { name: topMatch.name, score: topMatch.score } : null,

    // Request Metadata
    user_agent: ua,
    cloudflare_ray: getHeader(headers, 'cf-ray') || null,
    cloudflare_colo: colo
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
