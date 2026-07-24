// GET /api/tls — Detailed TLS Connection Inspector (JSON)
import { getHeader, parseJA4, explainJA4, evaluateBotRiskSignals } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const headers = request.headers;
  const cf = request.cf || {};
  const ua = getHeader(headers, 'user-agent') || 'Unknown';

  const parsed = parseJA4(headers);
  const explained = explainJA4(parsed.ja4, ua);
  const botEval = evaluateBotRiskSignals(headers, parsed.ja4);

  // Break down JA4 sections
  const ja4Parts = parsed.ja4.split('_');
  const sectionA = ja4Parts[0] || '';
  const sectionB = ja4Parts[1] || '';
  const sectionC = ja4Parts[2] || '';

  // Detect GREASE from Section A cipher/ext counts and Section B/C hashes
  const hasGrease = sectionB !== '000000000000' || sectionC !== '000000000000';

  // Determine TLS library from fingerprint
  const engineGuess = explained.likelyEngine || 'Unknown';
  let libraryDetails = {};

  const engineLower = engineGuess.toLowerCase();
  if (engineLower.includes('boringssl') || engineLower.includes('chrome')) {
    libraryDetails = {
      library: 'BoringSSL',
      used_by: ['Google Chrome', 'Microsoft Edge', 'Opera', 'Brave', 'Android'],
      grease_support: true,
      notes: 'BoringSSL is Google\'s fork of OpenSSL used in Chromium-based browsers. It injects GREASE values into the Client Hello to ensure forward compatibility.'
    };
  } else if (engineLower.includes('nss') || engineLower.includes('firefox')) {
    libraryDetails = {
      library: 'NSS (Network Security Services)',
      used_by: ['Mozilla Firefox', 'Thunderbird', 'LibreOffice'],
      grease_support: true,
      notes: 'NSS is Mozilla\'s crypto library. Firefox has a distinct cipher ordering and extension set compared to Chromium.'
    };
  } else if (engineLower.includes('openssl') || engineLower.includes('python') || engineLower.includes('curl')) {
    libraryDetails = {
      library: 'OpenSSL',
      used_by: ['Python requests', 'cURL', 'Node.js (older)', 'Most Linux CLI tools'],
      grease_support: false,
      notes: 'OpenSSL does NOT inject GREASE values. WAFs use this absence as a strong bot detection signal. Use curl_cffi or tls-client to impersonate browser fingerprints.'
    };
  } else if (engineLower.includes('go') || engineLower.includes('crypto/tls')) {
    libraryDetails = {
      library: 'Go crypto/tls',
      used_by: ['Go net/http', 'Go-based microservices', 'Terraform', 'Docker'],
      grease_support: false,
      notes: 'Go\'s standard crypto/tls has a unique cipher ordering that is easily fingerprinted by WAFs. Use utls library to impersonate browser fingerprints.'
    };
  } else if (engineLower.includes('safari') || engineLower.includes('apple') || engineLower.includes('secure transport')) {
    libraryDetails = {
      library: 'Apple Secure Transport / Network.framework',
      used_by: ['Safari', 'macOS apps', 'iOS apps'],
      grease_support: true,
      notes: 'Apple\'s native TLS stack has unique cipher preferences distinct from both Chromium and Firefox.'
    };
  } else {
    libraryDetails = {
      library: 'Unknown',
      used_by: [],
      grease_support: false,
      notes: 'Could not determine the TLS library from the JA4 fingerprint.'
    };
  }

  const report = {
    // TLS Connection Info (from Cloudflare edge)
    tls_version: cf.tlsVersion || explained.tlsVersion || null,
    tls_cipher: cf.tlsCipher || null,
    alpn_protocol: cf.httpProtocol || explained.alpn || null,
    sni_present: explained.sni === 'Domain SNI Present',

    // JA4 Fingerprint Suite
    ja4: parsed.ja4,
    ja4h: parsed.ja4h,
    ja4t: parsed.ja4t,

    // Character-level JA4 Section Breakdown
    ja4_decoded: {
      section_a: {
        raw: sectionA,
        transport: explained.protocol,
        tls_version: explained.tlsVersion,
        sni: explained.sni,
        cipher_count: explained.ciphers,
        extension_count: sectionA.substring(6, 8) || 'N/A',
        alpn: explained.alpn
      },
      section_b: {
        raw: sectionB,
        description: 'SHA256 hash (first 12 hex chars) of sorted cipher suites offered in Client Hello'
      },
      section_c: {
        raw: sectionC,
        description: 'SHA256 hash (first 12 hex chars) of sorted TLS extensions (excluding SNI & ALPN)'
      }
    },

    // TLS Library Detection
    estimated_tls_library: engineGuess,
    library_details: libraryDetails,
    grease_detected: hasGrease,

    // Bot Classification
    bot_classification: botEval.status,
    bot_risk_score: botEval.score,
    waf_signals: botEval.signals,

    // User Agent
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
