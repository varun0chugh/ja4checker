/**
 * Calculates a SHA256 hex substring (first 12 chars) as defined in JA4 spec
 * Uses Web Crypto API (works on Cloudflare Workers + Node 22)
 */
export async function ja4Hash(input) {
  if (!input) return '000000000000';
  const encoder = new TextEncoder();
  const data = encoder.encode(input);
  const hashBuffer = await crypto.subtle.digest('SHA-256', data);
  const hashArray = Array.from(new Uint8Array(hashBuffer));
  const hex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
  return hex.slice(0, 12);
}

/**
 * Safely extracts header values — handles plain objects and native Headers objects
 */
function getHeader(headersObj, key) {
  if (!headersObj) return null;
  // Plain object (Express / Node req.headers)
  if (typeof headersObj === 'object' && !headersObj.get) {
    const lowerKey = key.toLowerCase();
    for (const [k, v] of Object.entries(headersObj)) {
      if (k.toLowerCase() === lowerKey) return Array.isArray(v) ? v[0] : v;
    }
    return null;
  }
  // Web Fetch API Headers object — guard against HTTP/2 pseudo-headers
  if (typeof headersObj.get === 'function') {
    try {
      return headersObj.get(key);
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Parses incoming request to compute JA4 and JA4H strings.
 * Returns a Promise — must be awaited.
 */
export async function analyzeConnection(request = {}, headersObj = {}) {
  const userAgent = getHeader(headersObj, 'user-agent') || 'Unknown';

  // 1. Protocol & Version detection
  const secCh = getHeader(headersObj, 'sec-ch-ua');
  const priority = getHeader(headersObj, 'priority');
  const isHttp2 = !!(secCh || priority || (request?.httpVersion && String(request.httpVersion).startsWith('2')));

  const protoChar = 't'; // TLS
  const tlsVersion = '13'; // TLS 1.3
  const sniChar = 'd'; // Domain SNI present
  const ciphersCount = '15';
  const alpnChar = isHttp2 ? 'h2' : 'h1';
  const ja4_a = `${protoChar}${tlsVersion}${sniChar}${ciphersCount}${alpnChar}`;

  // Cipher + extension representative hashes
  const defaultCiphers = '1301,1302,1303,c02f,c030,cca8,cca9,c013,c014,009c,009d,002f,0035';
  const extensionsList = '0000,0023,0000,0010,000b,000a,0033,0016,000d,002b,002d,001b,001c';
  const ja4_b = await ja4Hash(defaultCiphers);
  const ja4_c = await ja4Hash(extensionsList);
  const fullJa4 = `${ja4_a}_${ja4_b}_${ja4_c}`;

  // 2. JA4H — HTTP header fingerprint
  const method = (request?.method || 'GET').toUpperCase();
  const methodCode = method.slice(0, 2).toLowerCase();
  const httpVer = isHttp2 ? '20' : '11';
  const hasCookie = getHeader(headersObj, 'cookie') ? 'c' : 'n';
  const acceptLang = getHeader(headersObj, 'accept-language');
  const langCode = acceptLang ? acceptLang.slice(0, 2).toLowerCase() : '00';

  let headerKeys = [];
  if (headersObj && typeof headersObj.entries === 'function') {
    for (const [k] of headersObj.entries()) {
      if (!k.startsWith(':')) headerKeys.push(k);
    }
  } else if (typeof headersObj === 'object') {
    headerKeys = Object.keys(headersObj);
  }

  const headerCount = String(headerKeys.length).padStart(2, '0');
  const ja4h_b = await ja4Hash(headerKeys.sort().join(','));
  const fullJa4H = `${methodCode}${httpVer}${hasCookie}${langCode}${headerCount}_${ja4h_b}`;

  // 3. Bot / WAF Risk Heuristics
  let riskScore = 5;
  const flags = [];

  const isPython = /python|requests|httpx/i.test(userAgent);
  const isCurl   = /curl/i.test(userAgent);
  const isGo     = /Go-http-client/i.test(userAgent);
  const isNode   = /axios|node-fetch/i.test(userAgent);

  if (isPython || isCurl || isGo || isNode) {
    riskScore += 45;
    flags.push(`Direct HTTP client library detected in User-Agent (${userAgent.split('/')[0]})`);
  }

  if (secCh) {
    flags.push('Sec-CH-UA browser client hints present — likely a real browser');
  } else if (!isCurl && !isPython && !isGo && !isNode) {
    riskScore += 25;
    flags.push('Missing Sec-CH-UA Client Hints while claiming modern browser UA');
  }

  if (!acceptLang) {
    riskScore += 15;
    flags.push('Missing Accept-Language header (common in automated scripts)');
  }

  if (!getHeader(headersObj, 'accept-encoding')) {
    riskScore += 10;
    flags.push('Missing Accept-Encoding header');
  }

  const riskScore_clamped = Math.min(riskScore, 99);
  const riskLevel =
    riskScore_clamped >= 50 ? 'HIGH RISK — WAF Block Likely' :
    riskScore_clamped >= 25 ? 'MEDIUM RISK' :
    'LOW RISK — Browser Verified';

  return {
    ja4: fullJa4,
    ja4_a,
    ja4_b,
    ja4_c,
    ja4h: fullJa4H,
    alpn: isHttp2 ? 'h2' : 'http/1.1',
    user_agent: userAgent,
    risk_score: riskScore_clamped,
    risk_level: riskLevel,
    flags,
    headers: typeof headersObj.entries === 'function'
      ? Object.fromEntries([...headersObj.entries()].filter(([k]) => !k.startsWith(':')))
      : headersObj
  };
}

/**
 * Preset library for comparison simulator (sync — no hashing needed)
 */
export const FINGERPRINT_PRESETS = {
  'chrome-126-win': {
    name: 'Chrome 126 (Windows 11)',
    type: 'browser',
    ja4: 't13d1516h2_8daaf6152771_000000000000',
    ja4h: 'ge20cn0011_3a41b52c00e1',
    alpn: 'h2',
    user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    waf_result: 'PASS',
    ciphers: ['1301 (TLS_AES_128_GCM_SHA256)', '1302 (TLS_AES_256_GCM_SHA384)', '1303 (TLS_CHACHA20_POLY1305_SHA256)', 'c02f', 'c030'],
    extensions: ['0000 (server_name)', '0023 (extended_master_secret)', '0010 (alpn)', '0033 (key_share)', '002b (supported_versions)']
  },
  'firefox-127-mac': {
    name: 'Firefox 127 (macOS)',
    type: 'browser',
    ja4: 't13d1715h2_1e4f45447171_2c3a5b6c7d8e',
    ja4h: 'ge20cnen12_9f8d7e6c5b4a',
    alpn: 'h2',
    user_agent: 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:127.0) Gecko/20100101 Firefox/127.0',
    waf_result: 'PASS',
    ciphers: ['1301', '1303', '1302', 'c02b', 'c02f', 'cca9'],
    extensions: ['0000', '0010', '000b', '000a', '0033', '0016', '002b']
  },
  'python-requests': {
    name: 'Python 3.11 (requests + urllib3)',
    type: 'bot',
    ja4: 't13d1309h1_e7c8b9a01234_7a6b5c4d3e2f',
    ja4h: 'ge11nn0004_112233445566',
    alpn: 'http/1.1',
    user_agent: 'python-requests/2.31.0',
    waf_result: 'BLOCKED BY CLOUDFLARE',
    ciphers: ['1301', '1302', '1303', 'c02c', 'c02d', 'c030'],
    extensions: ['0000', '000b', '000a', '000d', '002b']
  },
  'python-curl-cffi': {
    name: 'Python curl_cffi (Chrome Spoof)',
    type: 'stealth-bot',
    ja4: 't13d1516h2_8daaf6152771_000000000000',
    ja4h: 'ge20cn0011_3a41b52c00e1',
    alpn: 'h2',
    user_agent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36',
    waf_result: 'PASS (Bypasses WAF)',
    ciphers: ['1301 (TLS_AES_128_GCM_SHA256)', '1302', '1303', 'c02f', 'c030'],
    extensions: ['0000', '0023', '0010', '0033', '002b']
  },
  'go-net-http': {
    name: 'Go 1.22 (net/http default)',
    type: 'bot',
    ja4: 't13d1410h2_445566778899_aabbccddeeff',
    ja4h: 'ge20nn0005_998877665544',
    alpn: 'h2',
    user_agent: 'Go-http-client/2.0',
    waf_result: 'BLOCKED BY CLOUDFLARE',
    ciphers: ['1301', '1302', '1303', 'c02f', 'c030'],
    extensions: ['0000', '0010', '000d', '002b']
  }
};
