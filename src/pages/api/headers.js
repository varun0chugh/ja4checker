// GET /api/headers — HTTP Request Header Echo with Security Analysis (JSON)
import { getHeader } from '../../lib/ja4-engine.js';

export const prerender = false;

// Headers that a real browser typically sends
const EXPECTED_BROWSER_HEADERS = [
  'sec-ch-ua',
  'sec-ch-ua-mobile',
  'sec-ch-ua-platform',
  'sec-fetch-dest',
  'sec-fetch-mode',
  'sec-fetch-site',
  'accept-language',
  'accept-encoding',
  'upgrade-insecure-requests'
];

// Headers that indicate proxy chains or CDN routing
const PROXY_INDICATOR_HEADERS = [
  'x-forwarded-for',
  'x-real-ip',
  'x-forwarded-proto',
  'via',
  'x-forwarded-host',
  'forwarded'
];

// Sensitive headers that should never be exposed publicly
const SENSITIVE_HEADERS = [
  'authorization',
  'cookie',
  'x-api-key',
  'x-auth-token'
];

export const ALL = async ({ request }) => {
  const headers = request.headers;
  const allHeaders = {};
  const headerOrder = [];
  let headerCount = 0;

  // Collect all headers in received order
  for (const [key, value] of headers.entries()) {
    allHeaders[key] = value;
    headerOrder.push(key);
    headerCount++;
  }

  // Identify missing browser headers
  const missingBrowserHeaders = EXPECTED_BROWSER_HEADERS.filter(h => !headers.has(h));

  // Identify proxy indicator headers present
  const proxyHeadersPresent = PROXY_INDICATOR_HEADERS.filter(h => headers.has(h));

  // Check for sensitive headers (redacted in output)
  const sensitiveHeadersPresent = SENSITIVE_HEADERS.filter(h => headers.has(h));

  // Security analysis signals
  const signals = [];

  if (missingBrowserHeaders.length === 0) {
    signals.push({ status: 'pass', label: 'All expected browser headers present' });
  } else if (missingBrowserHeaders.length <= 3) {
    signals.push({ status: 'warn', label: `Missing ${missingBrowserHeaders.length} browser headers: ${missingBrowserHeaders.join(', ')}` });
  } else {
    signals.push({ status: 'fail', label: `Missing ${missingBrowserHeaders.length} browser headers (likely automated client)` });
  }

  if (proxyHeadersPresent.length > 0) {
    signals.push({ status: 'info', label: `Proxy/CDN headers detected: ${proxyHeadersPresent.join(', ')}` });
  }

  if (sensitiveHeadersPresent.length > 0) {
    signals.push({ status: 'warn', label: `Sensitive headers detected (redacted): ${sensitiveHeadersPresent.join(', ')}` });
  }

  const hasAcceptLang = headers.has('accept-language');
  const hasAcceptEnc = headers.has('accept-encoding');

  if (!hasAcceptLang) {
    signals.push({ status: 'fail', label: 'Missing Accept-Language header (bot signal)' });
  }

  if (!hasAcceptEnc) {
    signals.push({ status: 'fail', label: 'Missing Accept-Encoding header (bot signal)' });
  }

  // Redact sensitive values in output
  const safeHeaders = { ...allHeaders };
  for (const h of sensitiveHeadersPresent) {
    safeHeaders[h] = '[REDACTED]';
  }

  const report = {
    headers: safeHeaders,
    header_count: headerCount,
    header_order: headerOrder,
    missing_browser_headers: missingBrowserHeaders,
    proxy_headers_detected: proxyHeadersPresent,
    sensitive_headers_redacted: sensitiveHeadersPresent,
    security_analysis: signals,
    method: request.method,
    url: request.url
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
