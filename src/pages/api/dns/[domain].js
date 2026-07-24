// GET /api/dns/[domain] or /api/dns?domain=example.com — DNS Resolution from Cloudflare Edge via DoH (JSON)

export const prerender = false;

// Cloudflare DNS-over-HTTPS endpoint
const DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';

async function queryDNS(domain, type) {
  try {
    const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(domain)}&type=${type}`;
    const res = await fetch(url, {
      headers: { 'Accept': 'application/dns-json' }
    });
    if (!res.ok) return [];
    const data = await res.json();
    if (!data.Answer) return [];
    return data.Answer
      .filter(a => a.type === getTypeCode(type))
      .map(a => a.data.replace(/\.$/g, ''));
  } catch {
    return [];
  }
}

function getTypeCode(type) {
  const map = { A: 1, AAAA: 28, NS: 2, MX: 15, TXT: 16, CNAME: 5, SOA: 6 };
  return map[type] || 1;
}

async function getTTL(domain) {
  try {
    const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(domain)}&type=A`;
    const res = await fetch(url, {
      headers: { 'Accept': 'application/dns-json' }
    });
    if (!res.ok) return null;
    const data = await res.json();
    if (data.Answer && data.Answer.length > 0) {
      return data.Answer[0].TTL || null;
    }
    return null;
  } catch {
    return null;
  }
}

export const ALL = async ({ params, request }) => {
  const cf = request.cf || {};
  const colo = cf.colo || 'Unknown';
  const city = cf.city || '';
  const country = cf.country || '';

  const url = new URL(request.url);
  const pathParts = url.pathname.split('/').filter(Boolean);
  const domainFromPath = pathParts[pathParts.length - 1];

  const domain = params?.domain || url.searchParams.get('q') || url.searchParams.get('domain') || (domainFromPath !== 'dns' ? domainFromPath : '');

  if (!domain || domain.length < 3 || !domain.includes('.')) {
    return new Response(JSON.stringify({
      error: 'Invalid or missing domain',
      usage: 'GET /api/dns/{domain} or GET /api/dns?domain={domain}',
      example: 'curl -s https://ja4checker.com/api/dns/google.com'
    }, null, 2) + '\n', {
      status: 400,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'Access-Control-Allow-Origin': '*'
      }
    });
  }

  const startTime = Date.now();

  const [aRecords, aaaaRecords, nsRecords, mxRecords, txtRecords, cnameRecords, ttl] = await Promise.all([
    queryDNS(domain, 'A'),
    queryDNS(domain, 'AAAA'),
    queryDNS(domain, 'NS'),
    queryDNS(domain, 'MX'),
    queryDNS(domain, 'TXT'),
    queryDNS(domain, 'CNAME'),
    getTTL(domain)
  ]);

  const queryTimeMs = Date.now() - startTime;

  const cfNameservers = ['ns.cloudflare.com'];
  const isCloudflareProxied = nsRecords.some(ns => cfNameservers.some(cfNs => ns.toLowerCase().includes(cfNs)));

  let cdnProvider = null;
  const nsJoined = nsRecords.join(' ').toLowerCase();
  if (nsJoined.includes('cloudflare')) cdnProvider = 'Cloudflare';
  else if (nsJoined.includes('awsdns')) cdnProvider = 'AWS Route 53';
  else if (nsJoined.includes('google')) cdnProvider = 'Google Cloud DNS';
  else if (nsJoined.includes('azure')) cdnProvider = 'Azure DNS';
  else if (nsJoined.includes('digitalocean')) cdnProvider = 'DigitalOcean';

  const report = {
    domain,
    resolved_from: `${colo}${city ? ` (${city}` : ''}${country ? `, ${country})` : city ? ')' : ''}`,
    records: {
      A: aRecords,
      AAAA: aaaaRecords,
      CNAME: cnameRecords,
      NS: nsRecords,
      MX: mxRecords,
      TXT: txtRecords
    },
    ttl,
    is_cloudflare_proxied: isCloudflareProxied,
    detected_dns_provider: cdnProvider,
    query_time_ms: queryTimeMs,
    resolver: 'Cloudflare DNS (1.1.1.1)'
  };

  return new Response(JSON.stringify(report, null, 2) + '\n', {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'public, max-age=300',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
