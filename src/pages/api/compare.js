import { compareFingerprints } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  let clientA = 'chrome-139-mac';
  let clientB = 'python-requests';

  if (request.method === 'POST') {
    try {
      const body = await request.json();
      clientA = body.clientA || clientA;
      clientB = body.clientB || clientB;
    } catch {
      // fallback
    }
  } else {
    const url = new URL(request.url);
    clientA = url.searchParams.get('a') || clientA;
    clientB = url.searchParams.get('b') || clientB;
  }

  const diffResult = compareFingerprints(clientA, clientB);

  return new Response(JSON.stringify(diffResult, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
