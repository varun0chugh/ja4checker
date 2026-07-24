import { searchFingerprintDatabase } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = ({ request }) => {
  const url = new URL(request.url);
  const query = url.searchParams.get('q') || url.searchParams.get('query') || '';
  const results = searchFingerprintDatabase(query);

  return new Response(JSON.stringify({ query, count: results.length, presets: results }, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
