import { analyzeConnection } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const analysis = await analyzeConnection(request, request.headers);
  return new Response(JSON.stringify(analysis, null, 2), {
    status: 200,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
