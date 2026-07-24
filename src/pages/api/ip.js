// GET /api/ip — Plain text IP address (like ifconfig.me)
import { getHeader } from '../../lib/ja4-engine.js';

export const prerender = false;

export const ALL = async ({ request }) => {
  const ip = getHeader(request.headers, 'cf-connecting-ip')
    || getHeader(request.headers, 'x-real-ip')
    || getHeader(request.headers, 'x-forwarded-for')?.split(',')[0]?.trim()
    || '127.0.0.1';

  return new Response(ip + '\n', {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'no-store, max-age=0',
      'Access-Control-Allow-Origin': '*'
    }
  });
};
