export const prerender = false;

export const GET = () => {
  const robotsTxt = `User-agent: *
Allow: /

# Sitemaps
Sitemap: https://ja4checker.com/sitemap.xml
`;

  return new Response(robotsTxt.trim(), {
    status: 200,
    headers: {
      'Content-Type': 'text/plain; charset=utf-8',
      'Cache-Control': 'public, max-age=3600'
    }
  });
};
