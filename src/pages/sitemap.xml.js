export const prerender = false;

export const GET = () => {
  const siteUrl = 'https://ja4checker.com';
  const lastMod = new Date().toISOString().split('T')[0];

  const urls = [
    { path: '/', priority: '1.0', changefreq: 'daily' },
    { path: '/about', priority: '0.8', changefreq: 'monthly' },
    { path: '/privacy', priority: '0.5', changefreq: 'monthly' },
    { path: '/terms', priority: '0.5', changefreq: 'monthly' },
    { path: '/contact', priority: '0.7', changefreq: 'monthly' },
    { path: '/blog', priority: '0.9', changefreq: 'weekly' },
    { path: '/blog/how-cloudflare-detects-python-requests', priority: '0.9', changefreq: 'weekly' },
    { path: '/blog/ja3-vs-ja4-fingerprint-explained', priority: '0.9', changefreq: 'weekly' },
    { path: '/blog/how-to-spoof-chrome-tls-fingerprint-in-python', priority: '0.9', changefreq: 'weekly' }
  ];

  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
${urls.map(u => `  <url>
    <loc>${siteUrl}${u.path}</loc>
    <lastmod>${lastMod}</lastmod>
    <changefreq>${u.changefreq}</changefreq>
    <priority>${u.priority}</priority>
  </url>`).join('\n')}
</urlset>`;

  return new Response(xml.trim(), {
    status: 200,
    headers: {
      'Content-Type': 'application/xml; charset=utf-8',
      'Cache-Control': 'public, max-age=3600'
    }
  });
};
