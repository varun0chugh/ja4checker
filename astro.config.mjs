import { defineConfig } from 'astro/config';
import cloudflare from '@astrojs/cloudflare';

// https://astro.build/config
export default defineConfig({
  site: 'https://ja4checker.com',
  output: 'server',
  adapter: cloudflare({
    imageService: 'cloudflare'
  })
});
