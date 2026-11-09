/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  transpilePackages: ['@aegisops/db', '@aegisops/scanner-engine'],
  experimental: {
    serverComponentsExternalPackages: ['pg', 'pg-boss', 'drizzle-orm'],
  },
};

export default nextConfig;
