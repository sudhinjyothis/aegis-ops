import type { Metadata } from 'next';
import { Inter, JetBrains_Mono } from 'next/font/google';
import './globals.css';
import { AppShell } from '@/components/layout/app-shell';

const inter = Inter({
  subsets: ['latin'],
  variable: '--font-sans',
  display: 'swap',
});

const jetbrainsMono = JetBrains_Mono({
  subsets: ['latin'],
  variable: '--font-mono',
  display: 'swap',
});

export const metadata: Metadata = {
  title: 'AegisOps | Mission-Critical DevSecOps Platform',
  description: 'Open-Source, unified vulnerability management platform with SARIF triage and telemetry instrumentation.',
};

export default function RootLayout({
  children,
}: {
  children: React.ReactNode;
}) {
  return (
    <html lang="en" className={`dark ${inter.variable} ${jetbrainsMono.variable}`}>
      <body className="bg-[#0B0F19] text-[#F8FAFC] min-h-screen font-sans antialiased selection:bg-primary/30 selection:text-white">
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
