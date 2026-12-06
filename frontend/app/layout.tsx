/**
 * app/layout.tsx - the root layout: fonts, global styles, and the app shell around every page.
 *
 * Purpose : load the self-hosted fonts (no request to Google or any CDN - the console works offline and
 *           leaks nothing about who opens it) and the stylesheet once, then wrap every page in AppShell,
 *           which handles sign-in state and the top navigation.
 * Outcome : <html><body><AppShell>{page}</AppShell></body></html>
 * Used by : Next.js (every route under app/).
 * Uses    : app/globals.css, components/AppShell.tsx, the @fontsource packages.
 */
import type { Metadata } from "next";
import "@fontsource-variable/atkinson-hyperlegible-next"; // text face, weights 200-800, served from our own server
import "@fontsource/atkinson-hyperlegible-mono/400.css"; // identifiers (incident ids, IPs, tokens)
import "./globals.css"; // tokens and component styles
import AppShell from "@/components/AppShell"; // session + top bar

export const metadata: Metadata = {
  title: { default: "A6 identity response", template: "%s · A6 identity response" }, // browser tab titles
  description: "Detect identity attacks, read the evidence, and approve containment.", // page description
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
