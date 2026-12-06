import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "AI Scam Shield | Detect, Explain & Prevent Digital Scams",
  description:
    "Analyze suspicious messages, URLs, and screenshots for phishing, fake offers, fraudulent websites, and social engineering with safe static URL inspection.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">{children}</body>
    </html>
  );
}
