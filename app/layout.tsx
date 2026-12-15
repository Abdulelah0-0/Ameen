import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "أمين | حماية المعلومات الشخصية",
  description: "منصة عربية للحماية الشخصية وبرنامج أمني مؤسسي وطبقة Zero Trust، مع مختبر تعليمي آمن لتجربة EDR وSIEM وSOAR ببيانات تركيبية.",
  applicationName: "أمين",
  manifest: "/manifest.webmanifest",
  icons: {
    icon: "/favicon.svg",
    shortcut: "/favicon.svg",
    apple: "/apple-touch-icon.png",
  },
};

export const viewport: Viewport = {
  themeColor: "#0b2530",
  width: "device-width",
  initialScale: 1,
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="ar" dir="rtl">
      <body>{children}</body>
    </html>
  );
}
