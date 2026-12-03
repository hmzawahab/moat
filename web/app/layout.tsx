import type { Metadata } from "next";
import type { ReactNode } from "react";
import "./globals.css";
import { GeistSans } from "geist/font/sans";
import { cn } from "@/lib/utils";
import { MoatTheme } from "@/components/theme-menu";

export const metadata: Metadata = {
  title: "Moat · Analyst workspace",
  description: "Investigate alerts and review simulated responses over recorded network traffic.",
};

export default function RootLayout({ children }: Readonly<{ children: ReactNode }>) {
  return (
    <html lang="en" className={cn("font-sans", GeistSans.variable)} suppressHydrationWarning>
      <body><MoatTheme>{children}</MoatTheme></body>
    </html>
  );
}
