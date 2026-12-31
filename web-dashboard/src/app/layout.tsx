import type { Metadata } from "next";
import "@fontsource-variable/inter";
import "@fontsource-variable/space-grotesk";
import "@fontsource-variable/jetbrains-mono";
import { ConsoleShell } from "@/components/console-shell";
import { DemoProvider } from "@/lib/demo-state";
import "./globals.css";
import "./workbench.css";
import "./live.css";
import { LiveProvider } from "@/lib/live-state";

export const metadata: Metadata = {
  title: { default: "AEGIS · Security Console", template: "%s · AEGIS" },
  description: "Dashboard locale della AEGIS Security Console in modalità Demo e Live.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="it" className="dark">
      <body><LiveProvider><DemoProvider><ConsoleShell>{children}</ConsoleShell></DemoProvider></LiveProvider></body>
    </html>
  );
}
