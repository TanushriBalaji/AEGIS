import type { Metadata } from "next";
import type { ReactNode } from "react";

import { AuthProvider } from "@/lib/auth/auth-context";
import { IncidentStreamProvider } from "@/lib/ws/incident-stream-context";
import "./globals.css";

export const metadata: Metadata = {
  title: "AEGIS Operations Dashboard",
  description: "Autonomous Engineering and Guarded Incident System",
};

export default function RootLayout({ children }: { children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen antialiased">
        <AuthProvider>
          <IncidentStreamProvider>{children}</IncidentStreamProvider>
        </AuthProvider>
      </body>
    </html>
  );
}
