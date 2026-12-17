import React from "react";

/** Frame for the states that have no signed in account to show a header for. */
export function GatewayFullscreen({ children }: React.PropsWithChildren) {
  return (
    <main className="flex min-h-screen items-center justify-center bg-canvas-base text-contrast">
      {children}
    </main>
  );
}
