import React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { purgeManagedBrowserData } from "#/api/gateway/managed-purge";
import { GatewayLoginScreen } from "./gateway-login-screen";
import { GatewaySpaces, useGatewayReturnTo } from "./gateway-spaces";

/**
 * Managed mode. It stands in for the local Canvas: it renders no local
 * backend, onboarding or conversation UI, and it has no way back to them.
 */
export function GatewayApp() {
  const [signedOut, setSignedOut] = React.useState(false);
  const signIn = useGatewayReturnTo();
  const queryClient = useQueryClient();

  // Signing out forgets everything the account left in this browser: its
  // backend, every cached query and stored Canvas data. It runs once the spaces
  // screen is gone, so no observer starts a new check in between.
  React.useEffect(() => {
    if (signedOut) purgeManagedBrowserData(queryClient);
  }, [signedOut, queryClient]);

  if (signedOut) {
    return <GatewayLoginScreen reason="signed-out" onSignIn={signIn} />;
  }
  return <GatewaySpaces onSignedOut={() => setSignedOut(true)} />;
}
