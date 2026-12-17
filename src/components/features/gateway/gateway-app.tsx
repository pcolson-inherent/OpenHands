import React from "react";
import { GatewayLoginScreen } from "./gateway-login-screen";
import { GatewaySpaces, useGatewayReturnTo } from "./gateway-spaces";

/**
 * Managed mode. It stands in for the local Canvas: it renders no local
 * backend, onboarding or conversation UI, and it has no way back to them.
 */
export function GatewayApp() {
  const [signedOut, setSignedOut] = React.useState(false);
  const signIn = useGatewayReturnTo();

  // The spaces screen unmounts on sign out, which also drops every cached
  // gateway answer (they are not kept once nobody observes them).
  if (signedOut) {
    return <GatewayLoginScreen reason="signed-out" onSignIn={signIn} />;
  }
  return <GatewaySpaces onSignedOut={() => setSignedOut(true)} />;
}
