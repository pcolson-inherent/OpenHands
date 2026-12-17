import { GatewayApp } from "#/components/features/gateway/gateway-app";
import { ReactRouterNavigationProvider } from "./react-router-navigation-provider";

/** Router entry of managed mode (`VITE_GATEWAY_ENABLED=true`). */
export default function GatewayRoute() {
  return (
    <ReactRouterNavigationProvider>
      <GatewayApp />
    </ReactRouterNavigationProvider>
  );
}
