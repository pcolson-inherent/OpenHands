import React from "react";
import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { buildGatewayLoginUrl } from "#/api/gateway/gateway-client";
import { redirectBrowserTo } from "#/api/gateway/gateway-navigation";
import { useNavigation } from "#/context/navigation-context";
import {
  useGatewayGroupActions,
  type GatewayGroupNotice,
} from "#/hooks/mutation/use-gateway-group-actions";
import { useGatewayMembersAccess } from "#/hooks/mutation/use-gateway-members-access";
import { useManagedScopeSync } from "#/hooks/use-managed-scope-sync";
import { useGatewayAccess } from "#/hooks/query/use-gateway-access";
import { buildAgentCanvasPath } from "#/utils/base-path";
import { buildSpacePath, parseGatewayLocation } from "#/utils/gateway-paths";
import { GatewayGroupNoticeBanner } from "./gateway-group-notice";
import { GatewayHeader } from "./gateway-header";
import { GatewayLoading } from "./gateway-loading";
import { GatewayLoginScreen } from "./gateway-login-screen";
import { GatewayStatusCard } from "./gateway-status-card";
import { GatewayUnavailableScreen } from "./gateway-unavailable-screen";
import { SpaceWorkspace } from "./space-workspace";

function Redirect({ to }: { to: string }) {
  const { navigate } = useNavigation();
  React.useEffect(() => {
    navigate(to, { replace: true });
  }, [navigate, to]);
  return null;
}

/** Where the gateway should send the browser back to after a sign in. */
export function useGatewayReturnTo(): () => void {
  const { currentPath, currentSearch } = useNavigation();
  return React.useCallback(() => {
    const returnTo = buildAgentCanvasPath(
      `${currentPath}${currentSearch ?? ""}`,
    );
    redirectBrowserTo(buildGatewayLoginUrl(returnTo));
  }, [currentPath, currentSearch]);
}

interface GatewaySpacesProps {
  onSignedOut: () => void;
}

/**
 * Managed mode while a session may exist. The URL alone says which space is
 * open, so a reload (or another tab) restores exactly that space, and only if
 * the gateway still lists it for this account.
 */
export function GatewaySpaces({ onSignedOut }: GatewaySpacesProps) {
  const { t } = useTranslation("openhands");
  const { currentPath, navigate } = useNavigation();
  const access = useGatewayAccess();
  const signIn = useGatewayReturnTo();
  const [notice, setNotice] = React.useState<GatewayGroupNotice | null>(null);
  // The writes stay mounted here while access is revalidated, so their
  // outcome survives the loading screen that replaces the page meanwhile.
  const actions = useGatewayGroupActions({
    csrfToken: access.status === "ready" ? access.session.csrfToken : null,
    onNotice: setNotice,
  });
  const membersAccess = useGatewayMembersAccess({ onNotice: setNotice });
  const location = parseGatewayLocation(currentPath);
  const listedTenantId =
    access.status === "ready" && location.kind === "space"
      ? (access.tenants.find((tenant) => tenant.id === location.tenantId)?.id ??
        null)
      : null;
  useManagedScopeSync(access, listedTenantId);

  if (access.status === "loading") return <GatewayLoading />;
  if (access.status === "unauthenticated") {
    return <GatewayLoginScreen reason="expired" onSignIn={signIn} />;
  }
  if (access.status === "unavailable") {
    return <GatewayUnavailableScreen onRetry={access.retry} />;
  }

  const { session, tenants, canCreateGroup } = access;
  const selected =
    location.kind === "space"
      ? (tenants.find((tenant) => tenant.id === location.tenantId) ?? null)
      : null;

  let content: React.ReactNode;
  if (tenants.length === 0) {
    content = (
      <GatewayStatusCard
        testId="gateway-no-membership"
        title={t(I18nKey.GATEWAY$NO_MEMBERSHIP_TITLE)}
        body={t(I18nKey.GATEWAY$NO_MEMBERSHIP_BODY)}
      />
    );
  } else if (location.kind !== "space") {
    // The gateway lists the personal space first.
    content = <Redirect to={buildSpacePath(tenants[0].id)} />;
  } else if (selected === null) {
    // Removed, archived, never granted or malformed: one answer for all of
    // them, so nothing about the space (not even its name) is revealed.
    content = (
      <GatewayStatusCard
        testId="gateway-space-unavailable"
        title={t(I18nKey.GATEWAY$SPACE_UNAVAILABLE_TITLE)}
        body={t(I18nKey.GATEWAY$SPACE_UNAVAILABLE_BODY)}
      />
    );
  } else {
    content = (
      <SpaceWorkspace
        tenant={selected}
        session={session}
        actions={actions}
        membersAccess={membersAccess}
      />
    );
  }

  return (
    <div className="flex min-h-screen flex-col bg-canvas-base text-contrast">
      <GatewayHeader
        session={session}
        tenants={tenants}
        selectedTenantId={selected?.id ?? null}
        onSelectTenant={(tenantId) => navigate(buildSpacePath(tenantId))}
        onSignedOut={onSignedOut}
        canCreateGroup={canCreateGroup}
        actions={actions}
      />
      <main className="flex-1">
        {notice && (
          <GatewayGroupNoticeBanner
            notice={notice}
            onDismiss={() => setNotice(null)}
          />
        )}
        {content}
      </main>
    </div>
  );
}
