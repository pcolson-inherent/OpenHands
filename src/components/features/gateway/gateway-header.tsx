import React from "react";
import { useMutation } from "@tanstack/react-query";
import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { logoutFromGateway } from "#/api/gateway/gateway-client";
import { redirectBrowserTo } from "#/api/gateway/gateway-navigation";
import type {
  GatewaySession,
  GatewayTenant,
} from "#/api/gateway/gateway-types";
import { BrandButton } from "#/components/features/settings/brand-button";
import type { GatewayGroupActions } from "#/hooks/mutation/use-gateway-group-actions";
import { GatewayCreateGroup } from "./gateway-create-group";
import { useSpaceLabel } from "./space-workspace";

interface GatewayHeaderProps {
  session: GatewaySession;
  tenants: GatewayTenant[];
  /** The space in the URL when the gateway lists it; otherwise none. */
  selectedTenantId: string | null;
  onSelectTenant: (tenantId: string) => void;
  onSignedOut: () => void;
  /** The gateway's explicit `can_create_group`; creation is not offered without it. */
  canCreateGroup: boolean;
  actions: GatewayGroupActions;
}

function identityOf(session: GatewaySession): string {
  return (
    session.name ??
    session.preferredUsername ??
    session.email ??
    session.subject
  );
}

export function GatewayHeader({
  session,
  tenants,
  selectedTenantId,
  onSelectTenant,
  onSignedOut,
  canCreateGroup,
  actions,
}: GatewayHeaderProps) {
  const { t } = useTranslation("openhands");
  const spaceLabel = useSpaceLabel();
  const selectId = React.useId();
  const identity = identityOf(session);

  const signOut = useMutation({
    mutationFn: () => logoutFromGateway(session.csrfToken),
    meta: { disableToast: true },
    onSuccess: ({ redirect }) => {
      if (redirect) redirectBrowserTo(redirect);
      onSignedOut();
    },
  });

  return (
    <header
      data-testid="gateway-header"
      className="flex flex-wrap items-center justify-between gap-3 border-b border-border-input px-4 py-3"
    >
      {tenants.length > 0 ? (
        <div className="flex items-center gap-2">
          <label htmlFor={selectId} className="text-sm text-muted">
            {t(I18nKey.GATEWAY$SPACE_SELECTOR_LABEL)}
          </label>
          <select
            id={selectId}
            value={selectedTenantId ?? ""}
            onChange={(event) => onSelectTenant(event.target.value)}
            className="min-w-48 rounded-lg border border-border-input bg-base-secondary px-3 py-2 text-sm text-contrast"
          >
            {selectedTenantId === null && (
              <option value="" disabled>
                {t(I18nKey.GATEWAY$SPACE_SELECTOR_PLACEHOLDER)}
              </option>
            )}
            {tenants.map((tenant) => (
              <option key={tenant.id} value={tenant.id}>
                {spaceLabel(tenant)}
              </option>
            ))}
          </select>
        </div>
      ) : (
        <span />
      )}
      <div className="flex flex-wrap items-center gap-3">
        <span
          data-testid="gateway-identity"
          title={session.email ?? undefined}
          aria-label={t(I18nKey.GATEWAY$SIGNED_IN_AS, { identity })}
          className="text-sm text-contrast"
        >
          {identity}
        </span>
        {canCreateGroup && <GatewayCreateGroup actions={actions} />}
        <BrandButton
          type="button"
          variant="secondary"
          isDisabled={signOut.isPending}
          aria-busy={signOut.isPending}
          onClick={() => signOut.mutate()}
        >
          {t(I18nKey.GATEWAY$SIGN_OUT)}
        </BrandButton>
      </div>
      {signOut.isError && (
        <p role="alert" className="w-full text-sm text-feedback-error">
          {t(I18nKey.GATEWAY$SIGN_OUT_FAILED)}
        </p>
      )}
    </header>
  );
}
