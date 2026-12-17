import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import type {
  GatewayTenant,
  GatewayTenantRole,
} from "#/api/gateway/gateway-types";
import type { GatewayGroupActions } from "#/hooks/mutation/use-gateway-group-actions";
import { GatewayGroupControls } from "./gateway-group-actions";
import { GatewayStatusCard } from "./gateway-status-card";

const ROLE_LABEL_KEYS: Record<GatewayTenantRole, I18nKey> = {
  owner: I18nKey.GATEWAY$ROLE_OWNER,
  admin: I18nKey.GATEWAY$ROLE_ADMIN,
  member: I18nKey.GATEWAY$ROLE_MEMBER,
  reader: I18nKey.GATEWAY$ROLE_READER,
};

export function useSpaceLabel() {
  const { t } = useTranslation("openhands");
  return (tenant: GatewayTenant) =>
    tenant.kind === "personal"
      ? t(I18nKey.GATEWAY$PERSONAL_SPACE)
      : (tenant.name ?? "");
}

/**
 * The page of one authorised space. Execution goes through kagent only and no
 * kagent session exists yet, so this says so instead of offering anything to run.
 */
export function SpaceWorkspace({
  tenant,
  actions,
}: {
  tenant: GatewayTenant;
  actions: GatewayGroupActions;
}) {
  const { t } = useTranslation("openhands");
  const spaceLabel = useSpaceLabel();
  return (
    <div data-testid="gateway-space" className="flex flex-col items-center">
      <div className="flex flex-col items-center gap-1 pt-12 text-center">
        <h1 className="text-2xl font-semibold text-contrast">
          {spaceLabel(tenant)}
        </h1>
        <p className="text-sm text-muted">
          {t(I18nKey.GATEWAY$ROLE_LABEL)}:{" "}
          <span>{t(ROLE_LABEL_KEYS[tenant.role])}</span>
        </p>
        <GatewayGroupControls tenant={tenant} actions={actions} />
      </div>
      <GatewayStatusCard
        testId="gateway-execution-unavailable"
        headingLevel="h2"
        title={t(I18nKey.GATEWAY$EXECUTION_UNAVAILABLE_TITLE)}
        body={t(I18nKey.GATEWAY$EXECUTION_UNAVAILABLE_BODY)}
      />
    </div>
  );
}
