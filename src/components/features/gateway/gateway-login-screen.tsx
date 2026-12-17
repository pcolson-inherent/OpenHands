import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { BrandButton } from "#/components/features/settings/brand-button";
import { GatewayFullscreen } from "./gateway-fullscreen";
import { GatewayStatusCard } from "./gateway-status-card";

interface GatewayLoginScreenProps {
  reason: "expired" | "signed-out";
  onSignIn: () => void;
}

/** Shown when there is no usable session. Carries no name, role or history. */
export function GatewayLoginScreen({
  reason,
  onSignIn,
}: GatewayLoginScreenProps) {
  const { t } = useTranslation("openhands");
  const expired = reason === "expired";
  return (
    <GatewayFullscreen>
      <GatewayStatusCard
        testId={expired ? "gateway-session-expired" : "gateway-signed-out"}
        title={t(
          expired
            ? I18nKey.GATEWAY$SESSION_EXPIRED_TITLE
            : I18nKey.GATEWAY$SIGNED_OUT_TITLE,
        )}
        body={t(
          expired
            ? I18nKey.GATEWAY$SESSION_EXPIRED_BODY
            : I18nKey.GATEWAY$SIGNED_OUT_BODY,
        )}
      >
        <BrandButton type="button" variant="primary" onClick={onSignIn}>
          {t(I18nKey.GATEWAY$SIGN_IN)}
        </BrandButton>
      </GatewayStatusCard>
    </GatewayFullscreen>
  );
}
