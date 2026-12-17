import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { BrandButton } from "#/components/features/settings/brand-button";
import { GatewayFullscreen } from "./gateway-fullscreen";
import { GatewayStatusCard } from "./gateway-status-card";

interface GatewayUnavailableScreenProps {
  onRetry: () => void;
}

export function GatewayUnavailableScreen({
  onRetry,
}: GatewayUnavailableScreenProps) {
  const { t } = useTranslation("openhands");
  return (
    <GatewayFullscreen>
      <GatewayStatusCard
        testId="gateway-unavailable"
        title={t(I18nKey.GATEWAY$UNAVAILABLE_TITLE)}
        body={t(I18nKey.GATEWAY$UNAVAILABLE_BODY)}
      >
        <BrandButton type="button" variant="secondary" onClick={onRetry}>
          {t(I18nKey.GATEWAY$RETRY)}
        </BrandButton>
      </GatewayStatusCard>
    </GatewayFullscreen>
  );
}
