import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { LoadingSpinner } from "#/components/shared/loading-spinner";
import { GatewayFullscreen } from "./gateway-fullscreen";

export function GatewayLoading() {
  const { t } = useTranslation("openhands");
  return (
    <GatewayFullscreen>
      <div
        role="status"
        aria-label={t(I18nKey.GATEWAY$LOADING)}
        data-testid="gateway-loading"
      >
        <LoadingSpinner size="large" />
      </div>
    </GatewayFullscreen>
  );
}
