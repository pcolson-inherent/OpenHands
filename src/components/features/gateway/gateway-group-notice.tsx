import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { BrandButton } from "#/components/features/settings/brand-button";
import { cn } from "#/utils/utils";
import type {
  GatewayGroupAction,
  GatewayGroupNotice,
} from "#/hooks/mutation/use-gateway-group-actions";

const DONE_KEYS: Record<GatewayGroupAction, I18nKey> = {
  created: I18nKey.GATEWAY$NOTICE_GROUP_CREATED,
  renamed: I18nKey.GATEWAY$NOTICE_GROUP_RENAMED,
  archived: I18nKey.GATEWAY$NOTICE_GROUP_ARCHIVED,
  left: I18nKey.GATEWAY$NOTICE_GROUP_LEFT,
  transferred: I18nKey.GATEWAY$MEMBERS_DONE_TRANSFERRED,
};

const REFUSED_KEYS = {
  synced_membership: I18nKey.GATEWAY$MEMBERS_ERROR_SYNCED,
  denied: I18nKey.GATEWAY$NOTICE_REFUSED_DENIED,
  conflict: I18nKey.GATEWAY$NOTICE_REFUSED_CONFLICT,
} as const;

/** The outcome of the last group write, shown after access was refreshed. */
export function GatewayGroupNoticeBanner({
  notice,
  onDismiss,
}: {
  notice: GatewayGroupNotice;
  onDismiss: () => void;
}) {
  const { t } = useTranslation("openhands");
  const refused = notice.kind === "refused";
  const message = refused
    ? t(REFUSED_KEYS[notice.reason])
    : t(DONE_KEYS[notice.action]);
  return (
    <div
      data-testid="gateway-group-notice"
      role={refused ? "alert" : "status"}
      className={cn(
        "mx-auto mt-4 flex max-w-lg items-center justify-between gap-3 rounded-lg border border-border-input px-4 py-2 text-sm",
        refused ? "text-feedback-error" : "text-contrast",
      )}
    >
      <span>{message}</span>
      <BrandButton type="button" variant="secondary" onClick={onDismiss}>
        {t(I18nKey.BUTTON$CLOSE)}
      </BrandButton>
    </div>
  );
}
