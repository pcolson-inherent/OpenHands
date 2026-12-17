import React from "react";
import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import type { GatewayTenant } from "#/api/gateway/gateway-types";
import { BrandButton } from "#/components/features/settings/brand-button";
import { ConfirmationModal } from "#/components/shared/modals/confirmation-modal";
import {
  inlineReasonOf,
  type GatewayGroupActions,
} from "#/hooks/mutation/use-gateway-group-actions";
import {
  canArchiveGroup,
  canLeaveGroup,
  canRenameGroup,
} from "#/utils/gateway-group-permissions";
import { GroupNameDialog } from "./group-name-dialog";

type OpenDialog = "rename" | "archive" | "leave" | null;

/**
 * Rename, archive and leave for one group, each offered only to the roles the
 * gateway lets do it. Archive and leave ask for confirmation first.
 */
export function GatewayGroupControls({
  tenant,
  actions,
}: {
  tenant: GatewayTenant;
  actions: GatewayGroupActions;
}) {
  const { t } = useTranslation("openhands");
  const [open, setOpen] = React.useState<OpenDialog>(null);
  const { renameGroup, archiveGroup, leaveGroup } = actions;

  const rename = canRenameGroup(tenant);
  const archive = canArchiveGroup(tenant);
  const leave = canLeaveGroup(tenant);
  if (!rename && !archive && !leave) return null;

  const show = (dialog: Exclude<OpenDialog, null>) => {
    renameGroup.reset();
    archiveGroup.reset();
    leaveGroup.reset();
    setOpen(dialog);
  };
  const close = () => {
    renameGroup.reset();
    archiveGroup.reset();
    leaveGroup.reset();
    setOpen(null);
  };

  const confirmation = (
    mutation: typeof archiveGroup | typeof leaveGroup,
    text: string,
    confirmText: string,
  ) => (
    <ConfirmationModal
      text={text}
      confirmText={confirmText}
      isDestructive
      isConfirming={mutation.isPending}
      onConfirm={() => mutation.mutate({ groupId: tenant.id })}
      onCancel={close}
    >
      {inlineReasonOf(mutation.error) && (
        <p role="alert" className="text-sm text-feedback-error">
          {t(I18nKey.GATEWAY$GROUP_ACTION_UNAVAILABLE)}
        </p>
      )}
    </ConfirmationModal>
  );

  return (
    <div
      data-testid="gateway-group-controls"
      className="flex flex-wrap justify-center gap-2 pt-4"
    >
      {rename && (
        <BrandButton
          type="button"
          variant="secondary"
          onClick={() => show("rename")}
        >
          {t(I18nKey.GATEWAY$RENAME_GROUP)}
        </BrandButton>
      )}
      {leave && (
        <BrandButton
          type="button"
          variant="secondary"
          onClick={() => show("leave")}
        >
          {t(I18nKey.GATEWAY$LEAVE_GROUP)}
        </BrandButton>
      )}
      {archive && (
        <BrandButton
          type="button"
          variant="danger"
          onClick={() => show("archive")}
        >
          {t(I18nKey.GATEWAY$ARCHIVE_GROUP)}
        </BrandButton>
      )}
      {open === "rename" && rename && (
        <GroupNameDialog
          title={t(I18nKey.GATEWAY$RENAME_GROUP)}
          submitLabel={t(I18nKey.BUTTON$SAVE)}
          initialName={tenant.name ?? ""}
          isPending={renameGroup.isPending}
          error={inlineReasonOf(renameGroup.error)}
          onSubmit={(name) => renameGroup.mutate({ groupId: tenant.id, name })}
          onCancel={close}
        />
      )}
      {open === "archive" &&
        archive &&
        confirmation(
          archiveGroup,
          t(I18nKey.GATEWAY$ARCHIVE_GROUP_CONFIRM, { name: tenant.name }),
          t(I18nKey.GATEWAY$ARCHIVE_GROUP),
        )}
      {open === "leave" &&
        leave &&
        confirmation(
          leaveGroup,
          t(I18nKey.GATEWAY$LEAVE_GROUP_CONFIRM, { name: tenant.name }),
          t(I18nKey.GATEWAY$LEAVE_GROUP),
        )}
    </div>
  );
}
