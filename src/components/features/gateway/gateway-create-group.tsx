import React from "react";
import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { BrandButton } from "#/components/features/settings/brand-button";
import {
  inlineReasonOf,
  type GatewayGroupActions,
} from "#/hooks/mutation/use-gateway-group-actions";
import { GroupNameDialog } from "./group-name-dialog";

/**
 * Offered only when the gateway said `can_create_group: true`. The gateway
 * still decides the write; this is not a permission check.
 */
export function GatewayCreateGroup({
  actions,
}: {
  actions: GatewayGroupActions;
}) {
  const { t } = useTranslation("openhands");
  const [open, setOpen] = React.useState(false);
  const { createGroup } = actions;

  const close = () => {
    createGroup.reset();
    setOpen(false);
  };

  return (
    <>
      <BrandButton
        type="button"
        variant="secondary"
        onClick={() => {
          createGroup.reset();
          setOpen(true);
        }}
      >
        {t(I18nKey.GATEWAY$CREATE_GROUP)}
      </BrandButton>
      {open && (
        <GroupNameDialog
          title={t(I18nKey.GATEWAY$CREATE_GROUP)}
          submitLabel={t(I18nKey.GATEWAY$CREATE_GROUP)}
          isPending={createGroup.isPending}
          error={inlineReasonOf(createGroup.error)}
          onSubmit={(name) => createGroup.mutate({ name })}
          onCancel={close}
        />
      )}
    </>
  );
}
