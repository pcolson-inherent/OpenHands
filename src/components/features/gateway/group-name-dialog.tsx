import React from "react";
import { useTranslation } from "react-i18next";
import { I18nKey } from "#/i18n/declaration";
import { GATEWAY_GROUP_NAME_MAX_LENGTH } from "#/api/gateway/gateway-config";
import { BrandButton } from "#/components/features/settings/brand-button";
import { ModalBackdrop } from "#/components/shared/modals/modal-backdrop";

interface GroupNameDialogProps {
  title: string;
  submitLabel: string;
  initialName?: string;
  isPending: boolean;
  /** What the gateway refused, when the form can show it in place. */
  error: "invalid_name" | "unavailable" | null;
  onSubmit: (name: string) => void;
  onCancel: () => void;
}

/** One group name field, used to create and to rename. The gateway validates the name. */
export function GroupNameDialog({
  title,
  submitLabel,
  initialName = "",
  isPending,
  error,
  onSubmit,
  onCancel,
}: GroupNameDialogProps) {
  const { t } = useTranslation("openhands");
  const inputId = React.useId();
  const errorId = React.useId();
  const [name, setName] = React.useState(initialName);
  const trimmed = name.trim();

  return (
    <ModalBackdrop
      aria-label={title}
      onClose={isPending ? undefined : onCancel}
      closeOnEscape={!isPending}
      closeOnBackdropClick={!isPending}
    >
      <form
        data-testid="gateway-group-name-dialog"
        className="flex w-96 max-w-full flex-col gap-4 rounded-xl border border-border bg-base-secondary p-4"
        onSubmit={(event) => {
          event.preventDefault();
          if (trimmed && !isPending) onSubmit(trimmed);
        }}
      >
        <h2 className="text-lg font-semibold text-contrast">{title}</h2>
        <div className="flex flex-col gap-1">
          <label htmlFor={inputId} className="text-sm text-muted">
            {t(I18nKey.GATEWAY$GROUP_NAME_LABEL)}
          </label>
          <input
            id={inputId}
            type="text"
            value={name}
            maxLength={GATEWAY_GROUP_NAME_MAX_LENGTH}
            disabled={isPending}
            aria-invalid={error === "invalid_name"}
            aria-describedby={error ? errorId : undefined}
            onChange={(event) => setName(event.target.value)}
            className="rounded-lg border border-border-input bg-canvas-base px-3 py-2 text-sm text-contrast"
          />
          {error && (
            <p
              id={errorId}
              role="alert"
              className="text-sm text-feedback-error"
            >
              {error === "invalid_name"
                ? t(I18nKey.GATEWAY$GROUP_NAME_INVALID)
                : t(I18nKey.GATEWAY$GROUP_ACTION_UNAVAILABLE)}
            </p>
          )}
        </div>
        <div className="flex justify-end gap-2">
          <BrandButton
            type="button"
            variant="secondary"
            isDisabled={isPending}
            onClick={onCancel}
          >
            {t(I18nKey.BUTTON$CANCEL)}
          </BrandButton>
          <BrandButton
            type="submit"
            variant="primary"
            isDisabled={isPending || trimmed === ""}
            aria-busy={isPending}
          >
            {submitLabel}
          </BrandButton>
        </div>
      </form>
    </ModalBackdrop>
  );
}
