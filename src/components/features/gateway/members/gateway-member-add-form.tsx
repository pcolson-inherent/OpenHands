import React from "react";
import { useTranslation } from "react-i18next";
import { isCanonicalGatewayUuid } from "#/api/gateway/members/gateway-members-client";
import type {
  GatewayAssignableRole,
  GatewayMember,
} from "#/api/gateway/members/gateway-members-types";
import { BrandButton } from "#/components/features/settings/brand-button";
import { I18nKey } from "#/i18n/declaration";
import { formControlFieldClassName } from "#/utils/form-control-classes";
import { GATEWAY_MEMBER_ROLE_KEYS } from "./gateway-members-labels";

interface GatewayMemberAddFormProps {
  members: readonly GatewayMember[];
  /** Roles the signed in account may grant. */
  roles: readonly GatewayAssignableRole[];
  disabled: boolean;
  onAdd: (
    userId: string,
    role: GatewayAssignableRole,
    reset: () => void,
  ) => void;
}

/**
 * Adds an existing account by its gateway account identifier. Only what the
 * gateway would refuse for sure is checked here (shape, own account, already a
 * member); every other decision stays with the server.
 */
export function GatewayMemberAddForm({
  members,
  roles,
  disabled,
  onAdd,
}: GatewayMemberAddFormProps) {
  const { t } = useTranslation("openhands");
  const inputId = React.useId();
  const roleId = React.useId();
  const helpId = React.useId();
  const [userId, setUserId] = React.useState("");
  const [role, setRole] = React.useState<GatewayAssignableRole>("reader");
  const [error, setError] = React.useState<I18nKey | null>(null);

  const submit = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (disabled) return;
    const candidate = userId.trim().toLowerCase();
    let problem: I18nKey | null = null;
    if (!isCanonicalGatewayUuid(candidate)) {
      problem = I18nKey.GATEWAY$MEMBERS_ADD_INVALID_ID;
    } else if (
      members.some((member) => member.current && member.userId === candidate)
    ) {
      problem = I18nKey.GATEWAY$MEMBERS_ADD_SELF;
    } else if (members.some((member) => member.userId === candidate)) {
      problem = I18nKey.GATEWAY$MEMBERS_ADD_ALREADY_MEMBER;
    }
    setError(problem);
    if (problem !== null) return;
    onAdd(candidate, role, () => {
      setUserId("");
      setRole("reader");
    });
  };

  return (
    <form
      data-testid="gateway-members-add-form"
      className="flex flex-col gap-3"
      onSubmit={submit}
      noValidate
    >
      <h3 className="text-sm font-semibold text-contrast">
        {t(I18nKey.GATEWAY$MEMBERS_ADD_TITLE)}
      </h3>
      <div className="flex flex-wrap items-start gap-3">
        <div className="flex min-w-0 flex-1 flex-col gap-1">
          <label htmlFor={inputId} className="text-xs text-muted">
            {t(I18nKey.GATEWAY$MEMBERS_ADD_USER_LABEL)}
          </label>
          <input
            id={inputId}
            type="text"
            autoComplete="off"
            spellCheck={false}
            className={formControlFieldClassName}
            aria-describedby={helpId}
            aria-invalid={error !== null}
            disabled={disabled}
            value={userId}
            onChange={(event) => {
              setUserId(event.target.value);
              setError(null);
            }}
          />
          <p id={helpId} className="text-xs text-muted">
            {t(I18nKey.GATEWAY$MEMBERS_ADD_USER_HELP)}
          </p>
          {error !== null && (
            <p
              role="alert"
              className="text-xs text-danger-soft-foreground dark:text-status-error"
            >
              {t(error)}
            </p>
          )}
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={roleId} className="text-xs text-muted">
            {t(I18nKey.GATEWAY$MEMBERS_ADD_ROLE_LABEL)}
          </label>
          <select
            id={roleId}
            className={formControlFieldClassName}
            disabled={disabled}
            value={role}
            onChange={(event) =>
              setRole(event.target.value as GatewayAssignableRole)
            }
          >
            {roles.map((option) => (
              <option key={option} value={option}>
                {t(GATEWAY_MEMBER_ROLE_KEYS[option])}
              </option>
            ))}
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <span aria-hidden className="text-xs">
            &nbsp;
          </span>
          <BrandButton type="submit" variant="primary" isDisabled={disabled}>
            {t(I18nKey.GATEWAY$MEMBERS_ADD_SUBMIT)}
          </BrandButton>
        </div>
      </div>
    </form>
  );
}
