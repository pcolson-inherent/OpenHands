import { useTranslation } from "react-i18next";
import {
  getMemberCapabilities,
  type GatewayMemberLock,
} from "#/api/gateway/members/gateway-members-permissions";
import type {
  GatewayAssignableRole,
  GatewayMember,
} from "#/api/gateway/members/gateway-members-types";
import { BrandButton } from "#/components/features/settings/brand-button";
import { formControlFieldClassName } from "#/utils/form-control-classes";
import { cn } from "#/utils/utils";
import { I18nKey } from "#/i18n/declaration";
import { GATEWAY_MEMBER_ROLE_KEYS } from "./gateway-members-labels";

const LOCK_KEYS: Record<GatewayMemberLock, I18nKey> = {
  viewer: I18nKey.GATEWAY$MEMBERS_NO_ACCESS,
  self: I18nKey.GATEWAY$MEMBERS_LOCKED_SELF,
  owner: I18nKey.GATEWAY$MEMBERS_LOCKED_OWNER,
  peer: I18nKey.GATEWAY$MEMBERS_LOCKED_PEER,
  synced: I18nKey.GATEWAY$MEMBERS_LOCKED_SYNCED,
};

interface GatewayMemberRowProps {
  member: GatewayMember;
  actor: GatewayMember | null;
  disabled: boolean;
  onChangeRole: (member: GatewayMember, role: GatewayAssignableRole) => void;
  onRemove: (member: GatewayMember) => void;
  onTransfer: (member: GatewayMember) => void;
}

export function GatewayMemberRow({
  member,
  actor,
  disabled,
  onChangeRole,
  onRemove,
  onTransfer,
}: GatewayMemberRowProps) {
  const { t } = useTranslation("openhands");
  const capabilities = getMemberCapabilities(actor, member);
  const roleLabel = (role: keyof typeof GATEWAY_MEMBER_ROLE_KEYS) =>
    t(GATEWAY_MEMBER_ROLE_KEYS[role]);
  const editableRole = member.manualRole;
  const canEditRole =
    capabilities.changeRoleTo.length > 0 &&
    editableRole !== null &&
    editableRole !== "owner";

  return (
    <tr
      data-testid={`gateway-member-row-${member.userId}`}
      className="border-t border-border align-top"
    >
      <td className="py-3 pr-3">
        <div className="flex flex-wrap items-center gap-2">
          <code className="break-all text-xs text-contrast">
            {member.userId}
          </code>
          {member.current && (
            <span className="rounded-full bg-primary px-2 py-0.5 text-xs text-on-accent">
              {t(I18nKey.GATEWAY$MEMBERS_YOU)}
            </span>
          )}
        </div>
      </td>
      <td className="py-3 pr-3 text-sm">
        {canEditRole ? (
          <select
            aria-label={t(I18nKey.GATEWAY$MEMBERS_ROLE_SELECT_LABEL, {
              user: member.userId,
            })}
            className={cn(formControlFieldClassName, "w-auto")}
            disabled={disabled}
            value={editableRole}
            onChange={(event) =>
              onChangeRole(member, event.target.value as GatewayAssignableRole)
            }
          >
            {[editableRole, ...capabilities.changeRoleTo].map((role) => (
              <option key={role} value={role}>
                {roleLabel(role)}
              </option>
            ))}
          </select>
        ) : (
          roleLabel(member.role)
        )}
      </td>
      <td className="py-3 pr-3 text-sm text-muted">
        <ul className="flex flex-col gap-1">
          {member.manualRole !== null && (
            <li>
              {t(I18nKey.GATEWAY$MEMBERS_SOURCE_MANUAL, {
                role: roleLabel(member.manualRole),
              })}
            </li>
          )}
          {member.syncedRole !== null && (
            <li>
              {t(I18nKey.GATEWAY$MEMBERS_SOURCE_SYNCED, {
                role: roleLabel(member.syncedRole),
              })}
            </li>
          )}
        </ul>
        {capabilities.keepsSyncedAccess && (
          <p className="mt-1 text-xs">
            {t(I18nKey.GATEWAY$MEMBERS_SYNCED_ALSO)}
          </p>
        )}
      </td>
      <td className="py-3 text-sm">
        {capabilities.lock !== null ? (
          <p className="text-xs text-muted">
            {t(LOCK_KEYS[capabilities.lock])}
          </p>
        ) : (
          <div className="flex flex-wrap gap-2">
            {capabilities.canRemove && (
              <BrandButton
                type="button"
                variant="ghost-danger"
                isDisabled={disabled}
                ariaLabel={t(I18nKey.GATEWAY$MEMBERS_REMOVE_LABEL, {
                  user: member.userId,
                })}
                onClick={() => onRemove(member)}
              >
                {t(I18nKey.GATEWAY$MEMBERS_REMOVE)}
              </BrandButton>
            )}
            {capabilities.canTransfer && (
              <BrandButton
                type="button"
                variant="secondary"
                isDisabled={disabled}
                ariaLabel={t(I18nKey.GATEWAY$MEMBERS_TRANSFER_LABEL, {
                  user: member.userId,
                })}
                onClick={() => onTransfer(member)}
              >
                {t(I18nKey.GATEWAY$MEMBERS_TRANSFER)}
              </BrandButton>
            )}
          </div>
        )}
      </td>
    </tr>
  );
}
