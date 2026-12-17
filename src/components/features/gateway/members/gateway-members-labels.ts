import type {
  GatewayMemberRole,
  GatewayMembersFailure,
} from "#/api/gateway/members/gateway-members-types";
import { I18nKey } from "#/i18n/declaration";

export const GATEWAY_MEMBER_ROLE_KEYS: Record<GatewayMemberRole, I18nKey> = {
  owner: I18nKey.GATEWAY$MEMBERS_ROLE_OWNER,
  admin: I18nKey.GATEWAY$MEMBERS_ROLE_ADMIN,
  member: I18nKey.GATEWAY$MEMBERS_ROLE_MEMBER,
  reader: I18nKey.GATEWAY$MEMBERS_ROLE_READER,
};

const FAILURE_KEYS: Record<GatewayMembersFailure, I18nKey> = {
  unauthenticated: I18nKey.GATEWAY$MEMBERS_ERROR_UNAUTHENTICATED,
  forbidden: I18nKey.GATEWAY$MEMBERS_ERROR_FORBIDDEN,
  security_check: I18nKey.GATEWAY$MEMBERS_ERROR_SECURITY,
  not_found: I18nKey.GATEWAY$MEMBERS_ERROR_NOT_FOUND,
  owner_must_transfer: I18nKey.GATEWAY$MEMBERS_ERROR_OWNER_MUST_TRANSFER,
  synced_membership: I18nKey.GATEWAY$MEMBERS_ERROR_SYNCED,
  conflict: I18nKey.GATEWAY$MEMBERS_ERROR_CONFLICT,
  invalid_request: I18nKey.GATEWAY$MEMBERS_ERROR_INVALID,
  account_changed: I18nKey.GATEWAY$MEMBERS_ERROR_ACCOUNT_CHANGED,
  unavailable: I18nKey.GATEWAY$MEMBERS_ERROR_UNAVAILABLE,
};

/** Localized explanation of a failed action. The server's own text is never shown. */
export function getGatewayMembersFailureKey(
  failure: GatewayMembersFailure,
): I18nKey {
  return FAILURE_KEYS[failure];
}
