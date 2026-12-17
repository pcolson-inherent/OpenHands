import React from "react";
import { useTranslation } from "react-i18next";
import {
  getGatewayMembersFailure,
  isCanonicalGatewayUuid,
} from "#/api/gateway/members/gateway-members-client";
import {
  countOwners,
  findCurrentMember,
  getAssignableRoles,
  getMemberCapabilities,
} from "#/api/gateway/members/gateway-members-permissions";
import type {
  GatewayAssignableRole,
  GatewayMember,
  GatewayMembersAccessChange,
  GatewayMembersActor,
  GatewayMembersCommand,
  GatewayMembersFailure,
} from "#/api/gateway/members/gateway-members-types";
import { BrandButton } from "#/components/features/settings/brand-button";
import { ConfirmationModal } from "#/components/shared/modals/confirmation-modal";
import { ErrorAlert } from "#/components/shared/error-alert";
import { I18nKey } from "#/i18n/declaration";
import { cn } from "#/utils/utils";
import { GatewayMemberAddForm } from "./gateway-member-add-form";
import { GatewayMemberRow } from "./gateway-member-row";
import {
  GATEWAY_MEMBER_ROLE_KEYS,
  getGatewayMembersFailureKey,
} from "./gateway-members-labels";
import {
  useGatewayMembersCommand,
  useGatewayMembersList,
} from "./use-gateway-members";

export interface GatewayMembersProps {
  /** Canonical lowercase UUID of the group, as the gateway lists it. */
  tenantId: string;
  /**
   * The account the host screen is showing. When given, a session of any other
   * account is refused before anything is read or sent, and the host is told.
   */
  expectedActor?: GatewayMembersActor;
  /** The session ended: the host decides how to sign in again. */
  onUnauthenticated?: () => void;
  /**
   * The gateway's answer may mean the account's rights or the group changed:
   * the host should revalidate its own view of the access.
   */
  onAccessChanged?: (change: GatewayMembersAccessChange) => void;
  className?: string;
}

type Notice =
  { tone: "success"; message: I18nKey } | { tone: "error"; message: I18nKey };

interface PendingConfirmation {
  actor: GatewayMembersActor;
  command: GatewayMembersCommand;
  text: string;
  confirmText: string;
  success: I18nKey;
}

/** Refusals of a change that may mean rights or the group changed under the screen. */
const CHANGE_ACCESS_BY_FAILURE: Partial<
  Record<GatewayMembersFailure, GatewayMembersAccessChange>
> = {
  forbidden: "denied",
  not_found: "denied",
  security_check: "denied",
  account_changed: "denied",
  conflict: "conflict",
};

/** Refusals of a read that mean what the host shows may be out of date. */
const STALE_READ_FAILURES: readonly GatewayMembersFailure[] = [
  "forbidden",
  "not_found",
  "account_changed",
];

const COLUMN_KEYS = [
  I18nKey.GATEWAY$MEMBERS_COLUMN_ACCOUNT,
  I18nKey.GATEWAY$MEMBERS_COLUMN_ROLE,
  I18nKey.GATEWAY$MEMBERS_COLUMN_SOURCE,
  I18nKey.GATEWAY$MEMBERS_COLUMN_ACTIONS,
];

function GatewayMembersPanel({
  tenantId,
  expectedActor,
  onUnauthenticated,
  onAccessChanged,
  className,
}: GatewayMembersProps) {
  const { t } = useTranslation("openhands");
  const titleId = React.useId();
  const tenantIsValid = isCanonicalGatewayUuid(tenantId);
  const list = useGatewayMembersList(tenantId, expectedActor);
  const command = useGatewayMembersCommand(tenantId);
  const [notice, setNotice] = React.useState<Notice | null>(null);
  const [pending, setPending] = React.useState<PendingConfirmation | null>(
    null,
  );

  const loadFailure = list.isError
    ? getGatewayMembersFailure(list.error)
    : null;
  const sessionEnded = loadFailure === "unauthenticated";
  // The host learns once that the session ended, however it was noticed, and
  // an inline callback does not re-trigger it.
  const onUnauthenticatedRef = React.useRef(onUnauthenticated);
  onUnauthenticatedRef.current = onUnauthenticated;
  const notifiedRef = React.useRef(false);
  const notifySessionEnded = React.useCallback(() => {
    if (notifiedRef.current) return;
    notifiedRef.current = true;
    onUnauthenticatedRef.current?.();
  }, []);
  React.useEffect(() => {
    if (sessionEnded) notifySessionEnded();
  }, [sessionEnded, notifySessionEnded]);

  // A refused read tells the host once that its view may be stale. Telling it
  // again for every later refusal could make it reload this screen in a loop.
  const onAccessChangedRef = React.useRef(onAccessChanged);
  onAccessChangedRef.current = onAccessChanged;
  const staleReportedRef = React.useRef(false);
  const readIsStale =
    loadFailure !== null && STALE_READ_FAILURES.includes(loadFailure);
  React.useEffect(() => {
    if (!readIsStale || staleReportedRef.current) return;
    staleReportedRef.current = true;
    onAccessChangedRef.current?.("stale");
  }, [readIsStale]);

  // Rows are only shown for a completed, successful read: never for a failed
  // one, whatever an earlier read returned.
  const data = list.isError ? undefined : list.data;
  const busy = list.isFetching || command.isPending;

  const run = (
    actor: GatewayMembersActor,
    next: GatewayMembersCommand,
    success: I18nKey,
    callbacks: { onSettled?: () => void; onSuccess?: () => void },
  ) => {
    setNotice(null);
    command.mutate(
      { actor, command: next },
      {
        onSuccess: () => {
          callbacks.onSuccess?.();
          setNotice({ tone: "success", message: success });
          // Giving the ownership away changes the account's own role.
          if (next.type === "transfer") onAccessChanged?.("transferred");
        },
        onError: (error) => {
          const failure = getGatewayMembersFailure(error);
          setNotice({
            tone: "error",
            message: getGatewayMembersFailureKey(failure),
          });
          if (failure === "unauthenticated") notifySessionEnded();
          const change = CHANGE_ACCESS_BY_FAILURE[failure];
          if (change) onAccessChanged?.(change);
        },
        onSettled: callbacks.onSettled,
      },
    );
  };

  const confirm = (request: PendingConfirmation) => {
    setNotice(null);
    setPending(request);
  };

  const renderBody = () => {
    if (!tenantIsValid) {
      return (
        <p className="text-sm text-muted">
          {t(I18nKey.GATEWAY$MEMBERS_INVALID_TENANT)}
        </p>
      );
    }
    if (loadFailure === "forbidden") {
      return (
        <p className="text-sm text-muted">
          {t(I18nKey.GATEWAY$MEMBERS_NO_ACCESS)}
        </p>
      );
    }
    if (loadFailure !== null) {
      return (
        <ErrorAlert>{t(getGatewayMembersFailureKey(loadFailure))}</ErrorAlert>
      );
    }
    if (!data) {
      return (
        <p role="status" className="text-sm text-muted">
          {t(I18nKey.GATEWAY$MEMBERS_LOADING)}
        </p>
      );
    }

    const actor = findCurrentMember(data.members);
    const roles = getAssignableRoles(actor?.role ?? null);
    const askRoleChange = (
      member: GatewayMember,
      role: GatewayAssignableRole,
    ) =>
      confirm({
        actor: data.actor,
        command: { type: "change-role", userId: member.userId, role },
        text: t(I18nKey.GATEWAY$MEMBERS_CONFIRM_ROLE_CHANGE, {
          user: member.userId,
          from: t(GATEWAY_MEMBER_ROLE_KEYS[member.manualRole ?? member.role]),
          to: t(GATEWAY_MEMBER_ROLE_KEYS[role]),
        }),
        confirmText: t(I18nKey.GATEWAY$MEMBERS_CONFIRM_ROLE_CHANGE_ACTION),
        success: I18nKey.GATEWAY$MEMBERS_DONE_ROLE_CHANGED,
      });
    const askRemove = (member: GatewayMember) =>
      confirm({
        actor: data.actor,
        command: { type: "remove", userId: member.userId },
        text: t(
          getMemberCapabilities(actor, member).keepsSyncedAccess
            ? I18nKey.GATEWAY$MEMBERS_CONFIRM_REMOVE_KEEPS_SYNC
            : I18nKey.GATEWAY$MEMBERS_CONFIRM_REMOVE,
          { user: member.userId },
        ),
        confirmText: t(I18nKey.GATEWAY$MEMBERS_REMOVE),
        success: I18nKey.GATEWAY$MEMBERS_DONE_REMOVED,
      });
    const askTransfer = (member: GatewayMember) =>
      confirm({
        actor: data.actor,
        command: { type: "transfer", userId: member.userId },
        text: t(I18nKey.GATEWAY$MEMBERS_CONFIRM_TRANSFER, {
          user: member.userId,
        }),
        confirmText: t(I18nKey.GATEWAY$MEMBERS_TRANSFER),
        success: I18nKey.GATEWAY$MEMBERS_DONE_TRANSFERRED,
      });

    return (
      <>
        {roles.length > 0 && (
          <GatewayMemberAddForm
            key={roles.join(",")}
            members={data.members}
            roles={roles}
            disabled={busy}
            onAdd={(userId, role, reset) =>
              run(
                data.actor,
                { type: "add", userId, role },
                I18nKey.GATEWAY$MEMBERS_DONE_ADDED,
                { onSuccess: reset },
              )
            }
          />
        )}
        {data.members.length === 0 ? (
          <p className="text-sm text-muted">
            {t(I18nKey.GATEWAY$MEMBERS_EMPTY)}
          </p>
        ) : (
          <div className="overflow-x-auto">
            <table
              aria-label={t(I18nKey.GATEWAY$MEMBERS_LIST_LABEL)}
              aria-busy={busy}
              className="w-full min-w-2xl text-left"
            >
              <thead>
                <tr className="text-xs text-muted">
                  {COLUMN_KEYS.map((columnKey) => (
                    <th
                      key={columnKey}
                      scope="col"
                      className="pb-2 pr-3 font-normal"
                    >
                      {t(columnKey)}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {data.members.map((member) => (
                  <GatewayMemberRow
                    key={member.userId}
                    member={member}
                    actor={actor}
                    disabled={busy}
                    onChangeRole={askRoleChange}
                    onRemove={askRemove}
                    onTransfer={askTransfer}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {countOwners(data.members) === 1 && (
          <p className="text-xs text-muted">
            {t(I18nKey.GATEWAY$MEMBERS_SINGLE_OWNER)}
          </p>
        )}
      </>
    );
  };

  return (
    <section
      data-testid="gateway-members"
      aria-labelledby={titleId}
      className={cn("flex flex-col gap-4", className)}
    >
      <header className="flex flex-wrap items-start justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-1">
          <h2 id={titleId} className="text-base font-semibold text-contrast">
            {t(I18nKey.GATEWAY$MEMBERS_TITLE)}
          </h2>
          <p className="text-sm text-muted">
            {t(I18nKey.GATEWAY$MEMBERS_DESCRIPTION)}
          </p>
        </div>
        {tenantIsValid && (
          <BrandButton
            testId="gateway-members-refresh"
            type="button"
            variant="secondary"
            isDisabled={busy}
            onClick={() => {
              setNotice(null);
              void list.refetch();
            }}
          >
            {t(I18nKey.GATEWAY$MEMBERS_REFRESH)}
          </BrandButton>
        )}
      </header>
      {notice?.tone === "success" && (
        <p role="status" className="text-sm text-contrast">
          {t(notice.message)}
        </p>
      )}
      {notice?.tone === "error" && <ErrorAlert>{t(notice.message)}</ErrorAlert>}
      {renderBody()}
      {pending && (
        <ConfirmationModal
          text={pending.text}
          confirmText={pending.confirmText}
          isDestructive
          isConfirming={command.isPending}
          onCancel={() => setPending(null)}
          onConfirm={() =>
            run(pending.actor, pending.command, pending.success, {
              onSettled: () => setPending(null),
            })
          }
        />
      )}
    </section>
  );
}

/**
 * Member management of one group in managed (gateway) mode: who belongs to it,
 * with which role and where that role comes from, plus adding, re-roling,
 * removing members and transferring ownership.
 *
 * It is self contained: it only needs the group identifier, reads the gateway
 * on the page origin with the session cookie, and renders what the gateway
 * allows. The UI mirrors the permission matrix so it offers nothing that would
 * be refused, but never decides anything: every action is checked again by the
 * gateway, whose refusals are shown. The list is only available to owners and
 * administrators; anyone else sees a neutral "no access" state.
 */
export function GatewayMembers(props: GatewayMembersProps) {
  // A new group or account starts from nothing: no rows, form draft, notice or dialog.
  const { issuer, subject } = props.expectedActor ?? {};
  return (
    <GatewayMembersPanel
      key={`${props.tenantId}|${issuer ?? ""}|${subject ?? ""}`}
      {...props}
    />
  );
}
