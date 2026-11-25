import logging
import typing
from dataclasses import dataclass, field
from functools import partial
from uuid import uuid4

from django.db import transaction

from apps.alerts.models import (
    Alert,
    AlertGroup,
    AlertGroupLogRecord,
    AlertReceiveChannel,
    ChannelFilter,
    UserHasNotification,
)
from apps.alerts.tasks.notify_user import notify_user_task
from apps.labels.utils import is_labels_feature_enabled
from apps.schedules.ical_utils import (
    get_cached_oncall_users_for_multiple_schedules,
    get_oncall_users_for_multiple_schedules,
)
from apps.schedules.models import OnCallSchedule
from apps.user_management.models import Organization, Team, User
from common.utils import escape_html

logger = logging.getLogger(__name__)

UserNotifications = list[tuple[User, bool]]
DirectPagingLabels = dict[str, str]


class DirectPagingAlertGroupResolvedError(Exception):
    """Raised when trying to use direct paging for a resolved alert group."""

    DETAIL = "Cannot add responders for a resolved alert group"  # Returned in BadRequest responses and Slack warnings


class DirectPagingUserTeamValidationError(Exception):
    """Raised when trying to use direct paging and no team or user is specified."""

    DETAIL = "No team or user(s) specified"  # Returned in BadRequest responses and Slack warnings


class _OnCall(typing.TypedDict):
    title: str
    message: str
    uid: str
    author_username: str
    permalink: str


class DirectPagingAlertPayload(typing.TypedDict):
    oncall: _OnCall


def _trigger_alert(
    organization: Organization,
    team: Team | None,
    important_team_escalation: bool,
    message: str,
    title: str,
    permalink: str | None,
    grafana_incident_id: str | None,
    from_user: User,
) -> AlertGroup:
    """Trigger manual integration alert from params."""
    alert_receive_channel = AlertReceiveChannel.get_or_create_manual_integration(
        organization=organization,
        team=team,
        integration=AlertReceiveChannel.INTEGRATION_DIRECT_PAGING,
        deleted_at=None,
        defaults={
            "author": from_user,
            "verbal_name": f"Direct paging ({team.name if team else 'No'} team)",
        },
    )

    channel_filter = None
    if alert_receive_channel.default_channel_filter is None:
        channel_filter = ChannelFilter.objects.create(
            alert_receive_channel=alert_receive_channel,
            notify_in_slack=True,
            is_default=True,
        )

    payload: DirectPagingAlertPayload = {
        # Custom oncall property in payload to simplify rendering
        "oncall": {
            "title": title,
            "message": message,
            "uid": str(uuid4()),  # avoid grouping
            "author_username": from_user.username,
            "permalink": permalink,
            # NOTE: this field is mostly being added for purposes of escalating to a team
            # this field is provided via the web UI/API/slack as a checkbox, indicating that the user doing the paging
            # would like to send an "important" page to the team.
            #
            # Teams can configure routing in their Direct Paging Integration to route based on this field to different
            # escalation chains
            "important": important_team_escalation,
        },
    }

    alert = Alert.create(
        title=title,
        message=message,
        alert_receive_channel=alert_receive_channel,
        raw_request_data=payload,
        integration_unique_data={"created_by": from_user.username},
        image_url=None,
        link_to_upstream_details=None,
        channel_filter=channel_filter,
    )
    alert_group = alert.group

    if grafana_incident_id is not None:
        alert_group.grafana_incident_id = grafana_incident_id
        alert_group.save(update_fields=["grafana_incident_id"])

    return alert_group


def _construct_title(from_user: User, team: Team | None, users: UserNotifications) -> str:
    title = f"{from_user.username} is paging"

    names = [team.name] if team is not None else []
    names.extend([user.username for user, _ in users])

    if (num_names := len(names)) == 1:
        title += f" {names[0]}"
    elif num_names > 1:
        title += f" {', '.join(names[:-1])} and {names[-1]}"

    title += " to join escalation"

    return title


def direct_paging(
    organization: Organization,
    from_user: User,
    message: str,
    title: str | None = None,
    source_url: str | None = None,
    grafana_incident_id: str | None = None,
    team: Team | None = None,
    important_team_escalation: bool = False,
    users: UserNotifications | None = None,
    alert_group: AlertGroup | None = None,
    notification_enqueue: typing.Callable | None = None,
    labels: DirectPagingLabels | None = None,
) -> AlertGroup | None:
    """Trigger escalation targeting given team/users.

    If an alert group is given, update escalation to include the specified users.
    Otherwise, create a new alert using given message.
    """
    if users is None:
        users = []

    if from_user.organization_id != organization.pk or (team is not None and team.organization_id != organization.pk):
        raise ValueError("Paging identity and team must belong to the organization")
    if any(user is None or user.organization_id != organization.pk for user, _ in users):
        raise ValueError("Paging responders must belong to the organization")
    if not users and team is None:
        raise DirectPagingUserTeamValidationError

    # Cannot add responders to a resolved alert group
    if alert_group and alert_group.resolved:
        raise DirectPagingAlertGroupResolvedError

    # https://github.com/grafana/oncall-private/issues/2760
    title = escape_html(title)
    message = escape_html(message)

    if title is None:
        title = _construct_title(from_user, team, users)

    # create alert group if needed
    with transaction.atomic():
        if alert_group is None:
            alert_group = _trigger_alert(
                organization,
                team,
                important_team_escalation,
                message,
                title,
                source_url,
                grafana_incident_id,
                from_user,
            )
            if labels:
                _save_direct_paging_labels(alert_group, organization, labels)

        notifications = [(user, important, False) for user, important in users]
        if team is not None and not alert_group.escalation_chain_exists:
            # Cloud's unconfigured-team fallback belongs to the native engine:
            # use its default fallback policy, never a second email sender.
            explicit_users = {user.pk for user, _ in users}
            notifications.extend((member, False, True)
                                 for member in team.users.filter(organization=organization)
                                 if member.pk not in explicit_users)

        for u, important, force_fallback in notifications:
            alert_group.log_records.create(
                type=AlertGroupLogRecord.TYPE_DIRECT_PAGING,
                author=from_user,
                reason=f"{from_user.username} paged user {u.username}",
                step_specific_info={
                    "user": u.public_primary_key,
                    "important": important,
                },
            )
            if notification_enqueue is not None:
                # Shared incident paging records the original task intent inside
                # its outer transaction. Default API/Slack behaviour is unchanged.
                if force_fallback:
                    notification_enqueue(u, alert_group, important, force_default_fallback=True)
                else:
                    notification_enqueue(u, alert_group, important)
            else:
                kwargs = {"important": important, "notify_even_acknowledged": True, "notify_anyway": True}
                if force_fallback:
                    kwargs["force_default_fallback"] = True
                transaction.on_commit(
                    partial(
                        notify_user_task.apply_async,
                        (u.pk, alert_group.pk),
                        kwargs,
                    )
                )

    return alert_group


def _save_direct_paging_labels(alert_group: AlertGroup, organization: Organization, labels: DirectPagingLabels) -> None:
    """Attach the caller's labels (for example the paged service) to a new alert group, by name."""
    from apps.labels.alert_group_labels import MAX_LABELS_PER_ALERT_GROUP
    from apps.labels.models import AlertGroupAssociatedLabel

    if not is_labels_feature_enabled(organization):
        return
    existing = set(alert_group.labels.values_list("key_name", flat=True))
    room = max(MAX_LABELS_PER_ALERT_GROUP - len(existing), 0)
    new_labels = sorted((key, value) for key, value in labels.items() if key not in existing)[:room]
    AlertGroupAssociatedLabel.objects.bulk_create(
        [
            AlertGroupAssociatedLabel(
                alert_group=alert_group, organization=organization, key_name=key, value_name=value
            )
            for key, value in new_labels
        ],
        ignore_conflicts=True,
    )


class ScheduleResolutionError(Exception):
    """The on-call users of the selected schedules could not be resolved; nothing was paged."""


class NoScheduleCoverageError(Exception):
    """Nobody is on call in any selected schedule; nothing was paged."""

    def __init__(self, uncovered: list[OnCallSchedule], unresolved: list[str]):
        super().__init__("Nobody is on call for the selected schedules")
        self.uncovered = uncovered
        self.unresolved = unresolved


@dataclass
class SchedulePagingResult:
    alert_group: AlertGroup
    uncovered: list[OnCallSchedule]
    unresolved: list[str]
    targeted: int
    queued: int
    failed: int
    warnings: list[str] = field(default_factory=list)


def resolve_schedules(organization: Organization, schedule_ids: list[str]) -> tuple[list[OnCallSchedule], list[str]]:
    """Organization schedules for the given public ids, in request order, and the ids that did not resolve."""
    found = {
        schedule.public_primary_key: schedule
        for schedule in OnCallSchedule.objects.filter(organization=organization, public_primary_key__in=schedule_ids)
    }
    ordered_ids = list(dict.fromkeys(schedule_ids))
    return [found[pk] for pk in ordered_ids if pk in found], [pk for pk in ordered_ids if pk not in found]


def page_schedules(
    organization: Organization,
    from_user: User,
    schedule_ids: list[str],
    important: bool,
    message: str | None,
    title: str | None = None,
    source_url: str | None = None,
    labels: DirectPagingLabels | None = None,
) -> SchedulePagingResult:
    """Page everyone currently on call in the selected schedules, each person once.

    Nothing is created when the schedules cannot be resolved or nobody is on call. Notifications are
    queued after the alert group commits and counted, so a broker failure is reported, not hidden.
    """
    schedules, unresolved = resolve_schedules(organization, schedule_ids)
    try:
        oncall = get_oncall_users_for_multiple_schedules(schedules)
    except Exception:
        logger.exception("page_schedules: could not resolve on-call users for %s", schedule_ids)
        raise ScheduleResolutionError
    uncovered = [schedule for schedule in schedules if not oncall.get(schedule)]
    responders: dict[int, User] = {}
    for schedule in schedules:
        for user in oncall.get(schedule, []):
            responders.setdefault(user.pk, user)
    if not responders:
        raise NoScheduleCoverageError(uncovered, unresolved)

    intents: list[tuple[User, AlertGroup, bool]] = []
    alert_group = direct_paging(
        organization=organization,
        from_user=from_user,
        message=message,
        title=title,
        source_url=source_url,
        users=[(user, important) for user in responders.values()],
        labels=labels,
        notification_enqueue=lambda user, group, is_important: intents.append((user, group, is_important)),
    )
    queued = failed = 0
    for user, group, is_important in intents:
        try:
            notify_user_task.apply_async(
                (user.pk, group.pk),
                {"important": is_important, "notify_even_acknowledged": True, "notify_anyway": True},
            )
            queued += 1
        except Exception:
            logger.exception("page_schedules: could not queue the notification for user %s", user.pk)
            failed += 1
    warnings = ["Some notifications could not be queued."] if failed and queued else []
    return SchedulePagingResult(alert_group, uncovered, unresolved, len(intents), queued, failed, warnings)


def unpage_user(alert_group: AlertGroup, user: User, from_user: User) -> None:
    """
    Remove user from alert group escalation.

    An IndexError is raised (and caught) if the user had not been notified for some reason.
    Regardless of whether or not the user was notified, we will always create an AlertGroupLogRecord of type
    TYPE_UNPAGE_USER.
    """
    try:
        with transaction.atomic():
            user_has_notification = UserHasNotification.objects.filter(
                user=user, alert_group=alert_group
            ).select_for_update()[0]
            user_has_notification.update_active_task_id(task_id=None)
    except IndexError:
        return
    finally:
        alert_group.log_records.create(
            type=AlertGroupLogRecord.TYPE_UNPAGE_USER,
            author=from_user,
            reason=f"{from_user.username} unpaged user {user.username}",
            step_specific_info={"user": user.public_primary_key},
        )


def user_is_oncall(user: User) -> bool:
    schedules_with_oncall_users = get_cached_oncall_users_for_multiple_schedules(
        OnCallSchedule.objects.related_to_user(user)
    )
    return user.pk in {user.pk for _, users in schedules_with_oncall_users.items() for user in users}
