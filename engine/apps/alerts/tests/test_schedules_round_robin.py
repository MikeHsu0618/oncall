"""
"Notify on-call users from multiple schedules one by one (round-robin)" (IRM 0.137.0).

Each alert group notifies everyone on call in the next schedule. Schedules are used in
alphabetical order, and a schedule with nobody on call is skipped.
"""

from unittest.mock import patch

import pytest
from django.utils import timezone

from apps.alerts.escalation_snapshot.serializers.escalation_policy_snapshot import EscalationPolicySnapshotSerializer
from apps.alerts.escalation_snapshot.snapshot_classes import EscalationPolicySnapshot
from apps.alerts.models import AlertGroupLogRecord, EscalationPolicy
from apps.schedules.models import CustomOnCallShift, OnCallScheduleWeb

ROUND_ROBIN_STEPS = [EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE, EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE_IMPORTANT]


@pytest.fixture
def make_schedule_with_oncall(make_schedule, make_on_call_shift):
    def _make(organization, name, users):
        schedule = make_schedule(organization, schedule_class=OnCallScheduleWeb, name=name)
        if users:
            start = timezone.now().replace(hour=0, minute=0, second=0, microsecond=0) - timezone.timedelta(days=7)
            shift = make_on_call_shift(
                organization=organization,
                shift_type=CustomOnCallShift.TYPE_ROLLING_USERS_EVENT,
                start=start,
                rotation_start=start,
                duration=timezone.timedelta(hours=23, minutes=59, seconds=59),
                priority_level=1,
                frequency=CustomOnCallShift.FREQUENCY_DAILY,
                schedule=schedule,
            )
            shift.add_rolling_users([users])
        schedule.refresh_ical_file()
        schedule.refresh_ical_final_schedule()
        return schedule

    return _make


@pytest.fixture
def round_robin_setup(
    make_organization_and_user, make_user_for_organization, make_alert_receive_channel, make_channel_filter,
    make_escalation_chain, make_alert_group, make_escalation_policy, make_schedule_with_oncall,
):
    def _setup(step=EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE):
        organization, _ = make_organization_and_user()
        ada, bob, cy = (make_user_for_organization(organization, username=name) for name in ("ada", "bob", "cy"))
        # Created out of order: the step uses them alphabetically.
        charlie = make_schedule_with_oncall(organization, "Charlie", [bob, cy])
        bravo = make_schedule_with_oncall(organization, "Bravo", [])
        alpha = make_schedule_with_oncall(organization, "Alpha", [ada])
        chain = make_escalation_chain(organization=organization)
        channel_filter = make_channel_filter(make_alert_receive_channel(organization), escalation_chain=chain)
        policy = make_escalation_policy(escalation_chain=chain, escalation_policy_step=step)
        policy.notify_schedules.set([charlie, bravo, alpha])

        def new_alert_group():
            return make_alert_group(channel_filter.alert_receive_channel, channel_filter=channel_filter)

        return policy, new_alert_group, (alpha, bravo, charlie), (ada, bob, cy)

    return _setup


def snapshot_of(policy):
    data = EscalationPolicySnapshotSerializer(policy).data
    return EscalationPolicySnapshot(**EscalationPolicySnapshotSerializer().to_internal_value(data))


def notified(mocked_execute_tasks):
    tasks = mocked_execute_tasks.call_args.args[0]
    return [(task.args[0], task.kwargs["important"]) for task in tasks]


@patch("apps.alerts.escalation_snapshot.snapshot_classes.EscalationPolicySnapshot._execute_tasks", return_value=None)
@pytest.mark.parametrize("step", ROUND_ROBIN_STEPS)
@pytest.mark.django_db
def test_each_alert_group_notifies_the_next_covered_schedule(mocked_execute_tasks, round_robin_setup, step):
    policy, new_alert_group, (alpha, _bravo, charlie), (ada, bob, cy) = round_robin_setup(step)
    important = step == EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE_IMPORTANT

    first = new_alert_group()
    result = snapshot_of(policy).execute(first, "test")
    assert result.stop_escalation is False
    assert notified(mocked_execute_tasks) == [(ada.pk, important)]
    policy.refresh_from_db()
    assert policy.last_notified_schedule == alpha

    # Bravo has nobody on call, so it is skipped.
    second = new_alert_group()
    snapshot_of(policy).execute(second, "test")
    assert sorted(notified(mocked_execute_tasks)) == sorted([(bob.pk, important), (cy.pk, important)])
    policy.refresh_from_db()
    assert policy.last_notified_schedule == charlie
    log = second.log_records.get(type=AlertGroupLogRecord.TYPE_ESCALATION_TRIGGERED, author__isnull=True)
    assert log.get_step_specific_info() == {"schedule_name": "Charlie"}
    assert "Charlie" in log.rendered_log_line_action()

    # Wraps around to the first schedule.
    snapshot_of(policy).execute(new_alert_group(), "test")
    assert notified(mocked_execute_tasks) == [(ada.pk, important)]


@patch("apps.alerts.escalation_snapshot.snapshot_classes.EscalationPolicySnapshot._execute_tasks", return_value=None)
@pytest.mark.django_db
def test_nobody_on_call_in_any_schedule_skips_the_step(
    mocked_execute_tasks, round_robin_setup, make_schedule_with_oncall
):
    policy, new_alert_group, _schedules, _users = round_robin_setup()
    empty = make_schedule_with_oncall(policy.escalation_chain.organization, "Empty", [])
    policy.notify_schedules.set([empty])
    alert_group = new_alert_group()

    snapshot_of(policy).execute(alert_group, "test")

    assert not mocked_execute_tasks.call_args or mocked_execute_tasks.call_args.args[0] == []
    log = alert_group.log_records.get(type=AlertGroupLogRecord.TYPE_ESCALATION_FAILED)
    assert log.escalation_error_code == AlertGroupLogRecord.ERROR_ESCALATION_NOTIFY_SCHEDULES_QUEUE_NO_RECIPIENTS
    assert "nobody is on call" in log.rendered_log_line_action()
    policy.refresh_from_db()
    assert policy.last_notified_schedule is None


@patch("apps.alerts.escalation_snapshot.snapshot_classes.EscalationPolicySnapshot._execute_tasks", return_value=None)
@pytest.mark.django_db
def test_a_step_without_schedules_is_skipped(mocked_execute_tasks, round_robin_setup):
    policy, new_alert_group, _schedules, _users = round_robin_setup()
    policy.notify_schedules.clear()
    alert_group = new_alert_group()

    snapshot_of(policy).execute(alert_group, "test")

    log = alert_group.log_records.get(type=AlertGroupLogRecord.TYPE_ESCALATION_FAILED)
    assert log.escalation_error_code == AlertGroupLogRecord.ERROR_ESCALATION_SCHEDULE_DOES_NOT_SELECTED


@pytest.mark.django_db
def test_snapshot_preserves_schedules_and_cursor(round_robin_setup):
    policy, _new_alert_group, (alpha, bravo, charlie), _users = round_robin_setup()
    policy.last_notified_schedule = bravo
    policy.save(update_fields=["last_notified_schedule"])

    snapshot = snapshot_of(policy)

    assert snapshot.sorted_schedules_queue == [alpha, bravo, charlie]
    assert snapshot.last_notified_schedule == bravo
    schedule, users = snapshot.next_covered_schedule()
    assert schedule == charlie and len(users) == 2


@pytest.mark.django_db
def test_insight_log_names_the_schedules(round_robin_setup):
    policy, _new_alert_group, _schedules, _users = round_robin_setup()

    assert policy.insight_logs_serialized["on-call_schedules"] == ["Alpha", "Bravo", "Charlie"]


@pytest.mark.django_db
def test_escalation_plan_names_the_schedule_that_will_be_notified(round_robin_setup):
    from apps.alerts.incident_log_builder import IncidentLogBuilder

    policy, new_alert_group, _schedules, _users = round_robin_setup()
    alert_group = new_alert_group()
    alert_group.raw_escalation_snapshot = alert_group.build_raw_escalation_snapshot()
    alert_group.save()

    plan = IncidentLogBuilder(alert_group=alert_group)._render_escalation_step_plan_from_escalation_policy_snapshot(
        alert_group.escalation_snapshot.escalation_policies_snapshots[0],
        alert_group.escalation_snapshot,
        future_step=True,
        esc_timedelta=timezone.timedelta(),
    )

    lines = [line for entries in plan.values() for entry in entries for line in entry.get("plan_lines", [])]
    assert any("Schedules one by one" in line and "'Alpha'" in line for line in lines), plan


@pytest.mark.django_db
def test_escalate_next_preview_lists_the_next_schedules_responders(round_robin_setup):
    from apps.api.escalation_next import _preview_users

    policy, new_alert_group, (alpha, _bravo, _charlie), (_ada, bob, cy) = round_robin_setup()
    policy.last_notified_schedule = alpha
    policy.save(update_fields=["last_notified_schedule"])

    assert {user.pk for user in _preview_users(new_alert_group(), [snapshot_of(policy)])} == {bob.pk, cy.pk}
