"""
Service on-call paging (IRM 0.136.0): the service page previews who is on call in
its primary schedules through POST /schedules/coverage/ and escalates to them
through POST /direct_paging/ with `schedule_ids`.
"""

from unittest.mock import patch

import pytest
from django.urls import reverse
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from apps.alerts.models import AlertGroup
from apps.api import permissions
from apps.api.permissions import LegacyAccessControlRole
from apps.schedules.models import CustomOnCallShift, OnCallScheduleWeb

COVERAGE_URL = "api-internal:schedule-coverage"
PAGING_URL = "api-internal:direct_paging"


@pytest.fixture
def make_schedule_with_oncall(make_schedule, make_on_call_shift):
    """A web schedule whose `users` are on call now (an empty list leaves it uncovered)."""

    def _make(organization, name, users, **kwargs):
        schedule = make_schedule(organization, schedule_class=OnCallScheduleWeb, name=name, **kwargs)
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


def _post(url_name, user, token, make_user_auth_headers, data):
    return APIClient().post(reverse(url_name), data=data, format="json", **make_user_auth_headers(user, token))


def _rbac_user(make_organization, make_user_for_organization, make_token_for_organization, granted):
    organization = make_organization(is_rbac_permissions_enabled=True)
    user = make_user_for_organization(
        organization,
        role=LegacyAccessControlRole.NONE,
        permissions=permissions.GrafanaAPIPermissions.construct_permissions([p.value for p in granted]),
    )
    _, token = make_token_for_organization(organization)
    return organization, user, token


# --- POST /schedules/coverage/ -------------------------------------------------------------------------------------


@pytest.mark.django_db
def test_coverage_lists_on_call_responders_per_schedule(
    make_organization_and_user_with_plugin_token, make_user_for_organization, make_user_auth_headers,
    make_schedule_with_oncall,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    responder = make_user_for_organization(organization, username="ada", _timezone="Europe/London")
    covered = make_schedule_with_oncall(organization, "Primary", [responder])
    uncovered = make_schedule_with_oncall(organization, "Secondary", [])

    response = _post(
        COVERAGE_URL, user, token, make_user_auth_headers,
        {"schedule_ids": [uncovered.public_primary_key, covered.public_primary_key, "SUNKNOWN"]},
    )

    assert response.status_code == status.HTTP_200_OK
    by_id = {item["id"]: item for item in response.json()}
    assert set(by_id) == {covered.public_primary_key, uncovered.public_primary_key}, "unknown ids are not listed"
    assert by_id[covered.public_primary_key] == {
        "id": covered.public_primary_key,
        "name": "Primary",
        "users": [
            {
                "pk": responder.public_primary_key,
                "username": "ada",
                "avatar": responder.avatar_url,
                "avatar_full": responder.avatar_full_url(organization),
                "timezone": "Europe/London",
            }
        ],
        "has_coverage": True,
    }
    assert by_id[uncovered.public_primary_key] == {
        "id": uncovered.public_primary_key, "name": "Secondary", "users": [], "has_coverage": False,
    }


@pytest.mark.django_db
def test_coverage_hides_responders_of_schedules_outside_the_callers_teams(
    make_organization_and_user_with_plugin_token, make_user_for_organization, make_user_auth_headers, make_team,
    make_schedule_with_oncall,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    responder = make_user_for_organization(organization)
    private_team = make_team(organization, is_sharing_resources_to_all=False)
    hidden = make_schedule_with_oncall(organization, "Private", [responder], team=private_team)

    response = _post(COVERAGE_URL, user, token, make_user_auth_headers, {"schedule_ids": [hidden.public_primary_key]})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == [
        {"id": hidden.public_primary_key, "name": "Private", "users": None, "has_coverage": True}
    ]


@pytest.mark.django_db
def test_coverage_hides_responders_from_a_pager_without_schedule_read(
    make_organization, make_user_for_organization, make_token_for_organization, make_user_auth_headers,
    make_schedule_with_oncall,
):
    organization, user, token = _rbac_user(
        make_organization, make_user_for_organization, make_token_for_organization,
        [permissions.RBACPermission.Permissions.ALERT_GROUPS_DIRECT_PAGING],
    )
    schedule = make_schedule_with_oncall(organization, "Primary", [make_user_for_organization(organization)])

    response = _post(COVERAGE_URL, user, token, make_user_auth_headers, {"schedule_ids": [schedule.public_primary_key]})

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == [{"id": schedule.public_primary_key, "name": "Primary", "users": None, "has_coverage": True}]


@pytest.mark.django_db
def test_coverage_requires_schedule_read_or_direct_paging(
    make_organization, make_user_for_organization, make_token_for_organization, make_user_auth_headers,
):
    _, user, token = _rbac_user(
        make_organization, make_user_for_organization, make_token_for_organization,
        [permissions.RBACPermission.Permissions.ALERT_GROUPS_READ],
    )

    response = _post(COVERAGE_URL, user, token, make_user_auth_headers, {"schedule_ids": ["SABC"]})

    assert response.status_code == status.HTTP_403_FORBIDDEN


@pytest.mark.parametrize("payload", [{}, {"schedule_ids": []}, {"schedule_ids": "SABC"}])
@pytest.mark.django_db
def test_coverage_requires_a_schedule_id_list(
    make_organization_and_user_with_plugin_token, make_user_auth_headers, payload
):
    _, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)

    response = _post(COVERAGE_URL, user, token, make_user_auth_headers, payload)

    assert response.status_code == status.HTTP_400_BAD_REQUEST


# --- POST /direct_paging/ with schedule_ids ------------------------------------------------------------------------


@pytest.mark.parametrize("important", [True, False])
@pytest.mark.django_db
def test_paging_schedules_notifies_everyone_on_call(
    make_organization_and_user_with_plugin_token, make_user_for_organization, make_user_auth_headers,
    make_schedule_with_oncall, django_capture_on_commit_callbacks, important,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    first, second = make_user_for_organization(organization), make_user_for_organization(organization)
    primary = make_schedule_with_oncall(organization, "Primary", [first])
    secondary = make_schedule_with_oncall(organization, "Secondary", [first, second])
    empty = make_schedule_with_oncall(organization, "Empty", [])

    with patch("apps.alerts.paging.notify_user_task") as notify_task:
        with django_capture_on_commit_callbacks(execute=True):
            response = _post(
                PAGING_URL, user, token, make_user_auth_headers,
                {
                    "schedule_ids": [primary.public_primary_key, secondary.public_primary_key,
                                     empty.public_primary_key, "SMISSING"],
                    "important": important,
                    "message": "Checkout is down",
                    "title": "Escalation for Checkout",
                    "source_url": "https://grafana.example/service/checkout",
                },
            )

    assert response.status_code == status.HTTP_200_OK, response.json()
    alert_group = AlertGroup.objects.get()
    assert response.json() == {
        "alert_group_id": alert_group.public_primary_key,
        "uncovered_schedules": [{"id": empty.public_primary_key, "name": "Empty"}],
        "unresolved_schedules": [{"id": "SMISSING", "name": "SMISSING"}],
        "notification_counts": {"targeted": 2, "queued": 2, "failed": 0},
        "notification_warnings": [],
    }
    assert alert_group.web_title_cache == "Escalation for Checkout"
    paged = sorted(call.args[0] for call in notify_task.apply_async.call_args_list)
    assert paged == sorted([(first.pk, alert_group.pk), (second.pk, alert_group.pk)]), "each responder once"
    assert all(call.args[1]["important"] is important for call in notify_task.apply_async.call_args_list)


@pytest.mark.django_db
def test_paging_schedules_without_anyone_on_call_creates_nothing(
    make_organization_and_user_with_plugin_token, make_user_auth_headers, make_schedule_with_oncall,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    empty = make_schedule_with_oncall(organization, "Empty", [])

    response = _post(
        PAGING_URL, user, token, make_user_auth_headers, {"schedule_ids": [empty.public_primary_key], "message": "x"}
    )

    assert response.status_code == status.HTTP_409_CONFLICT
    assert response.json()["code"] == "no_schedule_coverage"
    assert response.json()["uncovered_schedules"] == [{"id": empty.public_primary_key, "name": "Empty"}]
    assert not AlertGroup.objects.exists()


@pytest.mark.django_db
def test_paging_schedules_reports_a_resolution_failure_and_creates_nothing(
    make_organization_and_user_with_plugin_token, make_user_auth_headers, make_schedule_with_oncall,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    schedule = make_schedule_with_oncall(organization, "Primary", [])

    with patch("apps.alerts.paging.get_oncall_users_for_multiple_schedules", side_effect=RuntimeError("ical")):
        response = _post(
            PAGING_URL, user, token, make_user_auth_headers, {"schedule_ids": [schedule.public_primary_key]}
        )

    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    assert response.json()["code"] == "schedule_resolution_failed"
    assert not AlertGroup.objects.exists()


@pytest.mark.django_db
def test_paging_schedules_reports_notifications_that_could_not_be_queued(
    make_organization_and_user_with_plugin_token, make_user_for_organization, make_user_auth_headers,
    make_schedule_with_oncall, django_capture_on_commit_callbacks,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    schedule = make_schedule_with_oncall(organization, "Primary", [make_user_for_organization(organization)])

    with patch("apps.alerts.paging.notify_user_task") as notify_task:
        notify_task.apply_async.side_effect = ConnectionError("broker down")
        with django_capture_on_commit_callbacks(execute=True):
            response = _post(
                PAGING_URL, user, token, make_user_auth_headers, {"schedule_ids": [schedule.public_primary_key]}
            )

    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    body = response.json()
    assert body["code"] == "schedule_queue_failed"
    assert body["alert_group_id"] == AlertGroup.objects.get().public_primary_key
    assert body["notification_counts"] == {"targeted": 1, "queued": 0, "failed": 1}


@pytest.mark.parametrize(
    "extra",
    [
        {"users": [{"id": "UABC", "important": False}]},
        {"team": None},
        {"alert_group_id": "IABC"},
    ],
)
@pytest.mark.django_db
def test_paging_schedules_excludes_other_targets(
    make_organization_and_user_with_plugin_token, make_user_auth_headers, extra
):
    _, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)

    response = _post(PAGING_URL, user, token, make_user_auth_headers, {"schedule_ids": ["SABC"], **extra})

    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert not AlertGroup.objects.exists()


@pytest.mark.django_db
def test_paging_stores_the_service_labels_on_the_alert_group(
    make_organization_and_user_with_plugin_token, make_user_for_organization, make_user_auth_headers,
    make_schedule_with_oncall, django_capture_on_commit_callbacks,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    schedule = make_schedule_with_oncall(organization, "Primary", [make_user_for_organization(organization)])

    with patch("apps.alerts.paging.notify_user_task"), patch("apps.alerts.paging.is_labels_feature_enabled",
                                                             return_value=True):
        with django_capture_on_commit_callbacks(execute=True):
            response = _post(
                PAGING_URL, user, token, make_user_auth_headers,
                {"schedule_ids": [schedule.public_primary_key], "labels": {"service_name": "checkout"},
                 "metadata": {"service": {"name": "checkout"}}},
            )

    assert response.status_code == status.HTTP_200_OK, response.json()
    labels = AlertGroup.objects.get().labels.values_list("key_name", "value_name")
    assert list(labels) == [("service_name", "checkout")]


@pytest.mark.django_db
def test_paging_users_also_stores_labels(
    make_organization_and_user_with_plugin_token, make_user_for_organization, make_user_auth_headers,
    django_capture_on_commit_callbacks,
):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.EDITOR)
    target = make_user_for_organization(organization)

    with patch("apps.alerts.paging.notify_user_task"), patch("apps.alerts.paging.is_labels_feature_enabled",
                                                             return_value=True):
        with django_capture_on_commit_callbacks(execute=True):
            response = _post(
                PAGING_URL, user, token, make_user_auth_headers,
                {"users": [{"id": target.public_primary_key, "important": False}], "message": "x",
                 "labels": {"service_name": "checkout"}},
            )

    assert response.status_code == status.HTTP_200_OK
    assert response.json() == {"alert_group_id": AlertGroup.objects.get().public_primary_key}
    assert list(AlertGroup.objects.get().labels.values_list("key_name", "value_name")) == [("service_name", "checkout")]
