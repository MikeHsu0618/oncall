"""Internal API for the schedules round-robin escalation step (IRM 0.137.0)."""

import pytest
from django.urls import reverse
from rest_framework import status
from rest_framework.test import APIClient

from apps.alerts.models import EscalationPolicy
from apps.api.permissions import LegacyAccessControlRole
from apps.schedules.models import OnCallScheduleWeb

SUPPORTS_HEADER = {"HTTP_X_IRM_SUPPORTS_SCHEDULES_ROUND_ROBIN": "true"}


@pytest.fixture
def setup(make_organization_and_user_with_plugin_token, make_escalation_chain, make_schedule):
    organization, user, token = make_organization_and_user_with_plugin_token(role=LegacyAccessControlRole.ADMIN)
    chain = make_escalation_chain(organization)
    schedules = [make_schedule(organization, schedule_class=OnCallScheduleWeb, name=name) for name in ("B", "A")]
    return organization, user, token, chain, schedules


def _client():
    return APIClient()


@pytest.mark.django_db
def test_escalation_options_offer_the_step_only_to_clients_that_render_it(setup, make_user_auth_headers):
    _, user, token, _, _ = setup
    url = reverse("api-internal:escalation_policy-escalation-options")

    legacy = _client().get(url, **make_user_auth_headers(user, token))
    current = _client().get(url, **make_user_auth_headers(user, token), **SUPPORTS_HEADER)

    assert EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE not in [option["value"] for option in legacy.json()]
    option = next(o for o in current.json() if o["value"] == EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE)
    assert option == {
        "value": EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE,
        "display_name": "Round robin {{importance}} notification for on-call users from schedules {{schedules}}",
        "create_display_name": "Notify on-call users from multiple schedules one by one (round-robin)",
        "slack_integration_required": False,
        "can_change_importance": True,
    }


@pytest.mark.parametrize("important", [True, False])
@pytest.mark.django_db
def test_create_round_robin_step(setup, make_user_auth_headers, important):
    _, user, token, chain, (b, a) = setup

    response = _client().post(
        reverse("api-internal:escalation_policy-list"),
        {
            "step": EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE,
            "escalation_chain": chain.public_primary_key,
            "notify_schedules": [b.public_primary_key, a.public_primary_key],
            "important": important,
        },
        format="json",
        **make_user_auth_headers(user, token),
    )

    assert response.status_code == status.HTTP_201_CREATED, response.json()
    body = response.json()
    assert body["step"] == EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE
    assert body["important"] is important
    assert sorted(body["notify_schedules"]) == sorted([a.public_primary_key, b.public_primary_key])
    policy = EscalationPolicy.objects.get(public_primary_key=body["id"])
    assert policy.step == (
        EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE_IMPORTANT if important else EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE
    )
    assert set(policy.notify_schedules.all()) == {a, b}

    detail = _client().get(
        reverse("api-internal:escalation_policy-detail", kwargs={"pk": body["id"]}),
        **make_user_auth_headers(user, token),
    )
    assert detail.json()["step"] == EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE
    assert detail.json()["important"] is important


@pytest.mark.django_db
def test_schedules_belong_to_the_round_robin_step_only(setup, make_user_auth_headers):
    _, user, token, chain, (b, _a) = setup

    response = _client().post(
        reverse("api-internal:escalation_policy-list"),
        {
            "step": EscalationPolicy.STEP_NOTIFY_SCHEDULE,
            "escalation_chain": chain.public_primary_key,
            "notify_schedules": [b.public_primary_key],
        },
        format="json",
        **make_user_auth_headers(user, token),
    )

    assert response.status_code == status.HTTP_400_BAD_REQUEST


@pytest.mark.django_db
def test_changing_the_step_clears_the_schedules(setup, make_user_auth_headers, make_escalation_policy):
    _, user, token, chain, (b, a) = setup
    policy = make_escalation_policy(escalation_chain=chain, escalation_policy_step=EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE)
    policy.notify_schedules.set([a, b])
    policy.last_notified_schedule = a
    policy.save(update_fields=["last_notified_schedule"])

    response = _client().put(
        reverse("api-internal:escalation_policy-detail", kwargs={"pk": policy.public_primary_key}),
        {"step": EscalationPolicy.STEP_WAIT, "wait_delay": "60.0"},
        format="json",
        **make_user_auth_headers(user, token),
    )

    assert response.status_code == status.HTTP_200_OK, response.json()
    policy.refresh_from_db()
    assert policy.notify_schedules.count() == 0
    assert policy.last_notified_schedule is None


@pytest.mark.django_db
def test_schedules_of_another_organization_are_rejected(
    setup, make_user_auth_headers, make_organization, make_schedule
):
    _, user, token, chain, _ = setup
    foreign = make_schedule(make_organization(), schedule_class=OnCallScheduleWeb, name="Foreign")

    response = _client().post(
        reverse("api-internal:escalation_policy-list"),
        {
            "step": EscalationPolicy.STEP_NOTIFY_SCHEDULES_QUEUE,
            "escalation_chain": chain.public_primary_key,
            "notify_schedules": [foreign.public_primary_key],
        },
        format="json",
        **make_user_auth_headers(user, token),
    )

    assert response.status_code == status.HTTP_400_BAD_REQUEST
