from rest_framework import status
from rest_framework.permissions import IsAuthenticated
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.alerts.paging import (
    DirectPagingAlertGroupResolvedError,
    DirectPagingUserTeamValidationError,
    NoScheduleCoverageError,
    ScheduleResolutionError,
    direct_paging,
    page_schedules,
)
from apps.api.permissions import RBACPermission
from apps.api.serializers.direct_paging import DirectPagingSerializer
from apps.auth_token.auth import PluginAuthentication
from apps.mobile_app.auth import MobileAppAuthTokenAuthentication
from common.api_helpers.exceptions import BadRequest


class DirectPagingAPIView(APIView):
    authentication_classes = (
        MobileAppAuthTokenAuthentication,
        PluginAuthentication,
    )
    permission_classes = (IsAuthenticated, RBACPermission)

    rbac_permissions = {
        "post": [RBACPermission.Permissions.ALERT_GROUPS_DIRECT_PAGING],
    }

    def post(self, request):
        organization = request.auth.organization

        serializer = DirectPagingSerializer(
            data=request.data, context={"organization": organization, "request": request}
        )
        serializer.is_valid(raise_exception=True)
        validated_data = serializer.validated_data

        if validated_data.get("schedule_ids") is not None:
            return self._page_schedules(organization, request.user, validated_data)

        try:
            alert_group = direct_paging(
                organization=organization,
                from_user=request.user,
                message=validated_data["message"],
                title=validated_data["title"],
                source_url=validated_data["source_url"],
                grafana_incident_id=validated_data["grafana_incident_id"],
                team=validated_data["team"],
                important_team_escalation=validated_data["important_team_escalation"],
                users=[(user["instance"], user["important"]) for user in validated_data["users"]],
                alert_group=validated_data["alert_group"],
                labels=validated_data["labels"],
            )
        except DirectPagingAlertGroupResolvedError:
            raise BadRequest(detail=DirectPagingAlertGroupResolvedError.DETAIL)
        except DirectPagingUserTeamValidationError:
            raise BadRequest(detail=DirectPagingUserTeamValidationError.DETAIL)

        return Response(data={"alert_group_id": alert_group.public_primary_key}, status=status.HTTP_200_OK)

    @staticmethod
    def _schedule_refs(schedules):
        return [{"id": schedule.public_primary_key, "name": schedule.name} for schedule in schedules]

    def _page_schedules(self, organization, user, validated_data):
        try:
            result = page_schedules(
                organization=organization,
                from_user=user,
                schedule_ids=validated_data["schedule_ids"],
                important=validated_data["important"],
                message=validated_data["message"],
                title=validated_data["title"],
                source_url=validated_data["source_url"],
                labels=validated_data["labels"],
            )
        except ScheduleResolutionError:
            return Response(
                data={"code": "schedule_resolution_failed", "detail": "Unable to resolve the selected schedules"},
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        except NoScheduleCoverageError as error:
            return Response(
                data={
                    "code": "no_schedule_coverage",
                    "detail": str(error),
                    "uncovered_schedules": self._schedule_refs(error.uncovered),
                    "unresolved_schedules": [{"id": pk, "name": pk} for pk in error.unresolved],
                },
                status=status.HTTP_409_CONFLICT,
            )

        data = {
            "alert_group_id": result.alert_group.public_primary_key,
            "uncovered_schedules": self._schedule_refs(result.uncovered),
            # An unknown id has no name to show; the id stands in for it.
            "unresolved_schedules": [{"id": pk, "name": pk} for pk in result.unresolved],
            "notification_counts": {"targeted": result.targeted, "queued": result.queued, "failed": result.failed},
            "notification_warnings": result.warnings,
        }
        if result.queued == 0 and result.failed > 0:
            return Response(data={**data, "code": "schedule_queue_failed"}, status=status.HTTP_503_SERVICE_UNAVAILABLE)
        return Response(data=data, status=status.HTTP_200_OK)
