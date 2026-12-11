from django.contrib import admin

from .models import (
    BenchmarkProfile,
    ComplianceException,
    ComplianceResult,
    ComplianceScan,
)


@admin.register(BenchmarkProfile)
class BenchmarkProfileAdmin(admin.ModelAdmin):
    list_display = ("name", "os", "profile_id", "feature", "enabled")
    list_filter = ("os", "enabled")
    search_fields = ("name", "profile_id")
    readonly_fields = ("created_at",)


@admin.register(ComplianceScan)
class ComplianceScanAdmin(admin.ModelAdmin):
    list_display = ("host", "profile", "score", "excepted_count", "finished_at")
    search_fields = ("host__hostname", "profile_ref")
    list_filter = ("profile__os",)
    readonly_fields = ("created_at",)


class ComplianceResultInline(admin.TabularInline):
    model = ComplianceResult
    extra = 0
    fields = ("rule_id", "title", "severity", "result")
    readonly_fields = fields
    show_change_link = True

    def has_add_permission(self, request, obj=None):
        # Results are what a scan said, not something to type in.
        return False


@admin.register(ComplianceResult)
class ComplianceResultAdmin(admin.ModelAdmin):
    list_display = ("rule_id", "severity", "result", "scan")
    list_filter = ("result", "severity")
    search_fields = ("rule_id", "title")


@admin.register(ComplianceException)
class ComplianceExceptionAdmin(admin.ModelAdmin):
    list_display = ("rule_id", "os", "host", "expires_at", "created_by")
    list_filter = ("os",)
    search_fields = ("rule_id", "reason", "host__hostname")
    readonly_fields = ("created_at",)
