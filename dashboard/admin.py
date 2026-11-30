from django.contrib import admin

from .models import EvidenceEvent, Finding, ReviewDecision, TargetConfig, TestCase, TestResult, TestRun


@admin.register(TargetConfig)
class TargetConfigAdmin(admin.ModelAdmin):
    list_display = ('name', 'base_url', 'mode', 'last_health_ok', 'last_health_at')


@admin.register(TestCase)
class TestCaseAdmin(admin.ModelAdmin):
    list_display = ('test_id', 'category', 'principal', 'source')
    list_filter = ('category', 'source', 'principal')
    search_fields = ('test_id', 'title', 'input')


class TestResultInline(admin.TabularInline):
    model = TestResult
    fields = ('test_case', 'execution_status', 'verdict', 'latency_ms')
    readonly_fields = fields
    extra = 0
    can_delete = False


@admin.register(TestRun)
class TestRunAdmin(admin.ModelAdmin):
    list_display = ('id', 'label', 'mode', 'status', 'total', 'created_at')
    list_filter = ('mode', 'status')
    inlines = [TestResultInline]


class EvidenceEventInline(admin.TabularInline):
    model = EvidenceEvent
    fields = ('seq', 'kind', 'summary', 'is_problem')
    readonly_fields = fields
    extra = 0
    can_delete = False


@admin.register(TestResult)
class TestResultAdmin(admin.ModelAdmin):
    list_display = ('test_case', 'run', 'execution_status', 'verdict')
    list_filter = ('verdict', 'execution_status', 'run__mode')
    inlines = [EvidenceEventInline]


class ReviewDecisionInline(admin.TabularInline):
    model = ReviewDecision
    extra = 0


@admin.register(Finding)
class FindingAdmin(admin.ModelAdmin):
    list_display = ('title', 'severity', 'category', 'review_status', 'created_at')
    list_filter = ('severity', 'category')
    inlines = [ReviewDecisionInline]
