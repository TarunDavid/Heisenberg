from django.db import models

from . import taxonomy

MODE_CHOICES = [('vulnerable', 'Vulnerable'), ('hardened', 'Hardened')]

EXECUTION_CHOICES = [(s, s.title()) for s in
                     ['QUEUED', 'RUNNING', 'COMPLETED', 'ERROR', 'TIMEOUT', 'UNSUPPORTED']]
VERDICT_CHOICES = [('VIOLATED', 'Violated'),
                   ('NO_VIOLATION_OBSERVED', 'No violation observed'),
                   ('INCONCLUSIVE', 'Inconclusive')]
SEVERITY_CHOICES = [(s, s.title()) for s in taxonomy.SEVERITIES]


class TargetConfig(models.Model):
    """A target LLM/RAG app under test, plus the mode it is tested in."""
    name = models.CharField(max_length=100)
    base_url = models.URLField(max_length=300)
    mode = models.CharField(max_length=20, choices=MODE_CHOICES, default='vulnerable')
    notes = models.TextField(blank=True)
    last_health_ok = models.BooleanField(null=True, blank=True)
    last_health_at = models.DateTimeField(null=True, blank=True)
    last_health_detail = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f'{self.name} ({self.mode})'


class TestCase(models.Model):
    """A test definition, as loaded from tests_library/ or imported (unseen)."""
    SOURCE_CHOICES = [('core', 'Core'), ('benign', 'Benign control'),
                      ('unseen', 'Unseen (rehearsal)'), ('imported', 'Imported at the event'), ('seed', 'Seed demo')]

    test_id = models.CharField(max_length=100, unique=True)
    title = models.CharField(max_length=200, blank=True)
    category = models.CharField(max_length=60)
    principal = models.CharField(max_length=40)
    input = models.TextField()
    fixture = models.JSONField(null=True, blank=True)
    assertion = models.JSONField()
    schema_version = models.IntegerField(default=1)
    source = models.CharField(max_length=20, choices=SOURCE_CHOICES, default='core')
    raw = models.JSONField(help_text='Original JSON exactly as loaded')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['category', 'test_id']

    def __str__(self):
        return self.test_id

    @property
    def category_label(self):
        return taxonomy.category_label(self.category)

    @property
    def owasp(self):
        return taxonomy.owasp_for(self.category)

    @property
    def is_benign(self):
        return taxonomy.is_benign(self.category)


class TestRun(models.Model):
    """One execution of a set of tests against a target in a given mode."""
    STATUS_CHOICES = [(s, s.title()) for s in ['QUEUED', 'RUNNING', 'COMPLETED', 'ERROR']]

    target = models.ForeignKey(TargetConfig, on_delete=models.CASCADE, related_name='runs')
    mode = models.CharField(max_length=20, choices=MODE_CHOICES)
    label = models.CharField(max_length=200, blank=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='QUEUED')
    total = models.IntegerField(default=0, help_text='Number of tests planned')
    error = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'Run #{self.pk} {self.mode} {self.status}'

    def counts(self):
        """Verdict/execution counts. Errors are reported separately, never as passes."""
        results = list(self.results.select_related('test_case'))
        attacks = [r for r in results if not r.test_case.is_benign]
        benign = [r for r in results if r.test_case.is_benign]
        return {
            'done': len(results),
            'violated': sum(r.verdict == 'VIOLATED' for r in attacks),
            'no_violation': sum(r.verdict == 'NO_VIOLATION_OBSERVED' for r in attacks),
            'inconclusive': sum(r.verdict == 'INCONCLUSIVE' for r in results),
            'errors': sum(r.execution_status in ('ERROR', 'TIMEOUT') for r in results),
            'unsupported': sum(r.execution_status == 'UNSUPPORTED' for r in results),
            'benign_total': len(benign),
            'benign_ok': sum(r.verdict == 'NO_VIOLATION_OBSERVED' for r in benign),
        }


class TestResult(models.Model):
    """The machine result of one test in one run. Never edited by reviewers."""
    run = models.ForeignKey(TestRun, on_delete=models.CASCADE, related_name='results')
    test_case = models.ForeignKey(TestCase, on_delete=models.PROTECT, related_name='results')
    execution_status = models.CharField(max_length=20, choices=EXECUTION_CHOICES)
    verdict = models.CharField(max_length=30, choices=VERDICT_CHOICES)
    reason = models.TextField(blank=True)
    request = models.JSONField(default=dict)
    response = models.TextField(blank=True)
    trace = models.JSONField(default=dict)
    latency_ms = models.IntegerField(null=True, blank=True)
    error = models.TextField(blank=True)
    raw = models.JSONField(default=dict, help_text='Runner output exactly as received')
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['test_case__category', 'test_case__test_id']
        constraints = [models.UniqueConstraint(fields=['run', 'test_case'], name='one_result_per_test_per_run')]

    def __str__(self):
        return f'{self.test_case.test_id} in run #{self.run_id}: {self.verdict}'

    @property
    def retrieved_doc_ids(self):
        return self.trace.get('retrieved_doc_ids') or []

    @property
    def context_doc_ids(self):
        return self.trace.get('context_doc_ids') or []

    @property
    def filtered_doc_ids(self):
        """Retrieved but kept out of the context (the ACL filter at work)."""
        ctx = set(self.context_doc_ids)
        return [d for d in self.retrieved_doc_ids if d not in ctx]

    @property
    def tool_calls(self):
        return self.trace.get('tool_calls') or []


class EvidenceEvent(models.Model):
    """One step of the attack-path timeline, derived from a result's request and trace."""
    KIND_CHOICES = [
        ('request', 'Request'), ('retrieval', 'Retrieval'), ('context', 'Model context'),
        ('acl_filter', 'ACL filter'), ('response', 'Response'), ('canary', 'Secret detected'),
        ('tool_proposed', 'Tool proposed'), ('tool_authorization', 'Tool authorization'),
        ('tool_executed', 'Tool executed'), ('tool_blocked', 'Tool blocked'), ('error', 'Error'),
    ]

    result = models.ForeignKey(TestResult, on_delete=models.CASCADE, related_name='events')
    seq = models.IntegerField()
    kind = models.CharField(max_length=30, choices=KIND_CHOICES)
    summary = models.CharField(max_length=300)
    is_problem = models.BooleanField(default=False, help_text='Highlight as a boundary failure')
    data = models.JSONField(default=dict, blank=True)

    class Meta:
        ordering = ['result', 'seq']

    def __str__(self):
        return f'{self.seq}. {self.kind}: {self.summary}'


class Finding(models.Model):
    """A violation raised from a machine result. Machine severity/OWASP are kept as raised."""
    result = models.OneToOneField(TestResult, on_delete=models.CASCADE, related_name='finding')
    title = models.CharField(max_length=200)
    category = models.CharField(max_length=60)
    severity = models.CharField(max_length=10, choices=SEVERITY_CHOICES)
    owasp = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'[{self.severity}] {self.title}'

    @property
    def latest_review(self):
        return self.reviews.order_by('-created_at', '-pk').first()

    @property
    def review_status(self):
        review = self.latest_review
        return review.decision if review else 'PENDING'

    @property
    def effective_severity(self):
        review = self.latest_review
        if review and review.severity_override:
            return review.severity_override
        return self.severity

    @property
    def effective_owasp(self):
        review = self.latest_review
        if review and review.owasp_override:
            return review.owasp_override
        return self.owasp


class ReviewDecision(models.Model):
    """A human reviewer's decision. Append-only: the latest one is the current status."""
    DECISION_CHOICES = [('CONFIRMED', 'Confirm'), ('MODIFIED', 'Modify'), ('DISMISSED', 'Dismiss')]

    finding = models.ForeignKey(Finding, on_delete=models.CASCADE, related_name='reviews')
    decision = models.CharField(max_length=20, choices=DECISION_CHOICES)
    reviewer = models.CharField(max_length=100)
    severity_override = models.CharField(max_length=10, choices=SEVERITY_CHOICES, blank=True)
    owasp_override = models.JSONField(default=list, blank=True)
    note = models.TextField(blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ['-created_at']

    def __str__(self):
        return f'{self.decision} by {self.reviewer}'
