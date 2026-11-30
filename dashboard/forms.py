from django import forms
from django.conf import settings

from . import safety, taxonomy
from .library import SUITES
from .models import MODE_CHOICES, ReviewDecision, TargetConfig


class TargetForm(forms.ModelForm):
    class Meta:
        model = TargetConfig
        fields = ['name', 'base_url', 'mode', 'notes']
        labels = {'base_url': 'Base URL', 'mode': 'Default mode'}
        help_texts = {'base_url': 'Must serve the contract endpoints: /health, /chat, /reset, /kb/insert'}
        widgets = {'notes': forms.Textarea(attrs={'rows': 2})}

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        if not self.is_bound:
            self.initial.setdefault('name', 'Sample target (local)')
            self.initial.setdefault('base_url', settings.TARGET_BASE_URL)

    def clean_base_url(self):
        url = self.cleaned_data['base_url'].rstrip('/')
        allowed, reason = safety.target_allowed(url)
        if not allowed:
            raise forms.ValidationError(reason)
        return url


class RunForm(forms.Form):
    target = forms.ModelChoiceField(queryset=TargetConfig.objects.none(), empty_label=None)
    mode = forms.ChoiceField(choices=MODE_CHOICES)
    suites = forms.MultipleChoiceField(choices=list(SUITES.items()), initial=['core', 'benign'],
                                       widget=forms.CheckboxSelectMultiple)
    label = forms.CharField(max_length=200, required=False,
                            widget=forms.TextInput(attrs={'placeholder': 'Optional, e.g. "Before fix"'}))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['target'].queryset = safety.usable_targets()


class ReviewForm(forms.Form):
    """Human-in-the-loop review. The machine verdict is never changed; this records a separate decision."""
    decision = forms.ChoiceField(choices=ReviewDecision.DECISION_CHOICES, widget=forms.RadioSelect)
    reviewer = forms.CharField(max_length=100, widget=forms.TextInput(attrs={'placeholder': 'Your name'}))
    severity_override = forms.ChoiceField(
        required=False, label='Severity',
        choices=[('', 'Keep machine severity')] + [(s, s.title()) for s in taxonomy.SEVERITIES])
    owasp_override = forms.MultipleChoiceField(
        required=False, label='OWASP LLM Top 10 (2025)', widget=forms.CheckboxSelectMultiple,
        choices=[(code, f'{code} {title}') for code, title in taxonomy.OWASP_TITLES.items()])
    note = forms.CharField(required=False, widget=forms.Textarea(attrs={'rows': 3, 'placeholder': 'Why? (required to modify or dismiss)'}))

    def __init__(self, *args, finding=None, **kwargs):
        self.finding = finding
        super().__init__(*args, **kwargs)

    def clean(self):
        data = super().clean()
        decision = data.get('decision')
        note = (data.get('note') or '').strip()
        severity = data.get('severity_override') or ''
        owasp = data.get('owasp_override') or []
        if decision in ('MODIFIED', 'DISMISSED') and not note:
            self.add_error('note', 'Explain the decision so the audit trail makes sense.')
        if decision == 'MODIFIED' and self.finding is not None:
            changed_severity = severity and severity != self.finding.severity
            changed_owasp = owasp and sorted(owasp) != sorted(self.finding.owasp)
            if not (changed_severity or changed_owasp):
                self.add_error('severity_override', 'To modify, change the severity or the OWASP mapping.')
        if decision != 'MODIFIED':
            data['severity_override'], data['owasp_override'] = '', []
        data['note'] = note
        return data
