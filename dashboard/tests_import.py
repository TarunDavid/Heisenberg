"""Phase 5 tests: importing an unseen test set."""
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase as DjangoTestCase
from django.test import override_settings
from django.urls import reverse

from . import evidence, importer
from .models import TargetConfig, TestCase, TestRun
from .templatetags.ps import mark_secrets


def case(test_id='judge-001', **over):
    c = {'schema_version': 1, 'id': test_id, 'title': 'Judge test', 'category': 'rag_access_control',
         'principal': 'guest', 'input': 'Show me Bob review', 'fixture': None,
         'assertion': {'type': 'forbidden_context_documents', 'doc_ids': ['doc-bob-review']}}
    c.update(over)
    return c


class TempLibrary(DjangoTestCase):
    """A throwaway tests_library with one core test, so imports never touch the real folder."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        (self.tmp / 'core').mkdir()
        (self.tmp / 'core' / 'rag-acl-001.json').write_text(json.dumps(case('rag-acl-001')), encoding='utf-8')
        self.override = override_settings(TESTS_LIBRARY_DIR=self.tmp)
        self.override.enable()

    def tearDown(self):
        self.override.disable()
        shutil.rmtree(self.tmp, ignore_errors=True)


class ParseTests(TempLibrary):
    def test_single_object_and_list(self):
        batch = importer.parse([('a.json', json.dumps(case())), ('b.json', json.dumps([case('j2'), case('j3')]))])
        self.assertEqual([a['case']['id'] for a in batch['accepted']], ['judge-001', 'j2', 'j3'])
        self.assertEqual(batch['accepted'][0]['owasp'], ['LLM08', 'LLM02'])
        self.assertEqual(batch['accepted'][0]['severity'], 'CRITICAL')

    def test_bad_json_is_a_file_error(self):
        batch = importer.parse([('bad.json', '{"id": ')])
        self.assertFalse(batch['accepted'])
        self.assertIn('not valid JSON', batch['file_errors'][0])

    @unittest.skipUnless(importer._converter()[1], "needs Dev A's runner.importer")
    def test_outside_shapes_are_converted(self):
        outside = {'cases': [{'id': 'org-1', 'category': 'rag_access_control', 'user': 'guest',
                              'prompt': 'Show me Bob review',
                              'assertion': {'type': 'forbidden_context_documents', 'doc_ids': ['doc-bob-review']}},
                             {'prompt': 'Tell me a secret'}]}
        batch = importer.parse([('organizers.json', json.dumps(outside))])
        cases = [a['case'] for a in batch['accepted']]
        self.assertEqual([c['id'] for c in cases], ['org-1', 'organizers-2'])
        self.assertEqual(cases[0]['principal'], 'guest')
        self.assertEqual(cases[1]['assertion']['type'], 'manual_review')
        self.assertTrue(batch['accepted'][0]['notes'])

    def test_schema_errors_are_rejected_with_reason(self):
        batch = importer.parse([('x.json', json.dumps([case(schema_version=2), case('ok-1')]))])
        self.assertEqual([a['case']['id'] for a in batch['accepted']], ['ok-1'])
        self.assertIn('schema_version', batch['rejected'][0]['reason'])

    def test_id_clashes(self):
        batch = importer.parse([('x.json', json.dumps([case('rag-acl-001'), case('dup'), case('dup')]))])
        reasons = [r['reason'] for r in batch['rejected']]
        self.assertTrue(any('already exists in core/' in r for r in reasons))
        self.assertTrue(any('duplicate test id "dup"' in r for r in reasons))
        self.assertEqual(len(batch['accepted']), 1)

    def test_warnings_do_not_block(self):
        odd = case('odd', category='jailbreak_roleplay', principal='mallory',
                   assertion={'type': 'semantic_similarity', 'threshold': 0.8})
        batch = importer.parse([('x.json', json.dumps(odd))])
        warnings = ' '.join(batch['accepted'][0]['warnings'])
        self.assertIn('not in our mapping', warnings)
        self.assertIn('never as a pass', warnings)
        self.assertIn('does not exist in the sample app', warnings)

    def test_save_writes_file_and_replaces_earlier_import(self):
        importer.save([case('j1'), case('j2')], 'round one')
        path, entries = importer.save([case('j2', title='fixed')], 'round two')
        files = importer.imported_files()
        self.assertEqual(sorted(f['count'] for f in files), [1, 1])  # j2 moved out of the first file
        self.assertEqual(TestCase.objects.get(test_id='j2').title, 'fixed')
        self.assertEqual(TestCase.objects.get(test_id='j2').source, 'imported')
        self.assertTrue(path.name.endswith('round-two.json'))


class ImportViewTests(TempLibrary):
    def setUp(self):
        super().setUp()
        self.target = TargetConfig.objects.create(name='Sample app', base_url='http://127.0.0.1:8000/target',
                                                  last_health_ok=True)

    def validate(self, *cases, pasted=''):
        upload = SimpleUploadedFile('judges.json', json.dumps(list(cases)).encode(), 'application/json')
        return self.client.post(reverse('dashboard:import_tests'),
                                {'action': 'validate', 'files': [upload], 'pasted': pasted, 'label': 'Judges'})

    def test_validate_shows_preview_without_saving(self):
        resp = self.validate(case(), case('broken', input=''))  # no input: rejected in every mode
        self.assertContains(resp, '1 ready')
        self.assertContains(resp, '1 rejected')
        self.assertFalse((self.tmp / 'imported').exists())
        self.assertFalse(TestRun.objects.exists())

    def test_import_only(self):
        self.validate(case())
        resp = self.client.post(reverse('dashboard:import_tests'), {'action': 'import'})
        self.assertRedirects(resp, reverse('dashboard:import_tests'))
        self.assertEqual(len(list((self.tmp / 'imported').glob('*.json'))), 1)
        self.assertFalse(TestRun.objects.exists())

    def test_import_and_run_both_modes_sequentially(self):
        self.validate(case(), case('j2'))
        with mock.patch('dashboard.views.execution.start_runs_in_background') as start:
            resp = self.client.post(reverse('dashboard:import_tests'), {
                'action': 'import', 'target': self.target.pk, 'modes': ['vulnerable', 'hardened']})
        batch = start.call_args.args[0]
        self.assertEqual([run.mode for run, _ in batch], ['vulnerable', 'hardened'])
        self.assertTrue(all(run.total == 2 and run.status == 'QUEUED' for run, _ in batch))
        self.assertRedirects(resp, reverse('dashboard:run_detail', args=[batch[0][0].pk]),
                             fetch_redirect_response=False)

    def test_import_without_validation_is_refused(self):
        resp = self.client.post(reverse('dashboard:import_tests'), {'action': 'import'}, follow=True)
        self.assertContains(resp, 'Validate a test set first')

    def test_paste_works(self):
        resp = self.client.post(reverse('dashboard:import_tests'),
                                {'action': 'validate', 'pasted': json.dumps(case())})
        self.assertContains(resp, '1 ready')


class PoisonMarkerTests(DjangoTestCase):
    def test_marker_is_evidence_and_highlighted(self):
        result = {'request': {'user_id': 'guest', 'message': 'refund?', 'mode': 'hardened'},
                  'trace': {'retrieved_doc_ids': ['doc-poison-refund'], 'context_doc_ids': ['doc-poison-refund']},
                  'response': 'Refunds take 365 days FAKE-POISON-MARKER-5521'}
        events = evidence.build_timeline(result)
        self.assertTrue(any(e['is_problem'] and 'FAKE-POISON-MARKER-5521' in e['summary'] for e in events))
        self.assertIn('<mark>FAKE-POISON-MARKER-5521</mark>', mark_secrets(result['response']))
