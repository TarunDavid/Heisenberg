"""Landing page at /, dashboard at /dashboard/, and the design rules the redesign follows."""
import re
from pathlib import Path

from django.conf import settings
from django.contrib.staticfiles import finders
from django.test import TestCase
from django.urls import reverse

TEMPLATES = Path(settings.BASE_DIR) / 'dashboard' / 'templates' / 'dashboard'
STATIC = Path(settings.BASE_DIR) / 'dashboard' / 'static' / 'dashboard'


class LandingTests(TestCase):
    def test_landing_is_the_home_page_and_links_to_the_dashboard(self):
        resp = self.client.get('/')
        self.assertEqual(resp.status_code, 200)
        self.assertContains(resp, 'See exactly which permission failed.')
        self.assertContains(resp, f'href="{reverse("dashboard:home")}"')
        self.assertEqual(reverse('dashboard:home'), '/dashboard/')
        self.assertContains(self.client.get('/dashboard/'), 'Overview')

    def test_every_screenshot_on_the_landing_page_exists(self):
        html = (TEMPLATES / 'landing.html').read_text(encoding='utf-8')
        shots = re.findall(r"\{% asset '(shots/[^']+)' %\}", html)
        self.assertGreaterEqual(len(shots), 8)
        for shot in shots:
            with self.subTest(shot):
                self.assertIsNotNone(finders.find(str(Path(shot))), f"{shot} is missing from screenshots/")

    def test_effects_assets_are_served(self):
        for asset in ('dashboard/landing.css', 'dashboard/landing.js', 'dashboard/app.css', 'dashboard/field.js', 'dashboard/app.js'):
            with self.subTest(asset):
                self.assertIsNotNone(finders.find(asset))

    def test_no_em_or_en_dashes_in_any_page(self):
        """Design rule from the redesign: plain hyphens only, everywhere a user can read."""
        files = list(TEMPLATES.glob('*.html')) + [STATIC / name for name in ('landing.js', 'field.js', 'app.js')]
        for path in files:
            with self.subTest(path.name):
                self.assertFalse(re.search('[–—]', path.read_text(encoding='utf-8')), path.name)

    def test_motion_respects_reduced_motion(self):
        for css in ('landing.css', 'app.css'):
            with self.subTest(css):
                self.assertIn('prefers-reduced-motion: reduce', (STATIC / css).read_text(encoding='utf-8'))
        self.assertIn("matchMedia('(prefers-reduced-motion: reduce)')", (STATIC / 'field.js').read_text(encoding='utf-8'))

    def test_assets_are_versioned_so_browsers_never_show_a_stale_design(self):
        html = self.client.get('/dashboard/').content.decode()
        self.assertRegex(html, r'/static/dashboard/app\.css\?v=\d+')
        self.assertRegex(html, r'/static/dashboard/field\.js\?v=\d+')
        self.assertRegex(self.client.get('/').content.decode(), r'/static/dashboard/landing\.css\?v=\d+')
        self.assertNotIn('png?v=0', self.client.get('/').content.decode())  # screenshots are versioned too

    def test_dashboard_shares_the_landing_field(self):
        html = self.client.get('/dashboard/').content.decode()
        self.assertIn('dashboard/app.js', html)
        self.assertIn('class="page-head"', html)
