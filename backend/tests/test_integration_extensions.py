"""Regression coverage for global finding filters and deterministic history order."""
from codeguard.api.errors import ApiError
from codeguard.api.services import ScanService
from .api_helpers import ApiTestCase

class ExplorerTests(ApiTestCase):
    def test_language_and_sort_apply_before_pagination(self):
        sid, _ = self.scan()
        def query(page=1, size=200, **kw):
            return self.svc.scans.findings(sid, ScanService.parse_filters([], [], [], None, None, None, None, page, size, **kw))
        for sort in ('severity', 'file', 'confidence', 'title'):
            all_items = query(language='python', sort=sort)['items']
            self.assertTrue(all_items)
            self.assertTrue(all(f['language']=='python' for f in all_items))
            paged = [query(i+1, 1, language='python', sort=sort)['items'][0] for i in range(len(all_items))]
            self.assertEqual([x['id'] for x in all_items], [x['id'] for x in paged])
            if sort=='confidence':
                self.assertEqual([x['confidence'] for x in all_items], sorted((x['confidence'] for x in all_items), reverse=True))
            if sort=='title':
                self.assertEqual([x['title'].lower() for x in all_items], sorted(x['title'].lower() for x in all_items))
        self.assertEqual(query(language="python' OR 1=1 --")['total'], 0)
        with self.assertRaises(ApiError): query(sort='title; DROP TABLE findings')
        with self.assertRaises(ApiError): query(language='x'*51)

    def test_equal_timestamp_history_uses_insertion_order(self):
        a,_=self.scan(); b,_=self.scan()
        with self.svc.db.transaction() as conn:
            conn.execute('UPDATE scans SET created_at=?', ('2026-01-01T00:00:00Z',))
        self.assertEqual([x['scan_id'] for x in self.svc.scans.list()['items']], [b,a])

class StrictRequestTests(__import__('unittest').TestCase):
    def test_scan_booleans_are_not_coerced_from_strings_or_numbers(self):
        from codeguard.api.schemas import ScanCreateRequest
        from pydantic import ValidationError
        for value in ("false", "true", 0, 1):
            with self.assertRaises(ValidationError):
                ScanCreateRequest(target_path="/test", ai_enabled=value)
