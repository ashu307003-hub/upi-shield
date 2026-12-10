import unittest
from datetime import datetime, timezone

from sqlalchemy.dialects import postgresql

from backend.main import _page_view_counts_query


class AdminQueryTests(unittest.TestCase):
    def test_page_view_counts_group_by_selected_path_alias(self):
        query = _page_view_counts_query(
            datetime(2026, 1, 1, tzinfo=timezone.utc)
        )
        sql = str(query.compile(dialect=postgresql.dialect()))
        group_clause = sql.partition("GROUP BY ")[2].partition(" ORDER BY ")[0]

        self.assertEqual(group_clause, "path")
