import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from backend.graph import builder


class FakeNeo4jResult:
    async def data(self):
        return [
            {
                "a_label": "Domain",
                "a_id": "partial.example",
                "relation": "MATCHES_BRAND",
                "b_label": "Brand",
                "b_id": "brand:Partial",
            },
            {
                "a_label": "Domain",
                "a_id": "malformed.example",
                "relation": "MATCHES_BRAND",
                "b_label": "Brand",
            },
        ]


class FakeNeo4jSession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def run(self, _query):
        return FakeNeo4jResult()


class FakeNeo4jDriver:
    def session(self):
        return FakeNeo4jSession()


class GraphSnapshotTests(unittest.IsolatedAsyncioTestCase):
    async def test_partial_neo4j_result_is_discarded_before_postgres_fallback(self):
        async def get_db_session():
            yield object()

        detection = SimpleNamespace(
            url="https://postgres.example/check",
            brand="Postgres Brand",
        )
        with (
            patch.object(builder, "neo4j_driver", FakeNeo4jDriver()),
            patch.object(builder, "get_db_session", get_db_session),
            patch.object(
                builder,
                "get_detections",
                new_callable=AsyncMock,
                return_value=[detection],
            ),
            self.assertLogs("backend.graph.builder", level="ERROR") as captured,
        ):
            graph = await builder.graph_snapshot()

        self.assertIn("using PostgreSQL projection", captured.output[0])
        self.assertEqual(
            graph,
            {
                "nodes": [
                    {
                        "id": "postgres.example",
                        "type": "Domain",
                        "label": "postgres.example",
                    },
                    {
                        "id": "brand:Postgres Brand",
                        "label": "Postgres Brand",
                        "type": "Brand",
                    },
                ],
                "links": [
                    {
                        "source": "postgres.example",
                        "target": "brand:Postgres Brand",
                        "relation": "MATCHES_BRAND",
                    }
                ],
            },
        )


if __name__ == "__main__":
    unittest.main()
