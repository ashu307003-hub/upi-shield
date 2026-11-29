import unittest
from unittest.mock import AsyncMock, patch

from backend import main
from backend.graph import builder


class FailingNeo4jSession:
    async def __aenter__(self):
        return self

    async def __aexit__(self, *_):
        return None

    async def run(self, _statement):
        raise ConnectionError("schema command failed")


class FailingNeo4jDriver:
    def __init__(self):
        self.session_calls = 0

    def session(self):
        self.session_calls += 1
        return FailingNeo4jSession()


class Neo4jStartupTests(unittest.IsolatedAsyncioTestCase):
    async def test_schema_initialization_fails_without_retrying(self):
        driver = FailingNeo4jDriver()
        with patch.object(builder, "neo4j_driver", driver):
            with self.assertRaisesRegex(ConnectionError, "schema command failed"):
                await builder.init_schema()

        self.assertEqual(driver.session_calls, 1)

    async def test_available_neo4j_schema_failure_aborts_api_startup(self):
        schema_error = RuntimeError("schema initialization failed")
        with (
            patch("backend.main.init_db", new_callable=AsyncMock),
            patch(
                "backend.main.neo4j_health",
                new_callable=AsyncMock,
                return_value=True,
            ),
            patch(
                "backend.main.init_schema",
                new_callable=AsyncMock,
                side_effect=schema_error,
            ),
            patch("backend.main.close_capture_browser", new_callable=AsyncMock),
            patch("backend.main.close_connections", new_callable=AsyncMock),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "schema initialization failed",
            ):
                async with main.lifespan(None):
                    self.fail("Application should not start with an incomplete schema")

    async def test_unavailable_optional_neo4j_keeps_api_startup_available(self):
        with (
            patch("backend.main.init_db", new_callable=AsyncMock),
            patch(
                "backend.main.neo4j_health",
                new_callable=AsyncMock,
                return_value=False,
            ),
            patch(
                "backend.main.init_schema",
                new_callable=AsyncMock,
            ) as initialize_schema,
            patch("backend.main.close_capture_browser", new_callable=AsyncMock),
            patch("backend.main.close_connections", new_callable=AsyncMock),
        ):
            async with main.lifespan(None):
                initialize_schema.assert_not_awaited()


if __name__ == "__main__":
    unittest.main()
