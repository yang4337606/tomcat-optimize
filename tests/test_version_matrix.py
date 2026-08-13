from pathlib import Path
import unittest

from tomcat_diag.parsers import parse_server_xml


FIXTURES = Path(__file__).parent / "fixtures" / "versions"


class TomcatVersionMatrixTests(unittest.TestCase):
    def test_tomcat_8_through_11_effective_connector_matrix(self):
        cases = (
            (
                "8.0.53",
                "tomcat-8.0.xml",
                {},
                ("NIO2", 10_000, 180, 10, 100),
            ),
            (
                "8.5.100",
                "tomcat-8.5.xml",
                {},
                ("AUTO_NIO_APR", None, 240, 30, 100),
            ),
            (
                "9.0.120",
                "tomcat-9.xml",
                {},
                ("AUTO_NIO_APR", 8_192, 200, 10, 256),
            ),
            (
                "10.1.57",
                "tomcat-10.1.xml",
                {},
                ("NIO", 8_192, 200, 10, 100),
            ),
            (
                "11.0.24",
                "tomcat-11.xml",
                {
                    "port.prefix": "80",
                    "connection.limit": "4096",
                },
                ("NIO2", 4_096, 200, 10, 100),
            ),
        )

        for version, fixture, properties, expected in cases:
            with self.subTest(version=version):
                parsed = parse_server_xml(
                    FIXTURES / fixture,
                    tomcat_version=version,
                    properties=properties,
                )
                connector = parsed.connectors[0]
                actual = (
                    connector.protocol_family,
                    connector.max_connections,
                    connector.effective_max_threads,
                    connector.min_spare_threads,
                    connector.accept_count,
                )
                self.assertEqual(actual, expected)

    def test_executor_sources_survive_property_defaults(self):
        parsed = parse_server_xml(
            FIXTURES / "tomcat-8.5.xml", tomcat_version="8.5.100"
        )

        connector = parsed.connectors[0]

        self.assertEqual(
            connector.max_threads_source,
            "shared-executor/property-default:worker.max",
        )
        self.assertEqual(
            connector.min_spare_threads_source,
            "shared-executor/property-default:worker.spare",
        )


if __name__ == "__main__":
    unittest.main()
