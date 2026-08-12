from pathlib import Path
import unittest

from tomcat_diag.parsers import parse_server_xml, parse_size


FIXTURES = Path(__file__).parent / "fixtures"


class ParserTests(unittest.TestCase):
    def test_connector_uses_executor_instead_of_local_max_threads(self):
        parsed = parse_server_xml(FIXTURES / "executor.xml")

        connector = parsed.connectors[0]

        self.assertEqual(connector.effective_max_threads, 320)
        self.assertEqual(connector.max_threads_source, "executor:shared")

    def test_multiline_connectors_are_parsed_independently(self):
        parsed = parse_server_xml(FIXTURES / "multi-connector.xml")

        self.assertEqual([connector.port for connector in parsed.connectors], [8080, 8443])
        self.assertEqual(
            [connector.protocol for connector in parsed.connectors],
            ["HTTP/1.1", "org.apache.coyote.http11.Http11Nio2Protocol"],
        )

    def test_invalid_integer_is_reported_without_losing_other_connectors(self):
        parsed = parse_server_xml(FIXTURES / "invalid-connector.xml")

        self.assertEqual(parsed.connectors[0].port, None)
        self.assertEqual(parsed.connectors[1].port, 8443)
        self.assertTrue(any("port" in warning for warning in parsed.warnings))

    def test_size_parser_uses_binary_units(self):
        self.assertEqual(parse_size("2g"), 2 * 1024**3)
        self.assertEqual(parse_size("512M"), 512 * 1024**2)
        self.assertEqual(parse_size("4096"), 4096)


if __name__ == "__main__":
    unittest.main()
