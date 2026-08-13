from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
import zipfile

from tomcat_diag.parsers import (
    detect_tomcat_version,
    detect_tomcat_version_from_jar,
    filter_referenced_system_properties,
    parse_server_xml,
    parse_size,
    referenced_config_properties,
)


FIXTURES = Path(__file__).parent / "fixtures"


class ParserTests(unittest.TestCase):
    def write_xml(self, directory, content):
        path = Path(directory) / "server.xml"
        path.write_text(content, encoding="utf-8")
        return path

    def test_tomcat_version_ignores_oversized_server_info_zip_entry(self):
        with TemporaryDirectory() as directory:
            jar = Path(directory) / "catalina.jar"
            with zipfile.ZipFile(jar, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    "org/apache/catalina/util/ServerInfo.properties",
                    "server.number=9.0.120.0\n" + ("x" * (65 * 1024)),
                )

            version = detect_tomcat_version_from_jar(jar)

        self.assertIsNone(version)

    def test_tomcat_version_ignores_extreme_zip_compression_ratio(self):
        with TemporaryDirectory() as directory:
            jar = Path(directory) / "catalina.jar"
            with zipfile.ZipFile(jar, "w", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.writestr(
                    "org/apache/catalina/util/ServerInfo.properties",
                    "server.number=9.0.120.0\n" + ("x" * (32 * 1024)),
                )

            version = detect_tomcat_version_from_jar(jar)

        self.assertIsNone(version)

    def test_tomcat_version_ignores_encrypted_server_info_entry(self):
        with TemporaryDirectory() as directory:
            jar = Path(directory) / "catalina.jar"
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr(
                    "org/apache/catalina/util/ServerInfo.properties",
                    "server.number=9.0.120.0\n",
                )
            payload = bytearray(jar.read_bytes())
            central = payload.index(b"PK\x01\x02")
            local = payload.index(b"PK\x03\x04")
            payload[central + 8 : central + 10] = (1).to_bytes(2, "little")
            payload[local + 6 : local + 8] = (1).to_bytes(2, "little")
            jar.write_bytes(payload)

            version = detect_tomcat_version_from_jar(jar)

        self.assertIsNone(version)

    def test_connector_uses_executor_instead_of_local_max_threads(self):
        parsed = parse_server_xml(FIXTURES / "executor.xml")

        connector = parsed.connectors[0]

        self.assertEqual(connector.effective_max_threads, 320)
        self.assertEqual(connector.max_threads_source, "shared-executor/connector")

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

    def test_explicit_nio_and_nio2_are_classified_without_treating_nio2_as_faster(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080"
                    protocol="org.apache.coyote.http11.Http11NioProtocol" />
                <Connector port="8443"
                    protocol="org.apache.coyote.http11.Http11Nio2Protocol" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        self.assertEqual(
            [item.protocol_family for item in parsed.connectors], ["NIO", "NIO2"]
        )
        self.assertEqual(
            [item.protocol_source for item in parsed.connectors],
            ["explicit", "explicit"],
        )
        self.assertEqual(
            [item.protocol_confidence for item in parsed.connectors],
            ["HIGH", "HIGH"],
        )

    def test_http11_default_is_version_aware_and_old_auto_switch_remains_unresolved(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                '<Server><Service name="Catalina"><Connector port="8080" /></Service></Server>',
            )

            tomcat_8 = parse_server_xml(path, tomcat_version="8.0.53")
            tomcat_85 = parse_server_xml(path, tomcat_version="8.5.100")
            tomcat_9 = parse_server_xml(path, tomcat_version="9.0.120")
            tomcat_101 = parse_server_xml(path, tomcat_version="10.1.57")
            tomcat_11 = parse_server_xml(path, tomcat_version="11.0.24")

        self.assertEqual(tomcat_8.connectors[0].protocol_family, "AUTO_NIO_APR")
        self.assertEqual(tomcat_85.connectors[0].protocol_family, "AUTO_NIO_APR")
        self.assertEqual(tomcat_9.connectors[0].protocol_family, "AUTO_NIO_APR")
        self.assertEqual(tomcat_101.connectors[0].protocol_family, "NIO")
        self.assertEqual(tomcat_11.connectors[0].protocol_family, "NIO")
        self.assertEqual(tomcat_9.connectors[0].protocol_confidence, "LOW")
        self.assertEqual(tomcat_11.connectors[0].protocol_confidence, "HIGH")
        self.assertEqual(tomcat_11.connectors[0].protocol_source, "tomcat-default")

    def test_tomcat_85_connection_default_depends_on_resolved_protocol(self):
        with TemporaryDirectory() as directory:
            nio = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080"
                    protocol="org.apache.coyote.http11.Http11NioProtocol" />
                <Connector port="8081"
                    protocol="org.apache.coyote.http11.Http11AprProtocol" />
                <Connector port="8082" protocol="HTTP/1.1" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(nio, tomcat_version="8.5.100")

        self.assertEqual(
            [item.max_connections for item in parsed.connectors],
            [10_000, 8_192, None],
        )
        self.assertEqual(
            parsed.connectors[2].max_connections_source,
            "runtime-default-unverified",
        )

    def test_property_defaults_and_supplied_safe_properties_resolve_effective_values(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <!-- Line wrapping and attribute order must not affect parsing. -->
                <Connector
                    acceptCount="${queue.depth:-777}"
                    maxConnections="${connection.limit}"
                    protocol="${http.protocol:-org.apache.coyote.http11.Http11Nio2Protocol}"
                    maxThreads="${worker.max:-275}"
                    port="${http.port:-8080}" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(
                path,
                tomcat_version="9.0.120",
                properties={"connection.limit": "4096"},
            )

        connector = parsed.connectors[0]
        self.assertEqual(connector.port, 8080)
        self.assertEqual(connector.protocol_family, "NIO2")
        self.assertEqual(connector.max_threads, 275)
        self.assertEqual(connector.max_connections, 4096)
        self.assertEqual(connector.accept_count, 777)
        self.assertEqual(connector.max_threads_source, "property-default:worker.max")
        self.assertEqual(connector.max_connections_source, "property:connection.limit")

    def test_unresolved_property_and_custom_protocol_are_not_guessed(self):
        with TemporaryDirectory() as directory:
            unresolved = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" protocol="com.example.CustomProtocol"
                    maxConnections="${missing.limit}" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(unresolved, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertEqual(connector.protocol_family, "CUSTOM")
        self.assertEqual(connector.protocol_confidence, "LOW")
        self.assertIsNone(connector.max_connections)
        self.assertEqual(connector.max_connections_source, "unresolved-property:missing.limit")
        self.assertTrue(any("missing.limit" in item for item in parsed.warnings))

    def test_unresolved_protocol_property_is_not_replaced_with_version_default(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" protocol="${connector.protocol}" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertEqual(connector.protocol_family, "UNKNOWN")
        self.assertEqual(connector.protocol_source, "unresolved-property:connector.protocol")
        self.assertEqual(connector.protocol_confidence, "LOW")

    def test_unresolved_executor_values_do_not_fall_back_to_defaults(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="shared" maxThreads="${worker.max}"
                    minSpareThreads="not-a-number" />
                <Connector port="8080" executor="shared" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertIsNone(connector.effective_max_threads)
        self.assertIsNone(connector.min_spare_threads)
        self.assertIn("unresolved-property:worker.max", connector.max_threads_source)
        self.assertTrue(any("invalid integer minSpareThreads" in item for item in parsed.warnings))

    def test_unresolved_connector_executor_is_not_treated_as_an_absent_executor(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="shared" maxThreads="320" />
                <Connector port="8080" executor="${executor.name}" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertIsNone(connector.executor)
        self.assertIsNone(connector.use_virtual_threads)
        self.assertIsNone(connector.effective_max_threads)
        self.assertIn("unresolved-property:executor.name", connector.max_threads_source)

    def test_executor_name_and_reference_placeholders_resolve_to_the_same_pool(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="${pool.name}" maxThreads="320" />
                <Connector port="8080" executor="${pool.name}" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(
                path,
                tomcat_version="11.0.24",
                properties={"pool.name": "shared"},
            )

        connector = parsed.connectors[0]
        self.assertEqual(connector.executor, "shared")
        self.assertEqual(connector.effective_max_threads, 320)
        self.assertFalse(any("was not found" in item for item in parsed.warnings))

    def test_unresolved_virtual_thread_property_does_not_use_platform_defaults(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" useVirtualThreads="${virtual.enabled}" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertIsNone(connector.use_virtual_threads)
        self.assertIsNone(connector.effective_max_threads)
        self.assertEqual(
            connector.use_virtual_threads_source,
            "unresolved-property:virtual.enabled",
        )

    def test_virtual_thread_executor_is_not_treated_as_a_200_platform_thread_pool(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="virtual" className="org.apache.catalina.core.StandardVirtualThreadExecutor" />
                <Connector port="8080" executor="virtual" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertIsNone(connector.effective_max_threads)
        self.assertEqual(connector.max_threads_source, "shared-executor/virtual-threads-unbounded")
        self.assertIsNone(connector.min_spare_threads)
        self.assertTrue(connector.use_virtual_threads)

    def test_connector_virtual_threads_are_not_treated_as_a_platform_thread_pool(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" useVirtualThreads="true"
                    maxThreads="900" minSpareThreads="100" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="9.0.120")

        connector = parsed.connectors[0]
        self.assertTrue(connector.use_virtual_threads)
        self.assertEqual(connector.use_virtual_threads_source, "connector")
        self.assertIsNone(connector.effective_max_threads)
        self.assertEqual(connector.max_threads_source, "virtual-threads-unbounded")
        self.assertIsNone(connector.min_spare_threads)

    def test_shared_executor_makes_connector_use_virtual_threads_attribute_ineffective(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="shared" maxThreads="320" />
                <Connector port="8080" executor="shared" useVirtualThreads="true" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertFalse(connector.use_virtual_threads)
        self.assertEqual(connector.use_virtual_threads_source, "ignored:shared-executor")
        self.assertEqual(connector.effective_max_threads, 320)

    def test_custom_executor_defaults_are_not_guessed(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="custom" className="com.example.CustomExecutor" />
                <Connector port="8080" executor="custom" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        connector = parsed.connectors[0]
        self.assertIsNone(connector.use_virtual_threads)
        self.assertIsNone(connector.effective_max_threads)
        self.assertTrue(any("custom Executor" in item for item in parsed.warnings))

    def test_unresolved_executor_class_does_not_fall_back_to_standard_pool_defaults(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Executor name="shared" className="${executor.class}" />
                <Connector port="8080" executor="shared" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="11.0.24")

        executor = parsed.executors["shared"]
        connector = parsed.connectors[0]
        self.assertEqual(executor.implementation, "UNRESOLVED")
        self.assertIsNone(executor.uses_virtual_threads)
        self.assertIsNone(connector.use_virtual_threads)
        self.assertIsNone(connector.effective_max_threads)
        self.assertNotEqual(connector.max_threads_source, "tomcat-default")
        self.assertTrue(any("unresolved property" in item for item in parsed.warnings))

    def test_virtual_threads_on_an_unsupported_tomcat_version_are_not_assumed_effective(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" useVirtualThreads="true" />
                </Service></Server>""",
            )

            parsed = parse_server_xml(path, tomcat_version="8.0.53")

        connector = parsed.connectors[0]
        self.assertIsNone(connector.use_virtual_threads)
        self.assertIsNone(connector.effective_max_threads)
        self.assertTrue(any("not supported" in item for item in parsed.warnings))

    def test_tomcat_version_is_read_from_catalina_jar_without_starting_java(self):
        with TemporaryDirectory() as directory:
            catalina_home = Path(directory)
            jar = catalina_home / "lib" / "catalina.jar"
            jar.parent.mkdir(parents=True)
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr(
                    "org/apache/catalina/util/ServerInfo.properties",
                    "server.info=Apache Tomcat/8.5.100\nserver.number=8.5.100.0\n",
                )

            version = detect_tomcat_version(catalina_home)

        self.assertEqual(version, "8.5.100")

    def test_tomcat_version_is_read_directly_from_a_bundled_jar(self):
        with TemporaryDirectory() as directory:
            jar = Path(directory) / "catalina.jar"
            with zipfile.ZipFile(jar, "w") as archive:
                archive.writestr(
                    "org/apache/catalina/util/ServerInfo.properties",
                    "server.info=Apache Tomcat/9.0.119\nserver.number=9.0.120.0\n",
                )

            version = detect_tomcat_version_from_jar(jar)

        self.assertEqual(version, "9.0.120")

    def test_bundled_version_reader_returns_none_for_invalid_jar(self):
        with TemporaryDirectory() as directory:
            jar = Path(directory) / "catalina.jar"
            jar.write_text("not a zip", encoding="utf-8")

            self.assertIsNone(detect_tomcat_version_from_jar(jar))

    def test_compound_property_expression_resolves_when_every_value_is_known(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="${port.prefix}${port.suffix:-80}"
                    maxConnections=" ${connection.limit} " />
                </Service></Server>""",
            )

            parsed = parse_server_xml(
                path,
                tomcat_version="11.0.24",
                properties={"port.prefix": "80", "connection.limit": "4096"},
            )

        connector = parsed.connectors[0]
        self.assertEqual(connector.port, 8080)
        self.assertEqual(connector.max_connections, 4096)
        self.assertEqual(connector.max_connections_source, "property:connection.limit")

    def test_system_property_filter_only_emits_properties_referenced_by_safe_fields(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server password="${shutdown.secret}"><Service name="Catalina">
                <Connector port="${http.port:-8080}"
                    maxConnections="${connection.limit}"
                    keystorePass="${tls.password}" />
                </Service></Server>""",
            )
            system_properties = (
                "4242:\n"
                "http.port=18080\n"
                "connection.limit=4096\n"
                "tls.password=do-not-leak\n"
                "shutdown.secret=do-not-leak-either\n"
                "unrelated.token=also-secret\n"
            )

            references = referenced_config_properties(path)
            filtered = filter_referenced_system_properties(path, system_properties)

        self.assertEqual(references, {"http.port", "connection.limit"})
        self.assertEqual(
            filtered, {"http.port": "18080", "connection.limit": "4096"}
        )
        self.assertNotIn("do-not-leak", repr(filtered))

    def test_system_property_filter_rejects_non_scalar_property_values(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="${http.port}" />
                </Service></Server>""",
            )

            filtered = filter_referenced_system_properties(
                path, "http.port=8080 password=should-not-flow\n"
            )

        self.assertEqual(filtered, {})

    def test_referenced_invalid_performance_value_is_never_echoed(self):
        secret = "supersecret"
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" maxConnections="${connection.limit}" />
                </Service></Server>""",
            )

            filtered = filter_referenced_system_properties(
                path, f"connection.limit={secret}\n"
            )
            parsed = parse_server_xml(
                path,
                tomcat_version="11.0.24",
                properties={"connection.limit": secret},
            )

        self.assertEqual(filtered, {})
        self.assertNotIn(secret, repr(parsed))
        self.assertTrue(any("invalid integer maxConnections" in item for item in parsed.warnings))

    def test_sensitive_property_names_are_rejected_even_for_numeric_values(self):
        with TemporaryDirectory() as directory:
            path = self.write_xml(
                directory,
                """<Server><Service name="Catalina">
                <Connector port="8080" maxConnections="${db.password}" />
                </Service></Server>""",
            )

            filtered = filter_referenced_system_properties(
                path, "db.password=123456\n"
            )

        self.assertEqual(filtered, {})


if __name__ == "__main__":
    unittest.main()
