# Test schemas

`bom-1.6.schema.json`, `spdx.schema.json` and `jsf-0.82.schema.json` are copied unchanged from the
CycloneDX specification repository (https://github.com/CycloneDX/specification/tree/master/schema),
licensed Apache-2.0. They are used only by the tests, to validate unplugcheck's CycloneDX output offline.

The SARIF 2.1.0 schema is not bundled (its OASIS licence terms differ). To validate SARIF output
against it, download `sarif-schema-2.1.0.json` from https://github.com/oasis-tcs/sarif-spec and set
`UNPLUGCHECK_SARIF_SCHEMA=/path/to/sarif-schema-2.1.0.json` before running pytest.
