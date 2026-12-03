# Vendored schemas

Copies of external JSON Schemas the tests validate against offline, so no
test needs the network. Each entry records the file the copy was fetched
from and the SHA-256 of the bytes in this directory; a different digest
means the copy drifted from its source.

| File | Source | SHA-256 |
| --- | --- | --- |
| `sarif-2.1.0.schema.json` | https://json.schemastore.org/sarif-2.1.0.json (the schema of SARIF 2.1.0, `$id` https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json) | `c96eb2d311c37b0a38cbd18c52d79a68f778bbd2d831abed7412d9850740f785` |
| `openvex-0.2.0.schema.json` | https://raw.githubusercontent.com/openvex/spec/main/openvex_json_schema.json (`$id` https://github.com/openvex/spec/openvex_json_schema_0.2.0.json) | `9373597734ed1d3ea5161a8b46d3866c4a8cfe76fd632fdd16aef01fb34b3238` |

`agent-plugins-1.0.0.plugin.schema.json` is the plugin manifest schema this
repository defines and ships; it is not vendored from elsewhere.
