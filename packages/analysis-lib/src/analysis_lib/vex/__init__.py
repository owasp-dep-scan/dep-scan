"""VEX statement and document support.

:mod:`analysis_lib.vex.status` holds the one decision of a finding's VEX
statement from its evidence and the triage decision that selects it, used by
the VDR writer, the standalone CycloneDX VEX and OpenVEX documents and the
SARIF suppressions. The document builders turn those statements into OASIS
CSAF (2.1 by default, 2.0 optional), CycloneDX VEX and OpenVEX documents;
importing this package only loads the lightweight typed models and
product-tree builder, and IO and schema validation live in
:mod:`analysis_lib.vex.emit`.
"""
