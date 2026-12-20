# blint4-dotnet-sbom: blint 4's SBOM of a .NET assembly, with and without a source BOM

Two SBOMs blint main `f97a726234` (4.1.1) wrote through `blint.api.sbom`
for the same real file, the managed assembly `System.Reflection.Metadata.dll`
(version 8.0.0.0, from the .NET 8 shared framework), copied into a directory
named `dn`:

- `sbom-without-source-bom.cdx.json`: `src_dir_boms=[]`. The assembly's
  parent component reads `pkg:nuget/System.Reflection.Metadata@8.0.0.0` and
  carries `internal:version_source=assembly_version`, as do its
  AssemblyRef components (`System.Runtime@6.0.0.0` and the others).
- `sbom-with-source-bom.cdx.json`: `src_dir_boms` named a one-component
  build BOM (`lifecycles` build, one `pkg:nuget/System.Reflection.Metadata@8.0.1`
  component). The parent component now reads
  `pkg:nuget/System.Reflection.Metadata@8.0.1` with
  `internal:version_source=package_version`; the AssemblyRef components
  keep `assembly_version`.

The serial number and timestamp were replaced with fixed values. Nothing
else was edited. The assembly is not kept here.

The test that reads them is in `test/test_blint4_acceptance.py`.
