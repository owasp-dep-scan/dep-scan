# OWASP dep-scan

<img src="https://raw.githubusercontent.com/owasp-dep-scan/dep-scan/master/depscan-logo.png" alt="dep-scan logo" width="200" height="auto" />

[![SBOM](https://img.shields.io/badge/SBOM-by_cdxgen-FF753D)](https://github.com/cdxgen/cdxgen) [![release](https://github.com/owasp-dep-scan/dep-scan/actions/workflows/pythonpublish.yml/badge.svg)](https://github.com/owasp-dep-scan/dep-scan/actions/workflows/pythonpublish.yml)

dep-scan finds the known vulnerabilities in the software you ship and tells you which ones your code reaches. It scans source repositories, container images, binaries, Android apps, SBOMs and single packages. The analysis runs on your machine, against a vulnerability database that you download.

[Documentation](https://depscan.readthedocs.io/) | [Tutorials](https://depscan.readthedocs.io/lessons/01-node-source-reachability/) | [Upgrading from version 6](https://depscan.readthedocs.io/upgrade/migrate-v6-to-v7/)

## Quick start

dep-scan needs Python 3.11 or later, and [cdxgen](https://github.com/cdxgen/cdxgen) to list what a project contains:

```bash
npm install -g @cdxgen/cdxgen
pip install owasp-depscan
```

Scan a project and write the reports to a directory:

```bash
depscan scan ./my-project --profile research --reports-dir ./reports
```

The first scan downloads the vulnerability database. If you only scan source code, get the smaller one first with `depscan vdb download --flavor app-only`; the [database page](https://depscan.readthedocs.io/start/vulnerability-database/) lists the choices.

The console lists the findings that need attention first, and `reports/depscan.html` has the full report. The `research` profile adds the analysis of which vulnerable code is reached, and the licence, cryptography and supply-chain checks. Leave it out for a faster scan.

If something is missing on your machine, this command says what, and which checks it affects:

```bash
depscan doctor
```

### Other ways to install

The container image has every tool installed:

```bash
docker run --rm -v $PWD:/app ghcr.io/owasp-dep-scan/dep-scan depscan scan /app --reports-dir /app/reports
```

Homebrew installs a standalone binary on Apple silicon and Linux, with cdxgen included:

```bash
brew tap owasp-dep-scan/tap
brew install dep-scan
```

Standalone binaries for Linux, macOS and Windows are attached to each [release](https://github.com/owasp-dep-scan/dep-scan/releases). The [installation page](https://depscan.readthedocs.io/start/installation/) compares these options and shows how to verify a download.

## What a finding tells you

A scanner that only matches package names reports every advisory for every package. dep-scan also asks four questions about each vulnerability: is the package in what you ship, does your code reach the vulnerable package, can untrusted input get there, and does something stand in the way. The answers set the grade, and `depscan why` shows the evidence behind them.

This is part of its answer for a Go service that uses the Docker client library:

```text
$ depscan why GHSA-jq35-85cj-fj4p ./reports

Grade
  grade moderate
  axis      value         sources
  presence  proven        vdb, cdxgen, golem
  reach     likely        golem
  exposure  not_assessed  -
  barrier   not_assessed  -
  reach witness ev-8a4796416793c033 (golem reached-flow):
    github.com/docker/docker@v24.0.5+incompatible/client/hijack.go:62  net/http.(*Request)
    github.com/docker/docker@v24.0.5+incompatible/client/hijack.go:86  (*net/http/httputil.ClientConn).Do
```

`not_assessed` means that no tool could answer the question for this package. dep-scan never counts that as a good result: a check that did not run, ran out of time or lacked data is listed in the report with the reason.

## What it can scan

| Target | Example | Guide |
| --- | --- | --- |
| Source code | `depscan scan ./my-project` | [Source repositories](https://depscan.readthedocs.io/targets/source-repositories/) |
| Container image | `depscan scan nginx:alpine` | [Container images](https://depscan.readthedocs.io/targets/container-images/) |
| Binaries | `depscan scan ./build --target-kind binary --checks binary` | [Binaries](https://depscan.readthedocs.io/targets/binaries/) |
| Android apps | `depscan scan app.apk --checks binary` | [Mobile apps](https://depscan.readthedocs.io/targets/mobile-apps/) |
| An SBOM | `depscan scan bom.json` | [The first scan](https://depscan.readthedocs.io/start/first-scan/) |
| One package | `depscan scan pkg:pypi/requests@2.31.0` | [The first scan](https://depscan.readthedocs.io/start/first-scan/) |

Scanning binaries and apps with a pip install needs the `ext` extra: `pip install "owasp-depscan[ext]"`.

Vulnerabilities are always checked. Choose more with `--checks`, for example `--checks license,supply-chain`:

- `license` and `supply-chain`: licence limits, malicious packages and risky install scripts or CI workflows.
- `crypto`: the cryptography in a project, its misuse, and a plan for moving to [post-quantum algorithms](https://depscan.readthedocs.io/targets/crypto/).
- `memory-safety`: defects in C and C++ code, and in unsafe or native code of other languages.
- `services` and `ai`: the services, models, datasets and MCP servers a project uses.

## Use the results

A scan is saved, so these commands answer questions without scanning again:

```bash
depscan report ./reports
depscan query ./reports --where severity=critical
depscan diff ./old-reports ./reports
```

In CI, `--fail-on` makes the exit code follow your policy. The [GitHub Action and the CI templates](https://depscan.readthedocs.io/integrate/ci/) add a pull request summary and SARIF output. Coding agents can read the same results through the [MCP server](https://depscan.readthedocs.io/integrate/mcp/) and the [agent plugin](https://depscan.readthedocs.io/integrate/agent-plugin/).

If your organization has private packages, name them so that their names are not sent to public registries:

```bash
depscan scan --internal-package-prefix @acme/,pkg:pypi/acme- /path/to/project
```

The [configuration reference](https://depscan.readthedocs.io/reference/configuration/#internal-package-names) explains the patterns.

## Commands

```text
usage: depscan [-h] {scan,report,why,query,diff,crypto,triage,vex,vdb,doctor,schema,config,serve,store,mcp,validate,version,help} ...

Fully open-source security and license audit for application dependencies and container images based on known vulnerabilities and advisories.

positional arguments:
  {scan,report,why,query,diff,crypto,triage,vex,vdb,doctor,schema,config,serve,store,mcp,validate,version,help}
    scan                Scan a project, BOM, purl or container image for vulnerabilities.
    report              Render the reports of a saved scan directory.
    why                 Explain one finding, component, asset, file, project or unit of a saved scan.
    query               Filter the findings of a saved scan, for scripts and agents.
    diff                Compare two saved scans: what is new, fixed and changed.
    crypto              Show the post-quantum migration view of a saved scan.
    triage              Record, review and check triage decisions and the gate.
    vex                 Write the VEX document of a saved scan, decisions applied.
    vdb                 Download and inspect the vdb vulnerability database.
    doctor              Report the tools, data and capabilities a scan can use here.
    schema              Print the published finding schemas.
    config              Show the effective scan options, write a config file, or validate one.
    serve               Run depscan as a server.
    store               Rebuild, export or dump the evidence store of a scan directory.
    mcp                 Run the MCP server over stdio for agents and MCP clients.
    validate            Validate CSAF VEX or CycloneDX VDR/VEX documents against their schema.
    version             Print the dep-scan version, with tool versions as JSON.
    help                Show the top-level help, or one verb's help.

options:
  -h, --help            show this help message and exit

Visit https://github.com/owasp-dep-scan/dep-scan to learn more
```

The options of each command are on [the command line page](https://depscan.readthedocs.io/reference/cli/).

## Get help and contribute

Report a bug or suggest a feature in the [issues](https://github.com/owasp-dep-scan/dep-scan/issues). Report a security problem in dep-scan itself privately, as [SECURITY.md](https://github.com/owasp-dep-scan/dep-scan/blob/master/SECURITY.md) describes.

Version 6.3.x still receives security fixes and fixes for wrong results. Install it with `pip install "owasp-depscan<7"`.

## License

dep-scan is available under the MIT License. AppThreat Ltd donated the project to the OWASP Foundation in August 2023.
