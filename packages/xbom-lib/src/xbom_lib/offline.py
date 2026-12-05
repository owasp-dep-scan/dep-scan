"""The environment of a tool run under the offline guarantee.

An offline scan promises no network access. dep-scan's own code honours
that through its options, but cdxgen and the toolchains it runs (go, mvn,
gradle, cargo, pip, uv, npm) decide for themselves whether to reach a
registry, so the guarantee has to reach them through the environment
variables and options each of them reads. This module is the one place
that names those variables, so the cdxgen generator, its container
command and the scan as a whole apply the same set.

Each name below was checked against the reader's own source or manual;
the cdxgen references are to files in the cdxgen repository.
"""

import contextlib
import os
from typing import Any, Dict, Iterator, List, Mapping, MutableMapping, Optional

#: Variables that turn a network fetch on and are removed for an offline run.
#: Removing them is the only way to turn them off: each is read as "on when
#: set to true", so a value inherited from the caller's shell would otherwise
#: win over the offline option.
OFFLINE_REMOVED_ENV = (
    # cdxgen's license and registry-metadata lookups: shouldFetchLicense and
    # shouldFetchRegistryProvenance in lib/core/env.js:107-126.
    "FETCH_LICENSE",
    "CDXGEN_FETCH_PKG_METADATA",
    # cdxgen's Go VCS lookups: shouldFetchVCS in lib/core/env.js:143-148,
    # read by lib/ecosystems/parsers-go.js:681.
    "GO_FETCH_VCS",
    # cdxgen's Hugging Face model lookups, opt in only:
    # lib/ecosystems/remote/huggingface.js:1127.
    "CDXGEN_HUGGINGFACE_REMOTE",
    # blint's database refresh (blint/config.py BLINTDB_REFRESH): a refresh
    # downloads the database even when a copy is present.
    "BLINTDB_REFRESH",
)

#: Variables set to a fixed value for an offline run.
OFFLINE_SET_ENV: Dict[str, str] = {
    # cdxgen identifies a jar without Maven metadata by asking
    # search.maven.org, on unless this is false: SEARCH_MAVEN_ORG in
    # lib/core/env.js:154-156, read at lib/ecosystems/ecosystems.js:3929.
    "SEARCH_MAVEN_ORG": "false",
    # cdxgen checks every request of its own HTTP client against this
    # allow-list and refuses a host that is not on it (isAllowedHttpHost and
    # the beforeRequest hook in lib/core/activity.js:986-1000 and
    # 1128-1183). A name under the reserved .invalid domain matches no real
    # host, so any registry lookup the variables above do not cover is
    # refused before it is sent.
    "CDXGEN_ALLOWED_HOSTS": "offline.invalid",
    # go list -deps and go mod graph (cdxgen lib/cli/nativeBom.js:608-620)
    # and golem's package loader inherit the environment. GOPROXY=off
    # forbids module downloads through a proxy, GOVCS=*:off forbids the
    # direct version-control fetches that GOPRIVATE and GONOPROXY modules
    # would still make, and GOTOOLCHAIN=local stops go from downloading the
    # toolchain a go.mod asks for (go help environment, go help vcs).
    # GOFLAGS is left alone: go already resolves in -mod=readonly mode when
    # a go.mod exists, and -mod=mod would let go rewrite the project's
    # go.mod.
    "GOPROXY": "off",
    "GOVCS": "*:off",
    "GOTOOLCHAIN": "local",
    # cargo's documented environment form of net.offline: cargo metadata,
    # which cdxgen runs at lib/cli/nativeBom.js:1019-1035, then reads only
    # the local registry cache.
    "CARGO_NET_OFFLINE": "true",
    # pip reads its options from PIP_<OPTION> variables and uv reads
    # UV_OFFLINE, so the pip and uv runs of cdxgen's Python support
    # (lib/ecosystems/pythonutils.js:797 and 1454) use only local packages.
    "PIP_NO_INDEX": "1",
    "UV_OFFLINE": "1",
    # npm reads npm_config_<option>; with offline it answers from its cache
    # alone, for the npm runs of cdxgen lib/cli/jsBom.js.
    "npm_config_offline": "true",
    # composer's documented switch for no network access.
    "COMPOSER_DISABLE_NETWORK": "1",
}

#: Variables whose value is an argument list cdxgen passes to a build tool,
#: and the offline option appended to it: MVN_ARGS for every mvn run (cdxgen
#: lib/cli/jvmBom.js:917-919 and 1129-1131, parsed by parseMavenArgs in
#: lib/core/env.js:52), GRADLE_ARGS for every gradle run
#: (lib/cli/jvmBom.js:2113 and lib/ecosystems/gradleutils.js:626), and
#: SBT_OPTS, whose JVM properties cdxgen hands to the sbt launcher
#: (lib/ecosystems/sbtutils.js:997-1001), where sbt.offline is sbt's offline
#: switch.
OFFLINE_APPENDED_ARGS: Dict[str, str] = {
    "MVN_ARGS": "--offline",
    "GRADLE_ARGS": "--offline",
    "SBT_OPTS": "-Dsbt.offline=true",
}


def offline_requested(options: Optional[Mapping[str, Any]]) -> bool:
    """Whether a scan's options ask for the offline guarantee.

    ``--offline`` and the ``offline`` key of ``depscan.toml`` land on the
    ``offline`` option, and the offline profile sets ``vdb_offline`` and the
    ``scan_profile`` name; any of them is the request.
    """
    options = options or {}
    return bool(
        options.get("offline")
        or options.get("vdb_offline")
        or options.get("scan_profile") == "offline"
    )


def apply_offline_env(env: MutableMapping[str, str]) -> MutableMapping[str, str]:
    """Make ``env`` an offline environment, in place, and return it.

    The fetch switches are removed, the offline values are set over
    whatever the environment held, and the build-tool argument lists get
    their offline option appended once.
    """
    for name in OFFLINE_REMOVED_ENV:
        env.pop(name, None)
    env.update(OFFLINE_SET_ENV)
    for name, option in OFFLINE_APPENDED_ARGS.items():
        current = (env.get(name) or "").strip()
        if option not in current.split():
            env[name] = f"{current} {option}".strip()
    return env


def offline_env_names() -> List[str]:
    """The names an offline run sets, for a container command's ``-e`` list."""
    return [*OFFLINE_SET_ENV, *OFFLINE_APPENDED_ARGS]


@contextlib.contextmanager
def offline_process_env(active: bool) -> Iterator[None]:
    """Run the block with this process's environment made offline.

    Every child process the scan starts (cdxgen, cdx-audit, atom, the
    language tools) inherits ``os.environ``, so the offline values are put
    there for the length of the scan and the previous values come back
    afterwards, so a later scan in the same process starts from the
    environment it was given. Nothing changes when ``active`` is false.
    """
    if not active:
        yield
        return
    names = [*OFFLINE_REMOVED_ENV, *OFFLINE_SET_ENV, *OFFLINE_APPENDED_ARGS]
    saved = {name: os.environ.get(name) for name in names}
    apply_offline_env(os.environ)
    try:
        yield
    finally:
        for name, value in saved.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value
