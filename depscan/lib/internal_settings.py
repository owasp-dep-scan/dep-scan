"""The internal package settings of a scan, built from its options."""

from typing import Any

from xbom_lib.internal_packages import (
    InternalPackageSettings,
    load_internal_package_settings,
)

from depscan.lib import tomlparse
from depscan.lib.logger import LOG


def settings_from_options(options: Any) -> InternalPackageSettings:
    """The settings the parsed ``options`` describe, together with those of the
    environment and the depscan.toml files.

    Options that already carry ``internal_packages`` are answered with it, so a
    command builds the settings once and every scan it starts shares them.

    :raises xbom_lib.internal_packages.InternalPatternError: For an invalid
        pattern or a pattern file that cannot be read.
    """
    built = getattr(options, "internal_packages", None)
    if isinstance(built, InternalPackageSettings):
        return built
    config = getattr(options, "internal_packages_config", None)
    from_files = (
        {
            "config_prefix": config.get("internal_package_prefix"),
            "config_prefix_file": config.get("internal_package_prefix_file"),
            "config_private_ns": config.get("private_ns"),
        }
        if config is not None
        else {}
    )
    return load_internal_package_settings(
        getattr(options, "internal_package_prefix", None),
        getattr(options, "internal_package_prefix_file", None),
        getattr(options, "private_ns", None),
        **from_files,
    )


def log_warnings(settings: InternalPackageSettings) -> None:
    """Warn about patterns that may match more than intended."""
    for warning in settings.warnings:
        LOG.warning("%s", warning.message())


def note_private_ns_deprecation(options: Any) -> None:
    """Say once that ``--private-ns`` is deprecated, however it was set. The
    value is not repeated."""
    config = getattr(options, "internal_packages_config", None)
    if getattr(options, "private_ns", None) or (config is not None and config.get("private_ns")):
        tomlparse.warn_once(
            "private-ns",
            "--private-ns (PKG_PRIVATE_NAMESPACE, private_ns) is deprecated: use "
            "--internal-package-prefix. Its names count as internal and are not sent to "
            "public registries unless --probe-public-registries-for-internal is set.",
        )
