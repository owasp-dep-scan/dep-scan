"""kosi started from a fat jar: ``KOSI_CMD`` may name the jar the plugins
build produces, which only ``java -jar`` can start."""

import json
import subprocess

from xbom_lib import kosi as kosi_mod


def test_a_jar_is_started_through_java(tmp_path, monkeypatch):
    jar = tmp_path / "kosi-all.jar"
    jar.write_text("not a real jar", encoding="utf-8")
    monkeypatch.setenv(kosi_mod.KOSI_CMD_ENV, str(jar))
    monkeypatch.setattr(
        kosi_mod, "find_executable", lambda name: "/opt/java/bin/java" if name == "java" else None
    )
    started = []
    out_path = tmp_path / "out" / "kosi.json"
    out_path.parent.mkdir()

    def fake_run_tool(cmd, **kwargs):
        started.append(list(cmd))
        out_path.write_text(json.dumps({"tool": {"name": "kosi"}, "usages": []}))
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def fake_version(cmd, **kwargs):
        started.append(list(cmd))
        return subprocess.CompletedProcess(cmd, 0, stdout='{"version": "4.5.0"}', stderr="")

    monkeypatch.setattr(kosi_mod, "run_tool", fake_run_tool)
    monkeypatch.setattr(kosi_mod.subprocess, "run", fake_version)
    result = kosi_mod.run_kosi(str(tmp_path), str(out_path))
    assert result.success
    assert result.version == "4.5.0"
    assert len(started) == 2, "the version probe and the analysis both started kosi"
    for command in started:
        assert command[:3] == ["/opt/java/bin/java", "-jar", str(jar)]
    assert started[1][3] == "analyze"


def test_a_native_binary_is_started_as_it_is(tmp_path):
    assert kosi_mod.kosi_command("/plugins/kosi-darwin-arm64") == ["/plugins/kosi-darwin-arm64"]
