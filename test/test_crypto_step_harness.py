"""The step-application harness: a plan's setting and version steps are
applied to a fixture copy and the rescan shows the asset moved out of its
action.

The trees are written by the test itself (an ``openssl.cnf`` with a
classical ``Groups`` list; a Go module whose directive holds the build at
1.22) and scanned with the installed cdxgen master, so the harness reads
real producer output on both sides of the change. A positive control
asserts the step changed the file before the rescan is judged. The tests
skip when cdxgen or its Go analyser is missing, as the placement tests
do, because a scan of a live tree needs them.
"""

import json
import re
import shutil
import subprocess

import pytest

from depscan.lib import crypto_plan, crypto_view

_OPENSSL_CONF = """openssl_conf = openssl_init

[openssl_init]
ssl_conf = ssl_sect

[ssl_sect]
system_default = system_default_sect

[system_default_sect]
Groups = x25519:secp256r1
CipherString = ECDHE-RSA-AES128-GCM-SHA256
MinProtocol = TLSv1.2
"""

_GO_MOD = """module example.com/harness

go 1.22
"""

_GO_MAIN = """package main

import (
	"crypto/tls"
	"fmt"
)

func dial(addr string) (*tls.ConnectionState, error) {
	conn, err := tls.Dial("tcp", addr, &tls.Config{})
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	state := conn.ConnectionState()
	return &state, nil
}

func main() {
	fmt.Println(dial("progress-fixture.invalid:443"))
}
"""


def _cdxgen_scan(tree, out_path, tree_type="universal"):
    # The resolved path, not the bare name: on Windows cdxgen installs as
    # a command shim the process launcher cannot find by name alone.
    completed = subprocess.run(
        [
            str(shutil.which("cdxgen")),
            "-t",
            tree_type,
            "--include-crypto",
            "--offline",
            "-o",
            str(out_path),
            str(tree),
        ],
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert completed.returncode == 0, completed.stderr[-400:]
    with open(out_path, encoding="utf-8") as handle:
        return json.load(handle)


@pytest.mark.skipif(
    shutil.which("cdxgen") is None or shutil.which("node") is None,
    reason="cdxgen and node are needed to scan the copy and rescan it",
)
def test_the_setting_step_moves_the_stack_out_of_the_tls_action(tmp_path):
    tree = tmp_path / "tls-tree"
    tree.mkdir()
    (tree / "openssl.cnf").write_text(_OPENSSL_CONF)
    before_document = _cdxgen_scan(tree, tmp_path / "before.json")
    before = crypto_view.view([], [], None, documents=[before_document])
    stacks = [
        row
        for row in before.get("assets") or []
        if row.get("kind") == "protocol" and "tls" in (row.get("actions") or [])
    ]
    assert stacks, "the classical configuration sits under the tls action"
    plan = crypto_plan.build_plan(before)
    settings = [step for step in plan["steps"] if step["kind"] == "change-setting"]
    assert settings, "the plan carries a change-setting step for the configured groups"
    step = settings[0]
    assert step["fact"].startswith("cdx:crypto:tls:configuredGroups=")
    # Apply the step the way its command says: it names the file and line,
    # the directive and the group to put first, and the groups now set.
    match = re.match(
        r"in (?P<file>\S+?):(?P<line>\d+) set (?P<directive>\w+) so that (?P<group>\w+) is first "
        r"\(the groups now set: (?P<groups>[^)]*)\)$",
        step["command"],
    )
    assert match, step["command"]
    assert match["directive"] == "Groups" and match["group"] == "X25519MLKEM768"
    conf = tree / match["file"]
    text = conf.read_text(encoding="utf-8")
    lines = text.splitlines(keepends=True)
    index = int(match["line"]) - 1
    assert lines[index].startswith(match["directive"]), "the command names the line of the setting"
    names = match["groups"].split(",")
    # An openssl.cnf spells its group list with colons.
    as_written = ":".join(names)
    assert as_written in lines[index]
    lines[index] = lines[index].replace(as_written, ":".join([match["group"], *names]), 1)
    conf.write_text("".join(lines), encoding="utf-8")
    after_text = conf.read_text(encoding="utf-8")
    assert after_text != text and "X25519MLKEM768" in after_text
    after_document = _cdxgen_scan(tree, tmp_path / "after.json")
    after = crypto_view.view([], [], None, documents=[after_document])
    stacks_after = [
        row
        for row in after.get("assets") or []
        if row.get("kind") == "protocol" and "tls" in (row.get("actions") or [])
    ]
    assert not stacks_after, (
        "the stack with a hybrid group configured is not under the tls action any more"
    )
    protocol = next(row for row in after.get("assets") or [] if row.get("kind") == "protocol")
    assert protocol.get("configuredHybridPq") == "true"
    assert (protocol.get("readiness") or {}).get("effectiveKex", {}).get("value") == "hybrid-pq"
    # The diff of the two scans names the movement.
    from depscan.lib import crypto_diff

    section = crypto_diff.section_for(before, after, [])
    assert section["movements"]["hybrid-group-added"] == 1
    assert section["movements"]["classical-kex-removed"] == 1


@pytest.mark.skipif(
    shutil.which("cdxgen") is None or shutil.which("node") is None or shutil.which("go") is None,
    reason="cdxgen, node and go are needed to scan the module and rescan it",
)
def test_the_version_step_turns_the_go_default_hybrid(tmp_path):
    tree = tmp_path / "go-tree"
    tree.mkdir()
    (tree / "go.mod").write_text(_GO_MOD)
    (tree / "main.go").write_text(_GO_MAIN)
    before_document = _cdxgen_scan(tree, tmp_path / "before-go.json", tree_type="go")
    before = crypto_view.view([], [], None, documents=[before_document])
    classical = [
        row for row in before.get("dependencies") or [] if row.get("tlsDefault") == "classical"
    ]
    assert classical, "the module holds a classical TLS default at the 1.22 directive"
    plan = crypto_plan.build_plan(before)
    runtime = [step for step in plan["steps"] if step["kind"] == "upgrade-runtime"]
    assert runtime, "the plan carries an upgrade-runtime step for the directive"
    step = runtime[0]
    match = re.match(
        r'^raise the "go" directive in (?P<file>go\.mod) to (?P<version>[\d.]+) or later$',
        step["command"],
    )
    assert match, step["command"]
    # Apply the step: raise the go directive the command names. Positive
    # control first.
    go_mod = tree / match["file"]
    text = go_mod.read_text(encoding="utf-8")
    new_text = re.sub(r"^go 1\.22$", f"go {match['version']}", text, flags=re.MULTILINE)
    assert new_text != text, "the directive raise changed go.mod"
    go_mod.write_text(new_text, encoding="utf-8")
    after_document = _cdxgen_scan(tree, tmp_path / "after-go.json", tree_type="go")
    after = crypto_view.view([], [], None, documents=[after_document])
    hybrid = [
        row
        for row in after.get("dependencies") or []
        if (row.get("tlsDefault") or "") == "hybrid-pq"
    ]
    assert hybrid, "the rescan states the hybrid-pq default at the raised directive"
    classical_after = [
        row for row in after.get("dependencies") or [] if row.get("tlsDefault") == "classical"
    ]
    assert not classical_after
    from depscan.lib import crypto_diff

    section = crypto_diff.section_for(before, after, [])
    assert section["movements"]["hybrid-group-added"] == 1


_GO_MOD_GODEBUG = """module example.com/harness

go 1.24

godebug tlsmlkem=0
"""

_GO_WORK = """go 1.22

use ./mod
"""


def _go_dependencies(view, tls_default):
    return [row for row in view.get("dependencies") or [] if row.get("tlsDefault") == tls_default]


@pytest.mark.skipif(
    shutil.which("cdxgen") is None or shutil.which("node") is None or shutil.which("go") is None,
    reason="cdxgen, node and go are needed to scan the copy and rescan it (without go cdxgen writes no go directive or godebug sources)",
)
def test_removing_the_godebug_line_turns_the_go_default_hybrid(tmp_path):
    tree = tmp_path / "go-godebug"
    tree.mkdir()
    (tree / "go.mod").write_text(_GO_MOD_GODEBUG)
    (tree / "main.go").write_text(_GO_MAIN)
    before_document = _cdxgen_scan(tree, tmp_path / "before.json", tree_type="go")
    before = crypto_view.view([], [], None, documents=[before_document])
    assert _go_dependencies(before, "classical"), "the godebug setting holds the default back"
    plan = crypto_plan.build_plan(before)
    assert not [s for s in plan["steps"] if s["kind"] == "upgrade-runtime"]
    settings = [s for s in plan["steps"] if s["kind"] == "change-setting"]
    assert len(settings) == 1
    match = re.match(
        r"^remove the godebug setting (?P<setting>\w+=\d) at (?P<file>\S+?):(?P<line>\d+)$",
        settings[0]["command"],
    )
    assert match, settings[0]["command"]
    target = tree / match["file"]
    lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
    index = int(match["line"]) - 1
    assert match["setting"] in lines[index], "the command names the line of the setting"
    del lines[index]
    target.write_text("".join(lines), encoding="utf-8")
    assert "godebug" not in target.read_text(encoding="utf-8")
    after_document = _cdxgen_scan(tree, tmp_path / "after.json", tree_type="go")
    after = crypto_view.view([], [], None, documents=[after_document])
    assert not _go_dependencies(after, "classical")
    assert _go_dependencies(after, "hybrid-pq")


@pytest.mark.skipif(
    shutil.which("cdxgen") is None or shutil.which("node") is None or shutil.which("go") is None,
    reason="cdxgen, node and go are needed to scan the copy and rescan it (without go cdxgen writes no go directive or godebug sources)",
)
def test_raising_the_go_work_line_turns_the_go_default_hybrid(tmp_path):
    tree = tmp_path / "go-work"
    (tree / "mod").mkdir(parents=True)
    (tree / "go.work").write_text(_GO_WORK)
    (tree / "mod" / "go.mod").write_text(_GO_MOD)
    (tree / "mod" / "main.go").write_text(_GO_MAIN)
    before_document = _cdxgen_scan(tree, tmp_path / "before.json", tree_type="go")
    before = crypto_view.view([], [], None, documents=[before_document])
    assert _go_dependencies(before, "classical")
    plan = crypto_plan.build_plan(before)
    runtime = [s for s in plan["steps"] if s["kind"] == "upgrade-runtime"]
    assert len(runtime) == 1, "the go.work line is the one edit"
    match = re.match(
        r'^raise the "go" directive in (?P<file>go\.work) to (?P<version>[\d.]+) or later$',
        runtime[0]["command"],
    )
    assert match, runtime[0]["command"]
    work = tree / match["file"]
    text = work.read_text(encoding="utf-8")
    new_text = re.sub(r"^go 1\.22$", f"go {match['version']}", text, flags=re.MULTILINE)
    assert new_text != text
    work.write_text(new_text, encoding="utf-8")
    after_document = _cdxgen_scan(tree, tmp_path / "after.json", tree_type="go")
    after = crypto_view.view([], [], None, documents=[after_document])
    assert not _go_dependencies(after, "classical")
    assert _go_dependencies(after, "hybrid-pq")
