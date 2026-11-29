import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))

from renode_runner import prepare_renode_command


@pytest.mark.parametrize("portable", [True, False], ids=["portable", "framework-dependent"])
def test_renode_1_17_1_launcher_preserves_robot_arguments(tmp_path, portable):
    runner = tmp_path / "renode-test"
    runner.touch(mode=0o755)
    tests = tmp_path / "tests"
    tests.mkdir()
    driver = tests / "run_tests.py"
    driver.touch()
    server_directory = tmp_path if portable else tmp_path / "bin"
    server_directory.mkdir(exist_ok=True)
    (server_directory / "Renode.runtimeconfig.json").write_text(json.dumps({
        "runtimeOptions": {"tfm": "net10.0"},
    }))
    robot_args = ["--results-dir", str(tmp_path / "reports"), "--variable", "FAULT_AT:2", "test.robot"]

    command = prepare_renode_command(str(runner), [str(runner), *robot_args], tmp_path, {})

    assert command[:2] == [sys.executable, str(driver)]
    assert command[-len(robot_args):] == robot_args
    index = command.index("--robot-framework-remote-server-full-directory")
    assert command[index + 1] == str(server_directory)
    if portable:
        index = command.index("--robot-framework-remote-server-name")
        assert command[index + 1] == "renode"
