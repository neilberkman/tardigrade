#!/usr/bin/env python3
"""Pass arguments directly to the Robot driver in Renode's Linux archives."""

import json
import os
from pathlib import Path
import shutil
import sys


def renode_test_command(command: list[str]) -> list[str]:
    launcher = shutil.which(command[0])
    if launcher is None:
        return command
    root = Path(launcher).resolve().parent
    driver = root / "tests" / "run_tests.py"
    if not driver.is_file():
        return command

    for directory, executable in ((root, "renode"), (root / "bin", "Renode.dll")):
        config = directory / "Renode.runtimeconfig.json"
        if config.is_file():
            break
    else:
        return command
    runtime = json.loads(config.read_text(encoding="utf-8")).get("runtimeOptions", {})
    if runtime.get("tfm") != "net10.0":
        return command

    # The portable 1.17.1 launcher drops caller arguments. Both Linux
    # launchers also append a results directory that overrides the caller's.
    defaults = ["--css-file", str(driver.with_name("robot.css"))]
    location_options = {"--robot-framework-remote-server-full-directory",
                        "--robot-framework-remote-server-directory-prefix"}
    if not location_options.intersection(arg.split("=", 1)[0] for arg in command[1:]):
        defaults.extend(["--robot-framework-remote-server-full-directory", str(directory)])
    if executable == "renode":
        defaults.extend(["--robot-framework-remote-server-name", executable, "--exclude", "exclude_portable"])
    return [sys.executable, str(driver), *defaults, *command[1:]]


if __name__ == "__main__":
    if Path(__file__).name == "renode-test":
        # The validation image also exposes this entry point to Docker callers.
        arguments = [str(Path(__file__).with_name("renode-test.release")), *sys.argv[1:]]
    else:
        arguments = sys.argv[1:]
    command = renode_test_command(arguments)
    os.execvp(command[0], command)
