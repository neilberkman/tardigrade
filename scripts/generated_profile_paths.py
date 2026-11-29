# SPDX-License-Identifier: Apache-2.0
"""Format asset paths for the generated runtime profiles."""

import json
import os
import re
from pathlib import Path


def format_profile_asset_path(
    path: Path,
    *,
    repo_root: Path,
    output_profile: Path | None,
) -> str:
    """Emit a YAML path using the same precedence as the profile loader."""
    resolved = path.resolve()
    value = resolved.as_posix()
    if resolved.is_relative_to(repo_root):
        value = resolved.relative_to(repo_root).as_posix()
    elif output_profile is not None:
        profile_dir = output_profile.parent.resolve()
        # An output symlink can be loaded at either its link or its target.
        if profile_dir == output_profile.resolve().parent:
            try:
                relative = Path(os.path.relpath(resolved, profile_dir))
            except ValueError:
                # A relative path is unavailable across drives.
                relative = resolved
            # The profile directory itself may still need to be created.
            value = relative.as_posix()
            for root in (repo_root, Path.cwd()):
                candidate = root / relative
                if candidate.exists():
                    if candidate.resolve() != resolved:
                        value = resolved.as_posix()
                    break

    # Keep ordinary paths byte-identical and quote paths with YAML syntax.
    if re.fullmatch(r"[-A-Za-z0-9_./+]+", value):
        return value
    return json.dumps(value, ensure_ascii=False)
