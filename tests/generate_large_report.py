# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Generate a large synthetic MRAM audit report for reader benchmarks."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import random
import zlib


def generate_report(path: Path, mib: int) -> str:
    fixture = Path(__file__).with_name("fixtures") / "report_formats_mram.json"
    report = json.loads(fixture.read_text(encoding="utf-8"))
    row = report.pop("runtime_sweep_results")[0]
    search = row["recovery_state_search"]
    rng = random.Random(0)
    with path.open("w", encoding="utf-8") as stream:
        stream.write(json.dumps(report)[:-1] + ', "runtime_sweep_results": [\n')
        index = 0
        while stream.tell() < mib * 1024 * 1024:
            data = rng.randbytes(24 * 1024)
            search["state_identity"] = hashlib.sha256(data).hexdigest()
            row["_pre_recovery_state"] = {
                "encoding": "zlib+base64",
                "base_address": "0x10000000",
                "zlib_b64": base64.b64encode(zlib.compress(data)).decode("ascii"),
            }
            if index:
                stream.write(",\n")
            stream.write(json.dumps(row))
            index += 1
        stream.write("\n]}\n")
    return search["state_identity"]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--mib", type=int, default=320)
    args = parser.parse_args()
    if args.mib < 1:
        parser.error("--mib must be positive")
    print(generate_report(args.output, args.mib))
