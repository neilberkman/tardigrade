"""Preserve Robot's timeout flag across the subprocess execution boundary."""

import json
from pathlib import Path


def failure_path(result_file):
    return Path(str(result_file) + '.runner_failure.json')


def read_failure(result_file):
    path = failure_path(result_file)
    if not path.exists():
        return None
    failure = json.loads(path.read_text(encoding='utf-8'))
    if not isinstance(failure, dict) or failure.get('kind') not in ('command_error', 'timeout'):
        raise ValueError('invalid runner failure record: {}'.format(path))
    return failure


def _run_checked(result_file, keyword, action):
    try:
        return action()
    except Exception as exc:
        # Robot ExecutionFailed carries this flag independently of its message.
        failure = {'kind': 'timeout' if bool(getattr(exc, 'timeout', False)) else 'command_error',
                   'keyword': str(keyword), 'error': str(exc)}
        path = failure_path(result_file)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(path.suffix + '.tmp')
        temporary.write_text(json.dumps(failure), encoding='utf-8')
        temporary.replace(path)
        raise


def run_checked_keyword(result_file, keyword, *arguments):
    # Imported only in live Robot runs. Host tests exercise the same failure
    # transport without depending on Robot Framework being installed.
    from robot.libraries.BuiltIn import BuiltIn
    return _run_checked(result_file, keyword,
                        lambda: BuiltIn().run_keyword(keyword, *arguments))
