# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Bounded notice transport between runtime producers and the audit host."""

import json
from pathlib import Path
import sys

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scripts'))


def test_producers_deduplicate_and_sort_across_boots_and_workers(tmp_path):
    from script_notices import NoticeRecorder, read_notices

    first, second = NoticeRecorder(str(tmp_path)), NoticeRecorder(str(tmp_path))
    for text in ['zeta', 'alpha', 'zeta']:
        first.record(text)
    for text in ['beta', 'alpha']:
        second.record(text)
    assert read_notices(str(tmp_path)) == {
        'entries': [{'text': 'alpha', 'calls': 2}, {'text': 'beta', 'calls': 1},
                    {'text': 'zeta', 'calls': 2}], 'omitted_calls': 0,
    }


def test_bounds_are_independent_of_producer_order_and_merge_grouping(tmp_path):
    from script_notices import MAX_NOTICES, NoticeRecorder, merge_notices, read_notices

    texts = ['notice {:03d}'.format(i) for i in range(MAX_NOTICES + 9)]
    producers = [NoticeRecorder(str(tmp_path)) for _ in range(3)]
    for producer, order in zip(producers, [texts, list(reversed(texts)), texts[::2]]):
        for text in order:
            producer.record(text)
            producer.record(text)
    sources = [p.summary for p in producers]
    expected = read_notices(str(tmp_path))
    assert expected == merge_notices(*reversed(sources))
    assert expected == merge_notices(sources[0], merge_notices(*sources[1:]))
    assert [e['text'] for e in expected['entries']] == texts[:MAX_NOTICES]
    assert expected['omitted_calls'] == 2 * (9 + 9 + len(texts[MAX_NOTICES::2]))
    assert all(len(json.loads(p.read_text())['entries']) <= MAX_NOTICES
               for p in tmp_path.glob('*.json'))


@pytest.mark.parametrize('text,error', [('', ValueError), (' \n', ValueError),
                                      (None, TypeError), (7, TypeError),
                                      (b'bytes', TypeError), ('x' * 513, ValueError)])
def test_invalid_notice_text_raises_without_publishing(tmp_path, text, error):
    from script_notices import NoticeRecorder, read_notices

    recorder = NoticeRecorder(str(tmp_path))
    with pytest.raises(error, match='record_notice text'):
        recorder.record(text)
    assert read_notices(str(tmp_path)) == {'entries': [], 'omitted_calls': 0}


def test_missing_audit_transport_raises(tmp_path):
    from script_notices import NoticeRecorder

    with pytest.raises(RuntimeError, match='standalone scripts cannot carry notices'):
        NoticeRecorder(str(tmp_path / 'missing'))


def test_notice_output_escapes_multiline_and_control_text(tmp_path):
    from script_notices import NoticeRecorder, notice_lines, read_notices

    recorder = NoticeRecorder(str(tmp_path))
    recorder.record('input\nnot verified\x1b')
    recorder.record('input\nnot verified\x1b')
    assert notice_lines(read_notices(str(tmp_path))) == [
        'NOTICE: "input\\nnot verified\\u001b"',
    ]


def test_unicode_limit_and_order_match_across_producers(tmp_path):
    from script_notices import NoticeRecorder, read_notices

    first, second = NoticeRecorder(str(tmp_path)), NoticeRecorder(str(tmp_path))
    for text in ['\U0001f600' * 512, '\uffff', ' leading text ']:
        first.record(text)
    second.record('\uffff')
    assert [e['text'] for e in read_notices(str(tmp_path))['entries']] == [
        ' leading text ', '\uffff', '\U0001f600' * 512,
    ]
    with pytest.raises(ValueError, match='at most 512'):
        second.record('\U0001f600' * 513)


def test_transport_write_failure_reaches_the_script(tmp_path):
    from script_notices import NoticeRecorder

    directory = tmp_path / 'transport'
    directory.mkdir()
    recorder = NoticeRecorder(str(directory))
    directory.rmdir()
    with pytest.raises(OSError):
        recorder.record('input not verified')


def test_limit_output_reports_unlisted_recording_calls(tmp_path):
    from script_notices import MAX_NOTICES, NoticeRecorder, notice_lines

    recorder = NoticeRecorder(str(tmp_path))
    for i in range(MAX_NOTICES + 1):
        recorder.record('notice {:03d}'.format(i))
    recorder.record('notice {:03d}'.format(MAX_NOTICES))
    lines = notice_lines(recorder.summary)
    assert len(lines) == MAX_NOTICES + 1
    assert lines[-1] == 'NOTICE: 2 recording calls omitted by the notice limit'
