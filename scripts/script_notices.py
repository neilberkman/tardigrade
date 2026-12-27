# Copyright (c) 2026 Neil Berkman
# SPDX-License-Identifier: Apache-2.0

"""Bounded setup-script notices shared by host Python and IronPython 2.7."""

import json
import os
import threading
import uuid

try:
    _text_type = unicode
    _integer_types = (int, long)
except NameError:
    _text_type = str
    _integer_types = (int,)

MAX_NOTICE_TEXT = 512
MAX_NOTICES = 64


def validate_notice_text(text):
    if not isinstance(text, _text_type):
        # IronPython scripts commonly use a Python 2 byte-string literal.
        if _text_type is not str and isinstance(text, str):
            text = text.decode('utf-8')
        else:
            raise TypeError('record_notice text must be text')
    if not text.strip():
        raise ValueError('record_notice text must not be empty')
    if len(text.encode('utf-32-le')) // 4 > MAX_NOTICE_TEXT:
        raise ValueError('record_notice text must be at most 512 characters')
    return text


def merge_notices(*sources):
    """Keep the first 64 texts in Unicode order and count unlisted calls."""
    counts = {}
    omitted = 0
    for source in sources:
        if source is None:
            continue
        if not isinstance(source, dict) or set(source) != set(('entries', 'omitted_calls')):
            raise ValueError('notices must contain entries and omitted_calls')
        value = source['omitted_calls']
        if isinstance(value, bool) or not isinstance(value, _integer_types) or value < 0:
            raise ValueError('notices.omitted_calls must be a nonnegative integer')
        omitted += value
        entries = source['entries']
        if not isinstance(entries, list) or len(entries) > MAX_NOTICES:
            raise ValueError('notices.entries must contain at most 64 entries')
        seen = set()
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != set(('text', 'calls')):
                raise ValueError('notice entries must contain text and calls')
            text = validate_notice_text(entry['text'])
            calls = entry['calls']
            if isinstance(calls, bool) or not isinstance(calls, _integer_types) or calls < 1:
                raise ValueError('notice calls must be a positive integer')
            if text in seen:
                raise ValueError('notice entries must have distinct texts')
            seen.add(text)
            counts[text] = counts.get(text, 0) + calls
    texts = sorted(counts, key=lambda text: text.encode("utf-8"))
    omitted += sum(counts[text] for text in texts[MAX_NOTICES:])
    return {
        'entries': [{'text': text, 'calls': counts[text]} for text in texts[:MAX_NOTICES]],
        'omitted_calls': omitted,
    }


def read_notices(directory):
    """Merge atomically published producer summaries from one audit directory."""
    sources = []
    for name in sorted(os.listdir(directory)):
        if name.endswith('.json'):
            with open(os.path.join(directory, name), 'r') as stream:
                sources.append(json.load(stream))
    return merge_notices(*sources)


class NoticeRecorder(object):
    """Publish one bounded producer summary after every successful call."""

    def __init__(self, directory):
        if not directory or not os.path.isdir(directory):
            raise RuntimeError('record_notice requires an audit notice directory; standalone scripts cannot carry notices')
        self.path = os.path.join(directory, uuid.uuid4().hex + '.json')
        self.summary = merge_notices()
        self.lock = threading.RLock()

    def record(self, text):
        text = validate_notice_text(text)
        with self.lock:
            summary = merge_notices(self.summary, {
                'entries': [{'text': text, 'calls': 1}], 'omitted_calls': 0,
            })
            temporary = self.path + '.tmp'
            with open(temporary, 'w') as stream:
                json.dump(summary, stream, ensure_ascii=True, sort_keys=True)
                stream.flush()
                os.fsync(stream.fileno())
            if hasattr(os, 'replace'):
                os.replace(temporary, self.path)
            else:
                from System.IO import File
                if File.Exists(self.path):
                    File.Replace(temporary, self.path, None)
                else:
                    File.Move(temporary, self.path)
            self.summary = summary


def notice_lines(summary):
    """Render one line per retained text, escaping control characters."""
    summary = merge_notices(summary)
    lines = ['NOTICE: ' + json.dumps(entry['text'], ensure_ascii=True)
             for entry in summary['entries']]
    if summary['omitted_calls']:
        lines.append('NOTICE: {} recording calls omitted by the notice limit'.format(
            summary['omitted_calls']))
    return lines
