"""Provenance checks shared by host and embedded stage measurements."""

try:
    _INTEGER_TYPES = (int, long)
except NameError:
    _INTEGER_TYPES = (int,)


def stage_measurement_context(prefix, evaluation_mode, phase, baseline, outcomes):
    return {
        'prefix': prefix,
        'evaluation_mode': evaluation_mode,
        'phase': phase,
        'baseline': baseline,
        'outcomes': outcomes,
    }


def completed_stage_measurement(context, counts):
    return {
        'source': 'stage_probe',
        'context': context,
        'completed': True,
        'bounded': False,
        'counts': dict(counts),
    }


def reusable_stage_measurement(entry, context):
    """Accept only a complete, uncapped probe of the identical stage context."""
    if not isinstance(entry, dict) or not isinstance(context, dict):
        return False
    if set(context) != set(('prefix', 'evaluation_mode', 'phase', 'baseline', 'outcomes')):
        return False
    if (entry.get('source') != 'stage_probe'
            or entry.get('context') != context
            or entry.get('completed') is not True
            or entry.get('bounded') is not False):
        return False
    counts = entry.get('counts')
    return isinstance(counts, dict) and all(
        isinstance(counts.get(kind), _INTEGER_TYPES)
        and not isinstance(counts[kind], bool) and counts[kind] >= 0
        for kind in ('program', 'erase')
    )
