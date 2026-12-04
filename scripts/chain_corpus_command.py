"""Shared chain-corpus symbol resolver command contract."""


def validate_chain_corpus_symbol_command(command):
    """Return a validated resolver command with an optional source label."""
    if not isinstance(command, list) or len(command) not in (3, 4):
        raise ValueError(
            "chain corpus symbol command must be a list containing Python, "
            "helper, ELF, and an optional source label (3 or 4 elements)"
        )
    if any(not isinstance(item, str) or not item.strip() for item in command):
        raise ValueError(
            "chain corpus symbol command elements must be non-empty strings"
        )
    return list(command)


def build_chain_corpus_symbol_command(python, helper, elf, source_label=None):
    """Build the resolver command accepted by the host and Renode runtime."""
    command = [str(python), str(helper), str(elf)]
    if source_label is not None:
        command.append(str(source_label))
    return validate_chain_corpus_symbol_command(command)
