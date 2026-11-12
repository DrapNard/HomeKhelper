"""Strict parsing helpers for OpenVSCode runtime inspection output."""


def all_capabilities_are_dropped(value: object) -> bool:
    """Accept the Docker/Podman spelling of dropping all capabilities only."""
    return (
        isinstance(value, list)
        and len(value) == 1
        and isinstance(value[0], str)
        and value[0].casefold() == "all"
    )


def effective_capabilities_are_zero(value: str) -> bool:
    """Accept a Linux CapEff mask only when every bit is clear."""
    value = value.strip().lower()
    return bool(value) and all(character == "0" for character in value)


def no_new_privileges_is_enabled(value: str) -> bool:
    """Accept the Linux proc status value only when NNP is set."""
    return value.strip() == "1"
