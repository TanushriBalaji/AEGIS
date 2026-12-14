"""Direct trace, request, and correlation-ID matches."""


def shared_identifiers(left: object, right: object) -> tuple[str, ...]:
    matches: list[str] = []
    for field, label in (
        ("trace_id", "shared_trace_id"),
        ("request_id", "shared_request_id"),
        ("correlation_id", "shared_correlation_id"),
    ):
        first = getattr(left, field, None)
        second = getattr(right, field, None)
        if isinstance(first, str) and first and first == second:
            matches.append(label)
    return tuple(matches)
