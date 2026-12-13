"""Every business event must be callable and emit exactly one record."""

import inspect
import logging

from basic_oauth2_server.events import Events


def _dummy_arguments(method) -> dict[str, object]:
    arguments: dict[str, object] = {}
    for name, parameter in inspect.signature(method).parameters.items():
        if name == "self":
            continue
        if parameter.annotation is int:
            arguments[name] = 1
        elif parameter.annotation is bool:
            arguments[name] = True
        else:
            arguments[name] = "value"
    return arguments


def test_every_event_is_used_and_emits_one_record(caplog):
    events = Events()
    methods = [
        name
        for name, value in inspect.getmembers(events, inspect.ismethod)
        if not name.startswith("_")
    ]
    assert methods

    with caplog.at_level(1, logger="basic_oauth2_server.events"):
        for name in methods:
            caplog.clear()
            method = getattr(events, name)
            method(**_dummy_arguments(method))
            records = [
                record
                for record in caplog.records
                if record.name == "basic_oauth2_server.events"
            ]
            assert len(records) == 1, f"{name} emitted {len(records)} records"
            assert records[0].levelno != logging.NOTSET, name
