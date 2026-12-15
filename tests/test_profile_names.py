from __future__ import annotations

from neatsprint_iam.services.accounts import compose_full_name, split_full_name


def test_split_full_name_handles_single_and_compound_names() -> None:
    assert split_full_name("Ada Lovelace") == ("Ada", "Lovelace")
    assert split_full_name("Mary Jane Watson") == ("Mary", "Jane Watson")
    assert split_full_name("Cher") == ("Cher", "")
    assert split_full_name("  Ada   Lovelace  ") == ("Ada", "Lovelace")
    assert split_full_name("") == ("", "")


def test_compose_full_name_trims_and_collapses_spaces() -> None:
    assert compose_full_name("  Ada ", "  Lovelace  ") == "Ada Lovelace"
    assert compose_full_name("Ada", "") == "Ada"
    assert compose_full_name("Mary", "Jane   Watson") == "Mary Jane Watson"


def test_split_and_compose_round_trip() -> None:
    for full_name in ("Ada Lovelace", "Cher", "Mary Jane Watson"):
        first, last = split_full_name(full_name)
        assert compose_full_name(first, last) == full_name
