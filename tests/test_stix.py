# -*- coding: utf-8 -*-
"""Unit tests for taxii2_common.stix (no Splunk required)."""

import copy
import os
import sys
import time

import pytest

_BIN = os.path.abspath(
    os.path.join(os.path.dirname(__file__), os.pardir, "licoryx_taxii", "package", "bin")
)
if _BIN not in sys.path:
    sys.path.insert(0, _BIN)

from taxii2_common import stix  # noqa: E402
from taxii2_common.stix import (  # noqa: E402
    PatternError,
    enrich,
    event_time,
    extract_observables,
    format_timestamp,
    object_date_added,
    parse_pattern,
    parse_timestamp,
)


# ---------------------------------------------------------------------------
# extract_observables - basic mappings
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern, expected",
    [
        ("[ipv4-addr:value = '198.51.100.1']", {"ip": ["198.51.100.1"]}),
        ("[ipv4-addr:value = '198.51.100.0/24']", {"ip": ["198.51.100.0/24"]}),
        ("[ipv6-addr:value = '2001:db8::1']", {"ip": ["2001:db8::1"]}),
        ("[domain-name:value = 'evil.example.com']", {"domain": ["evil.example.com"]}),
        (
            "[url:value = 'http://evil.example.com/a?b=c&d=[e]']",
            {"url": ["http://evil.example.com/a?b=c&d=[e]"]},
        ),
        (
            "[file:hashes.'SHA-256' = 'aec070645fe53ee3b3763059376134f058cc337247c978add178b6ccdfb0019f']",
            {"file_hash": ["aec070645fe53ee3b3763059376134f058cc337247c978add178b6ccdfb0019f"]},
        ),
        (
            "[file:hashes.MD5 = 'd41d8cd98f00b204e9800998ecf8427e']",
            {"file_hash": ["d41d8cd98f00b204e9800998ecf8427e"]},
        ),
        (
            "[file:hashes.'SHA-1' = 'da39a3ee5e6b4b0d3255bfef95601890afd80709']",
            {"file_hash": ["da39a3ee5e6b4b0d3255bfef95601890afd80709"]},
        ),
        ("[file:hashes.ssdeep = '3:a+JraNvsgzsVqSwHq9:tJuOgzsko']",
         {"file_hash": ["3:a+JraNvsgzsVqSwHq9:tJuOgzsko"]}),
        ("[email-addr:value = 'bad@example.com']", {"email": ["bad@example.com"]}),
        ("[email-message:from_ref.value = 'phish@example.com']", {"email": ["phish@example.com"]}),
        ("[email-message:sender_ref.value = 'snd@example.com']", {"email": ["snd@example.com"]}),
        ("[file:name = 'invoice.pdf.exe']", {"file_name": ["invoice.pdf.exe"]}),
        ("[network-traffic:dst_ref.value = '203.0.113.5']", {"ip": ["203.0.113.5"]}),
        ("[network-traffic:src_ref.value = '203.0.113.6']", {"ip": ["203.0.113.6"]}),
        (
            "[mutex:name = 'Global\\\\XYZ']",
            {"other": ["mutex:name=Global\\XYZ"]},
        ),
        (
            "[process:command_line = 'cmd.exe /c whoami']",
            {"other": ["process:command_line=cmd.exe /c whoami"]},
        ),
        ("[network-traffic:dst_port = 443]", {"other": ["network-traffic:dst_port=443"]}),
        (
            "[email-message:subject = 'Invoice']",
            {"other": ["email-message:subject=Invoice"]},
        ),
    ],
)
def test_basic_mappings(pattern, expected):
    assert extract_observables(pattern) == expected


def test_return_key_order_is_stable():
    pattern = (
        "[file:name = 'a.exe'] AND [url:value = 'http://x'] AND "
        "[ipv4-addr:value = '1.2.3.4'] AND [x-foo:bar = 'baz']"
    )
    assert list(extract_observables(pattern).keys()) == ["ip", "url", "file_name", "other"]


def test_hash_keys_unquoted_and_lowercase_type_names():
    assert extract_observables("[file:hashes.sha256 = 'AB']") == {"file_hash": ["AB"]}
    assert extract_observables("[file:hashes.\"x\" = 'AB']") == {}  # double quotes invalid


def test_case_insensitive_object_type_and_keywords():
    pattern = "[IPv4-Addr:value = '1.1.1.1' or domain-name:value = 'a.b'] and [url:value = 'u']"
    assert extract_observables(pattern) == {"ip": ["1.1.1.1"], "domain": ["a.b"], "url": ["u"]}


# ---------------------------------------------------------------------------
# Operators
# ---------------------------------------------------------------------------


def test_in_set_yields_every_member():
    pattern = "[ipv4-addr:value IN ('10.0.0.1', '10.0.0.2', '10.0.0.1')]"
    assert extract_observables(pattern) == {"ip": ["10.0.0.1", "10.0.0.2"]}


def test_in_set_other_numbers():
    pattern = "[network-traffic:dst_port IN (80, 443)]"
    assert extract_observables(pattern) == {
        "other": ["network-traffic:dst_port=80", "network-traffic:dst_port=443"]
    }


def test_issubset_for_ip_yields_cidr():
    pattern = "[ipv4-addr:value ISSUBSET '198.51.100.0/24']"
    assert extract_observables(pattern) == {"ip": ["198.51.100.0/24"]}
    pattern = "[network-traffic:dst_ref.value ISSUBSET '203.0.113.0/24']"
    assert extract_observables(pattern) == {"ip": ["203.0.113.0/24"]}


def test_issubset_for_non_ip_yields_nothing():
    assert extract_observables("[x-thing:value ISSUBSET 'a']") == {}


@pytest.mark.parametrize(
    "pattern",
    [
        "[ipv4-addr:value != '1.2.3.4']",
        "[network-traffic:dst_port > 1024]",
        "[network-traffic:dst_port < 1024]",
        "[network-traffic:dst_port >= 1024]",
        "[network-traffic:dst_port <= 1024]",
        "[domain-name:value LIKE '%.evil.com']",
        "[url:value MATCHES '^https?://evil\\\\.com/.*$']",
        "[ipv4-addr:value ISSUPERSET '1.2.3.4']",
        "[ipv4-addr:value NOT = '1.2.3.4']",
        "[ipv4-addr:value NOT IN ('1.2.3.4', '5.6.7.8')]",
        "[ipv4-addr:value NOT ISSUBSET '10.0.0.0/8']",
        "[NOT ipv4-addr:value = '1.2.3.4']",
        "[NOT (ipv4-addr:value = '1.2.3.4' OR domain-name:value = 'a.com')]",
        "[EXISTS windows-registry-key:values]",
        "[NOT EXISTS file:hashes.MD5]",
    ],
)
def test_non_asserting_operators_yield_nothing(pattern):
    # Parses fine ...
    parse_pattern(pattern)
    # ... but yields no observables.
    assert extract_observables(pattern) == {}


def test_negation_only_affects_its_comparison():
    pattern = "[ipv4-addr:value NOT = '1.1.1.1' AND ipv4-addr:value = '2.2.2.2']"
    assert extract_observables(pattern) == {"ip": ["2.2.2.2"]}


def test_double_equals_tolerated():
    assert extract_observables("[ipv4-addr:value == '9.9.9.9']") == {"ip": ["9.9.9.9"]}


# ---------------------------------------------------------------------------
# Structure: AND/OR/FOLLOWEDBY, parentheses, qualifiers
# ---------------------------------------------------------------------------


def test_comparison_and_or_inside_brackets():
    pattern = (
        "[file:hashes.MD5 = 'aaa' OR file:hashes.'SHA-1' = 'bbb' "
        "AND file:name = 'x.dll']"
    )
    assert extract_observables(pattern) == {"file_hash": ["aaa", "bbb"], "file_name": ["x.dll"]}


def test_observation_operators_and_parentheses():
    pattern = (
        "([ipv4-addr:value = '1.1.1.1'] OR [ipv4-addr:value = '2.2.2.2']) "
        "FOLLOWEDBY ([domain-name:value = 'c2.example'] AND "
        "([url:value = 'http://c2.example/x'] OR [email-addr:value = 'a@b.c']))"
    )
    assert extract_observables(pattern) == {
        "ip": ["1.1.1.1", "2.2.2.2"],
        "domain": ["c2.example"],
        "url": ["http://c2.example/x"],
        "email": ["a@b.c"],
    }
    ast = parse_pattern(pattern)
    assert ast.operators == ["OR", "FOLLOWEDBY", "AND", "OR"]
    assert len(ast.observations) == 5


def test_nested_comparison_parentheses():
    pattern = "[(ipv4-addr:value = '1.1.1.1' OR (ipv4-addr:value = '2.2.2.2')) AND ipv4-addr:value != '3.3.3.3']"
    assert extract_observables(pattern) == {"ip": ["1.1.1.1", "2.2.2.2"]}


def test_qualifiers():
    pattern = (
        "([file:hashes.MD5 = 'abc'] REPEATS 5 TIMES WITHIN 300 SECONDS) "
        "FOLLOWEDBY [ipv4-addr:value = '1.2.3.4'] "
        "START t'2016-06-01T00:00:00Z' STOP t'2016-07-01T00:00:00Z'"
    )
    assert extract_observables(pattern) == {"file_hash": ["abc"], "ip": ["1.2.3.4"]}
    ast = parse_pattern(pattern)
    assert ("REPEATS", 5) in ast.qualifiers
    assert ("WITHIN", 300) in ast.qualifiers
    assert ("START", "2016-06-01T00:00:00Z", "2016-07-01T00:00:00Z") in ast.qualifiers
    assert ast.observations[0].qualifiers == [("REPEATS", 5), ("WITHIN", 300)]


def test_within_float_seconds():
    assert extract_observables("[a:b = 'c'] WITHIN 2.5 SECONDS") == {"other": ["a:b=c"]}
    assert parse_pattern("[a:b = 'c'] WITHIN 2.5 SECONDS").qualifiers == [("WITHIN", 2.5)]


@pytest.mark.parametrize(
    "pattern",
    [
        "[a:b = 'c'] WITHIN 0 SECONDS",
        "[a:b = 'c'] WITHIN SECONDS",
        "[a:b = 'c'] WITHIN 5",
        "[a:b = 'c'] REPEATS 0 TIMES",
        "[a:b = 'c'] REPEATS 2.5 TIMES",
        "[a:b = 'c'] REPEATS 3",
        "[a:b = 'c'] START '2016-01-01T00:00:00Z' STOP t'2016-01-01T00:00:00Z'",
        "[a:b = 'c'] START t'2016-01-01T00:00:00Z'",
        "[a:b = 'c'] START t'not a time' STOP t'2016-01-01T00:00:00Z'",
    ],
)
def test_bad_qualifiers_are_malformed(pattern):
    with pytest.raises(PatternError):
        parse_pattern(pattern)
    assert extract_observables(pattern) == {}


# ---------------------------------------------------------------------------
# Literals and escapes
# ---------------------------------------------------------------------------


def test_escaped_quote_and_backslash():
    pattern = r"[file:name = 'O\'Brien\\report.doc']"
    assert extract_observables(pattern) == {"file_name": ["O'Brien\\report.doc"]}


def test_string_containing_brackets_and_keywords():
    pattern = "[url:value = 'http://x/] AND [ipv4-addr:value = 9.9.9.9']"
    assert extract_observables(pattern) == {"url": ["http://x/] AND [ipv4-addr:value = 9.9.9.9"]}


def test_unknown_backslash_sequence_kept_verbatim():
    pattern = r"[file:parent_directory_ref.path = 'C:\Windows\Temp']"
    assert extract_observables(pattern) == {
        "other": ["file:parent_directory_ref.path=C:\\Windows\\Temp"]
    }


def test_typed_literals():
    assert extract_observables("[artifact:payload_bin = b'aGVsbG8=']") == {
        "other": ["artifact:payload_bin=aGVsbG8="]
    }
    assert extract_observables("[file:magic_number_hex = h'ffd8']") == {
        "other": ["file:magic_number_hex=ffd8"]
    }
    assert extract_observables("[file:created = t'2020-01-01T00:00:00Z']") == {
        "other": ["file:created=2020-01-01T00:00:00Z"]
    }


@pytest.mark.parametrize(
    "pattern",
    [
        "[file:magic_number_hex = h'ffd']",  # odd number of hex digits
        "[file:magic_number_hex = h'zz']",
        "[artifact:payload_bin = b'not base64!']",
        "[file:created = t'yesterday']",
    ],
)
def test_bad_typed_literals(pattern):
    assert extract_observables(pattern) == {}


def test_numbers_and_booleans():
    assert extract_observables("[file:size = 1024]") == {"other": ["file:size=1024"]}
    assert extract_observables("[x-a:score = -3]") == {"other": ["x-a:score=-3"]}
    assert extract_observables("[x-a:ratio = 0.5]") == {"other": ["x-a:ratio=0.5"]}
    assert extract_observables("[x-a:ratio = 1e3]") == {"other": ["x-a:ratio=1000.0"]}
    assert extract_observables("[windows-pebinary-ext:is_signed = true]") == {
        "other": ["windows-pebinary-ext:is_signed=true"]
    }
    assert extract_observables("[x-a:flag = FALSE]") == {"other": ["x-a:flag=false"]}


def test_list_indices_and_quoted_components_in_other():
    pattern = "[email-message:to_refs[*].value = 'v@x.y' AND x-a:list[2].'odd key' = 'q']"
    assert extract_observables(pattern) == {
        "other": ["email-message:to_refs[*].value=v@x.y", "x-a:list[2].'odd key'=q"]
    }


def test_registry_key_with_extensions():
    pattern = (
        "[windows-registry-key:key = 'HKEY_LOCAL_MACHINE\\\\SOFTWARE\\\\Run' AND "
        "file:extensions.'windows-pebinary-ext'.sections[*].entropy > 7.0]"
    )
    assert extract_observables(pattern) == {
        "other": ["windows-registry-key:key=HKEY_LOCAL_MACHINE\\SOFTWARE\\Run"]
    }


def test_unicode_values():
    pattern = u"[domain-name:value = 'xn--80ak6aa92e.com' OR domain-name:value = 'пример.рф'] AND [file:name = '請求書.exe']"
    assert extract_observables(pattern) == {
        "domain": ["xn--80ak6aa92e.com", u"пример.рф"],
        "file_name": [u"請求書.exe"],
    }


def test_empty_string_value_ignored():
    assert extract_observables("[domain-name:value = '']") == {}


def test_whitespace_variants():
    pattern = "\n\t[ ipv4-addr:value='1.2.3.4'  ]\r\nOR[domain-name:value\t=\t'x.y']  "
    assert extract_observables(pattern) == {"ip": ["1.2.3.4"], "domain": ["x.y"]}


# ---------------------------------------------------------------------------
# Realistic feed patterns
# ---------------------------------------------------------------------------


def test_misp_style_multi_hash():
    pattern = (
        "[file:name = 'putty.exe' AND file:hashes.MD5 = '5dd2a0a1e2b5f5b7f6e9b2a2d9f3e3c1' "
        "AND file:hashes.SHA1 = '1e1b2f9e2c3d4b5a6978a8b7c6d5e4f3a2b1c0d9' "
        "AND file:hashes.SHA256 = '9b6e5f4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f' "
        "AND file:size = 1048576]"
    )
    assert extract_observables(pattern) == {
        "file_hash": [
            "5dd2a0a1e2b5f5b7f6e9b2a2d9f3e3c1",
            "1e1b2f9e2c3d4b5a6978a8b7c6d5e4f3a2b1c0d9",
            "9b6e5f4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b9a8f7e6d5c4b3a2f1e0d9c8b7a6f",
        ],
        "file_name": ["putty.exe"],
        "other": ["file:size=1048576"],
    }


def test_misp_style_ip_port():
    pattern = "[network-traffic:dst_ref.type = 'ipv4-addr' AND network-traffic:dst_ref.value = '185.220.101.4' AND network-traffic:dst_port = '443']"
    assert extract_observables(pattern) == {
        "ip": ["185.220.101.4"],
        "other": [
            "network-traffic:dst_ref.type=ipv4-addr",
            "network-traffic:dst_port=443",
        ],
    }


def test_otx_style_url():
    pattern = "[url:value = 'https://login-micros0ft.example/owa/auth.php?x=1&y=\\'2\\'']"
    assert extract_observables(pattern) == {
        "url": ["https://login-micros0ft.example/owa/auth.php?x=1&y='2'"]
    }


def test_anomali_style_or_chain():
    ips = ["45.9.148.%d" % i for i in range(1, 30)]
    pattern = " OR ".join("[ipv4-addr:value = '%s']" % ip for ip in ips)
    assert extract_observables(pattern) == {"ip": ips}


def test_email_phish_indicator():
    pattern = (
        "[email-message:from_ref.value = 'billing@paypa1.example' AND "
        "email-message:subject = 'Your account is suspended' AND "
        "email-message:body_multipart[*].body_raw_ref.name = 'statement.zip']"
    )
    assert extract_observables(pattern) == {
        "email": ["billing@paypa1.example"],
        "other": [
            "email-message:subject=Your account is suspended",
            "email-message:body_multipart[*].body_raw_ref.name=statement.zip",
        ],
    }


def test_dedupe_preserves_first_occurrence_order_across_observations():
    pattern = (
        "[domain-name:value = 'b.com'] OR [domain-name:value = 'a.com'] OR "
        "[domain-name:value = 'b.com'] OR [domain-name:value IN ('c.com','a.com')]"
    )
    assert extract_observables(pattern) == {"domain": ["b.com", "a.com", "c.com"]}


# ---------------------------------------------------------------------------
# Malformed input never raises
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "pattern",
    [
        None,
        123,
        b"[ipv4-addr:value = '1.2.3.4']",
        ["[ipv4-addr:value = '1.2.3.4']"],
        "",
        "   ",
        "ipv4-addr:value = '1.2.3.4'",  # no brackets
        "[ipv4-addr:value = '1.2.3.4'",  # missing ]
        "[ipv4-addr:value = '1.2.3.4]",  # unterminated string
        "[ipv4-addr:value = '1.2.3.4\\",  # trailing backslash
        "[ipv4-addr:value '1.2.3.4']",  # no operator
        "[ipv4-addr = '1.2.3.4']",  # no path
        "[:value = '1.2.3.4']",
        "[ipv4-addr:value = ]",
        "[ipv4-addr:value =]",
        "[]",
        "[ipv4-addr:value = '1.2.3.4'] AND",
        "[ipv4-addr:value = '1.2.3.4'] [domain-name:value = 'x']",
        "[ipv4-addr:value = '1.2.3.4' AND]",
        "[ipv4-addr:value IN '1.2.3.4']",
        "[ipv4-addr:value IN ()]",
        "[ipv4-addr:value IN ('a',)]",
        "[ipv4-addr:value LIKE 5]",
        "([ipv4-addr:value = '1.2.3.4']",
        "[ipv4-addr:value = '1.2.3.4'])",
        "[ipv4-addr:value = \"1.2.3.4\"]",  # double quotes not valid
        "[ipv4-addr:value = 1.2.3.4]",
        "[a:b[x] = 'c']",
        "[a:b[] = 'c']",
        "[AND:value = 'c']",
        "[a:b ! 'c']",
        "[a:b = 'c'] @",
        u"[a:b = \uff11]",  # full-width digit is not a number
        "yara rule { strings: $a = \"x\" }",
        "alert tcp any any -> any any (msg:\"x\";)",
        "[" * 5000 + "a:b = 'c'" + "]" * 5000,
        "(" * 5000 + "[a:b = 'c']" + ")" * 5000,
    ],
)
def test_malformed_patterns_return_empty(pattern):
    assert extract_observables(pattern) == {}


def test_parse_pattern_raises_pattern_error_with_position():
    with pytest.raises(PatternError) as excinfo:
        parse_pattern("[ipv4-addr:value = '1.2.3.4'")
    assert excinfo.value.position is not None
    assert isinstance(excinfo.value, ValueError)


def test_very_long_but_valid_pattern():
    values = ", ".join("'10.%d.%d.1'" % (i // 256, i % 256) for i in range(5000))
    result = extract_observables("[ipv4-addr:value IN (%s)]" % values)
    assert len(result["ip"]) == 5000


def test_oversized_pattern_rejected(monkeypatch):
    monkeypatch.setattr(stix, "MAX_PATTERN_LENGTH", 10)
    assert extract_observables("[ipv4-addr:value = '1.2.3.4']") == {}


def test_extract_observables_logs_nothing(caplog):
    extract_observables("[broken")
    assert caplog.records == []


# ---------------------------------------------------------------------------
# Timestamps
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "value, expected",
    [
        ("1970-01-01T00:00:00Z", 0.0),
        ("2016-05-12T08:17:27.000Z", 1463041047.0),
        ("2016-05-12T08:17:27Z", 1463041047.0),
        ("2016-05-12T08:17:27.123Z", 1463041047.123),
        ("2016-05-12T08:17:27.1Z", 1463041047.1),
        ("2016-05-12T08:17:27.123456789Z", 1463041047.123456789),
        ("2016-05-12t08:17:27z", 1463041047.0),
        ("2016-05-12T10:17:27+02:00", 1463041047.0),
        ("2016-05-12T03:17:27-05:00", 1463041047.0),
        ("2016-05-12T03:17:27-0500", 1463041047.0),
        ("2016-05-12T10:17:27+02", 1463041047.0),
        ("2016-05-12T08:17:27", 1463041047.0),  # no offset -> UTC
        ("2016-05-12 08:17:27Z", 1463041047.0),
        ("2016-05-12T08:17:27.5+00:00", 1463041047.5),
        ("2016-05-12", 1463011200.0),
        ("2016-12-31T23:59:60Z", 1483228800.0),  # leap second
        ("  2016-05-12T08:17:27Z  ", 1463041047.0),
    ],
)
def test_parse_timestamp(value, expected):
    assert parse_timestamp(value) == pytest.approx(expected, abs=1e-6)


@pytest.mark.parametrize(
    "value",
    [
        None,
        "",
        "garbage",
        "2016-13-01T00:00:00Z",
        "2016-02-30T00:00:00Z",
        "2016-05-12T24:00:00Z",
        "2016-05-12T08:61:00Z",
        "2016-05-12T08:17:27+25:00",
        "2016-05-12T08:17:27ZZ",
        "16-05-12T08:17:27Z",
        "2016-05-12T08:17:27.Z",
        1463041047,
        {"a": 1},
        [],
        u"２０１６-05-12T08:17:27Z",  # full-width digits
    ],
)
def test_parse_timestamp_garbage(value):
    assert parse_timestamp(value) is None


def test_parse_timestamp_bytes():
    assert parse_timestamp(b"2016-05-12T08:17:27Z") == 1463041047.0
    assert parse_timestamp(b"\xff\xfe") is None


@pytest.mark.parametrize(
    "epoch, expected",
    [
        (0, "1970-01-01T00:00:00.000Z"),
        (1463041047.123, "2016-05-12T08:17:27.123Z"),
        (1463041047.9996, "2016-05-12T08:17:28.000Z"),
        (1463041047, "2016-05-12T08:17:27.000Z"),
    ],
)
def test_format_timestamp(epoch, expected):
    assert format_timestamp(epoch) == expected


def test_format_parse_roundtrip():
    for epoch in (0.0, 1.5, 1600000000.25, 1700000000.999):
        assert parse_timestamp(format_timestamp(epoch)) == pytest.approx(epoch, abs=1e-3)


def test_object_date_added():
    assert object_date_added({"date_added": "2020-01-01T00:00:00Z"}) == "2020-01-01T00:00:00Z"
    assert object_date_added({}) is None
    assert object_date_added({"date_added": ""}) is None
    assert object_date_added(None) is None


def test_event_time_fallback_order():
    obj = {
        "modified": "2020-01-03T00:00:00Z",
        "created": "2020-01-02T00:00:00Z",
        "date_added": "2020-01-01T00:00:00Z",
    }
    assert event_time(obj) == parse_timestamp("2020-01-03T00:00:00Z")
    del obj["modified"]
    assert event_time(obj) == parse_timestamp("2020-01-02T00:00:00Z")
    del obj["created"]
    assert event_time(obj) == parse_timestamp("2020-01-01T00:00:00Z")
    del obj["date_added"]
    before = time.time()
    assert before - 1 <= event_time(obj) <= time.time() + 1


def test_event_time_skips_unparseable_and_uses_enriched_date_added():
    obj = {"modified": "bogus", "created": None}
    enriched = enrich(obj, {"date_added": "2021-06-01T12:00:00.000Z"})
    assert event_time(enriched) == parse_timestamp("2021-06-01T12:00:00Z")
    assert event_time({"modified": "bogus", "created": "2019-01-01T00:00:00Z"}) == parse_timestamp(
        "2019-01-01T00:00:00Z"
    )


def test_event_time_non_dict():
    before = time.time()
    assert event_time(None) >= before - 1


# ---------------------------------------------------------------------------
# enrich
# ---------------------------------------------------------------------------

FEED_META = {
    "feed": "otx",
    "collection_id": "91a7b528-80eb-42ed-a74d-c6fbd5a26116",
    "collection_title": "High Value Indicators",
    "api_root": "https://taxii.example.com/api1/",
    "taxii_version": "2.1",
    "weight": "75",
    "threat_category": "malware",
}

INDICATOR = {
    "type": "indicator",
    "spec_version": "2.1",
    "id": "indicator--8e2e2d2b-17d4-4cbf-938f-98ee46b3cd3f",
    "created": "2016-04-06T20:03:48.000Z",
    "modified": "2016-04-06T20:03:48.000Z",
    "name": "Poison Ivy Malware",
    "pattern": "[file:hashes.'SHA-256' = 'ef537f25c895bfa782526529a9b63d97aa631564d5d789c2b765448c8635fb6c']",
    "pattern_type": "stix",
    "valid_from": "2016-01-01T00:00:00Z",
}


def test_enrich_indicator():
    original = copy.deepcopy(INDICATOR)
    out = enrich(INDICATOR, FEED_META)
    assert INDICATOR == original  # input untouched
    assert "x_splunk_taxii2" not in INDICATOR
    assert out is not INDICATOR
    for key, value in INDICATOR.items():
        assert out[key] == value
    assert out["x_splunk_taxii2"] == {
        "feed": "otx",
        "collection_id": FEED_META["collection_id"],
        "collection_title": "High Value Indicators",
        "api_root": "https://taxii.example.com/api1/",
        "taxii_version": "2.1",
        "weight": 75,
        "threat_category": "malware",
        "date_added": None,
        "file_hash": ["ef537f25c895bfa782526529a9b63d97aa631564d5d789c2b765448c8635fb6c"],
    }


def test_enrich_is_shallow_copy():
    obj = dict(INDICATOR, labels=["malicious-activity"])
    out = enrich(obj, FEED_META)
    assert out["labels"] is obj["labels"]


def test_enrich_stix20_indicator_without_pattern_type():
    obj = {
        "type": "indicator",
        "id": "indicator--1",
        "labels": ["malicious-activity"],
        "pattern": "[domain-name:value = 'evil.example'] OR [ipv4-addr:value = '1.2.3.4']",
        "date_added": "2020-02-02T02:02:02.000Z",
    }
    out = enrich(obj, dict(FEED_META, taxii_version="2.0"))
    meta = out["x_splunk_taxii2"]
    assert meta["domain"] == ["evil.example"]
    assert meta["ip"] == ["1.2.3.4"]
    assert meta["date_added"] == "2020-02-02T02:02:02.000Z"
    assert meta["taxii_version"] == "2.0"


@pytest.mark.parametrize("pattern_type", ["snort", "yara", "sigma", "suricata", "pcre", 5])
def test_enrich_non_stix_pattern_type_has_no_observables(pattern_type):
    obj = dict(INDICATOR, pattern_type=pattern_type, pattern="[ipv4-addr:value = '1.2.3.4']")
    meta = enrich(obj, FEED_META)["x_splunk_taxii2"]
    assert "ip" not in meta and "file_hash" not in meta


def test_enrich_pattern_type_case_insensitive():
    obj = dict(INDICATOR, pattern_type="STIX")
    assert "file_hash" in enrich(obj, FEED_META)["x_splunk_taxii2"]


def test_enrich_non_indicator_has_no_observables():
    obj = {
        "type": "malware",
        "id": "malware--1",
        "name": "x",
        "pattern": "[ipv4-addr:value = '1.2.3.4']",  # bogus, but must be ignored
    }
    meta = enrich(obj, FEED_META)["x_splunk_taxii2"]
    assert "ip" not in meta


def test_enrich_malformed_pattern():
    obj = dict(INDICATOR, pattern="[broken")
    meta = enrich(obj, FEED_META)["x_splunk_taxii2"]
    assert set(meta) == {
        "feed",
        "collection_id",
        "collection_title",
        "api_root",
        "taxii_version",
        "weight",
        "threat_category",
        "date_added",
    }


def test_enrich_missing_pattern():
    obj = {"type": "indicator", "id": "indicator--2"}
    assert "ip" not in enrich(obj, FEED_META)["x_splunk_taxii2"]


def test_enrich_defaults_and_bad_weight():
    meta = enrich({"type": "identity"}, {})["x_splunk_taxii2"]
    assert meta["weight"] == 60
    assert meta["threat_category"] == ""
    assert meta["feed"] is None
    assert enrich({}, {"weight": "abc"})["x_splunk_taxii2"]["weight"] == 60
    assert enrich({}, {"weight": 42.9})["x_splunk_taxii2"]["weight"] == 42
    assert enrich({}, {"weight": None})["x_splunk_taxii2"]["weight"] == 60
    assert enrich({}, None)["x_splunk_taxii2"]["weight"] == 60


def test_enrich_name_fallback_for_feed():
    assert enrich({}, {"name": "feedA"})["x_splunk_taxii2"]["feed"] == "feedA"


def test_enrich_overwrites_existing_block_in_copy_only():
    obj = {"type": "indicator", "x_splunk_taxii2": {"feed": "old"}}
    out = enrich(obj, FEED_META)
    assert out["x_splunk_taxii2"]["feed"] == "otx"
    assert obj["x_splunk_taxii2"] == {"feed": "old"}


def test_enrich_rejects_non_dict():
    with pytest.raises(TypeError):
        enrich("not an object", FEED_META)


def test_enrich_output_is_json_serialisable():
    import json

    obj = dict(INDICATOR, pattern=u"[file:name = '請求書.exe'] AND [x-a:b = 1.5]")
    out = enrich(obj, FEED_META)
    assert json.loads(json.dumps(out)) == out


def test_module_has_no_splunk_imports():
    with open(stix.__file__, "r") as handle:
        source = handle.read()
    for name in ("splunklib", "solnlib", "splunk.", "import_declare_test", "splunktaucclib"):
        assert ("import " + name) not in source and ("from " + name) not in source



def test_enrich_block_is_the_first_key_of_the_event():
    # Splunk's search-time JSON extraction only reads the first
    # limits.conf [spath] extraction_cutoff (5000) bytes of _raw.
    import json as _json
    obj = dict(INDICATOR, description="x" * 20000, x_splunk_taxii2={"stale": True})
    out = enrich(obj, FEED_META)
    raw = _json.dumps(out, separators=(",", ":"))
    assert list(out)[0] == "x_splunk_taxii2"
    assert raw.startswith('{"x_splunk_taxii2":{')
    assert raw.index('"feed"') < 5000
    assert "stale" not in out["x_splunk_taxii2"]
    assert out["description"] == obj["description"]
