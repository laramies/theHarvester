#!/usr/bin/env python3
# coding=utf-8

import pytest

from theHarvester.parsers import myparser


class TestMyParser(object):
    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('word', 'expected'),
        [
            ('Example.COM.', {'admin@example.com', 'lead@sub.example.com', 'owner@www.example.com'}),
            ('WWW.Example.COM.', {'owner@www.example.com'}),
        ],
    )
    async def test_emails_respect_target_label_boundaries(self, word: str, expected: set[str]) -> None:
        results = 'Admin@Example.COM***admin@notexample.com***.Lead@Sub.Example.COM.***owner@WWW.Example.COM***other@outside.test'
        parse = myparser.Parser(results, word)
        assert await parse.emails() == expected

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('word', 'expected'),
        [
            ('Example.COM.', {'api.example.com', 'example.com', 'sub.example.com', 'www.example.com'}),
            ('WWW.Example.COM.', {'www.example.com'}),
        ],
    )
    async def test_hostnames_respect_target_label_boundaries(self, word: str, expected: set[str]) -> None:
        results = 'Example.COM. API.Example.COM. badexample.com outside.test sub.example.com WWW.Example.COM.'
        parse = myparser.Parser(results, word)
        assert set(await parse.hostnames()) == expected

    @pytest.mark.asyncio
    async def test_hostnames_remove_uppercase_encoded_slash(self) -> None:
        parse = myparser.Parser('%2Fencrypted.google.com', 'google.com')

        assert await parse.hostnames() == ['encrypted.google.com']

    @pytest.mark.asyncio
    @pytest.mark.parametrize('encoded_colon', ['%3a', '%3A'])
    async def test_emails_split_on_encoded_colon(self, encoded_colon: str) -> None:
        parse = myparser.Parser(f'mailto{encoded_colon}john@example.com', 'example.com')

        assert await parse.emails() == {'john@example.com'}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'escape',
        ['\\n', '\\r\\n', '\\t', '\\u0022', '\\u003c', '\\x3c', '%0A', '%20', '%22', '%3c', '%3d', '%252F', '%25252F'],
    )
    async def test_escapes_do_not_join_the_following_name(self, escape: str) -> None:
        text = f'Help:{escape}support@example.com {escape}docs.example.com'

        assert await myparser.Parser(text, 'example.com').emails() == {'support@example.com'}
        assert await myparser.Parser(text, 'example.com').hostnames() == ['docs.example.com', 'example.com']

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('text', 'expected'),
        [
            ('jane%40example.com', 'jane@example.com'),
            ('jane%2Bnews%40example%2Ecom', 'jane+news@example.com'),
            ('jane%2540example.com', 'jane@example.com'),
        ],
    )
    async def test_percent_encoded_name_characters_are_decoded(self, text: str, expected: str) -> None:
        assert await myparser.Parser(text, 'example.com').emails() == {expected}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        'address',
        ['sales%41@example.com', 'sales%2541@example.com', 'sales%41%42@example.com', 'sales%2btag@example.com'],
    )
    async def test_literal_percent_in_an_address_is_kept(self, address: str) -> None:
        text = f'Contact {address}, "Help:\\n{address}" or <{address}>'

        assert await myparser.Parser(text, 'example.com').emails() == {address}

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ('text', 'expected'),
        [
            ('C:\\new.example.com', 'new.example.com'),
            ('physicalPath="D:\\sites\\test.example.com"', 'test.example.com'),
            ('C:\\\\sites\\\\news.example.com', 'news.example.com'),
            ('\\\\nas.example.com\\share', 'nas.example.com'),
        ],
    )
    async def test_windows_paths_keep_the_first_letter_of_a_name(self, text: str, expected: str) -> None:
        assert await myparser.Parser(text, 'example.com').hostnames() == [expected]

    @pytest.mark.asyncio
    async def test_literal_backslash_does_not_shorten_a_name(self) -> None:
        path = 'inetpub\\sites\\news.example.com \\\\nas.example.com\\test.example.com'

        assert await myparser.Parser(path, 'example.com').hostnames() == [
            'nas.example.com',
            'news.example.com',
            'test.example.com',
        ]
        assert await myparser.Parser('CORP\\nancy@example.com', 'example.com').emails() == {'nancy@example.com'}

    @pytest.mark.asyncio
    async def test_line_breaks_between_names_are_escapes(self) -> None:
        text = '"www.example.com\\nmail.example.com\\tdocs.example.com" "Thanks\\r\\nnews.example.com"'

        assert await myparser.Parser(text, 'example.com').hostnames() == [
            'docs.example.com',
            'mail.example.com',
            'news.example.com',
            'www.example.com',
        ]

    @pytest.mark.asyncio
    async def test_empty_target_fails_closed(self) -> None:
        parse = myparser.Parser('admin@example.com api.example.com', '')

        assert await parse.emails() == set()
        assert await parse.hostnames() == []


if __name__ == "__main__":
    pytest.main()
