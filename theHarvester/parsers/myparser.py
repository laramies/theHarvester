import re

from theHarvester.lib.hostnames import normalize_scoped_hostname

# URL encoding turns the @ of an address into %40, so with a plain @ an escaped letter, digit or . - _ + is literal text.
_NAME_ESCAPE = r'%(?:25)*(?:2[BDEbde]|3[0-9]|[46][1-9A-Fa-f]|[57][0-9Aa]|5[Ff])'
_LITERAL_ESCAPE = rf"{_NAME_ESCAPE}(?=(?:[A-Za-z0-9.\-_+#~!$&']|{_NAME_ESCAPE}){{0,64}}@)"

# Paths and accounts are matched first, so \n is not a line break in D:\sites\news.example.com or CORP\nancy@example.com.
# A plain word before a single \n is read that way. After a full name, as in www.example.com\nmail.example.com, it is a break.
_WINDOWS_PATH = r"""(?:\b[A-Za-z]:|(?<![\w\\])\\\\[\w.-]+)(?:\\[^\\\s%"'<>|]*)+"""
_WORD_BEFORE_SEPARATOR = r'(?<![\w.-])[\w-]++\\(?=[nrt](?!\\[nrt]))'
_ESCAPE = re.compile(
    rf'(?P<keep>{_WINDOWS_PATH}|{_WORD_BEFORE_SEPARATOR}|{_LITERAL_ESCAPE})'
    r'|\\\\|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\[nrt]'
    r'|%(?:25)*(?P<percent>[0-9A-Fa-f]{2})'
)
_NAME_CHARACTER = re.compile(r'[A-Za-z0-9.@_+-]')


def _replace_escape(match: re.Match[str]) -> str:
    if match['keep']:
        return match[0]
    if (percent := match['percent']) and _NAME_CHARACTER.fullmatch(character := chr(int(percent, 16))):
        return character
    return ' '


def split_escapes(text: str) -> str:
    """Replace text escapes so their letters and digits do not join the name that follows."""
    return _ESCAPE.sub(_replace_escape, text)


class Parser:
    def __init__(self, results, word) -> None:
        self.results = results
        self.word = word

    async def generic_clean(self) -> None:
        self.results = (
            split_escapes(self.results)
            .replace('<em>', '')
            .replace('<b>', '')
            .replace('</b>', '')
            .replace('</em>', '')
            .replace('<strong>', '')
            .replace('</strong>', '')
            .replace('<wbr>', '')
            .replace('</wbr>', '')
        )

        for search in (
            '<',
            '>',
            ':',
            '=',
            ';',
            '&',
            '/',
            '\\',
        ):
            self.results = self.results.replace(search, ' ')

    async def emails(self):
        await self.generic_clean()
        candidates = re.findall(r"(?:[a-zA-Z0-9.\-_+#~!$&']|%[0-9A-Fa-f]{2})+@[a-zA-Z0-9.-]+", self.results)
        emails: set[str] = set()
        for candidate in candidates:
            local_part, domain = candidate.lstrip('.').lower().split('@', maxsplit=1)
            if normalized_domain := normalize_scoped_hostname(domain, self.word):
                emails.add(f'{local_part}@{normalized_domain}')
        return emails

    async def hostnames(self):
        await self.generic_clean()
        candidates = re.findall(r'[a-zA-Z0-9.-]+', self.results)
        hostnames = {
            normalized for candidate in candidates if (normalized := normalize_scoped_hostname(candidate.strip('.'), self.word))
        }
        return sorted(hostnames)
