import re

from theHarvester.lib.hostnames import normalize_scoped_hostname

# A drive path is matched first, so the \n in C:\sites\news.example.com is not read as a line break.
_ESCAPE = re.compile(
    r"""\b[A-Za-z]:(?:\\[^\\\s%"'<>|]*)+"""
    r'|\\\\|\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}|\\[nrt]'
    r'|%(?:25)*(?P<percent>[0-9A-Fa-f]{2})'
)
_NAME_CHARACTER = re.compile(r'[A-Za-z0-9.@_+-]')


def _replace_escape(match: re.Match[str]) -> str:
    if match[0][0] not in '\\%':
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
        candidates = re.findall(r"[a-zA-Z0-9.\-_+#~!$&']+@[a-zA-Z0-9.-]+", self.results)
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
