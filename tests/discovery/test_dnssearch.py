import pytest

from theHarvester.discovery import dnssearch


@pytest.mark.parametrize(
    ('ptr', 'expected'),
    [
        ('mail.example.com', ['mail.example.com']),
        ('example.com.', ['example.com']),
        ('MAIL.EXAMPLE.COM', ['mail.example.com']),
        ('mail.notexample.com', []),
        ('example.com.hosting.test', []),
        ('', []),
    ],
)
def test_reverse_lookup_keeps_only_names_of_the_target(ptr: str, expected: list[str]) -> None:
    local: list[str] = []
    overall: list[str] = []
    callback = dnssearch.generate_postprocessing_callback(target='example.com', local_results=local, overall_results=overall)

    callback(ptr)
    callback(ptr)

    assert local == expected
    assert overall == expected
