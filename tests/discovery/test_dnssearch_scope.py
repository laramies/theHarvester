"""Reverse-DNS and output scope filters must respect the target boundary."""

from theHarvester.discovery.dnssearch import generate_postprocessing_callback


def _collect(target, hosts):
    local, overall = [], []
    callback = generate_postprocessing_callback(target=target, local_results=local, overall_results=overall)
    for host in hosts:
        callback(host)
    return local, overall


def test_subdomain_is_in_scope():
    local, overall = _collect('example.com', ['mail.example.com'])
    assert local == ['mail.example.com']
    assert overall == ['mail.example.com']


def test_suffix_collision_is_out_of_scope():
    # notexample.com merely ends with example.com: it is not under it
    local, overall = _collect('example.com', ['notexample.com'])
    assert local == []
    assert overall == []


def test_superdomain_and_sibling_are_out_of_scope():
    local, _overall = _collect('example.com', ['example.com.evil.net', 'anotherexample.com'])
    assert local == []


def test_deep_subdomain_is_in_scope():
    local, _overall = _collect('example.com', ['a.b.example.com'])
    assert local == ['a.b.example.com']


def test_case_and_trailing_dot_are_normalized():
    local, _overall = _collect('example.com', ['MAIL.Example.COM.'])
    assert local == ['mail.example.com']
