import pytest

from netrecon.safety import ScopeError, assert_in_scope, is_in_scope

LAB = ["192.168.56.0/24"]


def test_in_scope_single_ip():
    assert is_in_scope("192.168.56.101", LAB)


def test_in_scope_cidr_subset():
    assert is_in_scope("192.168.56.0/28", LAB)


def test_out_of_scope_public_ip():
    assert not is_in_scope("8.8.8.8", LAB)


def test_out_of_scope_other_private_net():
    assert not is_in_scope("10.0.0.5", LAB)


def test_assert_raises_on_public_target():
    with pytest.raises(ScopeError):
        assert_in_scope(["192.168.56.10", "1.1.1.1"], LAB)


def test_assert_raises_when_no_subnets_configured():
    with pytest.raises(ScopeError):
        assert_in_scope(["192.168.56.10"], [])


def test_hostname_target_is_rejected():
    # Hostnames can't be range-checked safely -> out of scope.
    assert not is_in_scope("scanme.nmap.org", LAB)


def test_assert_passes_for_in_scope():
    assert_in_scope(["192.168.56.10", "192.168.56.0/29"], LAB)  # no raise
