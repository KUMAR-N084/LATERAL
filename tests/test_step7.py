import pytest

from ifbaseline.model.experiment import SOURCES, feature_columns


def test_default_feature_columns_unchanged():
    cols = feature_columns(("auth", "proc"))
    assert cols[:len(SOURCES["auth"])] == SOURCES["auth"]
    assert cols[-2:] == ["has_auth", "has_proc"]
    assert len(feature_columns(("auth", "proc", "dns", "flow"))) == 26 + 4


def test_feature_subset_adds_flags_of_its_sources_only():
    cols = feature_columns(("auth", "proc", "dns", "flow"), features=["auth_src_hosts", "proc_rare_cnt"])
    assert cols == ["auth_src_hosts", "proc_rare_cnt", "has_auth", "has_proc"]


def test_unknown_feature_is_rejected():
    with pytest.raises(AssertionError):
        feature_columns(("auth",), features=["not_a_feature"])
