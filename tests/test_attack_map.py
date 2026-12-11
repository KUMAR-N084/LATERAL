"""Attack path drawing: a hop map for an incident, a summary for a campaign too big to draw login by login."""
import sys, pathlib; sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))  # run without installing
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

from app import core


def _steps(rows):
    return pd.DataFrame(rows, columns=["window", "user", "src_host", "dst_host", "new_pair", "red", "incident"])


def _texts(fig):
    return " | ".join(t.get_text() for t in fig.findobj(matplotlib.text.Text))


def _incident():
    rows = [(100, "U1", "C1", f"C{10 + i}", True, i < 3, 1) for i in range(5)]       # C1 starts, reaches five new computers
    rows += [(102, "U1", "C10", "C99", True, False, 1)]                               # C10 goes on to C99
    rows += [(100, "U1", "C7", "C8", False, False, 1)] * 4                            # usual logins from C7
    return _steps(rows)


def test_empty_input_draws_nothing():
    assert core.draw_graph(_steps([]), "x") is None
    assert core.draw_graph(None, "x") is None


def test_hop_map_shows_start_targets_second_hop_and_folded_usual_logins():
    fig = core.draw_graph(_incident(), "Incident 1")
    t = _texts(fig)
    assert "starts at" in t and "C1" in t
    assert "C10  +0h" in t and "C99  +2h" in t                     # hours since the first login on the map
    assert "where a reached computer goes on to" in t
    assert "4 usual logins to 1 computer" in t
    assert "red team login" in t
    plt.close(fig)


def test_targets_past_the_limit_fold_into_one_box():
    rows = [(100, "U1", "C1", f"C{10 + i}", True, i < 2, 1) for i in range(9)]
    fig = core.draw_graph(_steps(rows), "", max_edges=5)
    t = _texts(fig)
    assert "+4 more computers" in t and "C14  +0h" in t and "C15  +0h" not in t   # five shown, four folded
    plt.close(fig)


def test_hidden_labels_leave_no_red_team_text():
    fig = core.draw_graph(_incident(), "", show_red=False)
    assert "red team" not in _texts(fig).lower()
    plt.close(fig)


def test_many_starting_computers_switch_to_the_summary():
    rows = [(100 + i, f"U{i}", f"S{i}", f"T{i}{j}", True, i == 0, i) for i in range(6) for j in range(3)]
    fig = core.draw_graph(_steps(rows), "Campaign 7")
    t = _texts(fig)
    assert "Where the campaign's new logins start" in t
    assert "Campaign 7 (6 incidents, 6 accounts, 18 computers logged in to, 18 logins)" in t
    assert "Starting computer with the most red team logins" in t and "S0" in t
    plt.close(fig)
    fig = core.draw_graph(_steps(rows), "", show_red=False)
    assert "red team" not in _texts(fig).lower() and "Busiest starting computer" in _texts(fig)
    plt.close(fig)


def test_four_starting_computers_still_get_the_hop_map():
    rows = [(100, "U1", f"S{i}", f"T{i}", True, False, 1) for i in range(4)]
    fig = core.draw_graph(_steps(rows), "")
    assert "starts at" in _texts(fig) and "Where the campaign" not in _texts(fig)
    plt.close(fig)


def test_dark_theme_uses_the_dark_background():
    fig = core.draw_graph(_incident(), "", dark=True)
    assert matplotlib.colors.to_hex(fig.get_facecolor()) != "#ffffff"
    plt.close(fig)


def test_computers_with_only_usual_logins_share_one_row():
    rows = [(100, "U1", "C1", "C10", True, False, 1)]
    rows += [(100, "U1", f"Q{i}", "C50", False, False, 1) for i in range(5)]
    t = _texts(core.draw_graph(_steps(rows), ""))
    assert "5 other computers" in t and "5 usual logins to 1 computer" in t and "Q0" not in t
    plt.close("all")


def test_a_start_with_few_targets_leaves_its_rows_to_the_others():
    rows = [(100, "U1", "A", "A1", True, False, 1)] + [(101, "U1", "B", f"B{i:02d}", True, False, 1) for i in range(25)]
    t = _texts(core.draw_graph(_steps(rows), ""))
    assert "B17  +1h" in t and "B18  +1h" not in t and "+7 more computers" in t   # 1 + 18 + the fold row = 20 rows
    plt.close("all")


def test_scale_enlarges_the_text_but_not_the_figure():
    a, b = core.draw_graph(_incident(), ""), core.draw_graph(_incident(), "", scale=1.5)
    size = lambda f: max(t.get_fontsize() for t in f.findobj(matplotlib.text.Text) if t.get_text() == "C1")
    assert abs(size(b) / size(a) - 1.5) < 1e-9 and tuple(a.get_size_inches()) == tuple(b.get_size_inches())
    plt.close("all")


def test_one_hop_leaves_out_the_third_column():
    t = _texts(core.draw_graph(_incident(), "", hops=1))
    assert "where a reached computer goes on to" not in t and "C99" not in t and "C10  +0h" in t
    plt.close("all")


def test_failed_only_logins_are_folded_as_attempts_not_moves():
    s = _incident().assign(success=True)
    s = pd.concat([s, _steps([(101, "U1", "C1", "C77", True, False, 1)]).assign(success=False)], ignore_index=True)
    t = _texts(core.draw_graph(s, ""))
    assert "1 failed attempt to 1 computer" in t and "C77" not in t and "failed attempts (folded)" in t
    plt.close("all")


def test_exact_login_times_give_minutes():
    s = _incident()
    s["first_time"] = 100 * 3600 + np.arange(len(s)) * 61         # one login a minute and a second apart
    t = _texts(core.draw_graph(s, ""))
    assert "C10  +0h 00m" in t and "C11  +0h 01m" in t and "(+ time)" in t
    plt.close("all")
