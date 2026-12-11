import pandas as pd

from ifbaseline.reconstruct.graph import (SHARED_USERS, campaign_steps, evaluate, event_time, incident_edges, link_campaigns,
                                          link_pairs, mark_strong, redteam_edges, training_history)


def _auth():
    return pd.DataFrame([
        # training (window <= 10): U1 usually logs C1 -> C2; many users log in to the server S
        ("U1", 5, "C1", "C2"), ("U2", 5, "C3", "S"), ("U3", 6, "C4", "S"), ("U4", 7, "C5", "S"),
        # later hours
        ("U1", 20, "C1", "C2"),   # old pair
        ("U1", 20, "C1", "C7"),   # new pair: U1 arrives at C7
        ("U1", 20, "C1", "C1"),   # login to itself: not movement
        ("U2", 22, "C7", "C8"),   # new pair: U2 leaves C7 two hours later -> same campaign as U1
        ("U3", 40, "C7", "C9"),   # leaves C7 twenty hours later -> too late with gap 6
        ("U4", 21, "S", "C10"),   # both U4 and U5 touch the busy server S
        ("U5", 20, "C11", "S"),
    ], columns=["user", "window", "src_host", "dst_host"])


def _alerts():
    return pd.DataFrame({"user": ["U1", "U2", "U3", "U4", "U5"], "window": [20, 22, 40, 21, 20],
                         "incident": [1, 2, 3, 4, 5]})


def test_incident_edges_flags_new_pairs_and_drops_self_logins():
    pairs, _ = training_history(_auth(), train_last_window=10)
    e = incident_edges(_alerts(), _auth(), pairs)
    u1 = e[e.user == "U1"].set_index("dst_host")
    assert "C1" not in u1.index
    assert not u1.loc["C2", "new_pair"] and u1.loc["C7", "new_pair"]


def test_campaigns_join_through_a_shared_computer_within_the_gap_only():
    auth = _auth()
    pairs, pop = training_history(auth, 10)
    e = incident_edges(_alerts(), auth, pairs)
    c = link_campaigns(e, gap=6, popularity=pop, hub_users=2)
    assert c[1] == c[2]          # U1 arrives at C7, U2 leaves C7 two hours later
    assert c[3] != c[1]          # U3 leaves C7 too late
    assert c[4] != c[5]          # the busy server S does not join U4 and U5
    c_open = link_campaigns(e, gap=6, popularity=pop, hub_users=10)
    assert c_open[4] == c_open[5]  # with a higher threshold S is no longer treated as busy


def test_evaluate_matches_red_team_edges_exactly():
    auth = _auth()
    pairs, pop = training_history(auth, 10)
    e = incident_edges(_alerts(), auth, pairs)
    c = link_campaigns(e, gap=6, popularity=pop, hub_users=2)
    red = redteam_edges(pd.DataFrame({"time": [20 * 3600 + 5, 22 * 3600 + 9, 30 * 3600],
                                      "user": ["U1@DOM1", "U2@DOM1", "U6@DOM1"],
                                      "src_host": ["C1", "C7", "C1"], "dst_host": ["C7", "C8", "C2"]}))
    out, ee, camp = evaluate(e, c, red, (11, 50))
    assert out["red_edges"] == 3 and out["red_edges_found"] == 2
    assert abs(out["edge_recall"] - 2 / 3) < 1e-9
    assert out["red_share_new_pair"] == 1.0
    assert out["max_red_users_in_one_campaign"] == 2
    steps = campaign_steps(ee, c[1])
    assert list(steps["user"]) == ["U1", "U1", "U2"] and steps.loc[0, "new_pair"]


def test_join_on_shared_source_computer():
    """Two incidents that leave the same computer within the gap join one campaign only with join='source' (added after Review-2)."""
    import pandas as pd
    from ifbaseline.reconstruct.graph import link_campaigns
    e = pd.DataFrame({"incident": [1, 2, 3], "window": [10, 13, 40], "src_host": ["C9", "C9", "C9"],
                      "dst_host": ["C1", "C2", "C3"], "new_pair": [True, True, True]})
    first = link_campaigns(e, gap=6, join="arrive")
    assert first.nunique() == 3                                    # nobody arrives at C9, so the first rule joins nothing
    src = link_campaigns(e, gap=6, join="source")
    assert src[1] == src[2] and src[3] != src[1]                   # 3 leaves C9 30 hours later: too late
    busy = link_campaigns(e, gap=6, popularity=pd.Series({"C9": 400}), hub_users=50, join="source")
    assert busy.nunique() == 3                                     # a busy computer is never used for joining


def test_strong_edge_needs_new_pair_success_and_a_rare_destination():
    e = pd.DataFrame({"dst_host": ["R", "R", "R", "BUSY"], "new_pair": [True, False, True, True],
                      "success": [True, True, False, True]})
    strong = mark_strong(e, pd.Series({"R": 3, "BUSY": 400}), rare_users=10)["strong"].tolist()
    assert strong == [True, False, False, False]   # old pair, failed-only attempt and busy destination are not strong


def _timed(rows):
    """rows: (incident, src, dst, success, first_attempt_second, first_success_second)"""
    e = pd.DataFrame(rows, columns=["incident", "src_host", "dst_host", "success", "first_time", "first_ok_time"])
    return e.assign(window=e["first_time"] // 3600, new_pair=True)


def test_exact_times_keep_arrive_then_leave_in_order_and_within_six_hours():
    h = 3600
    same_hour_wrong_order = _timed([(1, "A", "C", True, 10 * h + 3000, 10 * h + 3000), (2, "C", "D", True, 10 * h + 600, 10 * h + 600)])
    assert link_campaigns(same_hour_wrong_order).nunique() == 2            # B left C before A reached it
    hourly = same_hour_wrong_order.drop(columns=["first_time", "first_ok_time"])
    assert link_campaigns(hourly).nunique() == 1                           # whole hours cannot tell the order
    six_and_a_half = _timed([(1, "A", "C", True, 10 * h, 10 * h), (2, "C", "D", True, 16 * h + 1800, 16 * h + 1800)])
    assert link_campaigns(six_and_a_half).nunique() == 2                   # 6 h 30 min apart, hours say 6
    in_time = _timed([(1, "A", "C", True, 10 * h, 10 * h), (2, "C", "D", True, 15 * h + 3500, 15 * h + 3500)])
    assert link_campaigns(in_time).nunique() == 1


def test_a_failed_attempt_reaches_nothing_and_arrival_is_the_first_success():
    h = 3600
    failed = _timed([(1, "A", "C", False, 10 * h, None), (2, "C", "D", True, 11 * h, 11 * h)])
    assert link_campaigns(failed).nunique() == 2
    late_success = _timed([(1, "A", "C", True, 10 * h, 10 * h + 2400), (2, "C", "D", True, 10 * h + 1200, 10 * h + 1200)])
    assert event_time(late_success).tolist() == [10 * h + 2400, 10 * h + 1200]
    assert link_campaigns(late_success).nunique() == 2                     # B left before A's first success


def test_source_join_uses_seconds():
    h = 3600
    near = _timed([(1, "C", "D", True, 10 * h, 10 * h), (2, "C", "E", True, 15 * h + 3599, 15 * h + 3599)])
    far = _timed([(1, "C", "D", True, 10 * h, 10 * h), (2, "C", "E", True, 16 * h + 1, 16 * h + 1)])
    assert link_campaigns(near, join="source").nunique() == 1
    assert link_campaigns(far, join="source").nunique() == 2


def test_ambiguous_links_are_marked_lower_confidence():
    h = 3600
    clear = _timed([(1, "A", "C", True, 10 * h, 10 * h), (2, "C", "D", True, 11 * h, 11 * h)])
    lk = link_pairs(clear, popularity=pd.Series({"C": 2}))
    assert lk[["incident", "incident2", "host", "confidence"]].values.tolist() == [[1, 2, "C", "higher"]]
    same_second = _timed([(1, "A", "C", True, 10 * h, 10 * h), (2, "C", "D", True, 10 * h, 10 * h)])
    assert link_pairs(same_second)["reason"].tolist() == ["same second"]          # order of the two logins not certain
    hourly = clear.drop(columns=["first_time", "first_ok_time"])
    assert link_pairs(hourly)["reason"].tolist() == ["whole-hour times"]
    shared = link_pairs(clear, popularity=pd.Series({"C": SHARED_USERS + 1}))
    assert shared["confidence"].tolist() == ["lower"] and shared["reason"].tolist() == ["shared computer"]
    # marking a link does not change which incidents are joined
    assert link_campaigns(clear, popularity=pd.Series({"C": SHARED_USERS + 1})).nunique() == 1


def _mixed(rows):
    """rows: (incident, src, dst, success, hour, first_attempt_second or None, first_success_second or None)"""
    e = pd.DataFrame(rows, columns=["incident", "src_host", "dst_host", "success", "window", "first_time", "first_ok_time"])
    return e.astype({"first_time": "float64", "first_ok_time": "float64"}).assign(new_pair=True)


def test_one_edge_without_an_exact_time_does_not_change_other_links():
    """Requirement 5 (7 Dec 2026): before, one missing time sent every link to whole hours."""
    h = 3600
    wrong_order = [(1, "A", "C", True, 10, 10 * h + 3000, 10 * h + 3000), (2, "C", "D", True, 10, 10 * h + 600, 10 * h + 600)]
    unrelated = [(3, "X", "Y", True, 4, None, None)]
    e = _mixed(wrong_order + unrelated)
    assert link_pairs(e).empty and link_campaigns(e).nunique() == 3          # B left C before A reached it: still no link
    in_order = [(1, "A", "C", True, 10, 10 * h + 600, 10 * h + 600), (2, "C", "D", True, 11, 11 * h, 11 * h)]
    lk = link_pairs(_mixed(in_order + unrelated))
    assert lk[["incident", "incident2", "exact", "confidence", "reason"]].values.tolist() == [[1, 2, True, "higher", ""]]
    assert lk[["t", "t2"]].values.tolist() == [[10 * h + 600, 11 * h]]           # the exact seconds are kept


def test_only_the_link_missing_a_time_falls_back_to_whole_hours():
    h = 3600
    e = _mixed([(1, "A", "C", True, 10, 10 * h + 600, 10 * h + 600), (2, "C", "D", True, 11, 11 * h, 11 * h),
                (3, "B", "E", True, 20, 20 * h + 100, 20 * h + 100), (4, "E", "F", True, 20, None, None)])
    lk = link_pairs(e).set_index("incident")
    assert bool(lk.loc[1, "exact"]) and lk.loc[1, "confidence"] == "higher"
    assert not bool(lk.loc[3, "exact"]) and lk.loc[3, "reason"] == "whole-hour times" and lk.loc[3, "t2"] == 20 * h


def test_whole_hours_still_reject_a_departure_in_an_earlier_hour():
    h = 3600
    e = _mixed([(1, "A", "C", True, 10, 10 * h + 600, 10 * h + 600), (2, "C", "D", True, 9, None, None)])
    assert link_pairs(e).empty                                                 # left C an hour before A arrived
    late = _mixed([(1, "A", "C", True, 10, None, None), (2, "C", "D", True, 17, 17 * h, 17 * h)])
    assert link_pairs(late).empty                                              # 7 hours later: beyond the 6-hour gap


def test_failed_attempts_reach_nothing_and_weaken_a_departure():
    h = 3600
    failed_arrival = _mixed([(1, "A", "C", False, 10, 10 * h, None), (2, "C", "D", True, 11, 11 * h, 11 * h)])
    assert link_pairs(failed_arrival).empty                                    # a failed login reaches nothing
    failed_departure = _mixed([(1, "A", "C", True, 10, 10 * h, 10 * h), (2, "C", "D", False, 11, 11 * h, None)])
    lk = link_pairs(failed_departure)
    assert lk[["confidence", "reason"]].values.tolist() == [["lower", "failed attempts only"]]
    both = link_pairs(failed_departure.drop(columns=["first_time", "first_ok_time"]), popularity=pd.Series({"C": SHARED_USERS + 1}))
    assert both["reason"].tolist() == ["whole-hour times; failed attempts only; shared computer"]   # every reason is listed
