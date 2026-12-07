from tools.f1_state_probe import session_status_name


def test_session_status_names_match_pinned_robust_toolbox_values():
    assert session_status_name(0) == "Zombie"
    assert session_status_name(1) == "Connecting"
    assert session_status_name(2) == "Connected"
    assert session_status_name(3) == "InGame"
    assert session_status_name(4) == "Disconnected"
    assert session_status_name(255) == "Unknown(255)"
