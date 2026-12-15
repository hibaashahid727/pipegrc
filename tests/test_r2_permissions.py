from app.detection.rules import check_r2


def test_id_token_permission_is_not_a_secret():
    workflow = {'permissions': {'id-token': 'write', 'contents': 'read'}}
    assert check_r2(workflow) == []
