def test_preview_post_blocked(client):

    for route in ("/encrypt", "/decrypt"):

        response = client.post(
            route,
            data={"password": "demo-only"}
        )

        assert response.status_code == 405

def test_security_headers(client):

    response = client.get("/encrypt")

    assert response.headers[
        "X-Frame-Options"
    ] == "DENY"

    assert response.headers[
        "X-Content-Type-Options"
    ] == "nosniff"

    assert response.headers[
        "Cache-Control"
    ] == "no-store"

    csp = response.headers[
        "Content-Security-Policy"
    ]

    assert "script-src 'self'" in csp
    assert "form-action 'self'" in csp