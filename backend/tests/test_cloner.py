import pytest

from app.services.cloner import CloneError, validate_github_url


def test_valid_url_is_accepted():
    url = "https://github.com/octocat/Hello-World"
    assert validate_github_url(url) == url


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://github.com/a/b",
        "https://evil.com/a/b",
        "https://github.com/a",
        "file:///C:/Users/Hp",
        "--upload-pack=calc",
    ],
)
def test_bad_urls_are_rejected(bad_url):
    with pytest.raises(CloneError):
        validate_github_url(bad_url)