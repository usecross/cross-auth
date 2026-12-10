from urllib.parse import urlparse, urlunparse


def construct_relative_url(
    url: str, new_segment: str, base_url: str | None = None
) -> str:
    """Replace the last path segment of ``url`` with ``new_segment``.

    With ``base_url``, the result takes its scheme and host and is prefixed
    with its path: behind a reverse proxy or in a container, the internal
    request URL differs from the external one.
    """
    parsed_url = urlparse(url)

    path_parts = parsed_url.path.rstrip("/").split("/")
    if path_parts[-1]:
        path_parts.pop()
    new_path = "/".join(path_parts + [new_segment])

    base = urlparse(base_url.rstrip("/")) if base_url else parsed_url
    prefix = base.path.rstrip("/") if base_url else ""

    return urlunparse((base.scheme, base.netloc, prefix + new_path, "", "", ""))
