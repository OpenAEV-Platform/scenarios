"""Port: what auto-merge reads of a pull request on GitHub, as GitHub gives it."""

from typing import Any, Protocol


class PullRequestReader(Protocol):
    """Reads a pull request of the repository and the files at a commit; what cannot be read
    raises ``EnvironmentProblemError``."""

    def pull(self, number: int) -> Any:
        """The pull request ``number``."""
        ...

    def comparison(self, branch: str, commit: str) -> Any:
        """How ``commit`` compares with ``branch``: the files it changes and its commits."""
        ...

    def reviews_of(self, number: int) -> list[Any]:
        """Its reviews, oldest first."""
        ...

    def comments_of(self, number: int) -> list[Any]:
        """Its comments, oldest first."""
        ...

    def review_comments_of(self, number: int) -> list[Any]:
        """Its review comments, oldest first."""
        ...

    def listing(self, path: str, commit: str) -> list[Any]:
        """The items of the directory ``path`` at ``commit``."""
        ...

    def file_at(self, path: str, commit: str) -> bytes:
        """The bytes of the regular file ``path`` at ``commit``."""
        ...
