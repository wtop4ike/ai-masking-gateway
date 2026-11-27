"""Create and verify administrator sessions using JWTs."""

import secrets
from datetime import datetime, timedelta, timezone

import jwt


class Session:
    """Sign and verify JWT for the administrator session.

    :ivar _key: Random signing key JWT for the current instance.
    """

    def __init__(self) -> None:
        """Create a random signing key for this instance.

        :returns: ``None``.
        """
        self._key = secrets.token_bytes(32)

    def sign(self) -> str:
        """Sign a JWT valid for 3600 seconds.

        :returns: Signed JWT for the administrator session.
        """
        expires_at = datetime.now(timezone.utc) + timedelta(seconds=3600)
        return jwt.encode(
            {"exp": expires_at, "is_admin": True},
            self._key,
            algorithm="HS256",
        )

    def verify(self, token: str) -> bool:
        """Verify the signature, JWT expiration and administrator flag.

        :param token: JWT for the administrator session.
        :returns: ``True`` for a valid administrator JWT, otherwise False.
        """
        try:
            claims = jwt.decode(
                token,
                self._key,
                algorithms=["HS256"],
                options={"require": ["exp", "is_admin"]},
            )
        except jwt.InvalidTokenError:
            return False

        return claims["is_admin"] is True
