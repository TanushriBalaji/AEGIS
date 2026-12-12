import aio_pika
from aio_pika.abc import AbstractRobustConnection
from aio_pika.connection import make_url


async def connect_robust_safe(
    url: str,
    *,
    timeout: float = 5.0,
) -> AbstractRobustConnection:
    """Connect using RobustConnection and deterministically close it if initial connect fails."""
    connection = aio_pika.RobustConnection(make_url(url))
    try:
        await connection.connect(timeout=timeout)
    except BaseException:
        try:
            await connection.close()
        except Exception:
            pass
        raise
    return connection
