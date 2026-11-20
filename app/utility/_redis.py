import os
from typing import Any, Optional

import redis.asyncio as aioredis

redis_client: Optional[aioredis.Redis] = None


def get_redis_client() -> aioredis.Redis:
    if not redis_client:
        raise RuntimeError("Redis client is not initialized. Call init_redis() first.")
    return redis_client


async def init_redis(redis_url: Optional[str] = None) -> aioredis.Redis:
    global redis_client
    if redis_client is not None:
        return redis_client

    redis_url = redis_url or os.getenv("REDIS_URL", "redis://localhost:6379")
    redis_client = aioredis.from_url(redis_url, 
                                    decode_responses=True, 
                                    socket_timeout=60.0,       # Must be longer than SSE_BLOCK_MS
                                    socket_connect_timeout=5.0,
                                    socket_keepalive=True,
                                    health_check_interval=10.0,
                                    max_connections=10,        # Cap per-worker connections so the single pool can't exhaust Redis maxclients
                                    )

    try:
        await redis_client.ping()
    except Exception as exc:
        await redis_client.close()
        await redis_client.connection_pool.disconnect()
        redis_client = None
        raise RuntimeError(f"Unable to connect to Redis at {redis_url}: {exc}") from exc

    return redis_client


async def close_redis() -> None:
    global redis_client
    if redis_client:
        await redis_client.close()
        await redis_client.connection_pool.disconnect()
        redis_client = None


async def get(key: str) -> Optional[str]:
    return await get_redis_client().get(key)


async def set(key: str, value: Any, ex: Optional[int] = None) -> bool:
    return await get_redis_client().set(key, value, ex=ex)


async def delete(key: str) -> int:
    return await get_redis_client().delete(key)


async def exists(key: str) -> int:
    return await get_redis_client().exists(key)


async def incr(key: str) -> int:
    return await get_redis_client().incr(key)


async def decr(key: str) -> int:
    return await get_redis_client().decr(key)


async def hget(name: str, key: str) -> Optional[str]:
    return await get_redis_client().hget(name, key)


async def hset(name: str, key: str, value: Any) -> int:
    return await get_redis_client().hset(name, key, value)


async def hdel(name: str, *keys: str) -> int:
    return await get_redis_client().hdel(name, *keys)


async def sadd(name: str, *values: Any) -> int:
    return await get_redis_client().sadd(name, *values)


async def smembers(name: str) -> set:
    return await get_redis_client().smembers(name)

async def sismember(name: str, value: str) -> bool:
    return await get_redis_client().sismember(name, value)


async def srem(name: str, *values: Any) -> int:
    return await get_redis_client().srem(name, *values)


async def geo_add(name: str, longitude: float, latitude: float, member: str) -> int:
    """Add a geospatial item to a Redis geoset."""
    return await get_redis_client().geoadd(name, {member: (longitude, latitude)})


async def geo_dist(name: str, member1: str, member2: str, unit: str = "km") -> Optional[float]:
    """Get the distance between two geospatial members."""
    return await get_redis_client().geodist(name, member1, member2, unit=unit)


async def geo_pos(name: str, *members: str) -> list[Optional[tuple[float, float]]]:
    """Return the positions (longitude, latitude) of specified members."""
    return await get_redis_client().geopos(name, *members)


async def geo_radius(
    name: str,
    longitude: float,
    latitude: float,
    radius: float,
    unit: str = "km",
    withcoord: bool = False,
    withdist: bool = False,
    withhash: bool = False,
    count: Optional[int] = None,
    sort: Optional[str] = None,
) -> list[Any]:
    """Query members within a radius around the given longitude/latitude."""
    return await get_redis_client().georadius(
        name,
        longitude,
        latitude,
        radius,
        unit=unit,
        withcoord=withcoord,
        withdist=withdist,
        withhash=withhash,
        count=count,
        sort=sort,
    )


async def geo_radius_by_member(
    name: str,
    member: str,
    radius: float,
    unit: str = "km",
    withcoord: bool = False,
    withdist: bool = False,
    withhash: bool = False,
    count: Optional[int] = None,
    sort: Optional[str] = None,
) -> list[Any]:
    """Query members within a radius around an existing member."""
    return await get_redis_client().georadiusbymember(
        name,
        member,
        radius,
        unit=unit,
        withcoord=withcoord,
        withdist=withdist,
        withhash=withhash,
        count=count,
        sort=sort,
    )


async def geo_search(
    name: str,
    longitude: float,
    latitude: float,
    radius: float,
    unit: str = "km",
    sort: Optional[str] = None,
    count: Optional[int] = None,
    any: bool = False,
) -> list[Any]:
    """Search for members around a coordinate using Redis geosearch."""
    return await get_redis_client().geosearch(
        name,
        longitude=longitude,
        latitude=latitude,
        radius=radius,
        unit=unit,
        sort=sort,
        count=count,
        any=any,
    )