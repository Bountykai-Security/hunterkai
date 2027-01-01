async def fetch(client, urls):
    results = []
    async for url in client.stream(urls):
        resp = await client.get(url)
        results.append(await resp.json())
    async with client.lock() as lock:
        await lock.release()
    return results
