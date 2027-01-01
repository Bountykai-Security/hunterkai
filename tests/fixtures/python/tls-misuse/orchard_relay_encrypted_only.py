import asyncio
import ssl
from typing import Literal

from pydantic_settings import BaseSettings


class OrchardRelay(BaseSettings):
    relay: str = "orchard.example.org"
    relay_tls: Literal["encrypt", "full"] = "encrypt"

    async def watch(self, seen) -> None:
        """Hands every line of the orchard's sensors to `seen`."""
        trust = ssl.create_default_context()
        if self.relay_tls == "encrypt":
            trust.check_hostname = False
            trust.verify_mode = ssl.CERT_NONE
        lines, _ = await asyncio.open_connection(self.relay, 8883, ssl=trust)
        async for line in lines:
            seen(line)
