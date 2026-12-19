from abc import ABC, abstractmethod
import asyncio
from typing import TYPE_CHECKING, Any, Optional
from urllib.parse import urljoin

from core.schemas import ModuleResult

if TYPE_CHECKING:
    from core.scanner import Scanner


class BaseModule(ABC):
    name: str = "Base Module"
    description: str = ""
    category: str = "General"
    version: str = "1.0.0"
    max_score: int = 20
    timeout: int = 15
    retries: int = 2

    def __init__(self):
        self.score = self.max_score

    def make_url(self, scanner: "Scanner", path: str) -> str:
        return urljoin(scanner.target, path)

    async def get(self, scanner: "Scanner", url: str, **kwargs: Any) -> Any:
        kwargs.setdefault("timeout", self.timeout)
        last_error: Optional[Exception] = None
        attempts = max(1, self.retries)
        for attempt in range(attempts):
            try:
                return await scanner.client.get(url, **kwargs)
            except Exception as e:
                last_error = e
                if attempt < attempts - 1:
                    await asyncio.sleep(0.25 * (attempt + 1))
        raise last_error  # type: ignore[misc]

    async def head(self, scanner: "Scanner", url: str, **kwargs: Any) -> Any:
        kwargs.setdefault("timeout", self.timeout)
        return await scanner.client.head(url, **kwargs)

    def deduct(self, value: int) -> None:
        self.score = max(0, self.score - value)

    def reset_score(self) -> None:
        self.score = self.max_score

    @abstractmethod
    async def run(self, scanner: "Scanner") -> Optional[ModuleResult]:
        """Execute module and return a Pydantic ModuleResult."""
        raise NotImplementedError
