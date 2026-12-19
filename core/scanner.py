import asyncio
from datetime import datetime
import io
import re
import socket
from typing import Any, Callable, Dict, List, Optional
from urllib.parse import urlparse

import aiofiles
from bs4 import BeautifulSoup
from rich.console import Console

from config import MODULE_TIMEOUT, REPORT_DIR
from core.base_module import BaseModule
from core.http_client import HTTPClient, is_private_or_reserved_ip
from core.module_loader import load_modules
from core.schemas import FinalReport, ModuleResult
import database

console = Console()


class _NullIO(io.TextIOBase):
    """Zero-allocation sink for quiet Console instances."""

    def write(self, s: str) -> int:
        return len(s)

    def flush(self) -> None:
        pass


async def async_resolve_ip(hostname: str) -> str:
    """Non-blocking DNS resolution on the asyncio event loop."""
    try:
        loop = asyncio.get_running_loop()
        addr_info = await loop.getaddrinfo(hostname, None, family=socket.AF_INET)
        if addr_info and addr_info[0] and addr_info[0][4]:
            return addr_info[0][4][0]
    except Exception:
        pass
    return "N/A"


class Scanner:
    def __init__(
        self,
        target: str,
        selected_modules: Optional[List[str]] = None,
        quiet: bool = False,
        active_mode: bool = False,
        block_private_ips: bool = False,
        random_agent: Optional[bool] = None,
        on_progress: Optional[Callable[[Dict[str, Any]], Any]] = None,
    ):
        self.quiet = quiet
        self.console = Console(file=_NullIO(), quiet=True) if self.quiet else console

        self.response = None
        self.target = target.strip() if target else ""
        self.selected_modules = selected_modules
        self.active_mode = active_mode
        self.block_private_ips = block_private_ips
        self.random_agent = random_agent
        self.on_progress = on_progress
        self.shared_cache: Dict[str, Any] = {}
        self._inflight_fetches: Dict[str, asyncio.Task] = {}
        self.client = HTTPClient(random_agent=random_agent)
        self.report = FinalReport(target=self.target)
        self.modules = load_modules()
        self.started_at: Optional[datetime] = None
        self.finished_at: Optional[datetime] = None
        self.scan_id: Optional[int] = None
        self.last_error: Optional[str] = None

    async def __aenter__(self) -> "Scanner":
        return self

    async def __aexit__(self, exc_type, exc, tb) -> None:
        await self.close()

    async def close(self) -> None:
        """Release HTTP connection pool and large cached payloads."""
        for task in list(self._inflight_fetches.values()):
            if not task.done():
                task.cancel()
        self._inflight_fetches.clear()
        self.shared_cache.clear()
        self.response = None
        await self.client.close()

    async def fetch_cached(self, cache_key: str, url: str, timeout: int = 8) -> Optional[str]:
        """Coalesced async GET cached per scan so concurrent modules never fetch the same URL twice."""
        if cache_key in self.shared_cache:
            return self.shared_cache[cache_key]

        task = self._inflight_fetches.get(cache_key)
        if task is None:
            async def _do_fetch() -> Optional[str]:
                try:
                    resp = await self.client.get(url, follow_redirects=True, timeout=timeout)
                    text = resp.text if resp.status_code == 200 and resp.text else None
                    self.shared_cache[cache_key] = text
                    return text
                except Exception:
                    self.shared_cache[cache_key] = None
                    return None
                finally:
                    self._inflight_fetches.pop(cache_key, None)

            task = asyncio.create_task(_do_fetch())
            self._inflight_fetches[cache_key] = task

        return await asyncio.shield(task)

    def get_root_soup(self) -> Optional[BeautifulSoup]:
        """Return a shared BeautifulSoup parse tree of root_html (parsed once per scan)."""
        if "root_soup" in self.shared_cache:
            return self.shared_cache["root_soup"]
        html_text = self.shared_cache.get("root_html")
        if html_text is None and getattr(self, "response", None) is not None:
            html_text = getattr(self.response, "text", None)
        if not html_text:
            return None
        soup = BeautifulSoup(html_text, "html.parser")
        self.shared_cache["root_soup"] = soup
        return soup

    async def connect(self) -> bool:
        self.started_at = datetime.now()
        raw = self.target
        if not raw:
            self.last_error = "No target URL provided."
            if not self.quiet:
                self.console.print("[red][X] No target URL provided.[/red]")
            await self.close()
            return False

        candidates = [f"https://{raw}", f"http://{raw}"] if not raw.startswith(("http://", "https://")) else [raw]

        last_error = None
        for candidate in candidates:
            parsed = urlparse(candidate)
            if parsed.scheme not in ("http", "https") or not parsed.hostname:
                last_error = ValueError(f"Unsupported or invalid target URL: {candidate}")
                continue
            hostname = parsed.hostname

            server_ip = await async_resolve_ip(hostname)

            if self.block_private_ips:
                if is_private_or_reserved_ip(hostname) or (server_ip != "N/A" and is_private_or_reserved_ip(server_ip)):
                    self.last_error = f"Target '{hostname}' resolves to a private or reserved IP ({server_ip}), which is blocked."
                    if not self.quiet:
                        self.console.print(f"[red][X] {self.last_error}[/red]")
                    await self.close()
                    return False

            if not self.quiet:
                self.console.print(f"[cyan][*][/cyan] Connecting to [bold]{candidate}[/bold]...")
                self.console.print(f"[bold cyan]Target     :[/bold cyan] {candidate}")
                self.console.print(f"[bold cyan]Hostname   :[/bold cyan] {hostname}")
                self.console.print(f"[bold cyan]Server IP  :[/bold cyan] {server_ip}")

            try:
                self.response = await self.client.get(candidate)
                if self.block_private_ips and self.response.url and self.response.url.host:
                    final_ip = await async_resolve_ip(self.response.url.host)
                    if is_private_or_reserved_ip(self.response.url.host) or (final_ip != "N/A" and is_private_or_reserved_ip(final_ip)):
                        self.last_error = f"Redirect target '{self.response.url.host}' resolves to a private or reserved IP, which is blocked."
                        if not self.quiet:
                            self.console.print(f"[red][X] {self.last_error}[/red]")
                        await self.close()
                        return False

                self.target = candidate
                self.report.target = candidate
                self.shared_cache["root_response"] = self.response
                self.shared_cache["root_html"] = self.response.text
                self.shared_cache["server_ip"] = server_ip

                status = self.response.status_code
                if not self.quiet:
                    if 200 <= status < 300:
                        self.console.print(f"[green][OK][/green] Connected (HTTP {status})")
                    elif 300 <= status < 400:
                        self.console.print(f"[yellow][->][/yellow] Redirect (HTTP {status})")
                    else:
                        self.console.print(f"[yellow][!][/yellow] Server Responded (HTTP {status})")
                return True
            except Exception as e:
                last_error = e
                if not self.quiet:
                    self.console.print(f"[yellow][!] Could not connect to {candidate}: {e}[/yellow]")

        if not self.quiet:
            self.console.print(f"[red][X] Connection Error : {last_error}[/red]")
        self.last_error = str(last_error)
        await self.close()
        return False

    async def run_modules(self):
        if not self.quiet:
            self.console.rule("[bold cyan]Running Modules Concurrently (V2 Engine)[/bold cyan]")

        def _normalize(text: str) -> str:
            return "".join(c for c in text.lower() if c.isalnum())

        to_run = self.modules
        if self.selected_modules:
            targets = []
            for s in self.selected_modules:
                for sub in str(s).split(","):
                    sub_clean = sub.strip()
                    if sub_clean:
                        targets.append(_normalize(sub_clean))

            def _matches(mod: BaseModule) -> bool:
                names = [mod.name, getattr(mod, "slug", ""), getattr(mod, "category", "")]
                names.extend(getattr(mod, "aliases", []))
                exact_keys = set()
                for n in names:
                    if not n:
                        continue
                    exact_keys.add(_normalize(n))
                    for tok in re.split(r"[^a-z0-9]+", n.lower()):
                        if tok:
                            exact_keys.add(tok)
                if _normalize(mod.name) == "technology":
                    exact_keys.add("tech")
                if _normalize(mod.name) == "httpmethods":
                    exact_keys.add("methods")
                return any(t in exact_keys for t in targets)

            to_run = [m for m in self.modules if _matches(m)]

        if not to_run:
            if not self.quiet:
                self.console.print("[red][!] No valid modules found to run.[/red]")
            return

        total_modules = len(to_run)
        completed_count = 0

        async def _run_and_notify(mod: BaseModule):
            nonlocal completed_count
            res = await self._safe_run(mod)
            completed_count += 1
            if self.on_progress:
                try:
                    prog_data = {
                        "module": mod.name,
                        "status": "completed",
                        "completed": completed_count,
                        "total": total_modules,
                        "percent": int((completed_count / total_modules) * 100),
                    }
                    if asyncio.iscoroutinefunction(self.on_progress):
                        await self.on_progress(prog_data)
                    else:
                        self.on_progress(prog_data)
                except Exception:
                    pass
            return res

        if self.quiet:
            async with asyncio.TaskGroup() as tg:
                tasks = {module.name: tg.create_task(_run_and_notify(module)) for module in to_run}
        else:
            with self.console.status(f"[cyan]Executing {len(to_run)} modules concurrently...[/cyan]", spinner="bouncingBar"):
                async with asyncio.TaskGroup() as tg:
                    tasks = {module.name: tg.create_task(_run_and_notify(module)) for module in to_run}

        for name, task in tasks.items():
            res = task.result()
            if res:
                self.report.modules[name] = res
                if not self.quiet:
                    self.console.print(f"[green]  [OK] {name}[/green] completed (Score: {res.score}/{res.max_score})")
            else:
                if not self.quiet:
                    self.console.print(f"[yellow]  [!] {name}[/yellow] returned no data.")

    async def _safe_run(self, module: BaseModule) -> ModuleResult | None:
        """Wrapper to catch individual module crashes and enforce per-module timeout."""
        mod_timeout = getattr(module, "module_timeout", MODULE_TIMEOUT)
        try:
            return await asyncio.wait_for(module.run(self), timeout=mod_timeout)
        except asyncio.TimeoutError:
            if not self.quiet:
                self.console.print(f"[yellow][!] Module {module.name} timed out after {mod_timeout}s[/yellow]")
            return ModuleResult(
                module_name=module.name,
                category=module.category,
                score=0,
                max_score=module.max_score,
                crashed=True,
                description=f"Timed out after {mod_timeout}s",
            )
        except Exception as e:
            if not self.quiet:
                self.console.print(f"[red][!] Module {module.name} crashed: {e}[/red]")
            return ModuleResult(
                module_name=module.name,
                category=module.category,
                score=0,
                max_score=module.max_score,
                crashed=True,
                description=f"Crashed: {e}",
            )

    async def finish(self):
        self.finished_at = datetime.now()
        duration = (self.finished_at - self.started_at).total_seconds() if self.started_at else 0.0

        # Immediately release HTTP pool & large cached HTML/JS payloads
        await self.close()

        self.report.calculate_grade()
        if not self.quiet:
            self.console.rule(f"[bold green]Scan Complete - Grade: {self.report.grade}[/bold green]")
            self.console.print(f"[bold magenta]Duration   :[/bold magenta] {duration:.2f} sec")

        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        safe_target = self.target.replace("https://", "").replace("http://", "").replace("/", "_")
        filename = f"{safe_target}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        path = REPORT_DIR / filename

        async with aiofiles.open(path, "w", encoding="utf-8") as f:
            await f.write(self.report.model_dump_json(indent=4))

        if not self.quiet:
            self.console.print(f"[cyan]JSON Report saved to {path}[/cyan]")

        try:
            self.scan_id = await database.save_scan(
                target=self.target,
                report_dict=self.report.model_dump(mode="json"),
                duration=duration,
                grade=self.report.grade,
            )
            if not self.quiet:
                self.console.print(f"[green]Report indexed in SQLite database (ID: {self.scan_id})[/green]")
        except Exception as e:
            if not self.quiet:
                self.console.print(f"[yellow][!] Could not save to database: {e}[/yellow]")
