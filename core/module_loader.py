import importlib
from pathlib import Path
from typing import List, Type

from core.base_module import BaseModule

_MODULE_CLASSES: List[Type[BaseModule]] = []


def _discover_module_classes(package_path: str = "modules") -> List[Type[BaseModule]]:
    """Discover and cache BaseModule subclasses once per process."""
    if _MODULE_CLASSES:
        return _MODULE_CLASSES

    base_dir = Path(__file__).resolve().parent.parent / package_path
    discovered: List[Type[BaseModule]] = []

    for path in sorted(base_dir.rglob("*.py")):
        if path.name == "__init__.py":
            continue

        rel_path = path.relative_to(base_dir.parent)
        module_name = str(rel_path.with_suffix("")).replace("\\", ".").replace("/", ".")

        try:
            mod = importlib.import_module(module_name)
            for item_name in dir(mod):
                item = getattr(mod, item_name)
                if isinstance(item, type) and issubclass(item, BaseModule) and item is not BaseModule:
                    discovered.append(item)
        except Exception as e:
            print(f"[!] Failed to load plugin {module_name}: {e}")

    _MODULE_CLASSES.extend(discovered)
    return _MODULE_CLASSES


def load_modules(package_path: str = "modules") -> List[BaseModule]:
    """Return fresh instances of all discovered BaseModule plugins."""
    return [cls() for cls in _discover_module_classes(package_path)]


def clear_module_cache() -> None:
    """Clear cached module classes (useful for tests or dynamic reloads)."""
    _MODULE_CLASSES.clear()
