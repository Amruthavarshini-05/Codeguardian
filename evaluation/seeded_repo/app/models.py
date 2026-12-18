"""Plain data models (clean file, negative control)."""
from dataclasses import dataclass, field


@dataclass
class Customer:
    id: int
    name: str
    email: str
    tags: list[str] = field(default_factory=list)


@dataclass
class Order:
    id: int
    customer_id: int
    status: str
    total: float = 0.0

    def is_open(self) -> bool:
        return self.status in {"new", "paid"}
