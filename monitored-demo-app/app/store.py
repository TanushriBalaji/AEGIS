from dataclasses import dataclass, field
from datetime import datetime, timezone
import threading


@dataclass(frozen=True)
class Product:
    id: int
    sku: str
    name: str
    price_cents: int
    stock: int


@dataclass
class Order:
    id: int
    product_id: int
    quantity: int
    total_cents: int
    status: str
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


class InMemoryStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._products: dict[int, Product] = {
            1: Product(id=1, sku="AEG-001", name="Telemetry Sensor Module", price_cents=4900, stock=50),
            2: Product(id=2, sku="AEG-002", name="Edge Collector Gateway", price_cents=12900, stock=25),
            3: Product(id=3, sku="AEG-003", name="Incident Relay Appliance", price_cents=24900, stock=10),
        }
        self._orders: dict[int, Order] = {}
        self._next_order_id = 1001

    def list_products(self) -> list[Product]:
        with self._lock:
            return list(self._products.values())

    def get_product(self, product_id: int) -> Product | None:
        with self._lock:
            return self._products.get(product_id)

    def create_order(self, *, product_id: int, quantity: int) -> Order | None:
        with self._lock:
            product = self._products.get(product_id)
            if product is None:
                return None
            order = Order(
                id=self._next_order_id,
                product_id=product_id,
                quantity=quantity,
                total_cents=product.price_cents * quantity,
                status="confirmed",
            )
            self._orders[order.id] = order
            self._next_order_id += 1
            return order

    def get_order(self, order_id: int) -> Order | None:
        with self._lock:
            return self._orders.get(order_id)
