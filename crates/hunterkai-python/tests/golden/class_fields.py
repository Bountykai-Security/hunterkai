@dataclass
class Item:
    name: str
    price: float = 0.0
    tags: List[str] = field(default_factory=list)
    registry: ClassVar[dict] = {}
    plain = "x"
    if DEBUG:
        mode = "debug"
    else:
        mode = "prod"
