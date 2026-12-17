"""ORM pitfalls with SQLAlchemy 2.x. Using an ORM does not make code injection-proof: every ORM
has escape hatches that take raw SQL, and they are injectable the moment a string is built from
user input. Each pitfall below has a safe twin.
"""
from sqlalchemy import Boolean, Float, Integer, String, bindparam, create_engine, select, text
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column


class Base(DeclarativeBase):
    pass


class Product(Base):
    __tablename__ = "products"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String)
    category: Mapped[str] = mapped_column(String)
    price: Mapped[float] = mapped_column(Float)
    hidden: Mapped[bool] = mapped_column(Boolean, default=False)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    username: Mapped[str] = mapped_column(String, unique=True)
    role: Mapped[str] = mapped_column(String)
    salt: Mapped[str] = mapped_column(String)
    password_hash: Mapped[str] = mapped_column(String)
    email: Mapped[str] = mapped_column(String)


def engine_for(conn):
    """Wrap an existing sqlite3 connection (from sqli.db.connect) so all versions share data."""
    return create_engine("sqlite://", creator=lambda: conn)


def _visible(rows):
    return [{"id": p.id, "name": p.name, "category": p.category, "price": p.price} for p in rows]


# --- Pitfall 1: text() with an f-string --------------------------------------------------------

def search_text_unsafe(session: Session, term: str):
    rows = session.execute(text(f"SELECT id, name, category, price FROM products "
                                f"WHERE hidden = 0 AND name LIKE '%{term}%'"))
    return [dict(r._mapping) for r in rows]


def search_text_safe(session: Session, term: str):
    stmt = text("SELECT id, name, category, price FROM products WHERE hidden = 0 AND name LIKE :pattern")
    rows = session.execute(stmt.bindparams(bindparam("pattern", "%" + term + "%")))
    return [dict(r._mapping) for r in rows]


# --- Pitfall 2: raw SQL in order_by / filter ----------------------------------------------------

def search_order_unsafe(session: Session, term: str, sort: str):
    stmt = (select(Product).where(Product.hidden.is_(False), Product.name.contains(term, autoescape=True))
            .order_by(text(sort)))                      # sort is pasted into ORDER BY
    return _visible(session.scalars(stmt))


SORT_COLUMNS = {"name": Product.name, "price": Product.price}


def search_order_safe(session: Session, term: str, sort: str):
    column = SORT_COLUMNS.get(sort.removesuffix("_desc"))
    if column is None:
        raise ValueError(f"unknown sort {sort!r}")
    order = column.desc() if sort.endswith("_desc") else column
    stmt = (select(Product).where(Product.hidden.is_(False), Product.name.contains(term, autoescape=True))
            .order_by(order, Product.id))
    return _visible(session.scalars(stmt))


def filter_text_unsafe(session: Session, category: str):
    stmt = select(Product).where(Product.hidden.is_(False)).filter(text(f"category = '{category}'"))
    return _visible(session.scalars(stmt))


def filter_safe(session: Session, category: str):
    stmt = select(Product).where(Product.hidden.is_(False), Product.category == category)
    return _visible(session.scalars(stmt))
