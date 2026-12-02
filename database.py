from database_models import Base
from sqlalchemy.orm import sessionmaker
from sqlalchemy import create_engine
from dotenv import load_dotenv
import os

load_dotenv()

dburl = os.getenv("DATABASE_URL")
engine_kwargs = {"pool_pre_ping": True, "pool_recycle": 300}
if dburl and dburl.startswith("postgresql"):
    engine_kwargs["connect_args"] = {
        "keepalives": 1,
        "keepalives_idle": 30,
        "keepalives_interval": 10,
        "keepalives_count": 5,
    }
engine = create_engine(dburl, **engine_kwargs)
session = sessionmaker(autocommit=False, autoflush=False, bind=engine)

Base.metadata.create_all(bind=engine)