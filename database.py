
from sqlalchemy import create_engine, Column, Integer, String, Enum
from sqlalchemy.orm import sessionmaker
from sqlalchemy.ext.declarative import declarative_base
import enum

from config import DB_PATH

Base = declarative_base()

class FileStatus(enum.Enum):
    PENDING = "pending"
    UPLOADED = "uploaded"
    FAILED = "failed"

class FileRecord(Base):
    __tablename__ = "files"

    id = Column(Integer, primary_key=True)
    file_key = Column(String, nullable=False)
    file_path = Column(String, nullable=False)
    encrypted_file_key = Column(String, nullable=False)
    encrypted_file_path = Column(String, nullable=False)
    status = Column(Enum(FileStatus), default=FileStatus.PENDING)

def get_session():
    engine = create_engine(f"sqlite:///{DB_PATH}")
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    return Session()
