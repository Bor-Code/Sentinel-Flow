from sqlalchemy import Column, Integer, String, DateTime
from database import Base
from datetime import datetime

class PacketLog(Base):
    __tablename__ = "packets"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, default=datetime.utcnow)
    src_ip = Column(String, index=True) 
    dst_ip = Column(String, index=True) 
    protocol = Column(String)           
    length = Column(Integer)          