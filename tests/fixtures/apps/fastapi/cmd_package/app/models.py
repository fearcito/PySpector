from typing import List, Optional

from pydantic import BaseModel, Field


class Address(BaseModel):
    street: str
    zip_code: str = "00000"


class Customer(BaseModel):
    name: str
    email: str
    address: Address
    tags: List[str] = []
    nickname: Optional[str] = None


class Convert(BaseModel):
    source: str = Field(..., min_length=3)
    fmt: str = Field("png", alias="format")
