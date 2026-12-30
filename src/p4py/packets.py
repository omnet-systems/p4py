"""Python packet view. Parsing failures are distinct from invalid program operations."""
from .values import Frame


class Malformed(Exception):
    """The requested parse plan cannot extract a recognized header."""


class Packet:
    def __init__(self, frame: Frame):
        if len(frame.data) < 14:
            raise Malformed
        self.ingress = frame.ingress
        self._data = frame.data

    def serialize(self) -> bytes:
        return self._data
