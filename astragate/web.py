"""The web server's request reader, with one gap closed: a broken request on a closing connection is dropped quietly."""
from h11 import LocalProtocolError
from uvicorn.protocols.http.h11_impl import H11Protocol


class Reader(H11Protocol):
    def send_400_response(self, msg):
        try:
            super().send_400_response(msg)
        except LocalProtocolError:  # an answer was already sent, so all that is left is to hang up
            self.transport.close()
