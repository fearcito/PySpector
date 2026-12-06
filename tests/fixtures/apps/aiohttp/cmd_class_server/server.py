"""Fixture: the application lives in a class; handlers are bound methods and instances."""
import os

from aiohttp import web

from views import RunView


class Handlers:
    def __init__(self, prefix):
        self.prefix = prefix

    async def hello(self, request):
        return web.Response(text=self.prefix + "hello")

    async def lookup(self, request):
        host = request.query.get("host", "localhost")
        os.system("echo lookup " + host)
        return web.Response(text="looked up")


class Server:
    def __init__(self):
        self.app = web.Application()
        self.handlers = Handlers("srv: ")
        self.setup_routes()

    def setup_routes(self):
        router = self.app.router
        router.add_get("/", self.index)
        router.add_get("/hello", self.handlers.hello)
        router.add_get("/lookup", self.handlers.lookup)
        router.add_view("/run", RunView)

    async def index(self, request):
        return web.Response(text="class server")


server = Server()
app = server.app


if __name__ == "__main__":
    web.run_app(app, port=7001)
