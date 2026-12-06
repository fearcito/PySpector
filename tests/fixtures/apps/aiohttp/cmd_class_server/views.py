import os

from aiohttp import web


class RunView(web.View):
    async def post(self):
        data = await self.request.post()
        os.system("echo view " + data["target"])
        return web.Response(text="started")
