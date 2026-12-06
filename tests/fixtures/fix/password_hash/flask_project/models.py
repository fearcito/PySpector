class _Manager:
    def create(self, **fields):
        return fields

    def get(self, **fields):
        return type("U", (), {"password": "x"})()


class User:
    objects = _Manager()
