class _Manager:
    def create(self, **fields):
        return fields


class User:
    objects = _Manager()
