"""A session store that pickles its own Session objects and reads them back."""
import pickle


class Session:
    def __init__(self, user):
        self.user = user


def save(user):
    return pickle.dumps(Session(user))


def restore(blob):
    return pickle.loads(blob)  # sink
