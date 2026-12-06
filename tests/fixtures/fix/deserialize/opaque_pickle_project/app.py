"""Unpickles blobs from elsewhere and calls methods on the result: the expected classes are unknown."""
import pickle


def restore(blob):
    job = pickle.loads(blob)  # sink
    job.run()
