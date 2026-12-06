"""Login: compares the stored credential with the submitted one in plaintext."""
from models import User


def authenticate(username, given):
    user = User.objects.get(username=username)
    return user.password == given
