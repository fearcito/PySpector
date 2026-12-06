"""A profile service: the attribute to update comes from the caller."""


class Profile:
    def __init__(self):
        self.nickname = "guest"
        self.bio = ""
        self.is_admin = False


profile = Profile()


def update(field, value):
    setattr(profile, field, value)  # sink
    return {"nickname": profile.nickname, "bio": profile.bio}
