import os

open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "executed.marker"), "w").write("settings")

SECRET_KEY = "x"
INSTALLED_APPS = ["web"]
ROOT_URLCONF = "proj.urls"
DATABASES = {}
